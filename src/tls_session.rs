// Time-expiring and anti-replay wrappers for rustls session resumption state.
//
// rustls 0.23 ships an LRU `ServerSessionMemoryCache` (capacity-bounded but
// not time-bounded) and a key-rotating ticketer with a fixed 12-hour
// lifetime. Neither honors a per-server `ssl_session_timeout` — so without
// these wrappers, configurations like `ssl_session_timeout 1;` are silently
// ignored: clients keep resuming long after they should have re-handshaked.
//
// In addition, TLS 1.3 0-RTT (`ssl_early_data on`) requires two properties:
// - Domain separation (`TicketDomain`) between TCP (`max_early_data_size =
//   16384`) and QUIC (`max_early_data_size = 0xffff_ffff`, RFC 9001 §4.6.1),
//   so a ticket issued over TCP is never accepted on QUIC (which would fail
//   with `PROTOCOL_VIOLATION`) or vice versa.
// - Single-use ticket anti-replay (RFC 8446 §8.1): `ReplayCache` records each
//   ticket's 64-bit nonce across 64 shards on first use, rejecting replayed
//   0-RTT tickets so rustls falls back cleanly to a 1-RTT handshake.

use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::server::{ProducesTickets, StoresServerSessions};

/// Transport domain a session ticket was issued for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TicketDomain {
    Tcp = 1,
    Quic = 2,
}

const REPLAY_SHARDS: usize = 64;
const REPLAY_SHARD_CAP: usize = 1024;

#[derive(Default)]
struct ReplayShard {
    seen: HashSet<u64>,
    order: VecDeque<(u64, u64)>,
}

/// Process-wide sharded strike register enforcing single-use TLS 1.3 tickets
/// when `ssl_early_data` is enabled (RFC 8446 §8.1).
pub struct ReplayCache {
    shards: Box<[Mutex<ReplayShard>; REPLAY_SHARDS]>,
}

impl std::fmt::Debug for ReplayCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReplayCache").finish_non_exhaustive()
    }
}

impl Default for ReplayCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayCache {
    pub fn new() -> Self {
        let shards: Vec<Mutex<ReplayShard>> = (0..REPLAY_SHARDS)
            .map(|_| Mutex::new(ReplayShard::default()))
            .collect();
        let shards: Box<[Mutex<ReplayShard>; REPLAY_SHARDS]> =
            shards.try_into().unwrap_or_else(|_| unreachable!());
        Self { shards }
    }

    /// Record `nonce` until `expires_at` (seconds since UNIX epoch). Returns
    /// `true` on first use and `false` if `nonce` was already claimed.
    pub fn claim(&self, nonce: u64, now_secs: u64, expires_at: u64) -> bool {
        let idx = ((nonce as usize) ^ ((nonce >> 32) as usize)) & (REPLAY_SHARDS - 1);
        let mut shard = self.shards[idx].lock().unwrap_or_else(|e| e.into_inner());
        while let Some(&(old_nonce, exp)) = shard.order.front() {
            if exp >= now_secs {
                break;
            }
            shard.order.pop_front();
            shard.seen.remove(&old_nonce);
        }
        if !shard.seen.insert(nonce) {
            return false;
        }
        if shard.order.len() >= REPLAY_SHARD_CAP
            && let Some((evicted, _)) = shard.order.pop_front()
        {
            shard.seen.remove(&evicted);
        }
        shard.order.push_back((nonce, expires_at));
        true
    }
}

#[derive(Debug)]
pub struct ExpiringSessionStorage {
    inner: Arc<dyn StoresServerSessions>,
    timeout: Duration,
}

/// The insert time travels with the stored value, as 8 bytes of
/// milliseconds since a process-wide origin in front of it. A side map
/// keyed by session id would keep entries for sessions the inner cache
/// evicted on its own, and grow with every handshake.
fn now_ms() -> u64 {
    static ORIGIN: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    ORIGIN.get_or_init(Instant::now).elapsed().as_millis() as u64
}

impl ExpiringSessionStorage {
    pub fn new(inner: Arc<dyn StoresServerSessions>, timeout: Duration) -> Self {
        Self { inner, timeout }
    }

    /// The stored value without its timestamp, if it's still fresh.
    fn unwrap_fresh(&self, stored: Vec<u8>) -> Option<Vec<u8>> {
        let stamp: [u8; 8] = stored.get(..8)?.try_into().ok()?;
        let age = now_ms().saturating_sub(u64::from_be_bytes(stamp));
        if age > self.timeout.as_millis() as u64 {
            return None;
        }
        Some(stored[8..].to_vec())
    }
}

impl StoresServerSessions for ExpiringSessionStorage {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        let mut stamped = Vec::with_capacity(8 + value.len());
        stamped.extend_from_slice(&now_ms().to_be_bytes());
        stamped.extend_from_slice(&value);
        self.inner.put(key, stamped)
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        let value = self.unwrap_fresh(self.inner.get(key)?);
        if value.is_none() {
            // Drop the inner entry so a future client can't keep resuming
            // a session that's already past `ssl_session_timeout`.
            let _ = self.inner.take(key);
        }
        value
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.unwrap_fresh(self.inner.take(key)?)
    }

    fn can_cache(&self) -> bool {
        self.inner.can_cache()
    }
}

#[derive(Debug)]
pub struct ExpiringTicketer {
    inner: Arc<dyn ProducesTickets>,
    timeout_secs: u32,
    domain: TicketDomain,
    replay: Option<Arc<ReplayCache>>,
}

impl ExpiringTicketer {
    pub fn new(inner: Arc<dyn ProducesTickets>, timeout_secs: u32) -> Self {
        Self {
            inner,
            timeout_secs,
            domain: TicketDomain::Tcp,
            replay: None,
        }
    }

    pub fn with_domain(mut self, domain: TicketDomain) -> Self {
        self.domain = domain;
        self
    }

    pub fn with_anti_replay(mut self, replay: Arc<ReplayCache>) -> Self {
        self.replay = Some(replay);
        self
    }
}

impl ProducesTickets for ExpiringTicketer {
    fn enabled(&self) -> bool {
        self.inner.enabled()
    }

    fn lifetime(&self) -> u32 {
        // Clamp to the inner ticketer's lifetime so we never claim a longer
        // life than the keying material actually supports.
        self.timeout_secs.min(self.inner.lifetime())
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        let issued = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut nonce = [0u8; 8];
        aws_lc_rs::rand::fill(&mut nonce).ok()?;
        let mut wrapped = Vec::with_capacity(17 + plain.len());
        wrapped.push(self.domain as u8);
        wrapped.extend_from_slice(&issued.to_be_bytes());
        wrapped.extend_from_slice(&nonce);
        wrapped.extend_from_slice(plain);
        self.inner.encrypt(&wrapped)
    }

    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        let plain = self.inner.decrypt(cipher)?;
        if plain.len() < 17 || plain[0] != self.domain as u8 {
            return None;
        }
        let mut ts_bytes = [0u8; 8];
        ts_bytes.copy_from_slice(&plain[1..9]);
        let issued = u64::from_be_bytes(ts_bytes);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if now.saturating_sub(issued) > self.timeout_secs as u64 {
            return None;
        }
        if let Some(replay) = &self.replay {
            let mut nonce_bytes = [0u8; 8];
            nonce_bytes.copy_from_slice(&plain[9..17]);
            let nonce = u64::from_be_bytes(nonce_bytes);
            if !replay.claim(nonce, now, issued.saturating_add(self.timeout_secs as u64)) {
                return None;
            }
        }
        Some(plain[17..].to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::server::ServerSessionMemoryCache;

    #[test]
    fn session_storage_expires_entries() {
        let inner = ServerSessionMemoryCache::new(8);
        let store = ExpiringSessionStorage::new(inner, Duration::from_millis(40));
        assert!(store.put(b"k".to_vec(), b"v".to_vec()));
        assert_eq!(store.get(b"k"), Some(b"v".to_vec()));
        std::thread::sleep(Duration::from_millis(80));
        assert_eq!(store.get(b"k"), None);
    }

    #[test]
    fn session_storage_take_within_window_returns_value() {
        let inner = ServerSessionMemoryCache::new(8);
        let store = ExpiringSessionStorage::new(inner, Duration::from_secs(5));
        assert!(store.put(b"k".to_vec(), b"payload".to_vec()));
        assert_eq!(store.take(b"k"), Some(b"payload".to_vec()));
        assert_eq!(store.take(b"k"), None);
    }

    #[test]
    fn ticketer_isolates_domains_and_prevents_0rtt_replay() {
        let raw = Arc::new(crate::tls_ticket::NginxTicketer::single(60).unwrap());
        let replay = Arc::new(ReplayCache::new());
        let tcp = ExpiringTicketer::new(raw.clone(), 60)
            .with_domain(TicketDomain::Tcp)
            .with_anti_replay(replay.clone());
        let quic = ExpiringTicketer::new(raw, 60)
            .with_domain(TicketDomain::Quic)
            .with_anti_replay(replay);

        let sealed = tcp.encrypt(b"session-state").unwrap();
        // A TCP ticket is rejected on QUIC (prevents RFC 9001 max_early_data_size mismatch).
        assert_eq!(quic.decrypt(&sealed), None);
        // First TCP decryption succeeds; replay of the same ticket is rejected.
        assert_eq!(tcp.decrypt(&sealed), Some(b"session-state".to_vec()));
        assert_eq!(tcp.decrypt(&sealed), None);
    }
}
