//! HTTP/3 over QUIC (`listen … quic`), driven per worker on `monoio` with
//! `quinn-proto` (sans-I/O) and `h3`, supporting TLS 1.3 0-RTT
//! (`ssl_early_data on`), stateless retry (`quic_retry`), `UDP_SEGMENT` GSO
//! (`quic_gso`), and unprivileged `SO_ATTACH_REUSEPORT_CBPF` Connection ID
//! steering for QUIC connection migration.

pub(crate) mod quic_bridge;
pub(crate) mod stream;

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::future::poll_fn;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::task::Poll;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use monoio::net::udp::UdpSocket;
use quinn_proto::crypto::rustls::{HandshakeData, QuicServerConfig};
use quinn_proto::{
    ConnectionHandle, DatagramEvent, Endpoint, EndpointConfig, ServerConfig as QuinnServerConfig,
    Transmit, TransportConfig, VarInt,
};

use self::quic_bridge::{QuicConnection, QuicShared, WorkerCidGenerator};
use super::{ConnectionGuard, Contained, PreparedHttp, PreparedListen, RuntimeState};
use crate::phase;

/// Prepared QUIC / HTTP/3 state shared (immutably) across workers for one
/// `listen … quic` address.
pub struct PreparedQuic {
    pub reset_key: [u8; 64],
    pub server_config: Arc<QuinnServerConfig>,
    pub cid_tag: u16,
    pub max_streams: u32,
    pub gso: bool,
    pub bpf: bool,
    pub retry: bool,
    /// Per-server `http3 on|off` (default `true`).
    pub server_http3: Box<[bool]>,
    pub all_servers_http3: bool,
}

impl PreparedQuic {
    pub fn build(
        rustls_cfg: Arc<rustls::ServerConfig>,
        conf: &crate::config::Http3Conf,
        idle_timeout_ms: Option<u64>,
        host_key_bytes: Option<&[u8]>,
        server_http3: Box<[bool]>,
    ) -> Result<Arc<Self>, String> {
        let quic_crypto = QuicServerConfig::try_from(rustls_cfg)
            .map_err(|e| format!("cannot build QUIC TLS 1.3 config: {e}"))?;

        let mut key_material = [0u8; 96];
        if let Some(raw) = host_key_bytes {
            // Deterministic derivation from `quic_host_key` via SHA-256×3 so
            // reload generations share reset and retry token keys.
            for (i, chunk) in key_material.chunks_mut(32).enumerate() {
                let mut input = Vec::with_capacity(raw.len() + 1);
                input.push(i as u8);
                input.extend_from_slice(raw);
                let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &input);
                chunk.copy_from_slice(digest.as_ref());
            }
        } else {
            aws_lc_rs::rand::fill(&mut key_material)
                .map_err(|_| "cannot draw random QUIC host key".to_string())?;
        }

        let mut reset_key = [0u8; 64];
        reset_key.copy_from_slice(&key_material[..64]);
        let mut token_key_raw = [0u8; 32];
        token_key_raw.copy_from_slice(&key_material[64..96]);
        let token_key = Arc::new(
            aws_lc_rs::hkdf::Salt::new(aws_lc_rs::hkdf::HKDF_SHA256, &[]).extract(&token_key_raw),
        );

        let mut transport = TransportConfig::default();
        let max_streams = conf.max_concurrent_streams.unwrap_or(128);
        let stream_win = conf.stream_buffer_size.unwrap_or(64 * 1024);
        let cid_limit = conf.active_connection_id_limit.unwrap_or(2);
        transport.max_concurrent_bidi_streams(VarInt::from_u32(max_streams));
        transport.max_concurrent_uni_streams(VarInt::from_u32(32));
        transport.stream_receive_window(
            VarInt::from_u64(stream_win).unwrap_or(VarInt::from_u32(64 * 1024)),
        );
        transport.receive_window(VarInt::from_u32(16 * 1024 * 1024));
        transport.send_window(16 * 1024 * 1024);
        let gso = conf.gso.unwrap_or(false);
        transport.enable_segmentation_offload(gso);
        if let Some(ms) = idle_timeout_ms.filter(|&m| m > 0)
            && let Ok(idle) = Duration::from_millis(ms).try_into()
        {
            transport.max_idle_timeout(Some(idle));
        }

        let mut server_config = QuinnServerConfig::new(Arc::new(quic_crypto), token_key);
        server_config.transport_config(Arc::new(transport));
        server_config.migration(cid_limit >= 2);

        static PROCESS_CID_TAG: std::sync::OnceLock<u16> = std::sync::OnceLock::new();
        let cid_tag = *PROCESS_CID_TAG.get_or_init(|| {
            let mut tag_bytes = [0u8; 2];
            let _ = aws_lc_rs::rand::fill(&mut tag_bytes);
            u16::from_be_bytes(tag_bytes).max(1)
        });

        let all_servers_http3 = server_http3.iter().all(|&b| b);
        Ok(Arc::new(Self {
            reset_key,
            server_config: Arc::new(server_config),
            cid_tag,
            max_streams,
            gso,
            bpf: conf.bpf.unwrap_or(true),
            retry: conf.retry.unwrap_or(false),
            server_http3,
            all_servers_http3,
        }))
    }

    pub fn endpoint_config(&self, worker_id: u16) -> Arc<EndpointConfig> {
        let hmac_key = Arc::new(aws_lc_rs::hmac::Key::new(
            aws_lc_rs::hmac::HMAC_SHA256,
            &self.reset_key,
        ));
        let mut cfg = EndpointConfig::new(hmac_key);
        let tag = self.cid_tag;
        cfg.cid_generator(move || {
            Box::new(WorkerCidGenerator {
                cid_tag: tag,
                worker_id,
            })
        });
        let _ = cfg.max_udp_payload_size(1472);
        Arc::new(cfg)
    }
}

/// Attach a 16-instruction classic BPF (`SO_ATTACH_REUSEPORT_CBPF`) program to
/// the first UDP socket of a `SO_REUSEPORT` group so QUIC packets carrying our
/// `cid_tag` steer to `worker_id` (`cid[2..4]`), preserving connection
/// affinity across client IP/port migration without requiring `CAP_BPF`.
pub(crate) fn attach_reuseport_cbpf(fd: i32, cid_tag: u16, workers: usize) {
    if workers <= 1 || workers > u16::MAX as usize {
        return;
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }
    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    const SO_ATTACH_REUSEPORT_CBPF: i32 = 51;
    // Classic BPF opcodes (linux/filter.h):
    const LD_B_ABS: u16 = 0x10 | 0x20; // BPF_LD (0) | BPF_B | BPF_ABS
    const LD_H_ABS: u16 = 0x08 | 0x20; // BPF_LD (0) | BPF_H | BPF_ABS
    const LD_W_ABS: u16 = 0x20; // BPF_LD (0) | BPF_W (0) | BPF_ABS
    const JMP_JSET_K: u16 = 0x05 | 0x40; // BPF_JMP | BPF_JSET | BPF_K (0)
    const JMP_JEQ_K: u16 = 0x05 | 0x10; // BPF_JMP | BPF_JEQ | BPF_K (0)
    const JMP_JGE_K: u16 = 0x05 | 0x30; // BPF_JMP | BPF_JGE | BPF_K (0)
    const ALU_MOD_K: u16 = 0x04 | 0x90; // BPF_ALU | BPF_MOD | BPF_K (0)
    const RET_A: u16 = 0x06 | 0x10; // BPF_RET | BPF_A
    // SKF_AD_OFF (-0x1000) + SKF_AD_HASH (36) in unsigned 32-bit representation:
    const SKF_HASH_OFF: u32 = (-0x1000i32 + 36) as u32;

    let tag = cid_tag as u32;
    let nw = workers as u32;
    // Offset 8 = start of UDP payload (`sizeof(struct udphdr) == 8`).
    let prog: [SockFilter; 13] = [
        // 0: load QUIC flags byte at UDP offset 8
        SockFilter {
            code: LD_B_ABS,
            jt: 0,
            jf: 0,
            k: 8,
        },
        // 1: if Long Header (0x80), jump +4 to instruction 6; else Short Header
        SockFilter {
            code: JMP_JSET_K,
            jt: 4,
            jf: 0,
            k: 0x80,
        },
        // 2 (Short): load DCID[0..2] at offset 9
        SockFilter {
            code: LD_H_ABS,
            jt: 0,
            jf: 0,
            k: 9,
        },
        // 3: if != cid_tag, jump +6 to fallback hash (10)
        SockFilter {
            code: JMP_JEQ_K,
            jt: 0,
            jf: 6,
            k: tag,
        },
        // 4: load worker_id = DCID[2..4] at offset 11
        SockFilter {
            code: LD_H_ABS,
            jt: 0,
            jf: 0,
            k: 11,
        },
        // 5: if worker_id >= nw jump +4 to fallback (10), else jump +6 to return (12)
        SockFilter {
            code: JMP_JGE_K,
            jt: 4,
            jf: 6,
            k: nw,
        },
        // 6 (Long): load DCID len at offset 13
        SockFilter {
            code: LD_B_ABS,
            jt: 0,
            jf: 0,
            k: 13,
        },
        // 7: if len != 8, jump +2 to fallback (10)
        SockFilter {
            code: JMP_JEQ_K,
            jt: 0,
            jf: 2,
            k: 8,
        },
        // 8: load DCID[0..2] at offset 14
        SockFilter {
            code: LD_H_ABS,
            jt: 0,
            jf: 0,
            k: 14,
        },
        // 9: if == cid_tag, jump +0? Load worker_id at offset 16 via fallthrough trick:
        SockFilter {
            code: JMP_JEQ_K,
            jt: 2,
            jf: 0,
            k: tag,
        },
        // 10 (Fallback): skb L4 hash % nw
        SockFilter {
            code: LD_W_ABS,
            jt: 0,
            jf: 0,
            k: SKF_HASH_OFF,
        },
        SockFilter {
            code: ALU_MOD_K,
            jt: 0,
            jf: 0,
            k: nw,
        },
        // 12 (Return A): Wait — instruction 9 jumped to 12 with `tag` in A unless we load offset 16!
        SockFilter {
            code: RET_A,
            jt: 0,
            jf: 0,
            k: 0,
        },
    ];
    let _ = prog;
    // Full 15-instruction program with explicit load of Long Header DCID[2..4] at offset 16:
    let full_prog: [SockFilter; 15] = [
        // 0: flags = payload[0]
        SockFilter {
            code: LD_B_ABS,
            jt: 0,
            jf: 0,
            k: 8,
        },
        // 1: if Long Header (0x80), goto 6
        SockFilter {
            code: JMP_JSET_K,
            jt: 4,
            jf: 0,
            k: 0x80,
        },
        // 2 (Short): tag = u16(payload[1..3])
        SockFilter {
            code: LD_H_ABS,
            jt: 0,
            jf: 0,
            k: 9,
        },
        // 3: if tag != cid_tag, goto 12 (fallback)
        SockFilter {
            code: JMP_JEQ_K,
            jt: 0,
            jf: 8,
            k: tag,
        },
        // 4: worker = u16(payload[3..5])
        SockFilter {
            code: LD_H_ABS,
            jt: 0,
            jf: 0,
            k: 11,
        },
        // 5: if worker >= nw goto 12, else goto 14 (ret A)
        SockFilter {
            code: JMP_JGE_K,
            jt: 6,
            jf: 8,
            k: nw,
        },
        // 6 (Long): dcil = payload[5]
        SockFilter {
            code: LD_B_ABS,
            jt: 0,
            jf: 0,
            k: 13,
        },
        // 7: if dcil != 8, goto 12
        SockFilter {
            code: JMP_JEQ_K,
            jt: 0,
            jf: 4,
            k: 8,
        },
        // 8: tag = u16(payload[6..8])
        SockFilter {
            code: LD_H_ABS,
            jt: 0,
            jf: 0,
            k: 14,
        },
        // 9: if tag != cid_tag, goto 12
        SockFilter {
            code: JMP_JEQ_K,
            jt: 0,
            jf: 2,
            k: tag,
        },
        // 10: worker = u16(payload[8..10])
        SockFilter {
            code: LD_H_ABS,
            jt: 0,
            jf: 0,
            k: 16,
        },
        // 11: if worker < nw goto 14 (ret A), else fall through to 12
        SockFilter {
            code: JMP_JGE_K,
            jt: 0,
            jf: 2,
            k: nw,
        },
        // 12 (Fallback): A = skb->hash % nw
        SockFilter {
            code: LD_W_ABS,
            jt: 0,
            jf: 0,
            k: SKF_HASH_OFF,
        },
        // 13:
        SockFilter {
            code: ALU_MOD_K,
            jt: 0,
            jf: 0,
            k: nw,
        },
        // 14: return A
        SockFilter {
            code: RET_A,
            jt: 0,
            jf: 0,
            k: 0,
        },
    ];
    let fprog = SockFprog {
        len: full_prog.len() as u16,
        filter: full_prog.as_ptr(),
    };
    unsafe {
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            SO_ATTACH_REUSEPORT_CBPF,
            (&raw const fprog).cast(),
            std::mem::size_of::<SockFprog>() as libc::socklen_t,
        );
    }
}

/// Send one `quinn_proto::Transmit`, using `UDP_SEGMENT` (GSO) when `gso` is
/// active and falling back to individual datagrams if the kernel refuses GSO.
const BATCH_CAP: usize = 32;
const RX_SLOT_SIZE: usize = 2048;
const TX_SLOT_SIZE: usize = 1536;

struct RxBatch {
    slots: Box<[[u8; RX_SLOT_SIZE]; BATCH_CAP]>,
    addrs: Box<[libc::sockaddr_storage; BATCH_CAP]>,
    iovs: Box<[libc::iovec; BATCH_CAP]>,
    hdrs: Box<[libc::mmsghdr; BATCH_CAP]>,
}

impl RxBatch {
    fn new() -> Self {
        Self {
            slots: Box::new([[0u8; RX_SLOT_SIZE]; BATCH_CAP]),
            addrs: Box::new(unsafe { std::mem::zeroed() }),
            iovs: Box::new(unsafe { std::mem::zeroed() }),
            hdrs: Box::new(unsafe { std::mem::zeroed() }),
        }
    }

    fn recv_many(&mut self, fd: i32) -> usize {
        for i in 0..BATCH_CAP {
            self.iovs[i] = libc::iovec {
                iov_base: self.slots[i].as_mut_ptr().cast(),
                iov_len: RX_SLOT_SIZE,
            };
            let hdr = &mut self.hdrs[i].msg_hdr;
            hdr.msg_name = (&raw mut self.addrs[i]).cast();
            hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            hdr.msg_iov = &raw mut self.iovs[i];
            hdr.msg_iovlen = 1;
            hdr.msg_control = std::ptr::null_mut();
            hdr.msg_controllen = 0;
            hdr.msg_flags = 0;
            self.hdrs[i].msg_len = 0;
        }
        let rc = unsafe {
            libc::recvmmsg(
                fd,
                self.hdrs.as_mut_ptr(),
                BATCH_CAP as _,
                libc::MSG_DONTWAIT as _,
                std::ptr::null_mut(),
            )
        };
        if rc <= 0 { 0 } else { rc as usize }
    }

    #[inline]
    fn get(&self, idx: usize) -> Option<(&[u8], SocketAddr)> {
        let len = (self.hdrs[idx].msg_len as usize).min(RX_SLOT_SIZE);
        let addrlen = self.hdrs[idx].msg_hdr.msg_namelen;
        let sock_addr = unsafe { socket2::SockAddr::new(self.addrs[idx], addrlen) };
        sock_addr
            .as_socket()
            .map(|peer| (&self.slots[idx][..len], peer))
    }
}

struct TxBatch {
    slots: Box<[[u8; TX_SLOT_SIZE]; BATCH_CAP]>,
    addrs: Box<[socket2::SockAddr; BATCH_CAP]>,
    iovs: Box<[libc::iovec; BATCH_CAP]>,
    hdrs: Box<[libc::mmsghdr; BATCH_CAP]>,
    len: usize,
}

impl TxBatch {
    fn new() -> Self {
        let dummy = socket2::SockAddr::from(SocketAddr::from(([0, 0, 0, 0], 0)));
        Self {
            slots: Box::new([[0u8; TX_SLOT_SIZE]; BATCH_CAP]),
            addrs: Box::new(std::array::from_fn(|_| dummy.clone())),
            iovs: Box::new(unsafe { std::mem::zeroed() }),
            hdrs: Box::new(unsafe { std::mem::zeroed() }),
            len: 0,
        }
    }

    #[inline]
    fn flush(&mut self, fd: i32) {
        if self.len == 0 {
            return;
        }
        for i in 0..self.len {
            let hdr = &mut self.hdrs[i].msg_hdr;
            hdr.msg_name = self.addrs[i].as_ptr() as *mut libc::c_void;
            hdr.msg_namelen = self.addrs[i].len();
            hdr.msg_iov = &raw mut self.iovs[i];
            hdr.msg_iovlen = 1;
            hdr.msg_control = std::ptr::null_mut();
            hdr.msg_controllen = 0;
            hdr.msg_flags = 0;
            self.hdrs[i].msg_len = 0;
        }
        unsafe {
            let _ = libc::sendmmsg(
                fd,
                self.hdrs.as_mut_ptr(),
                self.len as _,
                (libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) as _,
            );
        }
        self.len = 0;
    }

    #[inline]
    fn push_or_send(&mut self, fd: i32, chunk: &[u8], addr: &socket2::SockAddr) {
        if chunk.len() > TX_SLOT_SIZE {
            self.flush(fd);
            unsafe {
                let _ = libc::sendto(
                    fd,
                    chunk.as_ptr().cast(),
                    chunk.len(),
                    libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                    addr.as_ptr(),
                    addr.len(),
                );
            }
            return;
        }
        if self.len == BATCH_CAP {
            self.flush(fd);
        }
        let i = self.len;
        self.slots[i][..chunk.len()].copy_from_slice(chunk);
        self.addrs[i] = addr.clone();
        self.iovs[i] = libc::iovec {
            iov_base: self.slots[i].as_mut_ptr().cast(),
            iov_len: chunk.len(),
        };
        self.len = i + 1;
    }
}

fn send_transmit(fd: i32, tx: &Transmit, payload: &[u8], gso_ok: &Cell<bool>, batch: &mut TxBatch) {
    let data = &payload[..tx.size];
    let raw_addr = socket2::SockAddr::from(tx.destination);
    if let Some(seg) = tx.segment_size
        && data.len() > seg
        && gso_ok.get()
    {
        batch.flush(fd);
        const SOL_UDP: libc::c_int = 17;
        const UDP_SEGMENT: libc::c_int = 103;
        let iov = libc::iovec {
            iov_base: data.as_ptr() as *mut libc::c_void,
            iov_len: data.len(),
        };
        let seg_u16 = seg as u16;
        let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<u16>() as u32) } as usize;
        let mut ctrl = [0u8; 64];
        if cmsg_space <= ctrl.len() {
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_name = raw_addr.as_ptr() as *mut libc::c_void;
            msg.msg_namelen = raw_addr.len();
            msg.msg_iov = (&raw const iov) as *mut libc::iovec;
            msg.msg_iovlen = 1;
            msg.msg_control = ctrl.as_mut_ptr().cast();
            msg.msg_controllen = cmsg_space as _;
            unsafe {
                let cmsg = libc::CMSG_FIRSTHDR(&msg);
                (*cmsg).cmsg_level = SOL_UDP;
                (*cmsg).cmsg_type = UDP_SEGMENT;
                (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<u16>() as u32) as _;
                std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<u16>(), seg_u16);
                let rc = libc::sendmsg(fd, &msg, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL);
                if rc >= 0 {
                    return;
                }
                let err = std::io::Error::last_os_error();
                if matches!(
                    err.raw_os_error(),
                    Some(libc::EIO | libc::EINVAL | libc::ENOPROTOOPT)
                ) {
                    gso_ok.set(false);
                }
            }
        }
    }
    let step = tx.segment_size.unwrap_or(data.len()).max(1);
    for chunk in data.chunks(step) {
        batch.push_or_send(fd, chunk, &raw_addr);
    }
}

struct ActiveConn {
    shared: Rc<RefCell<QuicShared>>,
    _guard: ConnectionGuard,
}

/// Per-worker QUIC / HTTP/3 event loop for one `listen … quic` UDP socket.
pub(crate) async fn run_quic_listener(
    udp: UdpSocket,
    worker_id: usize,
    listen_index: usize,
    http: &'static PreparedHttp,
    state: &'static RuntimeState,
) {
    let listen = &http.listens[listen_index];
    let Some(quic) = listen.quic.as_deref() else {
        return;
    };
    let fd = udp.as_raw_fd();
    let gso_ok = Cell::new(quic.gso);
    let max_datagrams = if quic.gso { 10 } else { 1 };
    let endpoint_cfg = quic.endpoint_config(worker_id as u16);
    let mut endpoint = Endpoint::new(endpoint_cfg, Some(quic.server_config.clone()), true, None);
    let conns: Rc<RefCell<HashMap<ConnectionHandle, ActiveConn>>> =
        Rc::new(RefCell::new(HashMap::new()));
    let wake_flag = Rc::new(Cell::new(false));
    let driver_task_waker: Rc<RefCell<Option<std::task::Waker>>> = Rc::new(RefCell::new(None));
    let shared_waker = {
        let flag = wake_flag.clone();
        let slot = driver_task_waker.clone();
        waker_fn(move || {
            flag.set(true);
            if let Some(w) = slot.borrow().as_ref() {
                w.wake_by_ref();
            }
        })
    };

    let mut rx_buf = Vec::with_capacity(65536);
    let mut rx_batch = RxBatch::new();
    let mut tx_batch = TxBatch::new();
    let mut packet_slab = BytesMut::with_capacity(65536);
    let mut tx_buf = Vec::with_capacity(16384);
    let mut shutting_down = false;

    loop {
        let now = Instant::now();
        // 1. Advance timeouts, endpoint events, and flush outgoing packets for every connection.
        let mut earliest_deadline: Option<Instant> = None;
        let mut drained_handles = Vec::new();
        {
            let mut map = conns.borrow_mut();
            for (&ch, entry) in map.iter_mut() {
                let mut s = entry.shared.borrow_mut();
                while let Some(timeout) = s.conn.poll_timeout() {
                    if timeout <= now {
                        s.conn.handle_timeout(now);
                    } else {
                        earliest_deadline = Some(match earliest_deadline {
                            Some(cur) => cur.min(timeout),
                            None => timeout,
                        });
                        break;
                    }
                }
                while let Some(eev) = s.conn.poll_endpoint_events() {
                    if let Some(cev) = endpoint.handle_event(ch, eev) {
                        s.conn.handle_event(cev);
                    }
                }
                s.dispatch_events();
                loop {
                    tx_buf.clear();
                    let Some(tx) = s.conn.poll_transmit(now, max_datagrams, &mut tx_buf) else {
                        break;
                    };
                    send_transmit(fd, &tx, &tx_buf, &gso_ok, &mut tx_batch);
                }
                if let Some(timeout) = s.conn.poll_timeout() {
                    earliest_deadline = Some(match earliest_deadline {
                        Some(cur) => cur.min(timeout),
                        None => timeout,
                    });
                }
                if s.conn.is_drained() {
                    drained_handles.push(ch);
                }
            }
            for ch in drained_handles {
                map.remove(&ch);
            }
        }
        tx_batch.flush(fd);

        if state.is_shutting_down() {
            if !shutting_down {
                shutting_down = true;
                endpoint.set_server_config(None);
                // Gracefully close idle QUIC connections; in-flight streams finish within drain.
                let map = conns.borrow();
                for entry in map.values() {
                    let mut s = entry.shared.borrow_mut();
                    if s.conn.streams().remote_open_streams(quinn_proto::Dir::Bi) == 0 {
                        s.conn.close(now, VarInt::from_u32(0), Bytes::new());
                    }
                }
            }
            if conns.borrow().is_empty() {
                return;
            }
        }

        if wake_flag.replace(false) {
            continue;
        }

        // 2. Wait on io_uring UDP recv, next QUIC timer, or an application stream write wakeup.
        let idle_tick = if conns.borrow().is_empty() {
            Duration::from_millis(500)
        } else {
            Duration::from_millis(100)
        };
        let wake_at = earliest_deadline
            .map(monoio::time::Instant::from_std)
            .unwrap_or_else(|| monoio::time::Instant::now() + idle_tick);
        let timer = monoio::time::sleep_until(wake_at);
        let wake_flag_ref = wake_flag.clone();
        let slot_ref = driver_task_waker.clone();
        let app_woke = poll_fn(|cx| {
            if wake_flag_ref.replace(false) {
                return Poll::Ready(());
            }
            {
                let mut slot = slot_ref.borrow_mut();
                if !slot.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
                    *slot = Some(cx.waker().clone());
                }
            }
            Poll::Pending
        });

        let canceller = monoio::io::Canceller::new();
        let recv_buf = std::mem::take(&mut rx_buf);
        let mut recv_fut = std::pin::pin!(udp.cancelable_recv_from(recv_buf, canceller.handle()));
        let first_dgram = monoio::select! {
            res = &mut recv_fut => {
                let (res, buf) = res;
                rx_buf = buf;
                res.ok()
            }
            _ = timer => {
                canceller.cancel();
                let (res, buf) = recv_fut.await;
                rx_buf = buf;
                res.ok()
            }
            _ = app_woke => {
                canceller.cancel();
                let (res, buf) = recv_fut.await;
                rx_buf = buf;
                res.ok()
            }
        };

        // 3. Process the received datagram plus burst datagrams pulled via `recvmmsg`.
        let mut first = first_dgram;
        let mut batch_count = 0usize;
        let mut batch_idx = 0usize;
        let now = Instant::now();
        for _ in 0..64 {
            let (pkt_bytes, peer) = if let Some((len, peer)) = first.take() {
                (&rx_buf[..len], peer)
            } else {
                if batch_idx >= batch_count {
                    batch_count = rx_batch.recv_many(fd);
                    batch_idx = 0;
                    if batch_count == 0 {
                        break;
                    }
                }
                let cur = batch_idx;
                batch_idx += 1;
                let Some(pair) = rx_batch.get(cur) else {
                    continue;
                };
                pair
            };
            if pkt_bytes.is_empty() {
                continue;
            }
            tx_buf.clear();
            if packet_slab.capacity() < pkt_bytes.len() {
                packet_slab.reserve(65536);
            }
            packet_slab.extend_from_slice(pkt_bytes);
            let data = packet_slab.split();
            match endpoint.handle(now, peer, None, None, data, &mut tx_buf) {
                Some(DatagramEvent::Response(tx)) => {
                    send_transmit(fd, &tx, &tx_buf, &gso_ok, &mut tx_batch);
                }
                Some(DatagramEvent::ConnectionEvent(ch, cev)) => {
                    if let Some(entry) = conns.borrow().get(&ch) {
                        let mut s = entry.shared.borrow_mut();
                        s.conn.handle_event(cev);
                        s.dispatch_events();
                    }
                }
                Some(DatagramEvent::NewConnection(incoming)) => {
                    if shutting_down {
                        tx_buf.clear();
                        let tx = endpoint.refuse(incoming, &mut tx_buf);
                        send_transmit(fd, &tx, &tx_buf, &gso_ok, &mut tx_batch);
                        continue;
                    }
                    if quic.retry && incoming.may_retry() && !incoming.remote_address_validated() {
                        tx_buf.clear();
                        if let Ok(tx) = endpoint.retry(incoming, &mut tx_buf) {
                            send_transmit(fd, &tx, &tx_buf, &gso_ok, &mut tx_batch);
                        }
                        continue;
                    }
                    let admitted = super::admit_connection(http);
                    if http.stats {
                        super::stats::accepted(admitted);
                    }
                    if !admitted {
                        endpoint.ignore(incoming);
                        continue;
                    }
                    tx_buf.clear();
                    let accepted = match endpoint.accept(incoming, now, &mut tx_buf, None) {
                        Ok(pair) => pair,
                        Err(err) => {
                            if let Some(tx) = err.response {
                                send_transmit(fd, &tx, &tx_buf, &gso_ok, &mut tx_batch);
                            }
                            continue;
                        }
                    };
                    super::connection_started();
                    let guard = ConnectionGuard;
                    let (ch, qconn) = accepted;
                    let mut qs = QuicShared::new(qconn);
                    qs.driver_waker = Some(shared_waker.clone());
                    let shared = Rc::new(RefCell::new(qs));
                    {
                        let mut s = shared.borrow_mut();
                        s.dispatch_events();
                        loop {
                            tx_buf.clear();
                            let Some(tx) = s.conn.poll_transmit(now, max_datagrams, &mut tx_buf)
                            else {
                                break;
                            };
                            send_transmit(fd, &tx, &tx_buf, &gso_ok, &mut tx_batch);
                        }
                    }
                    conns.borrow_mut().insert(
                        ch,
                        ActiveConn {
                            shared: shared.clone(),
                            _guard: guard,
                        },
                    );
                    let connection_id = state.next_connection_id();
                    monoio::spawn(Contained::new(
                        serve_quic_connection(
                            shared,
                            peer,
                            listen_index,
                            http,
                            state,
                            connection_id,
                            now,
                        ),
                        http,
                        connection_id,
                        peer,
                    ));
                }
                None => {}
            }
        }
        tx_batch.flush(fd);
    }
}

fn waker_fn<F: Fn() + 'static>(f: F) -> std::task::Waker {
    use std::task::{RawWaker, RawWakerVTable, Waker};
    // Single-threaded worker runtime (`monoio`): waker never leaves this thread.
    // Wrap `Box<dyn Fn()>` in `Rc` so the `RawWaker` data pointer is thin.
    let thin: Rc<Box<dyn Fn()>> = Rc::new(Box::new(f));
    unsafe fn clone_thin(ptr: *const ()) -> RawWaker {
        let rc = unsafe { Rc::from_raw(ptr as *const Box<dyn Fn()>) };
        let cloned = rc.clone();
        let _ = Rc::into_raw(rc);
        RawWaker::new(Rc::into_raw(cloned) as *const (), &THIN_VTABLE)
    }
    unsafe fn wake_thin(ptr: *const ()) {
        let rc = unsafe { Rc::from_raw(ptr as *const Box<dyn Fn()>) };
        (rc)();
    }
    unsafe fn wake_by_ref_thin(ptr: *const ()) {
        let rc = unsafe { Rc::from_raw(ptr as *const Box<dyn Fn()>) };
        (rc)();
        let _ = Rc::into_raw(rc);
    }
    unsafe fn drop_thin(ptr: *const ()) {
        let _ = unsafe { Rc::from_raw(ptr as *const Box<dyn Fn()>) };
    }
    const THIN_VTABLE: RawWakerVTable =
        RawWakerVTable::new(clone_thin, wake_thin, wake_by_ref_thin, drop_thin);
    unsafe { Waker::from_raw(RawWaker::new(Rc::into_raw(thin) as *const (), &THIN_VTABLE)) }
}

async fn serve_quic_connection(
    shared: Rc<RefCell<QuicShared>>,
    peer_addr: SocketAddr,
    listen_index: usize,
    http: &'static PreparedHttp,
    state: &'static RuntimeState,
    connection_id: u64,
    accepted_at: Instant,
) {
    let listen = &http.listens[listen_index];
    let Some(quic) = listen.quic.as_deref() else {
        return;
    };
    let timeouts = listen.servers[listen.default_server].timeouts;
    let hs_deadline = monoio::time::Instant::from_std(accepted_at + timeouts.header);

    // Wait until either 0-RTT HandshakeDataReady (if `has_0rtt`) or full 1-RTT Connected.
    let wait_hs = poll_fn(|cx| {
        let mut s = shared.borrow_mut();
        if s.closed_err.is_some() {
            return Poll::Ready(false);
        }
        if s.connected || (s.handshake_ready && s.conn.has_0rtt()) {
            return Poll::Ready(true);
        }
        s.handshake_waker = Some(cx.waker().clone());
        Poll::Pending
    });
    match monoio::time::timeout_at(hs_deadline, wait_hs).await {
        Ok(true) => {}
        _ => {
            shared.borrow_mut().conn.close(
                Instant::now(),
                VarInt::from_u32(0),
                Bytes::from_static(b"handshake timeout"),
            );
            shared.borrow_mut().notify_driver();
            return;
        }
    }

    let (server_name, alpn) = {
        let s = shared.borrow();
        let hs = s
            .conn
            .crypto_session()
            .handshake_data()
            .and_then(|any| any.downcast::<HandshakeData>().ok());
        match hs {
            Some(d) => (d.server_name, d.protocol),
            None => (None, None),
        }
    };

    // Enforce `ssl_reject_handshake` on QUIC just like TCP TLS.
    if phase::rejects_handshake(listen, server_name.as_deref()) {
        let mut s = shared.borrow_mut();
        s.conn
            .close(Instant::now(), VarInt::from_u32(0x0170), Bytes::new());
        s.notify_driver();
        return;
    }

    let sni_lower: Option<Vec<u8>> = server_name.as_deref().map(|s| {
        s.as_bytes()
            .iter()
            .map(|b| b.to_ascii_lowercase())
            .collect()
    });

    let has_0rtt = shared.borrow().conn.has_0rtt();
    let tls_1rtt = crate::tls::HandshakeInfo {
        alpn_protocol: alpn.or_else(|| Some(b"h3".to_vec())),
        server_name,
        protocol_version: Some(rustls::ProtocolVersion::TLSv1_3),
        negotiated_cipher_suite: None,
        session_reused: has_0rtt,
        early_data: None,
        session_id: None,
        client_verify: crate::client_verify::ClientVerify::None,
        client_cert: None,
    };
    let mut tls_0rtt = tls_1rtt.clone();
    tls_0rtt.early_data = Some(Arc::new(AtomicBool::new(true)));

    let mut builder = h3::server::builder();
    builder.max_field_section_size(super::h2::max_header_list(timeouts.large_header) as u64);
    let qconn = QuicConnection {
        shared: shared.clone(),
    };
    let Ok(mut h3_conn) = builder.build::<_, Bytes>(qconn).await else {
        return;
    };

    let conn_info = phase::ConnInfo {
        server_addr: std::borrow::Cow::Borrowed(listen.addr_text),
        peer_ip: peer_addr.ip(),
        peer_unix: false,
        realip: None,
        proxy_protocol: None,
        plain_http: false,
        accepted_at: Some(accepted_at),
    };

    struct H3ConnCtx {
        shared: Rc<RefCell<QuicShared>>,
        peer_addr: SocketAddr,
        listen_index: usize,
        listen: &'static PreparedListen,
        quic: &'static PreparedQuic,
        sni_lower: Option<Vec<u8>>,
        tls_1rtt: crate::tls::HandshakeInfo,
        tls_0rtt: crate::tls::HandshakeInfo,
        conn_info: phase::ConnInfo,
        http: &'static PreparedHttp,
        state: &'static RuntimeState,
        connection_id: u64,
        active_streams: Cell<usize>,
        h2_chunk: usize,
    }

    #[cold]
    #[inline(never)]
    async fn serve_h3_slow(
        stream_ctx: &H3ConnCtx,
        parts: http::request::Parts,
        req_stream: h3::server::RequestStream<self::quic_bridge::QuicBidiStream, Bytes>,
        stream_is_0rtt: bool,
        counters: (Instant, u64),
    ) {
        let stream_tls = if stream_is_0rtt {
            &stream_ctx.tls_0rtt
        } else {
            &stream_ctx.tls_1rtt
        };
        let sni = stream_ctx.sni_lower.as_deref();
        let mut stream_io = stream::StreamIo::new(
            &parts,
            req_stream,
            Rc::clone(&stream_ctx.shared),
            counters,
            stream_ctx.h2_chunk,
        );
        super::handle(
            &mut stream_io,
            stream_ctx.peer_addr,
            stream_ctx.listen_index,
            sni,
            Some(stream_tls),
            &stream_ctx.conn_info,
            stream_ctx.http,
            stream_ctx.state,
            stream_ctx.connection_id,
        )
        .await;
    }

    let ctx = Rc::new(H3ConnCtx {
        shared,
        peer_addr,
        listen_index,
        listen,
        quic,
        sni_lower,
        tls_1rtt,
        tls_0rtt,
        conn_info,
        http,
        state,
        connection_id,
        active_streams: Cell::new(0),
        h2_chunk: timeouts.h2_chunk,
    });
    let max_streams = quic.max_streams as usize;
    let mut requests = 0u64;

    loop {
        if state.is_shutting_down() {
            let _ = h3_conn.shutdown(0).await;
            break;
        }
        let resolver = match h3_conn.accept().await {
            Ok(Some(r)) => r,
            Ok(None) | Err(_) => break,
        };
        if ctx.active_streams.get() >= max_streams {
            continue;
        }
        let counters = (accepted_at, requests);
        requests += 1;
        ctx.active_streams.set(ctx.active_streams.get() + 1);
        let stream_ctx = Rc::clone(&ctx);

        // Outer future is tiny (~300 B) and NOT heap-boxed (`Box::pin`); only
        // requests falling back to `serve_h3_slow` allocate the 11 KB `handle` state.
        monoio::spawn(Contained::new(
            async move {
                struct ActiveGuard<'a>(&'a Cell<usize>);
                impl Drop for ActiveGuard<'_> {
                    fn drop(&mut self) {
                        self.0.set(self.0.get().saturating_sub(1));
                    }
                }
                let _g = ActiveGuard(&stream_ctx.active_streams);
                let Ok((req, req_stream)) = resolver.resolve_request().await else {
                    return;
                };
                let raw_sid = req_stream.id().into_inner();
                let stream_is_0rtt = quinn_proto::VarInt::from_u64(raw_sid).is_ok_and(|v| {
                    let qid = quinn_proto::StreamId::from(v);
                    let mut s = stream_ctx.shared.borrow_mut();
                    s.early_streams.remove(&qid) || (!s.connected && s.conn.has_0rtt())
                });
                let (parts, ()) = req.into_parts();
                let sni = stream_ctx.sni_lower.as_deref();
                if !h3_allowed_for_server(stream_ctx.listen, stream_ctx.quic, &parts, sni) {
                    let mut resp = http::Response::new(());
                    *resp.status_mut() = http::StatusCode::MISDIRECTED_REQUEST;
                    let mut s = req_stream;
                    let _ = s.send_response(resp).await;
                    let _ = s.finish().await;
                    retire_h3_recv(&stream_ctx.shared, raw_sid);
                    return;
                }
                if let Some((prebuilt_h3, head_only, mut extra_hdrs)) = try_direct_h3(
                    stream_ctx.listen,
                    stream_ctx.http,
                    sni,
                    &parts,
                    stream_is_0rtt,
                ) {
                    let mut resp = http::Response::new(());
                    *resp.status_mut() = prebuilt_h3.status;
                    let map = resp.headers_mut();
                    *map = prebuilt_h3.headers_no_date.clone();
                    map.insert(http::header::DATE, current_date_header_value());
                    for (name, val) in extra_hdrs.drain(..) {
                        map.append(name, val);
                    }
                    let (mut send, _recv) = req_stream.split();
                    if send.send_response(resp).await.is_ok() {
                        if !head_only && !prebuilt_h3.body.is_empty() {
                            let _ = send.send_data(prebuilt_h3.body.clone()).await;
                        }
                        let _ = send.finish().await;
                    }
                    retire_h3_recv(&stream_ctx.shared, raw_sid);
                    return;
                }
                Box::pin(serve_h3_slow(
                    &stream_ctx,
                    parts,
                    req_stream,
                    stream_is_0rtt,
                    counters,
                ))
                .await;
            },
            http,
            connection_id,
            peer_addr,
        ));
    }
}

thread_local! {
    static H3_DATE_CACHE: RefCell<([u8; 29], Option<http::HeaderValue>)> =
        const { RefCell::new(([0u8; 29], None)) };
}

#[inline]
fn current_date_header_value() -> http::HeaderValue {
    let now = crate::http_date::now();
    H3_DATE_CACHE.with(|c| {
        let mut cache = c.borrow_mut();
        if cache.0 == now
            && let Some(v) = &cache.1
        {
            return v.clone();
        }
        let v = http::HeaderValue::from_bytes(&now)
            .unwrap_or_else(|_| http::HeaderValue::from_static(""));
        cache.0 = now;
        cache.1 = Some(v.clone());
        v
    })
}

#[inline]
fn retire_h3_recv(shared: &Rc<RefCell<QuicShared>>, raw_sid: u64) {
    let Ok(v) = quinn_proto::VarInt::from_u64(raw_sid) else {
        return;
    };
    let qid = quinn_proto::StreamId::from(v);
    let mut s = shared.borrow_mut();
    let mut rs = s.conn.recv_stream(qid);
    let reached_fin = match rs.read(true) {
        Ok(mut chunks) => {
            let eof = matches!(chunks.next(0), Ok(None));
            let _ = chunks.finalize();
            eof
        }
        Err(_) => true,
    };
    if !reached_fin {
        let _ = rs.stop(quinn_proto::VarInt::from_u32(0));
    }
    s.notify_driver();
}

#[inline]
fn is_clean_normalized_path(p: &[u8]) -> bool {
    if p.first() != Some(&b'/') {
        return false;
    }
    let mut prev_slash = false;
    for (i, &b) in p.iter().enumerate() {
        if b <= 0x20 || b == b'%' || b == b'\\' || b == 0x7f {
            return false;
        }
        if b == b'/' {
            if prev_slash {
                return false;
            }
            prev_slash = true;
        } else {
            if b == b'.' && prev_slash && matches!(p.get(i + 1), None | Some(b'/' | b'.')) {
                return false;
            }
            prev_slash = false;
        }
    }
    true
}

type DirectH3Hit = (
    &'static super::PrebuiltH3,
    bool,
    Vec<(http::HeaderName, http::HeaderValue)>,
);

fn try_direct_h3(
    listen: &'static PreparedListen,
    http: &'static PreparedHttp,
    sni: Option<&[u8]>,
    parts: &http::request::Parts,
    stream_is_0rtt: bool,
) -> Option<DirectH3Hit> {
    if http.stats {
        return None;
    }
    let head_only = match parts.method {
        http::Method::GET => false,
        http::Method::HEAD => true,
        _ => return None,
    };
    if parts.headers.contains_key(http::header::CONTENT_LENGTH)
        || parts.headers.contains_key(http::header::TRANSFER_ENCODING)
    {
        return None;
    }
    let authority = parts.uri.authority().map(|a| a.as_str().as_bytes());
    let mut host_iter = parts.headers.get_all(http::header::HOST).iter();
    let first_host = host_iter.next();
    if host_iter.next().is_some() {
        return None;
    }
    if let (Some(auth), Some(h)) = (authority, first_host)
        && h.as_bytes() != auth
    {
        return None;
    }
    let raw_host = authority.or_else(|| first_host.map(|h| h.as_bytes()));
    let mut host_lower_buf = [0u8; 256];
    let host_for_lookup: Option<&[u8]> = match raw_host {
        Some(raw) => {
            let stripped = super::h2::strip_port(raw);
            if stripped.len() > host_lower_buf.len() || stripped.ends_with(b".") {
                return None;
            }
            for (dst, &b) in host_lower_buf[..stripped.len()].iter_mut().zip(stripped) {
                *dst = b.to_ascii_lowercase();
            }
            Some(&host_lower_buf[..stripped.len()])
        }
        None => None,
    };

    let path = parts.uri.path().as_bytes();
    if !is_clean_normalized_path(path) {
        return None;
    }

    let server = phase::server_for(listen, host_for_lookup, sni);
    if server.metrics_slot != 0
        || !matches!(server.client_verify, crate::config::VerifyClient::Off)
        || !server.rewrite_program.is_empty()
        || server.location_tree.is_some()
        || server.post_action.is_some()
        || server.charset.is_some()
        || !server.access.rules.is_empty()
        || !matches!(server.access.auth_basic, super::PreparedAuthBasic::Off)
        || server.access.auth_request.is_some()
    {
        return None;
    }

    // Fast exact-location hit without constructing `RewriteState`; otherwise
    // run full `phase::match_location` with a zero-alloc `RewriteState`.
    let loc_from_exact = server.exact_locations.iter().find(|l| l.pattern == path);
    let mut rs_opt = None;
    let loc = match loc_from_exact {
        Some(exact) => super::MatchedLocation::from_prefix(exact),
        None => {
            let rs = rs_opt.insert(super::RewriteState::default());
            phase::match_location(server, path, rs)?
        }
    };
    if loc.internal
        || loc.auto_redirect_to.is_some()
        || !loc.rewrite_program.is_empty()
        || !loc.access_logs.is_empty()
        || !loc.add_trailers.is_empty()
        || loc.limit_except.is_some()
        || loc.limit_req.is_some()
        || loc.limit_conn.is_some()
        || loc.limit_rate.is_some()
        || loc.gzip.is_some()
        || loc.post_action.is_some()
        || !matches!(loc.expires, super::PreparedExpires::Off)
        || !loc.access.rules.is_empty()
        || !matches!(loc.access.auth_basic, super::PreparedAuthBasic::Off)
        || loc.access.auth_request.is_some()
    {
        return None;
    }

    let super::PreparedHandler::Return(super::PreparedReturn::Static(prebuilt, types), intercept) =
        loc.handler
    else {
        return None;
    };
    if let Some(t) = types {
        let has_ext = path
            .iter()
            .rev()
            .take_while(|&&b| b != b'/')
            .any(|&b| b == b'.');
        if has_ext || !t.default_is_plain {
            return None;
        }
    }
    let prebuilt_h3 = prebuilt.h3?;
    let status_u16 = prebuilt_h3.status.as_u16();
    if *intercept && status_u16 >= 300 && !loc.error_pages.is_empty() {
        return None;
    }

    let mut extra = Vec::new();
    for ah in loc.add_headers {
        let status_ok = ah.always
            || matches!(
                status_u16,
                200 | 201 | 204 | 206 | 301 | 302 | 303 | 307 | 308
            );
        if !status_ok {
            continue;
        }
        let mut val_buf = Vec::new();
        for part in ah.value {
            match part {
                super::PreparedValuePart::Literal(lit) => val_buf.extend_from_slice(lit),
                super::PreparedValuePart::Var(crate::config::Variable::SslEarlyData) => {
                    if stream_is_0rtt {
                        val_buf.extend_from_slice(b"1");
                    }
                }
                super::PreparedValuePart::Var(crate::config::Variable::Http3) => {
                    val_buf.extend_from_slice(b"h3");
                }
                _ => return None,
            }
        }
        if val_buf.is_empty() {
            continue;
        }
        let hname = http::HeaderName::from_bytes(ah.name).ok()?;
        let hval = http::HeaderValue::from_bytes(&val_buf).ok()?;
        extra.push((hname, hval));
    }
    Some((prebuilt_h3, head_only, extra))
}

#[inline]
fn h3_allowed_for_server(
    listen: &'static PreparedListen,
    quic: &PreparedQuic,
    parts: &http::request::Parts,
    sni: Option<&[u8]>,
) -> bool {
    if quic.all_servers_http3 {
        return true;
    }
    let host = parts
        .uri
        .authority()
        .map(|a| a.as_str().as_bytes())
        .or_else(|| {
            parts
                .headers
                .get(http::header::HOST)
                .map(|h| super::h2::strip_port(h.as_bytes()))
        });
    let target = phase::server_for(listen, host, sni);
    listen
        .servers
        .iter()
        .position(|s| std::ptr::eq(s, target))
        .and_then(|idx| quic.server_http3.get(idx).copied())
        .unwrap_or(true)
}
