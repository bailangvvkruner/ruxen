//! Configuration AST: types produced by the parser, consumed by the
//! preparation pass in `worker::prepare`. Pure data — no behavior beyond
//! a handful of small helpers on `Listen`, `ServerNameSpec`, and
//! `ProxyNextUpstream`.

use super::parse_gzip::GzipConf;
use std::net::SocketAddr;
use std::path::PathBuf;

/// `client_header_timeout`, `client_body_timeout` and `send_timeout`
/// (milliseconds); `None` means nginx's default, 60 s. Also
/// `large_client_header_buffers` (#482): like `client_header_timeout`, the
/// default server's applies while a request head is read. And
/// `http2_chunk_size` (#594), the other location setting of the response
/// writer: it goes through the same levels (http, server, location) and
/// reaches the writer the same way, with the request's location.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClientTimeouts {
    pub header_ms: Option<u64>,
    pub body_ms: Option<u64>,
    pub send_ms: Option<u64>,
    /// `large_client_header_buffers number size`.
    pub large_header_buffers: Option<(u64, u64)>,
    /// `client_header_buffer_size`: the buffer a request head is first
    /// read into (#467).
    pub header_buffer: Option<u64>,
    /// `http2_chunk_size`: the largest DATA frame of a response.
    pub h2_chunk_size: Option<u32>,
    /// `max_headers` (nginx 1.29.8, #584): the most header lines a request
    /// may have.
    pub max_headers: Option<u64>,
    /// `connection_pool_size`, unused but for nginx's check against
    /// `large_client_header_buffers` (http and server only).
    pub connection_pool_size: Option<u64>,
}

impl ClientTimeouts {
    /// Parse one of these directives into `self`; `false` when `name` is
    /// none of them.
    pub(crate) fn parse(
        &mut self,
        name: &str,
        args: &[String],
    ) -> Result<bool, super::error::Error> {
        use super::error::Error;
        let (slot, what) = match name {
            "client_header_timeout" => (&mut self.header_ms, "client_header_timeout"),
            "client_body_timeout" => (&mut self.body_ms, "client_body_timeout"),
            "send_timeout" => (&mut self.send_ms, "send_timeout"),
            "large_client_header_buffers" => {
                return self.parse_large_header_buffers(args).map(|()| true);
            }
            "client_header_buffer_size" => {
                const WHAT: &str = "client_header_buffer_size";
                if self.header_buffer.is_some() {
                    return Err(Error::Duplicate(WHAT));
                }
                // ngx_conf_set_size_slot.
                let raw = args.get(1).ok_or(Error::MissingArg(WHAT))?;
                if args.len() > 2 {
                    return Err(Error::BadValue {
                        what: WHAT,
                        got: args[1..].join(" "),
                    });
                }
                self.header_buffer =
                    Some(super::parse_server::parse_size_bytes(raw).ok_or_else(|| {
                        Error::BadValue {
                            what: WHAT,
                            got: raw.clone(),
                        }
                    })?);
                return Ok(true);
            }
            "connection_pool_size" => {
                if self.connection_pool_size.is_some() {
                    return Err(Error::Duplicate("connection_pool_size"));
                }
                self.connection_pool_size = Some(parse_pool_size(args)?);
                return Ok(true);
            }
            "max_headers" => {
                if self.max_headers.is_some() {
                    return Err(Error::Duplicate("max_headers"));
                }
                // ngx_conf_set_num_slot: a number, 0 included.
                let raw = args.get(1).ok_or(Error::MissingArg("max_headers"))?;
                self.max_headers = Some(raw.parse::<u64>().map_err(|_| Error::BadValue {
                    what: "max_headers",
                    got: raw.clone(),
                })?);
                return Ok(true);
            }
            "http2_chunk_size" => {
                if self.h2_chunk_size.is_some() {
                    return Err(Error::Duplicate("http2_chunk_size"));
                }
                self.h2_chunk_size = Some(super::parse_http2::parse_chunk_size(args)?);
                return Ok(true);
            }
            _ => return Ok(false),
        };
        if slot.is_some() {
            return Err(Error::Duplicate(what));
        }
        let raw = args.get(1).ok_or(Error::MissingArg(what))?;
        *slot = Some(super::parse_server::parse_duration_ms(raw, what)?);
        Ok(true)
    }

    /// `large_client_header_buffers number size;`, as nginx's
    /// `ngx_conf_set_bufs_slot`: both above 0. The size against
    /// `connection_pool_size` is `check_large_header_buffers`, per server.
    fn parse_large_header_buffers(&mut self, args: &[String]) -> Result<(), super::error::Error> {
        use super::error::Error;
        const WHAT: &str = "large_client_header_buffers";
        if self.large_header_buffers.is_some() {
            return Err(Error::Duplicate(WHAT));
        }
        let (Some(num_raw), Some(size_raw)) = (args.get(1), args.get(2)) else {
            return Err(Error::MissingArg(WHAT));
        };
        if args.len() > 3 {
            return Err(Error::BadValue {
                what: WHAT,
                got: args[1..].join(" "),
            });
        }
        let bad = |got: &String| Error::BadValue {
            what: WHAT,
            got: got.clone(),
        };
        let num = num_raw
            .parse::<u64>()
            .ok()
            .filter(|&n| n > 0)
            .ok_or_else(|| bad(num_raw))?;
        let size = super::parse_server::parse_size_bytes(size_raw)
            .filter(|&s| s > 0)
            .ok_or_else(|| bad(size_raw))?;
        self.large_header_buffers = Some((num, size));
        Ok(())
    }

    /// Server values win; unset ones come from http scope.
    pub(crate) fn inherit(self, parent: ClientTimeouts) -> ClientTimeouts {
        ClientTimeouts {
            header_ms: self.header_ms.or(parent.header_ms),
            body_ms: self.body_ms.or(parent.body_ms),
            send_ms: self.send_ms.or(parent.send_ms),
            large_header_buffers: self.large_header_buffers.or(parent.large_header_buffers),
            header_buffer: self.header_buffer.or(parent.header_buffer),
            h2_chunk_size: self.h2_chunk_size.or(parent.h2_chunk_size),
            max_headers: self.max_headers.or(parent.max_headers),
            connection_pool_size: self.connection_pool_size.or(parent.connection_pool_size),
        }
    }

    /// ngx_http_core_merge_srv_conf: a server's `large_client_header_buffers`
    /// size (8k by default) is at least its `connection_pool_size` (512 on
    /// 64-bit, `64 * sizeof(void *)`).
    pub(crate) fn check_large_header_buffers(&self) -> Result<(), super::error::Error> {
        let size = self.large_header_buffers.map_or(8192, |(_, size)| size);
        if size < self.connection_pool_size.unwrap_or(512) {
            return Err(super::error::Error::Message(
                "the \"large_client_header_buffers\" size must be equal to or greater than \"connection_pool_size\"",
            ));
        }
        Ok(())
    }
}

/// `connection_pool_size` and `request_pool_size`: a size, then
/// ngx_http_core_pool_size's checks (`NGX_MIN_POOL_SIZE`, 112 on 64-bit,
/// and `NGX_POOL_ALIGNMENT`).
pub(crate) fn parse_pool_size(args: &[String]) -> Result<u64, super::error::Error> {
    use super::error::Error;
    let what = if args[0] == "request_pool_size" {
        "request_pool_size"
    } else {
        "connection_pool_size"
    };
    let raw = args.get(1).ok_or(Error::MissingArg(what))?;
    let size = super::parse_server::parse_size_bytes(raw).ok_or_else(|| Error::BadValue {
        what,
        got: raw.clone(),
    })?;
    if size < 112 {
        return Err(Error::Message("the pool size must be no less than 112"));
    }
    if size % 16 != 0 {
        return Err(Error::Message("the pool size must be a multiple of 16"));
    }
    Ok(size)
}

/// The `proxy_*` directives every level takes (http, server, location),
/// each `None` until set there. A level inherits each unset value from the
/// one above, as `ngx_http_proxy_merge_loc_conf` does; lists such as
/// `proxy_set_header` are inherited or replaced whole, never appended to.
#[derive(Debug, Clone, Default)]
pub struct ProxyConf {
    /// `proxy_set_header` stack.
    pub set_headers: Option<Vec<ProxySetHeader>>,
    pub pass_request_headers: Option<bool>,
    pub pass_request_body: Option<bool>,
    /// `proxy_request_buffering` (#134).
    pub request_buffering: Option<bool>,
    /// `proxy_set_body`: the body sent upstream instead of the client's.
    pub set_body: Option<Vec<ValuePart>>,
    /// `proxy_ignore_headers`, lowercased.
    pub ignore_headers: Option<Vec<String>>,
    pub connect_timeout_ms: Option<u64>,
    pub read_timeout_ms: Option<u64>,
    pub send_timeout_ms: Option<u64>,
    /// `proxy_limit_rate` in bytes/sec (a size, variables allowed); `0`
    /// means unlimited.
    pub limit_rate: Option<Vec<ValuePart>>,
    /// `proxy_http_version 1.0|1.1|2`: 0, 1, or 2 for HTTP/2.
    pub http_version: Option<u8>,
    /// `proxy_next_upstream`; unset means nginx's `error timeout`.
    pub next_upstream: Option<ProxyNextUpstream>,
    /// `proxy_next_upstream_tries`; `0` means no cap.
    pub next_upstream_tries: Option<u32>,
    /// `proxy_next_upstream_timeout`; `0` means no cap.
    pub next_upstream_timeout_ms: Option<u64>,
    pub intercept_errors: Option<bool>,
    /// `proxy_force_ranges on|off` (#370); unset means off.
    pub force_ranges: Option<bool>,
    /// `proxy_ignore_client_abort`: keep the upstream exchange when the
    /// client goes away (#136).
    pub ignore_client_abort: Option<bool>,
    /// `early_hints` conditions (#848): a core directive, kept here as
    /// only proxied responses carry a 103.
    pub early_hints: Option<Vec<Vec<ValuePart>>>,
    /// `proxy_pass_trailers` (#823); unset means off.
    pub pass_trailers: Option<bool>,
    /// `proxy_redirect`; unset means nginx's implicit `default`.
    pub redirect: Option<ProxyRedirect>,
    /// `proxy_cookie_domain` and `proxy_cookie_path`: the `Domain` and
    /// `Path` of the upstream's `Set-Cookie` rewritten as `proxy_redirect`
    /// rewrites `Location`. A `Prefix` rule of `cookie_domain` matches the
    /// whole domain, without a leading dot and caseless.
    pub cookie_domain: Option<ProxyRedirect>,
    pub cookie_path: Option<ProxyRedirect>,
    /// `proxy_cookie_flags`: `None` inherits, an empty list is `off`.
    pub cookie_flags: Option<Vec<CookieFlagsRule>>,
    /// `proxy_hide_header` / `proxy_pass_header` names.
    pub hide_headers: Option<Vec<String>>,
    pub pass_headers: Option<Vec<String>>,
    pub proxy_method: Option<Vec<ValuePart>>,
    /// `proxy_cache` and the directives that tune it (#233).
    pub cache: ProxyCacheConf,
    /// `proxy_bind` (#135); `Some(ProxyBind::Off)` turns an inherited one off.
    pub bind: Option<ProxyBind>,
    /// `proxy_ssl_server_name` (#116); unset means off, as nginx: no SNI.
    pub ssl_server_name: Option<bool>,
    /// `proxy_ssl_name`; unset means the host of `proxy_pass`.
    pub ssl_name: Option<Vec<ValuePart>>,
    /// `proxy_ssl_session_reuse`; unset means on.
    pub ssl_session_reuse: Option<bool>,
    /// `proxy_ssl_protocols`; unset means TLS 1.2 and 1.3.
    pub ssl_protocols: Option<TlsVersionSet>,
    /// `proxy_ssl_verify` (#117); unset means off.
    pub ssl_verify: Option<bool>,
    /// `proxy_ssl_trusted_certificate`, resolved against the config
    /// directory; required with `proxy_ssl_verify on`.
    pub ssl_trusted_certificate: Option<std::path::PathBuf>,
    /// `proxy_ssl_verify_depth`; unset means 1.
    pub ssl_verify_depth: Option<u32>,
    /// `proxy_ssl_crl`, resolved as the trusted certificates are.
    pub ssl_crl: Option<std::path::PathBuf>,
    /// `proxy_ssl_certificate` / `proxy_ssl_certificate_key` (#138);
    /// `Some(None)` is `""`, no certificate, which cancels an inherited
    /// one.
    pub ssl_certificate: Option<Option<CertPath>>,
    pub ssl_certificate_key: Option<Option<CertPath>>,
    /// `proxy_ssl_password_file` (#139).
    pub ssl_password_file: Option<std::path::PathBuf>,
    /// `proxy_ssl_certificate_cache` (#601); `Some(None)` is `off`.
    pub ssl_certificate_cache: Option<Option<SslCertificateCache>>,
    /// `resolver` and `resolver_timeout` (#133), core directives in nginx;
    /// only `proxy_pass` with variables uses them here.
    pub resolver: Option<ResolverConf>,
    pub resolver_timeout_ms: Option<u64>,
    /// `proxy_buffering` and its sizes (#764).
    pub buffering: ProxyBufferingConf,
    /// `proxy_temp_path`; unset means the http level's
    /// `client_body_temp_path` directory.
    pub temp_path: Option<TempPath>,
}

/// `proxy_buffering` and the sizes that go with it, each `None` until set.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProxyBufferingConf {
    pub on: Option<bool>,
    /// `proxy_buffers number size`.
    pub buffers: Option<(u64, u64)>,
    pub buffer_size: Option<u64>,
    pub busy_buffers_size: Option<u64>,
    pub temp_file_write_size: Option<u64>,
    pub max_temp_file_size: Option<u64>,
}

impl ProxyBufferingConf {
    pub(crate) fn inherit(self, parent: ProxyBufferingConf) -> ProxyBufferingConf {
        ProxyBufferingConf {
            on: self.on.or(parent.on),
            buffers: self.buffers.or(parent.buffers),
            buffer_size: self.buffer_size.or(parent.buffer_size),
            busy_buffers_size: self.busy_buffers_size.or(parent.busy_buffers_size),
            temp_file_write_size: self.temp_file_write_size.or(parent.temp_file_write_size),
            max_temp_file_size: self.max_temp_file_size.or(parent.max_temp_file_size),
        }
    }
}

/// The `proxy_cache*` directives of one level, each `None` until set.
#[derive(Debug, Clone, Default)]
pub struct ProxyCacheConf {
    pub cache: Option<ProxyCacheSetting>,
    pub key: Option<Vec<ValuePart>>,
    pub valid: Option<Vec<CacheValid>>,
    /// `proxy_cache_methods POST`: GET and HEAD are always cached.
    pub methods_post: Option<bool>,
    pub min_uses: Option<u32>,
    /// `proxy_cache_bypass` / `proxy_no_cache` conditions: any that renders
    /// non-empty and not `0` holds.
    pub bypass: Option<Vec<Vec<ValuePart>>>,
    pub no_cache: Option<Vec<Vec<ValuePart>>>,
    pub convert_head: Option<bool>,
    pub revalidate: Option<bool>,
    pub use_stale: Option<UseStale>,
    pub background_update: Option<bool>,
    pub lock: Option<bool>,
    pub lock_timeout_ms: Option<u64>,
    pub lock_age_ms: Option<u64>,
    /// `proxy_cache_max_range_offset`; unset is no limit.
    pub max_range_offset: Option<u64>,
}

/// `proxy_cache_use_stale`: when a stale cached response answers instead
/// of the upstream's error.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UseStale {
    pub error: bool,
    pub timeout: bool,
    pub invalid_header: bool,
    /// While another request updates the entry.
    pub updating: bool,
    /// `http_500` … `http_429`, as the statuses themselves.
    pub statuses: [bool; 7],
}

impl UseStale {
    pub const STATUSES: [u16; 7] = [500, 502, 503, 504, 403, 404, 429];

    /// Any case at all is on.
    pub fn any(&self) -> bool {
        self.error
            || self.timeout
            || self.invalid_header
            || self.updating
            || self.statuses.contains(&true)
    }

    pub fn status(&self, status: u16) -> bool {
        Self::STATUSES
            .iter()
            .zip(self.statuses)
            .any(|(&s, on)| on && s == status)
    }
}

impl ProxyCacheConf {
    /// Unset values come from `parent`.
    pub(crate) fn inherit(self, parent: &ProxyCacheConf) -> ProxyCacheConf {
        ProxyCacheConf {
            cache: self.cache.or_else(|| parent.cache.clone()),
            key: self.key.or_else(|| parent.key.clone()),
            valid: self.valid.or_else(|| parent.valid.clone()),
            methods_post: self.methods_post.or(parent.methods_post),
            min_uses: self.min_uses.or(parent.min_uses),
            bypass: self.bypass.or_else(|| parent.bypass.clone()),
            no_cache: self.no_cache.or_else(|| parent.no_cache.clone()),
            convert_head: self.convert_head.or(parent.convert_head),
            revalidate: self.revalidate.or(parent.revalidate),
            use_stale: self.use_stale.or(parent.use_stale),
            background_update: self.background_update.or(parent.background_update),
            lock: self.lock.or(parent.lock),
            lock_timeout_ms: self.lock_timeout_ms.or(parent.lock_timeout_ms),
            lock_age_ms: self.lock_age_ms.or(parent.lock_age_ms),
            max_range_offset: self.max_range_offset.or(parent.max_range_offset),
        }
    }
}

/// `proxy_cache zone | off | $variable;`.
#[derive(Debug, Clone)]
pub enum ProxyCacheSetting {
    Off,
    Zone(String),
    /// Rendered per request: a zone name, or empty / `off` for none.
    Var(Vec<ValuePart>),
}

/// One `proxy_cache_valid` entry: a status (0 for `any`) and how long a
/// response with it stays fresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheValid {
    pub status: u16,
    pub secs: u64,
}

/// `proxy_cache_path path [levels=] keys_zone=name:size [inactive=]
/// [max_size=] …;` (#233).
#[derive(Debug, Clone)]
pub struct ProxyCachePath {
    pub path: PathBuf,
    pub levels: [u8; 3],
    pub zone: String,
    pub size: u64,
    pub inactive_secs: u64,
    pub max_size: Option<u64>,
    pub min_free: Option<u64>,
    /// `manager_files`, `manager_sleep`, `manager_threshold` (nginx's
    /// 100, 50ms, 200ms when unset).
    pub manager_files: u64,
    pub manager_sleep_ms: u64,
    pub manager_threshold_ms: u64,
}

/// `proxy_bind address [transparent] | off`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyBind {
    Off,
    /// The local address, `ip[:port]`, possibly with variables.
    Addr {
        value: Vec<ValuePart>,
        transparent: bool,
    },
}

impl ProxyConf {
    /// Unset values come from `parent`.
    pub(crate) fn inherit(self, parent: &ProxyConf) -> ProxyConf {
        ProxyConf {
            set_headers: self.set_headers.or_else(|| parent.set_headers.clone()),
            pass_request_headers: self.pass_request_headers.or(parent.pass_request_headers),
            pass_request_body: self.pass_request_body.or(parent.pass_request_body),
            request_buffering: self.request_buffering.or(parent.request_buffering),
            set_body: self.set_body.or_else(|| parent.set_body.clone()),
            ignore_headers: self
                .ignore_headers
                .or_else(|| parent.ignore_headers.clone()),
            connect_timeout_ms: self.connect_timeout_ms.or(parent.connect_timeout_ms),
            read_timeout_ms: self.read_timeout_ms.or(parent.read_timeout_ms),
            send_timeout_ms: self.send_timeout_ms.or(parent.send_timeout_ms),
            limit_rate: self.limit_rate.or_else(|| parent.limit_rate.clone()),
            http_version: self.http_version.or(parent.http_version),
            next_upstream: self.next_upstream.or(parent.next_upstream),
            next_upstream_tries: self.next_upstream_tries.or(parent.next_upstream_tries),
            next_upstream_timeout_ms: self
                .next_upstream_timeout_ms
                .or(parent.next_upstream_timeout_ms),
            intercept_errors: self.intercept_errors.or(parent.intercept_errors),
            force_ranges: self.force_ranges.or(parent.force_ranges),
            ignore_client_abort: self.ignore_client_abort.or(parent.ignore_client_abort),
            early_hints: self.early_hints.or_else(|| parent.early_hints.clone()),
            pass_trailers: self.pass_trailers.or(parent.pass_trailers),
            redirect: self.redirect.or_else(|| parent.redirect.clone()),
            cookie_domain: self.cookie_domain.or_else(|| parent.cookie_domain.clone()),
            cookie_path: self.cookie_path.or_else(|| parent.cookie_path.clone()),
            cookie_flags: self.cookie_flags.or_else(|| parent.cookie_flags.clone()),
            hide_headers: self.hide_headers.or_else(|| parent.hide_headers.clone()),
            pass_headers: self.pass_headers.or_else(|| parent.pass_headers.clone()),
            proxy_method: self.proxy_method.or_else(|| parent.proxy_method.clone()),
            cache: self.cache.inherit(&parent.cache),
            bind: self.bind.or_else(|| parent.bind.clone()),
            ssl_server_name: self.ssl_server_name.or(parent.ssl_server_name),
            ssl_name: self.ssl_name.or_else(|| parent.ssl_name.clone()),
            ssl_session_reuse: self.ssl_session_reuse.or(parent.ssl_session_reuse),
            ssl_protocols: self.ssl_protocols.or(parent.ssl_protocols),
            ssl_verify: self.ssl_verify.or(parent.ssl_verify),
            ssl_trusted_certificate: self
                .ssl_trusted_certificate
                .or_else(|| parent.ssl_trusted_certificate.clone()),
            ssl_verify_depth: self.ssl_verify_depth.or(parent.ssl_verify_depth),
            ssl_crl: self.ssl_crl.or_else(|| parent.ssl_crl.clone()),
            ssl_certificate: self
                .ssl_certificate
                .or_else(|| parent.ssl_certificate.clone()),
            ssl_certificate_key: self
                .ssl_certificate_key
                .or_else(|| parent.ssl_certificate_key.clone()),
            ssl_password_file: self
                .ssl_password_file
                .or_else(|| parent.ssl_password_file.clone()),
            ssl_certificate_cache: self.ssl_certificate_cache.or(parent.ssl_certificate_cache),
            resolver: self.resolver.or_else(|| parent.resolver.clone()),
            resolver_timeout_ms: self.resolver_timeout_ms.or(parent.resolver_timeout_ms),
            buffering: self.buffering.inherit(parent.buffering),
            temp_path: self.temp_path.or_else(|| parent.temp_path.clone()),
        }
    }
}

/// `proxy_buffering` and its sizes as a location uses them (#764).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyBuffering {
    pub on: bool,
    /// All of `proxy_buffers`.
    pub buffers: u64,
    /// `proxy_max_temp_file_size`; `0`: no temp file.
    pub max_temp_file_size: u64,
}

impl ProxyBufferingConf {
    /// The buffering settings, checked as ngx_http_proxy_merge_loc_conf
    /// does (sizes default to a 4k page).
    pub(crate) fn buffering_checked(&self) -> Result<ProxyBuffering, &'static str> {
        const PAGE: u64 = 4096;
        let (num, size) = self.buffers.unwrap_or((8, PAGE));
        if num < 2 {
            return Err("there must be at least 2 \"proxy_buffers\"");
        }
        let one = self.buffer_size.unwrap_or(PAGE).max(size);
        let busy = self.busy_buffers_size.unwrap_or(2 * one);
        if busy < one {
            return Err(
                "\"proxy_busy_buffers_size\" must be equal to or greater than the maximum of the value of \"proxy_buffer_size\" and one of the \"proxy_buffers\"",
            );
        }
        if busy > (num - 1).saturating_mul(size) {
            return Err(
                "\"proxy_busy_buffers_size\" must be less than the size of all \"proxy_buffers\" minus one buffer",
            );
        }
        if self.temp_file_write_size.unwrap_or(2 * one) < one {
            return Err(
                "\"proxy_temp_file_write_size\" must be equal to or greater than the maximum of the value of \"proxy_buffer_size\" and one of the \"proxy_buffers\"",
            );
        }
        let max_temp_file_size = self.max_temp_file_size.unwrap_or(1 << 30);
        if max_temp_file_size != 0 && max_temp_file_size < one {
            return Err(
                "\"proxy_max_temp_file_size\" must be equal to zero to disable temporary files usage or must be equal to or greater than the maximum of the value of \"proxy_buffer_size\" and one of the \"proxy_buffers\"",
            );
        }
        Ok(ProxyBuffering {
            on: self.on.unwrap_or(true),
            buffers: num.saturating_mul(size),
            max_temp_file_size,
        })
    }
}

/// `resolver address … [valid=time] [ipv4=on|off] [ipv6=on|off]` (#133).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolverConf {
    /// Which directive: the levels that inherit one share its cache, as
    /// they share nginx's `ngx_resolver_t`.
    pub id: usize,
    /// The name servers; a name stands for all its addresses.
    pub servers: Vec<SocketAddr>,
    /// `valid=`, seconds; `None` (or `0`) keeps the answers' TTL.
    pub valid_secs: Option<u64>,
    pub ipv4: bool,
    pub ipv6: bool,
}

/// `user name [group];`. Without a group, nginx uses a group named like
/// the user (`ngx_set_user`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserDirective {
    pub name: String,
    pub group: Option<String>,
}

#[derive(Debug, Default)]
pub struct RuntimeOpts {
    pub pid: Option<PathBuf>,
    /// `ssl_object_cache_inheritable` (nginx 1.27.4, #601): `None` is
    /// nginx's default, on.
    pub ssl_object_cache_inheritable: Option<bool>,
    /// `worker_processes <N|auto>;`. `None` means "not set" (default 1,
    /// matching nginx). `Some(0)` represents `auto` — resolved at runtime
    /// via `available_parallelism()`.
    pub worker_processes: Option<WorkerProcesses>,
    /// `events { worker_connections N; }`. `None` means nginx's default,
    /// 512.
    pub worker_connections: Option<usize>,
    /// Top-level `error_log` lines: worker-level messages, and the
    /// fallback for servers and http without their own.
    pub error_logs: Vec<ErrorLog>,
    /// `user name [group];`: who serves requests when ruxen starts as
    /// root (`privileges`). Ignored with a warning otherwise, as in nginx.
    pub user: Option<UserDirective>,
    /// `worker_rlimit_nofile N;`: the open-files limit set before the
    /// workers start.
    pub worker_rlimit_nofile: Option<u64>,
    /// `worker_rlimit_core size;`: the core-file size limit.
    pub worker_rlimit_core: Option<u64>,
    /// `worker_shutdown_timeout time;`: how long a graceful shutdown
    /// waits for in-flight connections, in ms. `None` (and nginx's `0`)
    /// waits without limit.
    pub worker_shutdown_timeout_ms: Option<u64>,
    /// `thread_pool` definitions, with nginx's `default` added when an
    /// `aio threads` uses it undefined.
    pub thread_pools: Vec<ThreadPoolDef>,
}

#[derive(Debug, Copy, Clone)]
pub enum WorkerProcesses {
    Auto,
    Count(usize),
}

#[derive(Debug)]
pub struct HttpConfig {
    pub runtime: RuntimeOpts,
    /// `limit_req_zone` declarations (#94).
    pub limit_req_zones: Vec<super::LimitReqZoneDef>,
    /// `limit_conn_zone` declarations (#95).
    pub limit_conn_zones: Vec<super::LimitConnZoneDef>,
    /// http-scope `error_log` lines; `None` inherits the top-level ones.
    pub error_logs: Option<Vec<ErrorLog>>,
    /// `log_format name <format...>;` definitions declared at http scope.
    pub log_formats: Vec<LogFormatDef>,
    /// `access_log` directives declared at http scope.
    pub access_logs: Vec<AccessLog>,
    /// http-scope `open_log_file_cache`; `None` for none or `off`.
    pub open_log_file_cache: Option<OpenLogFileCache>,
    /// http-scope `server_tokens`. `None` means "not set" — server/location
    /// blocks then default to `On`. Setting it here changes the inherited
    /// baseline for all child scopes.
    pub server_tokens: Option<ServerTokens>,
    /// http-scope `autoindex on|off;`. `None` means "not set"; server and
    /// location blocks then inherit and ultimately default to `off`.
    pub autoindex: Option<bool>,
    /// http-scope `autoindex_exact_size on|off;`. `None` means "not set";
    /// inheritance chain defaults to `on`.
    pub autoindex_exact_size: Option<bool>,
    /// http-scope `autoindex_localtime on|off;`. `None` means "not set";
    /// inheritance chain defaults to `off` (UTC timestamps).
    pub autoindex_localtime: Option<bool>,
    /// http-scope `autoindex_format ...;`. `None` means "not set";
    /// inheritance chain defaults to `html`.
    pub autoindex_format: Option<AutoindexFormat>,
    pub if_modified_since: Option<IfModifiedSince>,
    pub etag: Option<bool>,
    /// http-scope `split_clients` programs keyed by output variable name
    /// (without the leading `$`).
    pub split_clients: Vec<SplitClients>,
    /// http-scope `map $source $dest { ... }` programs in declaration order.
    /// Prepared side keys them by output variable name.
    pub maps: Vec<MapBlock>,
    /// http-scope `auth_basic` realm (or explicit `off`).
    pub auth_basic: Option<AuthBasic>,
    /// http-scope `auth_basic_user_file`.
    pub auth_basic_user_file: Option<PathBuf>,
    /// http-scope `auth_delay` in milliseconds. `None` means "not set"
    /// and child scopes inherit/default to no delay.
    pub auth_delay_ms: Option<u64>,
    /// `allow` / `deny` and `satisfy`; unset parts inherit.
    pub access: AccessConf,
    /// http-scope `client_max_body_size` in bytes. `None` means "not set".
    pub client_max_body_size: Option<u64>,
    /// http-scope `max_ranges` (#370). `None` means "not set" (no limit).
    pub max_ranges: Option<u32>,
    /// http-scope `client_body_buffer_size`: request bodies up to this
    /// size stay in memory. `None` means "not set" (nginx: 16k).
    pub client_body_buffer_size: Option<u64>,
    /// `$request_body_file` appears somewhere in the config.
    pub uses_request_body_file: bool,
    /// `$request_body` appears somewhere in the config.
    pub uses_request_body: bool,
    /// `$request_id` appears somewhere in the config (#487).
    pub uses_request_id: bool,
    /// An `error_log stderr` appears somewhere in the config (#309).
    pub uses_stderr_log: bool,
    /// `stub_status` or a `$connections_*` variable appears in the config:
    /// the counters are kept.
    pub uses_stats: bool,
    /// A location uses `ruxen_metrics` (#481).
    pub uses_metrics: bool,
    /// `$time_iso8601`, `$time_local`, or `$msec` appears in the config.
    pub uses_wall_clock: bool,
    /// http-scope `client_body_temp_path`. `None`: a private directory per
    /// process.
    pub client_body_temp_path: Option<TempPath>,
    /// http-scope `sendfile on|off`. `None` means "not set" (nginx: off).
    pub sendfile: Option<bool>,
    /// http-scope `aio`. `None`: not set (off).
    pub aio: Option<Aio>,
    /// http-scope `http2 on|off` (nginx 1.25.1+). `None`: not set (off).
    pub http2: Option<bool>,
    /// http-scope `http2_*` settings (#346).
    pub http2_conf: super::Http2Conf,
    /// http-scope `http3*` / `quic_*` settings.
    pub http3_conf: super::Http3Conf,
    /// http-scope `disable_symlinks`. `None`: off.
    pub disable_symlinks: Option<DisableSymlinks>,
    /// `limit_rate` / `limit_rate_after` (sizes, variables allowed).
    /// `None` inherits.
    pub limit_rate: Option<Vec<ValuePart>>,
    pub limit_rate_after: Option<Vec<ValuePart>>,
    /// http-scope `post_action URI|@name;`. `None` means "not set";
    /// server/location scopes inherit it.
    pub post_action: Option<String>,
    /// http-scope `expires` directive. `None` means "not set"; child scopes
    /// inherit and ultimately treat absent as `Off` (no Expires/Cache-Control
    /// emitted).
    pub expires: Option<ExpiresDirective>,
    /// http-scope `ignore_invalid_headers on|off;`. `None` means "not set"
    /// and server scopes inherit/default to `on`.
    pub ignore_invalid_headers: Option<bool>,
    /// http-scope `underscores_in_headers on|off;`. `None` means "not set"
    /// and server scopes inherit/default to `off`.
    pub underscores_in_headers: Option<bool>,
    /// `proxy_cache_path` lines (#233).
    pub proxy_cache_paths: Vec<ProxyCachePath>,
    /// http-scope `upstream NAME { ... }` blocks. Referenced by name from
    /// `proxy_pass http://NAME;`. Names must be unique; duplicate
    /// declarations are rejected at parse time.
    pub upstreams: Vec<UpstreamBlock>,
    pub servers: Vec<Server>,
    /// Non-fatal diagnostics surfaced during parsing (e.g. an `ssl_certificate`
    /// in a server with no `listen … ssl;`). Printed by `main.rs` on `-t`;
    /// they do not fail validation. Order is declaration order.
    pub warnings: Vec<String>,
    /// Files visited during parsing (main config + each `include` target),
    /// each captured at most once and in first-encounter order. Drives the
    /// `nginx -T` dump emitted by `main.rs`. The first entry is the main
    /// config file (or absent for inline test parses).
    pub dump_files: Vec<DumpFile>,
    /// Directory of the main config file (nginx's conf prefix). Relative
    /// paths that nginx resolves against the config directory rather than
    /// the `-p` prefix use this. `None` for inline test parses.
    pub conf_prefix: Option<PathBuf>,
}

/// One entry in the `nginx -T` config dump: an absolute path plus the raw
/// bytes that were read for it, in original on-disk form.
#[derive(Debug, Clone)]
pub struct DumpFile {
    pub path: PathBuf,
    pub contents: String,
}

/// One `upstream NAME { server <host:port> [params]; ... }` block at http
/// scope. M42 also parses the upstream-side keepalive directives —
/// `keepalive N;`, `keepalive_requests N;`, `keepalive_timeout T;`,
/// `keepalive_time T;`. These configure the per-worker connection pool,
/// on by default since nginx 1.29.7 (`keepalive 32 local`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamBlock {
    pub name: String,
    pub servers: Vec<UpstreamServer>,
    /// `keepalive N;` — max idle pool slots (per worker). `None` (unset)
    /// is nginx 1.29.7's default, `keepalive 32 local`; `Some(0)` turns
    /// the pool off: each upstream attempt opens a fresh socket.
    pub keepalive_max_idle: Option<u32>,
    /// `keepalive N local;`: a pooled connection is reused only by the
    /// location that opened it.
    pub keepalive_local: bool,
    /// `keepalive_requests N;` — close a pooled conn after N requests.
    /// `None` defaults to nginx's 1000.
    pub keepalive_requests: Option<u64>,
    /// `keepalive_timeout T;` — drop idle conns older than this.
    /// `None` defaults to nginx's 60s.
    pub keepalive_idle_timeout_ms: Option<u64>,
    /// `keepalive_time T;` — hard lifetime cap from first use.
    /// `None` defaults to nginx's 1h.
    pub keepalive_max_lifetime_ms: Option<u64>,
    /// LB algorithm. Default is smoothed weighted RR; `least_conn`, `hash`
    /// and `ip_hash` are supported.
    pub lb: LbAlgorithm,
    /// `zone name [size]` (#143): the peers' state is shared by all
    /// workers.
    pub zone: Option<String>,
    /// `resolver` / `resolver_timeout` in the block (#597), else http's,
    /// filled in once the http block is read.
    pub resolver: Option<ResolverConf>,
    pub resolver_timeout_ms: Option<u64>,
    /// `sticky` (#600): session affinity.
    pub sticky: Option<StickyConf>,
}

/// `sticky cookie | route | learn` (ngx_http_upstream_sticky_module).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StickyConf {
    /// `sticky cookie name [expires=] [domain=] [httponly] [samesite=]
    /// [secure] [path=]`: the server's ID goes to the client in a cookie.
    Cookie(StickyCookie),
    /// `sticky route $var ...`: the first non-empty variable is the
    /// server's `route=`.
    Route { lookup: Vec<Vec<ValuePart>> },
    /// `sticky learn create=$var lookup=$var zone=name:size [timeout=]
    /// [header]`: sessions the server creates, kept in a zone.
    Learn(StickyLearn),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StickyCookie {
    pub name: String,
    pub domain: Option<Vec<ValuePart>>,
    /// `path=`, as `; path=VALUE`.
    pub path: Option<String>,
    /// `expires=` in seconds; `None`: a session cookie.
    pub expires: Option<StickyExpires>,
    pub httponly: bool,
    pub secure: bool,
    pub samesite: Option<Vec<ValuePart>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StickyExpires {
    /// `expires=max`.
    Max,
    Secs(u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StickyLearn {
    pub lookup: Vec<Vec<ValuePart>>,
    pub create: Vec<Vec<ValuePart>>,
    pub zone: String,
    pub zone_size: u64,
    pub timeout_ms: u64,
    /// `header`: learn once the response header arrives, not at the end.
    pub header: bool,
}

/// Load-balancing algorithm for an `upstream {}` block. Smoothed weighted
/// round-robin matches `ngx_http_upstream_round_robin.c`; least-connection
/// matches `ngx_http_upstream_least_conn.c`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LbAlgorithm {
    RoundRobin,
    LeastConn,
    /// `hash key [consistent]` (ngx_http_upstream_hash_module, #97).
    Hash {
        key: Vec<ValuePart>,
        consistent: bool,
    },
    /// `ip_hash` (ngx_http_upstream_ip_hash_module, #97).
    IpHash,
}

/// Where an upstream peer listens: a TCP address, or a UNIX-domain socket
/// (`unix:/path`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamAddr {
    Inet(SocketAddr),
    Unix(PathBuf),
}

/// One `server <host:port> [weight=N] [max_fails=N] [fail_timeout=Ts]
/// [down] [backup] [resolve];` entry inside an `upstream {}` block. The
/// host+port is resolved at parse time via `to_socket_addrs`, unless the
/// name is `resolve`d at run time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamServer {
    /// Resolved peer address. A `server` whose name resolves to several
    /// addresses is one `UpstreamServer` per address, as nginx makes a
    /// peer of each (#330). For a `resolve` name, only its port counts.
    pub addr: UpstreamAddr,
    /// `resolve` with a name (#597): the name, asked at run time.
    pub resolve: Option<String>,
    /// `service=`: the name's SRV records give the addresses and ports.
    pub service: Option<String>,
    /// Original `host:port` string as written. Used for the upstream
    /// `Host:` header default and for diagnostics.
    pub display: String,
    pub weight: u32,
    pub max_fails: u32,
    pub fail_timeout_secs: u32,
    /// `max_conns=N`; 0 = unlimited.
    pub max_conns: u32,
    pub down: bool,
    pub backup: bool,
    /// `drain`: down, except for requests bound to it by `sticky`.
    pub drain: bool,
    /// `route=`: the server's ID for `sticky`.
    pub route: Option<String>,
}

/// One `listen` directive, address plus the flag bag. The current set of
/// flags is what nginx accepts on a stream socket — most are parsed-but-ignored
/// at runtime today (TLS-on-this-listen is consumed by the TLS work; the
/// rest are silently accepted so upstream `nginx-tests` configs load). Order
/// against `default_server` / `reuseport` etc. is not significant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listen {
    /// `0.0.0.0:0` for a `unix:` socket.
    pub addr: SocketAddr,
    /// `listen unix:/path` (#263).
    pub unix: Option<PathBuf>,
    /// `listen … ssl;` — terminate TLS on this socket.
    pub ssl: bool,
    /// `default_server` — server block becomes the catch-all for its addr.
    /// Parsed-but-not-honored at routing time yet; first declaration wins
    /// today (nginx default behavior is the same when no flag is set).
    pub default_server: bool,
    /// `reuseport`: other processes may share the address (workers always
    /// bind with `SO_REUSEPORT`; without it startup claims the address).
    pub reuseport: bool,
    /// `http2`: HTTP/2 on this address, the nginx 1.24 spelling of
    /// `http2 on` (#144).
    pub http2: bool,
    /// `quic`: a UDP (QUIC, HTTP/3) socket.
    pub quic: bool,
    /// `proxy_protocol` — connections start with a PROXY protocol header.
    pub proxy_protocol: bool,
    /// `deferred` — Linux `TCP_DEFER_ACCEPT`.
    pub deferred: bool,
    /// `fastopen=N` — TCP fast-open queue length.
    pub fastopen: Option<u32>,
    /// `backlog=N` — listen backlog.
    pub backlog: Option<u32>,
    /// `rcvbuf=N` — `SO_RCVBUF`.
    pub rcvbuf: Option<u64>,
    /// `sndbuf=N` — `SO_SNDBUF`.
    pub sndbuf: Option<u64>,
    /// `ipv6only=on|off` — `IPV6_V6ONLY` on an IPv6 socket (nginx's
    /// default is on).
    pub ipv6only: Option<bool>,
    /// `so_keepalive=on|off|[idle]:[intvl]:[cnt]`.
    pub so_keepalive: Option<SoKeepalive>,
}

/// `listen … so_keepalive=`: `SO_KEEPALIVE`, and with the third form the
/// `TCP_KEEPIDLE` / `TCP_KEEPINTVL` (seconds) / `TCP_KEEPCNT` that are set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SoKeepalive {
    Off,
    On {
        idle: Option<u32>,
        intvl: Option<u32>,
        cnt: Option<u32>,
    },
}

impl Listen {
    pub(crate) fn from_addr(addr: SocketAddr) -> Self {
        Self {
            addr,
            unix: None,
            ssl: false,
            default_server: false,
            reuseport: false,
            http2: false,
            quic: false,
            proxy_protocol: false,
            deferred: false,
            fastopen: None,
            backlog: None,
            rcvbuf: None,
            sndbuf: None,
            ipv6only: None,
            so_keepalive: None,
        }
    }

    /// Any of the socket options that belong to the address, not to one
    /// server (nginx's "duplicate listen options" check).
    pub(crate) fn has_socket_options(&self) -> bool {
        self.deferred
            || self.reuseport
            || self.fastopen.is_some()
            || self.backlog.is_some()
            || self.rcvbuf.is_some()
            || self.sndbuf.is_some()
            || self.ipv6only.is_some()
            || self.so_keepalive.is_some()
    }
}

/// Set of TLS protocol versions accepted on `listen … ssl;` sockets.
/// Insecure versions (`SSLv2`, `SSLv3`, `TLSv1`, `TLSv1.1`) are rejected
/// at parse time rather than carried as bits — there is no runtime path
/// that could enable them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsVersionSet {
    pub tlsv1_2: bool,
    pub tlsv1_3: bool,
}

impl Default for TlsVersionSet {
    /// nginx's default is `TLSv1 TLSv1.1 TLSv1.2 TLSv1.3` but the first two
    /// are insecure and rustls 0.23 won't speak them anyway; ruxen's
    /// effective default is `TLSv1.2 TLSv1.3`.
    fn default() -> Self {
        Self {
            tlsv1_2: true,
            tlsv1_3: true,
        }
    }
}

/// Server-scope SSL configuration. Empty `certs`/`keys` means "no SSL
/// directives in this block" — validated against `listen.ssl` after the
/// block parses. `certs[i]` pairs with `keys[i]` (nginx behavior: one
/// RSA + one ECDSA cert most commonly). Paths are taken verbatim and
/// resolved relative to `-p` at load time.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerSsl {
    pub certs: Vec<PathBuf>,
    pub keys: Vec<PathBuf>,
    /// `None`: not set here or at http level; TLSv1.2 and TLSv1.3.
    pub protocols: Option<TlsVersionSet>,
    /// `ssl_ciphers`, verbatim: `tls_ciphers` evaluates it over rustls's
    /// TLS 1.2 suites when the TLS contexts are prepared.
    pub ciphers: Option<String>,
    /// `ssl_prefer_server_ciphers on|off;`: rustls's `ignore_client_order`.
    pub prefer_server_ciphers: Option<bool>,
    /// Parsed `ssl_session_timeout` for this server/listen context.
    /// `None` means directive absent. The prepared TLS config wraps
    /// rustls's session cache and ticketer with this timeout.
    pub session_timeout_ms: Option<u64>,
    /// `ssl_session_cache` / `ssl_session_tickets`, merged with http scope.
    pub resumption: SessionResumption,
    /// `ssl_reject_handshake on|off` (#112), merged with http scope.
    pub reject_handshake: Option<bool>,
    /// `ssl_certificate_compression on|off` (nginx 1.29.1, #601), merged
    /// with http scope; off by default.
    pub certificate_compression: Option<bool>,
    /// `ssl_early_data on|off`, merged with http scope; off by default.
    pub early_data: Option<bool>,
    /// `ssl_verify_client` and what it checks with (#113), merged with
    /// http scope.
    pub client_verify: ClientVerifyConf,
    /// `ssl_password_file` (#139), merged with http scope.
    pub password_file: Option<PathBuf>,
    /// `ssl_stapling` and its companions (#141), merged with http scope.
    pub stapling: StaplingConf,
    /// `ssl_conf_command NAME VALUE` lines, in order; a server's own
    /// replace the http level's, as nginx merges the array.
    pub conf_commands: Option<Vec<(String, String)>>,
}

impl ServerSsl {
    /// `ssl_conf_command Options KTLS` (#673), the one command applied:
    /// later `Options` items override earlier ones, as OpenSSL sets and
    /// clears SSL_OP_ENABLE_KTLS in order.
    pub fn ktls(&self) -> bool {
        let mut on = false;
        for (name, value) in self.conf_commands.iter().flatten() {
            if !name.eq_ignore_ascii_case("Options") {
                continue;
            }
            for item in value.split(',').map(str::trim) {
                if item.eq_ignore_ascii_case("KTLS") {
                    on = true;
                } else if item.eq_ignore_ascii_case("-KTLS") {
                    on = false;
                }
            }
        }
        on
    }
}

/// Whether an `ssl_conf_command` is applied in full: `Options` with
/// only `KTLS` / `-KTLS` items. Anything else is accepted and not applied.
pub(crate) fn conf_command_applied(name: &str, value: &str) -> bool {
    name.eq_ignore_ascii_case("Options")
        && value
            .split(',')
            .map(str::trim)
            .all(|item| item.eq_ignore_ascii_case("KTLS") || item.eq_ignore_ascii_case("-KTLS"))
}

/// `ssl_verify_client`'s modes (ngx_http_ssl_verify).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyClient {
    Off,
    On,
    Optional,
    /// A certificate is asked for, and one nobody vouches for still passes
    /// (ngx_ssl_verify_error_optional).
    OptionalNoCa,
}

/// `ssl_verify_client`, `ssl_client_certificate`, `ssl_trusted_certificate`,
/// `ssl_verify_depth` and `ssl_crl` of one level (#113), and `ssl_ocsp`,
/// `ssl_ocsp_responder` and `ssl_ocsp_cache` (#142); paths resolved
/// against the config directory. `None` until set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientVerifyConf {
    pub mode: Option<VerifyClient>,
    pub client_certificate: Option<PathBuf>,
    pub trusted_certificate: Option<PathBuf>,
    pub depth: Option<u32>,
    pub crl: Option<PathBuf>,
    pub ocsp: Option<OcspMode>,
    pub ocsp_responder: Option<String>,
    /// `Some(None)`: `ssl_ocsp_cache off`.
    pub ocsp_cache: Option<Option<OcspCacheZone>>,
}

/// `ssl_ocsp`'s values (ngx_http_ssl_ocsp).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OcspMode {
    Off,
    /// Every certificate of the chain but the last.
    On,
    Leaf,
}

/// `ssl_ocsp_cache shared:NAME:SIZE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OcspCacheZone {
    pub name: String,
    pub size: u64,
}

impl ClientVerifyConf {
    pub(crate) fn takes(name: &str) -> bool {
        matches!(
            name,
            "ssl_verify_client"
                | "ssl_client_certificate"
                | "ssl_trusted_certificate"
                | "ssl_verify_depth"
                | "ssl_crl"
                | "ssl_ocsp"
                | "ssl_ocsp_responder"
                | "ssl_ocsp_cache"
        )
    }

    /// One of `takes`'s directives into `self`.
    pub(crate) fn parse(
        &mut self,
        args: &[String],
        conf_prefix: Option<&std::path::Path>,
    ) -> Result<(), super::error::Error> {
        use super::error::Error;
        let name: &'static str = match args[0].as_str() {
            "ssl_verify_client" => "ssl_verify_client",
            "ssl_client_certificate" => "ssl_client_certificate",
            "ssl_trusted_certificate" => "ssl_trusted_certificate",
            "ssl_verify_depth" => "ssl_verify_depth",
            "ssl_ocsp" => "ssl_ocsp",
            "ssl_ocsp_responder" => "ssl_ocsp_responder",
            "ssl_ocsp_cache" => "ssl_ocsp_cache",
            _ => "ssl_crl",
        };
        let [_, value] = args else {
            return Err(Error::BadValue {
                what: name,
                got: args[1..].join(" "),
            });
        };
        let path = || super::resolve_conf_path(conf_prefix, PathBuf::from(value));
        let duplicate = match name {
            "ssl_verify_client" => {
                let mode = match value.as_str() {
                    "off" => VerifyClient::Off,
                    "on" => VerifyClient::On,
                    "optional" => VerifyClient::Optional,
                    "optional_no_ca" => VerifyClient::OptionalNoCa,
                    _ => {
                        return Err(Error::BadValue {
                            what: name,
                            got: value.clone(),
                        });
                    }
                };
                self.mode.replace(mode).is_some()
            }
            "ssl_client_certificate" => self.client_certificate.replace(path()).is_some(),
            "ssl_trusted_certificate" => self.trusted_certificate.replace(path()).is_some(),
            "ssl_verify_depth" => {
                let depth = value.parse::<u32>().map_err(|_| Error::BadValue {
                    what: name,
                    got: value.clone(),
                })?;
                self.depth.replace(depth).is_some()
            }
            "ssl_ocsp" => {
                let mode = match value.as_str() {
                    "off" => OcspMode::Off,
                    "on" => OcspMode::On,
                    "leaf" => OcspMode::Leaf,
                    _ => {
                        return Err(Error::BadValue {
                            what: name,
                            got: value.clone(),
                        });
                    }
                };
                self.ocsp.replace(mode).is_some()
            }
            "ssl_ocsp_responder" => self.ocsp_responder.replace(value.clone()).is_some(),
            "ssl_ocsp_cache" => {
                if self.ocsp_cache.is_some() {
                    return Err(Error::Duplicate(name));
                }
                self.ocsp_cache = Some(parse_ocsp_cache(value)?);
                false
            }
            _ => self.crl.replace(path()).is_some(),
        };
        if duplicate {
            return Err(Error::Duplicate(name));
        }
        Ok(())
    }

    /// Unset values come from `parent`, each on its own (nginx merges them
    /// one by one).
    pub(crate) fn inherit(self, parent: &ClientVerifyConf) -> ClientVerifyConf {
        ClientVerifyConf {
            mode: self.mode.or(parent.mode),
            client_certificate: self
                .client_certificate
                .or_else(|| parent.client_certificate.clone()),
            trusted_certificate: self
                .trusted_certificate
                .or_else(|| parent.trusted_certificate.clone()),
            depth: self.depth.or(parent.depth),
            crl: self.crl.or_else(|| parent.crl.clone()),
            ocsp: self.ocsp.or(parent.ocsp),
            ocsp_responder: self
                .ocsp_responder
                .or_else(|| parent.ocsp_responder.clone()),
            ocsp_cache: self.ocsp_cache.or_else(|| parent.ocsp_cache.clone()),
        }
    }
}

/// `ssl_ocsp_cache`'s value, as ngx_http_ssl_ocsp_cache reads it: `off`,
/// or `shared:NAME:SIZE` of at least 8 pages.
fn parse_ocsp_cache(value: &str) -> Result<Option<OcspCacheZone>, super::error::Error> {
    use super::error::Error;
    if value == "off" {
        return Ok(None);
    }
    let message = Error::Text;
    let invalid = || message(format!("invalid OCSP cache \"{value}\""));
    let rest = value.strip_prefix("shared:").ok_or_else(invalid)?;
    let (name, size) = rest.split_once(':').ok_or_else(invalid)?;
    if name.is_empty() {
        return Err(invalid());
    }
    let size = super::parse_location::parse_size(size.as_bytes()).ok_or_else(invalid)?;
    if size < 8 * 4096 {
        return Err(message(format!("OCSP cache \"{value}\" is too small")));
    }
    Ok(Some(OcspCacheZone {
        name: name.to_string(),
        size,
    }))
}

/// `ssl_stapling`, `ssl_stapling_file`, `ssl_stapling_responder` and
/// `ssl_stapling_verify` of one level (#141). `None` until set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StaplingConf {
    pub on: Option<bool>,
    /// A DER OCSP response stapled as it is, never fetched.
    pub file: Option<PathBuf>,
    /// The responder's URL, instead of the certificate's own.
    pub responder: Option<String>,
    pub verify: Option<bool>,
}

impl StaplingConf {
    pub(crate) fn takes(name: &str) -> bool {
        matches!(
            name,
            "ssl_stapling" | "ssl_stapling_file" | "ssl_stapling_responder" | "ssl_stapling_verify"
        )
    }

    /// One of `takes`'s directives into `self`.
    pub(crate) fn parse(
        &mut self,
        args: &[String],
        conf_prefix: Option<&std::path::Path>,
    ) -> Result<(), super::error::Error> {
        use super::error::Error;
        let name: &'static str = match args[0].as_str() {
            "ssl_stapling" => "ssl_stapling",
            "ssl_stapling_file" => "ssl_stapling_file",
            "ssl_stapling_responder" => "ssl_stapling_responder",
            _ => "ssl_stapling_verify",
        };
        let duplicate = match name {
            "ssl_stapling" | "ssl_stapling_verify" => {
                let on = super::parse_location::parse_on_off_args(&args[1..], name)?;
                let slot = if name == "ssl_stapling" {
                    &mut self.on
                } else {
                    &mut self.verify
                };
                slot.replace(on).is_some()
            }
            _ => {
                let [_, value] = args else {
                    return Err(Error::BadValue {
                        what: name,
                        got: args[1..].join(" "),
                    });
                };
                if name == "ssl_stapling_file" {
                    let path = super::resolve_conf_path(conf_prefix, PathBuf::from(value));
                    self.file.replace(path).is_some()
                } else {
                    self.responder.replace(value.clone()).is_some()
                }
            }
        };
        if duplicate {
            return Err(Error::Duplicate(name));
        }
        Ok(())
    }

    /// Unset values come from `parent`, each on its own.
    pub(crate) fn inherit(self, parent: &StaplingConf) -> StaplingConf {
        StaplingConf {
            on: self.on.or(parent.on),
            file: self.file.or_else(|| parent.file.clone()),
            responder: self.responder.or_else(|| parent.responder.clone()),
            verify: self.verify.or(parent.verify),
        }
    }
}

/// How TLS sessions can be resumed. `None` fields take nginx's defaults:
/// no session-ID cache (`ssl_session_cache none`), tickets on.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionResumption {
    /// `ssl_session_cache`: `builtin` / `shared:…` = true, `off` / `none` =
    /// false.
    pub cache: Option<bool>,
    /// The `ssl_session_cache` that set `cache` has a `shared:` zone: nginx
    /// then keeps rotating ticket keys in it (#140).
    pub shared: bool,
    /// That zone as written (`shared:NAME:SIZE`): a reload that declares it
    /// the same way keeps its sessions and ticket keys, as nginx keeps a
    /// shared memory zone (#342).
    pub shared_zone: Option<String>,
    /// `ssl_session_tickets on|off`.
    pub tickets: Option<bool>,
    /// `ssl_session_ticket_key file` lines, in order: the first encrypts,
    /// all decrypt.
    pub ticket_keys: Option<Vec<PathBuf>>,
}

impl SessionResumption {
    /// Parse `ssl_session_cache` or `ssl_session_tickets` into `self`;
    /// `false` when `name` is neither.
    pub(crate) fn parse(
        &mut self,
        name: &str,
        args: &[String],
    ) -> Result<bool, super::error::Error> {
        use super::error::Error;
        match name {
            "ssl_session_cache" => {
                if self.cache.is_some() {
                    return Err(Error::Duplicate("ssl_session_cache"));
                }
                // off | none | [builtin[:size]] [shared:name:size]
                let enabled = match &args[1..] {
                    [] => return Err(Error::MissingArg("ssl_session_cache")),
                    [one] if one == "off" || one == "none" => false,
                    caches => {
                        for c in caches {
                            if !(c == "builtin"
                                || c.starts_with("builtin:")
                                || c.starts_with("shared:"))
                            {
                                return Err(Error::BadValue {
                                    what: "ssl_session_cache",
                                    got: c.clone(),
                                });
                            }
                        }
                        self.shared_zone =
                            caches.iter().find(|c| c.starts_with("shared:")).cloned();
                        self.shared = self.shared_zone.is_some();
                        true
                    }
                };
                self.cache = Some(enabled);
                Ok(true)
            }
            "ssl_session_tickets" => {
                if self.tickets.is_some() {
                    return Err(Error::Duplicate("ssl_session_tickets"));
                }
                self.tickets = Some(super::parse_location::parse_on_off_args(
                    &args[1..],
                    "ssl_session_tickets",
                )?);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    pub(crate) fn inherit(self, parent: &SessionResumption) -> SessionResumption {
        let (cache, shared, shared_zone) = match self.cache {
            Some(_) => (self.cache, self.shared, self.shared_zone),
            None => (parent.cache, parent.shared, parent.shared_zone.clone()),
        };
        SessionResumption {
            cache,
            shared,
            shared_zone,
            tickets: self.tickets.or(parent.tickets),
            ticket_keys: self.ticket_keys.or_else(|| parent.ticket_keys.clone()),
        }
    }

    /// One `ssl_session_ticket_key` line (the path already resolved).
    pub(crate) fn add_ticket_key(&mut self, path: PathBuf) {
        self.ticket_keys.get_or_insert_with(Vec::new).push(path);
    }
}

#[derive(Debug, Clone)]
pub struct Server {
    pub listen: Listen,
    /// Names the `Host` header can match to route to this server block.
    /// Each entry is one classified `server_name` argument
    /// (exact / wildcard / regex / empty). Empty vec means "no explicit
    /// names" — the server is reachable only as the default for its
    /// listen address.
    pub server_names: Vec<ServerNameSpec>,
    /// Server-scope `index` directive. `None` means "not set at server
    /// scope" — nginx's built-in default (`index.html`) is applied at
    /// prepare time. A location without its own `index` inherits from here.
    pub index: Option<Vec<IndexEntry>>,
    /// Server-scope `root`. Locations without their own `root` inherit this;
    /// if the server also omits it, the http-scope root can still supply it.
    pub root: Option<PathBuf>,
    /// Server-scope `add_header` stack. `None` = "not set at this scope"
    /// (locations inherit from their parent chain). `Some(empty)` never
    /// happens — the parser always emits a non-empty vec on the first
    /// `add_header` seen.
    pub add_headers: Option<Vec<AddHeader>>,
    /// Server-scope `add_trailer` stack. Same shape and merge rules as
    /// `add_headers`. Trailers force chunked transfer-encoding on the
    /// response when the list is non-empty.
    pub add_trailers: Option<Vec<AddHeader>>,
    /// `add_header_inherit` / `add_trailer_inherit` (#598), with the http
    /// level's when the server sets none.
    pub add_header_inherit: Option<HeaderInherit>,
    pub add_trailer_inherit: Option<HeaderInherit>,
    /// Server-scope `error_page` stack. Multiple directives accumulate in
    /// declaration order; a location with its own list replaces the
    /// inherited server list entirely, mirroring nginx's merge behavior.
    pub error_pages: Option<Vec<ErrorPage>>,
    /// Server-scope rewrite-module directives (`rewrite`, `set`, `if`,
    /// `return`, `break`) in order: nginx's SERVER_REWRITE phase, run
    /// before the location is searched.
    pub rewrite_ops: Vec<RewriteOp>,
    /// Server-scope keepalive behavior. `None` keeps the runtime default:
    /// keepalive allowed, no `Keep-Alive` header hint.
    pub keepalive_timeout: Option<KeepaliveTimeout>,
    /// Server-scope `keepalive_requests` cap. `None` means "use the
    /// runtime default" (currently nginx's default of 1000 requests per
    /// connection).
    pub keepalive_requests: Option<u64>,
    /// Server-scope maximum keepalive connection lifetime.
    pub keepalive_time_ms: Option<u64>,
    /// Server-scope `keepalive_min_timeout` (#601).
    pub keepalive_min_timeout_ms: Option<u64>,
    /// Server-scope `keepalive_disable` policy.
    pub keepalive_disable: Option<KeepaliveDisable>,
    /// `client_header_timeout` / `client_body_timeout` / `send_timeout`,
    /// merged with the http-scope values.
    pub client_timeouts: ClientTimeouts,
    /// When the block has its own ssl_* lines, the addresses of all its
    /// `listen`s (the block is one `Server` per listen): its settings are
    /// ignored only if none of them is an `ssl` address. Empty otherwise.
    pub ssl_directives: Vec<(SocketAddr, Option<PathBuf>)>,
    /// `merge_slashes off` disables the `//` → `/` collapse in URI
    /// normalization. `None` inherits from http scope (default `on`).
    pub merge_slashes: Option<bool>,
    /// Server-scope `ignore_invalid_headers on|off;`. `None` inherits from
    /// http scope (default `on`).
    pub ignore_invalid_headers: Option<bool>,
    /// Server-scope `underscores_in_headers on|off;`. `None` inherits from
    /// http scope (default `off`).
    pub underscores_in_headers: Option<bool>,
    /// Server-scope `error_log` sinks. `None` means "inherit default
    /// sink behavior" (no explicit server-local sink configured). When set,
    /// directives accumulate in declaration order.
    pub error_logs: Option<Vec<ErrorLog>>,
    /// Server-scope `log_not_found` policy. `None` means default (`on`).
    pub log_not_found: Option<bool>,
    /// Server-scope `recursive_error_pages`. `None` means default (`off`).
    pub recursive_error_pages: Option<bool>,
    /// Server-scope `server_tokens`. `None` inherits from http scope (which
    /// itself defaults to `On`).
    pub server_tokens: Option<ServerTokens>,
    /// Server-scope `autoindex on|off;`. `None` inherits from http.
    pub autoindex: Option<bool>,
    /// Server-scope `autoindex_exact_size on|off;`. `None` inherits from http.
    pub autoindex_exact_size: Option<bool>,
    /// Server-scope `autoindex_localtime on|off;`. `None` inherits from http.
    pub autoindex_localtime: Option<bool>,
    /// Server-scope `autoindex_format ...;`. `None` inherits from http.
    pub autoindex_format: Option<AutoindexFormat>,
    pub if_modified_since: Option<IfModifiedSince>,
    pub etag: Option<bool>,
    /// Server-scope `access_log` directives. `None` inherits the http-scope
    /// list. `Some(empty)` means `access_log off;` was used to disable
    /// logging at this scope (parser collapses `off` to an empty vec).
    pub access_logs: Option<Vec<AccessLog>>,
    /// Server-scope `open_log_file_cache`: `None` inherits, `Some(None)`
    /// is `off`.
    pub open_log_file_cache: Option<Option<OpenLogFileCache>>,
    /// Server-scope `auth_basic` realm or explicit `off`.
    pub auth_basic: Option<AuthBasic>,
    /// Server-scope `auth_basic_user_file`. `None` inherits from http scope.
    pub auth_basic_user_file: Option<PathBuf>,
    /// Server-scope `auth_delay` in milliseconds. `None` inherits from http.
    pub auth_delay_ms: Option<u64>,
    /// `allow` / `deny` and `satisfy`; unset parts inherit.
    pub access: AccessConf,
    /// Server-scope `client_max_body_size` in bytes. `None` inherits from http.
    pub client_max_body_size: Option<u64>,
    /// Server-scope `max_ranges` (#370). `None` inherits from http.
    pub max_ranges: Option<u32>,
    /// Server-scope `client_body_buffer_size`. `None` inherits from http.
    pub client_body_buffer_size: Option<u64>,
    /// Server-scope `client_body_temp_path`. `None` inherits from http.
    pub client_body_temp_path: Option<TempPath>,
    /// Server-scope `sendfile on|off`. `None` inherits from http.
    pub sendfile: Option<bool>,
    /// Server-scope `aio`. `None` inherits from http.
    pub aio: Option<Aio>,
    /// Server-scope `http2 on|off`. `None` inherits from http.
    pub http2: Option<bool>,
    /// Server-scope `http2_*` settings; unset ones inherit from http.
    pub http2_conf: super::Http2Conf,
    /// Server-scope `http3*` / `quic_*` settings; unset ones inherit from http.
    pub http3_conf: super::Http3Conf,
    /// Server-scope `disable_symlinks`. `None` inherits from http.
    pub disable_symlinks: Option<DisableSymlinks>,
    /// `limit_rate` / `limit_rate_after` (sizes, variables allowed).
    /// `None` inherits.
    pub limit_rate: Option<Vec<ValuePart>>,
    pub limit_rate_after: Option<Vec<ValuePart>>,
    /// Server-scope `post_action URI|@name;`. `None` inherits from http.
    pub post_action: Option<String>,
    /// Server-scope `expires` directive. `None` inherits from http.
    pub expires: Option<ExpiresDirective>,
    /// Server-scope `proxy_*` settings; unset ones inherit from http.
    pub proxy: ProxyConf,
    /// Server-scope `gzip*` settings, http's merged in.
    pub gzip: GzipConf,
    /// Server-scope `limit_req*`, http's merged in (#94).
    pub limit_req: super::LimitReqConf,
    /// Server-scope `limit_conn*`, http's merged in (#95).
    pub limit_conn: super::LimitConnConf,
    /// Server-scope `chunked_transfer_encoding on|off;`. `None` inherits the
    /// nginx default (`on`). When `false`, response bodies stay framed by
    /// `Content-Length` and `add_trailer` directives are silently dropped
    /// because there is no chunked body to append trailers to.
    pub chunked_transfer_encoding: Option<bool>,
    /// Server-scope SSL settings. `certs.is_empty()` means no SSL directives
    /// were declared; the parser validates the listen-flag/cert pairing and
    /// surfaces mismatches as either errors or warnings.
    pub ssl: ServerSsl,
    /// `absolute_redirect`, `server_name_in_redirect`, `port_in_redirect`
    /// (#15), http's merged in.
    pub redirect: RedirectConf,
    /// `types {}` / `default_type` (#38), http's merged in.
    pub mime: MimeConf,
    /// `charset`, `charset_types`, `source_charset` (#464).
    pub charset: CharsetConf,
    pub locations: Vec<Location>,
}

/// `charset`, `charset_types` and `source_charset` of one level (#464),
/// each `None` until set, as nginx's charset filter merges them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CharsetConf {
    /// `charset NAME`, `Some(None)` for `charset off`.
    pub charset: Option<Option<String>>,
    /// `charset_types`, lowercased; `*` is any type.
    pub types: Option<Vec<String>>,
    /// `source_charset NAME`.
    pub source: Option<String>,
}

impl CharsetConf {
    pub(crate) fn inherit(&mut self, parent: &CharsetConf) {
        if self.charset.is_none() {
            self.charset.clone_from(&parent.charset);
        }
        if self.types.is_none() {
            self.types.clone_from(&parent.types);
        }
        if self.source.is_none() {
            self.source.clone_from(&parent.source);
        }
    }
}

/// `types {}` and `default_type` of one level (#38), `None` until set.
/// The table is shared (`Arc`) by the levels that inherit it, so prepare
/// builds its lookup once.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MimeConf {
    /// Extension (lowercased) → content type, later lines winning, as
    /// ngx_http_core_type keeps them.
    pub types: Option<std::sync::Arc<Vec<(String, String)>>>,
    pub default_type: Option<String>,
}

impl MimeConf {
    pub(crate) fn inherit(&mut self, parent: &MimeConf) {
        if self.types.is_none() {
            self.types.clone_from(&parent.types);
        }
        if self.default_type.is_none() {
            self.default_type.clone_from(&parent.default_type);
        }
    }
}

/// `absolute_redirect`, `server_name_in_redirect` and `port_in_redirect`
/// of one level (#15), each `None` until set.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RedirectConf {
    pub absolute: Option<bool>,
    pub server_name: Option<bool>,
    pub port: Option<bool>,
}

/// How a `Location` that starts with `/` goes out (ngx_http_header_filter):
/// made absolute, with the server's name or the request's host, and the
/// port unless it is the scheme's.
/// One byte (absolute, server name, port: bits 0–2), so the per-request
/// `MatchedLocation` copy stays the size it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedirectPolicy(u8);

impl RedirectPolicy {
    pub fn new(absolute: bool, server_name: bool, port: bool) -> Self {
        Self(u8::from(absolute) | (u8::from(server_name) << 1) | (u8::from(port) << 2))
    }
    pub fn absolute(self) -> bool {
        self.0 & 1 != 0
    }
    pub fn server_name(self) -> bool {
        self.0 & 2 != 0
    }
    pub fn port(self) -> bool {
        self.0 & 4 != 0
    }
}

impl Default for RedirectPolicy {
    fn default() -> Self {
        RedirectConf::default().policy()
    }
}

impl RedirectConf {
    pub(crate) fn takes(name: &str) -> bool {
        matches!(
            name,
            "absolute_redirect" | "server_name_in_redirect" | "port_in_redirect"
        )
    }

    /// One of `takes`'s directives into `self`.
    pub(crate) fn parse(&mut self, args: &[String]) -> Result<(), super::error::Error> {
        let (name, slot): (&'static str, &mut Option<bool>) = match args[0].as_str() {
            "absolute_redirect" => ("absolute_redirect", &mut self.absolute),
            "server_name_in_redirect" => ("server_name_in_redirect", &mut self.server_name),
            _ => ("port_in_redirect", &mut self.port),
        };
        if slot.is_some() {
            return Err(super::error::Error::Duplicate(name));
        }
        *slot = Some(super::parse_on_off_args(&args[1..], name)?);
        Ok(())
    }

    pub(crate) fn inherit(self, parent: &RedirectConf) -> RedirectConf {
        RedirectConf {
            absolute: self.absolute.or(parent.absolute),
            server_name: self.server_name.or(parent.server_name),
            port: self.port.or(parent.port),
        }
    }

    /// With nginx's defaults: on, off, on.
    pub fn policy(self) -> RedirectPolicy {
        RedirectPolicy::new(
            self.absolute.unwrap_or(true),
            self.server_name.unwrap_or(false),
            self.port.unwrap_or(true),
        )
    }
}

/// How a `location` pattern matches the request URI. M9 added regex (`~`,
/// `~*`) and `^~` (prefix that, when winning, suppresses the regex pass —
/// `clcf->noregex` in nginx). M13 adds named internal locations (`@name`),
/// which are prepared separately and never participate in external URI
/// matching.
///
/// `^~` doesn't get its own enum variant because the matching algorithm
/// still treats it as a prefix; the "skip regex" bit lives on `Location`
/// instead, which keeps the ladder in `match_location` linear.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum MatchMode {
    Exact,
    Prefix,
    Named,
    /// `~` or `~*`. The flag carries the case-insensitive bit (`~*`).
    Regex {
        case_insensitive: bool,
    },
}

#[derive(Debug, Clone)]
pub struct Location {
    pub mode: MatchMode,
    pub pattern: String,
    /// `^~` flag — only meaningful when `mode == Prefix`. When this prefix
    /// is the longest match for a request, the regex pass is skipped.
    /// Maps to `clcf->noregex` (ngx_http_core_module.h).
    pub noregex: bool,
    /// Rewrite-phase program attached to this location (`set`, `if`,
    /// `rewrite`, and `break`).
    pub rewrite_ops: Vec<RewriteOp>,
    pub handler: Handler,
    /// Location-scope `index`. `None` means "inherit from server, else
    /// built-in default". A location that sets `index` replaces the
    /// server-level list entirely (nginx: ngx_http_index_merge_loc_conf —
    /// child list, if non-null, wins outright; no concatenation).
    pub index: Option<Vec<IndexEntry>>,
    /// Location-scope `try_files`. Not inherited. A location without it
    /// goes straight to the static/index resolver for its `root`.
    pub try_files: Option<TryFiles>,
    /// Location-scope `add_header` stack: the location's own list while
    /// parsing, its effective one once `config::merge_add_headers` has
    /// put it over the enclosing locations' and the server's (nginx's
    /// `ngx_http_headers_merge_conf`, with `add_header_inherit`, #598).
    /// `None` then means "the server's, as it is".
    pub add_headers: Option<Vec<AddHeader>>,
    /// Location-scope `add_trailer` stack. Same shape and merge rules as
    /// `add_headers`.
    pub add_trailers: Option<Vec<AddHeader>>,
    /// Location-scope `add_header_inherit` / `add_trailer_inherit` (#598).
    pub add_header_inherit: Option<HeaderInherit>,
    pub add_trailer_inherit: Option<HeaderInherit>,
    /// The enclosing locations' own lists and modes, outermost first, for
    /// the merge with the server's once it is known (#598). Empty for a
    /// top-level location.
    pub header_ancestors: Vec<HeaderLevel>,
    /// Location-scope `error_page` stack. Inheritance mirrors nginx core:
    /// if the child has any entries it replaces the parent's list outright;
    /// otherwise it inherits the server-level list.
    pub error_pages: Option<Vec<ErrorPage>>,
    /// Location-scope keepalive behavior. `None` inherits from server.
    pub keepalive_timeout: Option<KeepaliveTimeout>,
    /// Location-scope keepalive request cap. `None` inherits from server.
    pub keepalive_requests: Option<u64>,
    /// Location-scope keepalive lifetime cap. `None` inherits from server.
    pub keepalive_time_ms: Option<u64>,
    /// Location-scope `keepalive_min_timeout`. `None` inherits from server.
    pub keepalive_min_timeout_ms: Option<u64>,
    /// Location-scope keepalive-disable policy. `None` inherits from server.
    pub keepalive_disable: Option<KeepaliveDisable>,
    /// Location-scope `error_log` sinks. `None` inherits from server.
    pub error_logs: Option<Vec<ErrorLog>>,
    /// Location-scope `log_not_found` policy. `None` inherits from server.
    pub log_not_found: Option<bool>,
    /// Location-scope `recursive_error_pages`. `None` inherits from server.
    pub recursive_error_pages: Option<bool>,
    /// `internal;`: only internal redirects (rewrite, error_page,
    /// try_files, index, X-Accel-Redirect) may land here.
    pub internal: bool,
    /// `limit_except`; not inherited by nested locations.
    pub limit_except: Option<LimitExcept>,
    /// Location-scope `server_tokens`. `None` inherits from server.
    pub server_tokens: Option<ServerTokens>,
    /// Location-scope `autoindex on|off;`. `None` inherits from server.
    pub autoindex: Option<bool>,
    /// Location-scope `autoindex_exact_size on|off;`. `None` inherits from
    /// server.
    pub autoindex_exact_size: Option<bool>,
    /// Location-scope `autoindex_localtime on|off;`. `None` inherits from
    /// server.
    pub autoindex_localtime: Option<bool>,
    /// Location-scope `autoindex_format ...;`. `None` inherits from server.
    pub autoindex_format: Option<AutoindexFormat>,
    pub if_modified_since: Option<IfModifiedSince>,
    pub etag: Option<bool>,
    /// Location-scope `access_log` directives. `None` inherits from server.
    /// `Some(empty)` is `access_log off;` — explicit suppression.
    pub access_logs: Option<Vec<AccessLog>>,
    /// Location-scope `open_log_file_cache`: `None` inherits, `Some(None)`
    /// is `off`.
    pub open_log_file_cache: Option<Option<OpenLogFileCache>>,
    /// Location-scope `auth_basic` realm or explicit `off`.
    pub auth_basic: Option<AuthBasic>,
    /// Location-scope `auth_basic_user_file`. `None` inherits from server.
    pub auth_basic_user_file: Option<PathBuf>,
    /// Location-scope `auth_delay` in milliseconds. `None` inherits from
    /// server.
    pub auth_delay_ms: Option<u64>,
    /// `allow` / `deny` and `satisfy`; unset parts inherit.
    pub access: AccessConf,
    /// Location-scope `client_max_body_size` in bytes. `None` inherits from
    /// server.
    pub client_max_body_size: Option<u64>,
    /// Location-scope `max_ranges` (#370), inherited through nested
    /// locations and `if` blocks. `None` inherits from server.
    pub max_ranges: Option<u32>,
    /// Location-scope `client_body_buffer_size`, inherited through nested
    /// locations. `None` inherits from server.
    pub client_body_buffer_size: Option<u64>,
    /// Location-scope `sendfile on|off`, inherited through nested locations
    /// at parse time. `None` inherits from server/http at prepare time.
    pub sendfile: Option<bool>,
    /// Location-scope `aio`, inherited like `sendfile`.
    pub aio: Option<Aio>,
    /// Location-scope `client_body_temp_path`, inherited like `sendfile`.
    pub client_body_temp_path: Option<TempPath>,
    /// Location-scope `disable_symlinks`, inherited through nested
    /// locations at parse time. `None` inherits from server/http.
    pub disable_symlinks: Option<DisableSymlinks>,
    /// `limit_rate` / `limit_rate_after` (sizes, variables allowed).
    /// `None` inherits.
    pub limit_rate: Option<Vec<ValuePart>>,
    pub limit_rate_after: Option<Vec<ValuePart>>,
    /// Location-scope `client_body_in_file_only on|clean|off;`. `None`
    /// inherits from server (default `off`). When `on`, the spilled
    /// request body file is kept after the request completes; `clean`
    /// also writes to file but unlinks at end of request. `off` (default)
    /// keeps current ruxen semantics where files are unlinked on drop.
    pub client_body_in_file_only: Option<ClientBodyInFileOnly>,
    /// Location-scope `post_action URI|@name;`. Inherited through the
    /// location chain at parse time for nested blocks, then from server/http
    /// at prepare time for top-level locations.
    pub post_action: Option<String>,
    /// Location-scope `expires` directive. Inherited through nested locations
    /// at parse time, then from server/http at prepare time. `None` after
    /// inheritance means "no expires header injection".
    pub expires: Option<ExpiresDirective>,
    /// Location-scope `proxy_*` settings; unset ones inherit from server.
    pub proxy: ProxyConf,
    /// Location-scope `gzip*` settings; unset ones inherit from server.
    pub gzip: GzipConf,
    /// Location-scope `limit_req*`; unset ones inherit from server.
    pub limit_req: super::LimitReqConf,
    /// Location-scope `limit_conn*`; unset ones inherit from server.
    pub limit_conn: super::LimitConnConf,
    /// Location-scope `chunked_transfer_encoding on|off;`. `None` inherits
    /// from server scope, which itself defaults to nginx's `on`. When
    /// `false`, the response body uses `Content-Length` framing and any
    /// `add_trailer` directives in scope are silently dropped.
    pub chunked_transfer_encoding: Option<bool>,
    /// `absolute_redirect` and friends (#15), the server's merged in when
    /// the http block closes.
    pub redirect: RedirectConf,
    /// `types {}` / `default_type` (#38), likewise.
    pub mime: MimeConf,
    /// `charset`, `charset_types`, `source_charset` (#464).
    pub charset: CharsetConf,
    /// The location's own `client_body_timeout` / `send_timeout` (#147);
    /// `client_header_timeout` stays a server setting.
    pub client_timeouts: ClientTimeouts,
    /// Override for the alias-prefix used when this location's
    /// `Handler::Root` was inherited from an ancestor prefix-alias
    /// location (rather than set directly here). Unlike a directly-set
    /// alias — where the prefix is the current location's pattern — an
    /// inherited alias must use the *ancestor's* pattern, even if this
    /// location is a regex (where there is no own prefix). `None` for
    /// direct root/alias and for inheritance from server scope (which
    /// is always Root mapping, no prefix needed).
    pub alias_prefix_override: Option<String>,
    /// The effective `root` / `alias` whatever the handler (`proxy_pass`,
    /// `return`), or nginx's default `html`: `$request_filename`,
    /// `$document_root`.
    pub document_root: (PathBuf, PathMapping),
    /// No `root` / `alias` here or in an enclosing location: the server's
    /// (or http's) root applies, once the whole `http {}` block is read.
    pub inherits_root: bool,
    /// The handler is the location's own `return` (not the 404 of a
    /// location with rewrite directives and nothing to serve): it runs
    /// after the `if` blocks, so it answers even when one of them holds
    /// and has a `proxy_pass` of its own (#137).
    pub explicit_return: bool,
    /// How many locations nested in this one, at any depth, follow it in
    /// the server's list: the parser flattens them, and `prepare` builds
    /// the tree nginx's ngx_http_core_find_location walks from it.
    pub descendants: usize,
}

impl Location {
    /// Point a location that `inherits_root` at the root it inherits, and
    /// its `if` blocks' anonymous locations that inherit it too (#137).
    pub(crate) fn inherit_root(&mut self, root: &std::path::Path) {
        self.document_root.0 = root.to_path_buf();
        if let Handler::Root { path, .. } = &mut self.handler {
            *path = root.to_path_buf();
        }
        inherit_root_in_ifs(&mut self.rewrite_ops, root);
    }
}

impl Location {
    /// `redirect`'s unset values from `parent`, here and in the location's
    /// `if` blocks (#15).
    pub(crate) fn inherit_redirect(&mut self, parent: &RedirectConf) {
        self.redirect = self.redirect.inherit(parent);
        let own = self.redirect;
        inherit_redirect_in_ifs(&mut self.rewrite_ops, &own);
    }
}

impl HttpConfig {
    /// The log files `worker::prepare` opens (`open_log_file`): every
    /// `error_log` file and every `access_log` with a fixed path, at any
    /// level, `if` locations included. The root helper takes them from
    /// its own parse after a reload (#498).
    pub(crate) fn log_file_paths(&self) -> Vec<PathBuf> {
        fn error_logs<'a>(list: impl IntoIterator<Item = &'a ErrorLog>, out: &mut Vec<PathBuf>) {
            for log in list {
                if let ErrorLogTarget::File(path) = &log.target {
                    out.push(path.clone());
                }
            }
        }
        fn access_logs<'a>(list: impl IntoIterator<Item = &'a AccessLog>, out: &mut Vec<PathBuf>) {
            for log in list {
                if log.syslog.is_none() && log.path_vars.is_none() {
                    out.push(log.path.clone());
                }
            }
        }
        fn location(loc: &Location, out: &mut Vec<PathBuf>) {
            error_logs(loc.error_logs.iter().flatten(), out);
            access_logs(loc.access_logs.iter().flatten(), out);
            ifs(&loc.rewrite_ops, out);
        }
        fn ifs(ops: &[RewriteOp], out: &mut Vec<PathBuf>) {
            for op in ops {
                if let RewriteOp::If {
                    body, location: l, ..
                } = op
                {
                    if let Some(IfLocation::Parsed { location: l, .. }) = l {
                        location(l, out);
                    }
                    ifs(body, out);
                }
            }
        }
        let mut out = Vec::new();
        error_logs(&self.runtime.error_logs, &mut out);
        error_logs(self.error_logs.iter().flatten(), &mut out);
        access_logs(&self.access_logs, &mut out);
        for server in &self.servers {
            error_logs(server.error_logs.iter().flatten(), &mut out);
            access_logs(server.access_logs.iter().flatten(), &mut out);
            for loc in &server.locations {
                location(loc, &mut out);
            }
        }
        out.sort();
        out.dedup();
        out
    }
}

fn inherit_redirect_in_ifs(ops: &mut [RewriteOp], parent: &RedirectConf) {
    for op in ops {
        if let RewriteOp::If { body, location, .. } = op {
            if let Some(IfLocation::Parsed { location, .. }) = location {
                location.inherit_redirect(parent);
            }
            inherit_redirect_in_ifs(body, parent);
        }
    }
}

fn inherit_root_in_ifs(ops: &mut [RewriteOp], root: &std::path::Path) {
    for op in ops {
        if let RewriteOp::If { body, location, .. } = op {
            if let Some(IfLocation::Parsed { location, .. }) = location
                && location.inherits_root
            {
                location.inherit_root(root);
            }
            inherit_root_in_ifs(body, root);
        }
    }
}

/// `proxy_next_upstream` bitmask. nginx's defaults are `error | timeout`.
/// `off` zeroes the mask, disabling failover entirely. `non_idempotent`
/// gates whether a non-idempotent request (POST/PATCH/etc.) may be retried
/// after the body has started flowing — without it, ruxen mirrors nginx
/// and stops at the first attempt for non-idempotent methods.
///
/// The "http_*" flags decide whether a particular upstream status counts
/// as a failover trigger (in addition to connect/protocol failures).
#[derive(Debug, Copy, Clone, PartialEq, Eq, Default)]
pub struct ProxyNextUpstream {
    pub error: bool,
    pub timeout: bool,
    pub invalid_header: bool,
    pub http_500: bool,
    pub http_502: bool,
    pub http_503: bool,
    pub http_504: bool,
    pub http_403: bool,
    pub http_404: bool,
    pub http_429: bool,
    pub non_idempotent: bool,
}

impl ProxyNextUpstream {
    /// nginx default: `error timeout`.
    pub const DEFAULT: Self = Self {
        error: true,
        timeout: true,
        invalid_header: false,
        http_500: false,
        http_502: false,
        http_503: false,
        http_504: false,
        http_403: false,
        http_404: false,
        http_429: false,
        non_idempotent: false,
    };

    /// `off` → no failover at all.
    pub const OFF: Self = Self {
        error: false,
        timeout: false,
        invalid_header: false,
        http_500: false,
        http_502: false,
        http_503: false,
        http_504: false,
        http_403: false,
        http_404: false,
        http_429: false,
        non_idempotent: false,
    };

    #[allow(dead_code)]
    pub fn is_off(self) -> bool {
        !self.error
            && !self.timeout
            && !self.invalid_header
            && !self.http_500
            && !self.http_502
            && !self.http_503
            && !self.http_504
            && !self.http_403
            && !self.http_404
            && !self.http_429
    }

    pub fn matches_status(self, status: u16) -> bool {
        match status {
            500 => self.http_500,
            502 => self.http_502,
            503 => self.http_503,
            504 => self.http_504,
            403 => self.http_403,
            404 => self.http_404,
            429 => self.http_429,
            _ => false,
        }
    }
}

/// Parsed `keepalive_timeout timeout [header_timeout];`
/// `timeout` controls whether keepalive is enabled (`0` disables it).
/// `header_timeout` drives `Keep-Alive: timeout=N` output when keepalive
/// remains enabled.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct KeepaliveTimeout {
    pub timeout_ms: u64,
    pub header_timeout_secs: Option<u64>,
}

/// Parsed `keepalive_disable ...;` policy flags.
/// `none` clears both flags by omission (directive present with no
/// `msie6`/`safari` tokens set).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct KeepaliveDisable {
    pub msie6: bool,
    pub safari: bool,
}

/// `add_header_inherit` / `add_trailer_inherit` (nginx 1.29.3, #598): how
/// a level's `add_header` (or `add_trailer`) list relates to the one it
/// would inherit (ngx_http_headers_merge_conf).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderInherit {
    /// Nothing inherited, even with no list of its own.
    Off,
    /// The default: inherited unless the level has its own list.
    On,
    /// The level's own list, then the inherited one.
    Merge,
}

/// A location's own `add_header` / `add_trailer` lists and inherit modes,
/// as an enclosing location passes them on (#598): the server's lists
/// apply on top of the chain once the server is known
/// (`config::merge_add_headers`).
#[derive(Debug, Clone, Default)]
pub struct HeaderLevel {
    pub headers: Option<Vec<AddHeader>>,
    pub trailers: Option<Vec<AddHeader>>,
    pub headers_inherit: Option<HeaderInherit>,
    pub trailers_inherit: Option<HeaderInherit>,
}

/// One `add_header NAME VALUE [always];` entry. `always` toggles whether
/// the header is emitted on error responses (nginx defaults to
/// 200/201/204/206/301..308 without `always`). Value is pre-split into
/// literal / variable parts at parse time so the hot path doesn't re-scan
/// the string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddHeader {
    pub name: String,
    pub value: Vec<ValuePart>,
    pub always: bool,
}

/// `expires` directive — sets `Expires` and `Cache-Control: max-age=...`
/// (or `no-cache` for negative offsets) on safe-status responses
/// (2xx/3xx as enumerated by `ngx_http_headers_filter_module.c`).
///
/// All non-variable forms resolve to one of the static variants below at
/// parse time. The variable form (`expires $foo;` /
/// `expires modified $foo;`) defers parsing until response shaping; the
/// rendered string is then run through the same parser as the static form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExpiresDirective {
    /// `expires off;` — emits no Expires/Cache-Control. Acts as an explicit
    /// override of an inherited value.
    Off,
    /// `expires epoch;` — `Expires: Thu, 01 Jan 1970 00:00:01 GMT`,
    /// `Cache-Control: no-cache`.
    Epoch,
    /// `expires max;` — `Expires: Thu, 31 Dec 2037 23:55:55 GMT`,
    /// `Cache-Control: max-age=315360000`.
    Max,
    /// `expires <duration>;` (with optional sign). Stored in seconds, signed.
    /// Negative renders `Cache-Control: no-cache`.
    Access(i64),
    /// `expires modified <duration>;`. Same units as `Access` but the
    /// `Expires` time is `Last-Modified + offset`, with `max-age` derived
    /// from `expires_time - now`.
    Modified(i64),
    /// `expires @HhMmSs;` — daily at the given time-of-day. Stored as
    /// seconds since midnight (0..=86400).
    Daily(u32),
    /// `expires $variable;` — resolved at request time.
    Variable(Vec<ValuePart>),
    /// `expires modified $variable;` — same, with the `modified` semantics
    /// hard-coded (the dynamic value cannot itself contain `modified`).
    VariableModified(Vec<ValuePart>),
}

/// One `proxy_set_header NAME VALUE;` entry. nginx's directive accumulates
/// at one scope; child scope replaces the parent list outright (same merge
/// shape as `add_header`). Empty-value entries are legal and mean "delete
/// this header before forwarding" — the proxy builder skips them so the
/// upstream never sees the name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxySetHeader {
    pub name: String,
    pub value: Vec<ValuePart>,
}

/// One `log_format NAME [escape=...] FORMAT...;` definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogFormatDef {
    pub name: String,
    pub escape: LogEscape,
    pub value: Vec<ValuePart>,
}

/// How `log_format` writes variable values (`escape=`).
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub enum LogEscape {
    /// A value that isn't set is `-`; `"`, `\`, control and non-ASCII
    /// bytes become `\xHH`.
    #[default]
    Default,
    /// JSON string escaping; a value that isn't set is empty.
    Json,
    /// Bytes as they are; a value that isn't set is empty.
    None,
}

/// `open_log_file_cache max=N [inactive=time] [min_uses=N] [valid=time]`
/// (#371): access_log files whose path has variables stay open between
/// lines (ngx_http_log_open_file_cache).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenLogFileCache {
    /// Which directive this is: locations that inherit it share its cache,
    /// as nginx's share the one `ngx_open_file_cache_t`.
    pub id: u32,
    pub max: u32,
    pub inactive_ms: u64,
    pub min_uses: u32,
    pub valid_ms: u64,
}

/// One `access_log path [format] [if=expr];` sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessLog {
    /// The file, or the `syslog:…` argument as written (for messages).
    pub path: PathBuf,
    /// `access_log syslog:…`: the peer to send the lines to instead.
    pub syslog: Option<SyslogPeer>,
    pub format: Option<String>,
    pub condition: Option<Vec<ValuePart>>,
    /// `buffer=size` (`gzip` alone means 64k), in bytes (#151).
    pub buffer: Option<u64>,
    /// `flush=time`, in milliseconds.
    pub flush_ms: Option<u64>,
    /// `gzip[=level]`: each flushed buffer is written as a gzip member.
    pub gzip: Option<u32>,
    /// The path has variables: rendered per request (#303).
    pub path_vars: Option<Vec<ValuePart>>,
}

/// Parsed `auth_basic` value. `off` explicitly disables inherited auth.
/// The realm is stored as pre-rendered bytes — `$var` interpolation inside
/// a realm is rejected at parse time. (There's no `RenderCtx` available on
/// the 401 response path, and parameterized realms are rare in practice.)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthBasic {
    Off,
    Realm(Vec<u8>),
}

/// `allow` / `deny` rules and `satisfy` at one scope (http, server,
/// location, or a `limit_except` block).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccessConf {
    /// In declaration order. Empty inherits the enclosing scope's list
    /// whole: nginx's merge never concatenates two scopes' rules.
    pub rules: Vec<AccessRule>,
    /// `None` inherits; the default is `all`.
    pub satisfy: Option<Satisfy>,
    /// The realip module, which sets the client address before the
    /// access phase.
    pub realip: RealIpConf,
    /// `auth_request URI | off` (#358): `Some(None)` is `off`; `None`
    /// inherits.
    pub auth_request: Option<Option<String>>,
    /// `auth_request_set $var value`, in order. Empty inherits the
    /// enclosing scope's list whole, as nginx's `vars` array.
    pub auth_request_set: Vec<(String, Vec<ValuePart>)>,
}

impl AccessConf {
    /// This scope's values, falling back to the enclosing scope's.
    pub fn inherit(&self, parent: &AccessConf) -> AccessConf {
        AccessConf {
            rules: if self.rules.is_empty() {
                parent.rules.clone()
            } else {
                self.rules.clone()
            },
            satisfy: self.satisfy.or(parent.satisfy),
            realip: self.realip.inherit(&parent.realip),
            auth_request: self
                .auth_request
                .clone()
                .or_else(|| parent.auth_request.clone()),
            auth_request_set: if self.auth_request_set.is_empty() {
                parent.auth_request_set.clone()
            } else {
                self.auth_request_set.clone()
            },
        }
    }
}

/// `set_real_ip_from`, `real_ip_header` and `real_ip_recursive` at one
/// scope (ngx_http_realip_module).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RealIpConf {
    /// The trusted addresses (`AccessAddr::All` never occurs). Empty
    /// inherits the enclosing scope's list whole.
    pub from: Vec<AccessAddr>,
    /// `None` inherits; the default is `X-Real-IP`.
    pub header: Option<RealIpHeader>,
    /// `None` inherits; the default is `off`.
    pub recursive: Option<bool>,
}

impl RealIpConf {
    pub fn inherit(&self, parent: &RealIpConf) -> RealIpConf {
        RealIpConf {
            from: if self.from.is_empty() {
                parent.from.clone()
            } else {
                self.from.clone()
            },
            header: self.header.clone().or_else(|| parent.header.clone()),
            recursive: self.recursive.or(parent.recursive),
        }
    }
}

/// Where `real_ip_header` takes the client address from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RealIpHeader {
    XRealIp,
    XForwardedFor,
    /// The PROXY protocol header's source address and port.
    ProxyProtocol,
    /// Any other request header, by its lowercased name.
    Other(String),
}

/// One `allow` or `deny` line. The first rule matching the client
/// address decides (`ngx_http_access_handler`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessRule {
    pub deny: bool,
    pub addr: AccessAddr,
}

/// What an `allow` / `deny` rule matches. Masks and addresses are in host
/// byte order, with the host bits of `addr` already cleared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessAddr {
    /// `all`: every client, of any address family.
    All,
    V4 {
        addr: u32,
        mask: u32,
    },
    V6 {
        addr: u128,
        mask: u128,
    },
    /// `unix:`: clients on unix-domain sockets, which ruxen doesn't listen
    /// on, so it never matches.
    Unix,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Satisfy {
    All,
    Any,
}

/// `limit_except METHOD ... { ... }` inside a location. A request whose
/// method isn't listed gets the block's configuration, merged with the
/// location's (`ngx_http_update_location_config`). Only the access
/// directives may appear in the block; what the swap does to the rest of
/// the location (no rewrite directives, no `try_files`) is in
/// `worker::prepare::build_limit_except`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimitExcept {
    /// The listed methods, as `LIMIT_EXCEPT_METHODS` bits. `GET` implies
    /// `HEAD`.
    pub methods: u16,
    /// The block's own `allow` / `deny`; empty inherits the location's.
    pub rules: Vec<AccessRule>,
    /// The block's own `auth_basic` / `auth_basic_user_file`; `None`
    /// inherits the location's.
    pub auth_basic: Option<AuthBasic>,
    pub auth_basic_user_file: Option<PathBuf>,
    /// `proxy_pass` of the block: the other methods go to it (its own
    /// content handler in nginx); `None` keeps the location's handler.
    pub proxy_pass: Option<ProxyPass>,
}

/// The methods `limit_except` takes, in `ngx_methods_names` order.
pub const LIMIT_EXCEPT_METHODS: [&str; 14] = [
    "GET",
    "HEAD",
    "POST",
    "PUT",
    "DELETE",
    "MKCOL",
    "COPY",
    "MOVE",
    "OPTIONS",
    "PROPFIND",
    "PROPPATCH",
    "LOCK",
    "UNLOCK",
    "PATCH",
];

/// The `LIMIT_EXCEPT_METHODS` bit of a request method; 0 for any other
/// method, which no `limit_except` list can exempt.
pub fn limit_except_method_bit(method: &[u8]) -> u16 {
    LIMIT_EXCEPT_METHODS
        .iter()
        .position(|m| m.as_bytes() == method)
        .map_or(0, |i| 1 << i)
}

/// `aio off|on|threads[=pool]` (#526). `On` (Linux native AIO) is
/// accepted and reads stay on the worker, as with `Off`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Aio {
    Off,
    On,
    /// The pool's name, `default` when none is given.
    Threads(String),
}

/// `thread_pool name threads=N [max_queue=M];` (main context).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadPoolDef {
    pub name: String,
    pub threads: usize,
    pub max_queue: usize,
}

/// `client_body_temp_path path [level1 [level2 [level3]]]`: the directory
/// for request-body temp files, and the digits of the file number that
/// name each level of subdirectories (`0` = no such level).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TempPath {
    pub path: PathBuf,
    pub levels: [u8; 3],
}

/// `disable_symlinks off|on|if_not_owner [from=part];`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisableSymlinks {
    pub mode: SymlinkMode,
    /// `from=`: the leading part of a path where symlinks are allowed.
    pub from: Option<SymlinkFrom>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymlinkMode {
    Off,
    /// Any symlink in the path is refused.
    On,
    /// A symlink is refused when it and its target have different owners.
    NotOwner,
}

/// The `from=` values ruxen supports: `$document_root` (the usual form)
/// or a literal path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SymlinkFrom {
    DocumentRoot,
    Path(PathBuf),
}

/// `client_body_in_file_only on|clean|off;`. `Off` is nginx's default —
/// no spill required (ruxen still spills above its internal threshold for
/// `$request_body_file`). `On` keeps the spilled file after the request.
/// `Clean` writes to file then unlinks at end-of-request.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ClientBodyInFileOnly {
    Off,
    On,
    Clean,
}

/// Severity threshold for one `error_log` sink.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ErrorLogLevel {
    Emerg,
    Alert,
    Crit,
    Error,
    Warn,
    Notice,
    Info,
    Debug,
}

impl ErrorLogLevel {
    pub fn allows(self, message_level: ErrorLogLevel) -> bool {
        self.rank() >= message_level.rank()
    }

    fn rank(self) -> u8 {
        match self {
            Self::Emerg => 0,
            Self::Alert => 1,
            Self::Crit => 2,
            Self::Error => 3,
            Self::Warn => 4,
            Self::Notice => 5,
            Self::Info => 6,
            Self::Debug => 7,
        }
    }
}

/// Destination for one `error_log` sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorLogTarget {
    File(PathBuf),
    Stderr,
    Syslog(SyslogPeer),
}

/// `syslog:server=…[,facility=…][,severity=…][,tag=…][,nohostname]`, as
/// ngx_syslog_process_conf parses it. Used by `access_log` and
/// `error_log` (which takes the severity from each message's level).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyslogPeer {
    pub server: ErrorLogSyslogServer,
    /// RFC 3164 facility code (default 23, local7).
    pub facility: u8,
    /// RFC 3164 severity code (default 6, info).
    pub severity: u8,
    pub tag: Option<String>,
    pub nohostname: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorLogSyslogServer {
    /// `server=unix:/path/to/socket`
    Unix(PathBuf),
    /// `server=host:port` / `server=[ipv6]:port` / `server=host` (`:514` defaulted).
    Udp(String),
}

/// One `error_log target [level];` sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorLog {
    pub target: ErrorLogTarget,
    pub level: ErrorLogLevel,
}

/// One `index` directive argument. Stored as the same literal / variable
/// parts used by `return` and `add_header`, so `${server_name}.html` and
/// similar forms can be rendered at request time without inventing a second
/// templating surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexEntry {
    pub parts: Vec<ValuePart>,
}

/// How a matched `error_page` should treat the status from the target
/// location. Plain `error_page 404 /x;` preserves the original status when
/// the target completes successfully; bare `=` means "use the target's own
/// status"; `=NNN` pins the final status to that code for successful target
/// completions.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ErrorPageAction {
    PreserveOriginal,
    UseTargetStatus,
    Override(u16),
}

/// One `error_page` mapping after parse-time expansion of a single
/// directive. `error_page 404 500 /50x.html;` becomes two entries sharing
/// the same target and action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorPage {
    pub status: u16,
    pub action: ErrorPageAction,
    pub target: Vec<ValuePart>,
}

/// One `split_clients` declaration at http scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitClients {
    /// Rendered input key expression (e.g. `$connection`).
    pub key: Vec<ValuePart>,
    /// Output variable name without the leading `$`.
    pub variable: String,
    /// Bucket table in declaration order.
    pub parts: Vec<SplitClientsPart>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitClientsPart {
    /// Cumulative threshold in nginx hash space (`0..=0xffff_ffff`).
    /// `0` is nginx's sentinel for the catch-all `*` bucket.
    pub threshold: u32,
    pub value: Vec<ValuePart>,
}

/// One `map $source $dest { ... }` declaration at http scope.
///
/// Mirrors nginx's `ngx_http_map_module.c`: the source is a rendered value
/// expression (`$var` or composition), the destination is a bare variable
/// name, and the body lists match entries plus an optional `default`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapBlock {
    /// Rendered input key expression (typically a single `$var`).
    pub key: Vec<ValuePart>,
    /// Output variable name without the leading `$`.
    pub variable: String,
    /// Exact-string entries. Multiple matches on the same literal resolve
    /// to the first declaration (we reject duplicates at parse time).
    pub exact: Vec<MapExactEntry>,
    /// Regex entries (`~pattern` / `~*pattern`) in declaration order.
    pub regex: Vec<MapRegexEntry>,
    /// Fallback value when nothing matches. `None` renders empty, matching
    /// nginx when no `default` is declared.
    pub default: Option<Vec<ValuePart>>,
    /// `hostnames;`: the source value is a host name (a trailing dot is
    /// ignored) and keys may be wildcards (`*.example.com`,
    /// `.example.com`, `mail.*`).
    pub hostnames: bool,
    /// The wildcard keys of a `hostnames` map, as written.
    pub wildcards: Vec<MapExactEntry>,
    /// `volatile;`: the result isn't cached for the rest of the request.
    pub volatile: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapExactEntry {
    pub key: String,
    pub value: Vec<ValuePart>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapRegexEntry {
    pub pattern: String,
    pub case_insensitive: bool,
    pub value: Vec<ValuePart>,
}

/// Rewrite-phase directives valid in `location` and `if` blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RewriteOp {
    Set {
        /// Variable name without the leading `$`.
        name: String,
        value: Vec<ValuePart>,
    },
    If {
        guard: IfGuard,
        body: Vec<RewriteOp>,
        /// A location-level `if` whose block sets more than rewrite
        /// directives (`proxy_pass`, `add_header`, …): nginx's anonymous
        /// location (`ngx_http_rewrite_if`, `noname`), which the request
        /// switches to when the condition holds (#137). `None` for a block
        /// of rewrite directives only, and in server context.
        location: Option<IfLocation>,
    },
    Rewrite(RewriteRule),
    Return {
        status: u16,
        body: Vec<ValuePart>,
    },
    Break,
}

/// The anonymous location of an `if` block (#137): parsed, then, once
/// `worker::prepare` moved it into the server's list of them, its index
/// there.
#[derive(Debug, Clone)]
pub enum IfLocation {
    Parsed {
        location: Box<Location>,
        /// `proxy_pass` in the block: it doesn't take the enclosing
        /// location's content handler (unless that is a `return`).
        own_handler: bool,
        /// `root` in the block: it doesn't take the enclosing location's
        /// root; a static handler serves from it.
        own_root: bool,
    },
    Slot(usize),
}

impl PartialEq for IfLocation {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (IfLocation::Slot(a), IfLocation::Slot(b)) => a == b,
            // `Location` has no equality of its own: compared as printed,
            // which is enough for the parser's tests.
            (IfLocation::Parsed { location: a, .. }, IfLocation::Parsed { location: b, .. }) => {
                format!("{a:?}") == format!("{b:?}")
            }
            _ => false,
        }
    }
}

impl Eq for IfLocation {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RewriteRule {
    pub regex: String,
    /// URI portion of the replacement: parts before the first literal `?`
    /// (or the whole replacement when no `?` appears).
    pub replacement: Vec<ValuePart>,
    /// Args portion: parts after the first literal `?`. `None` when the
    /// replacement contains no `?`. When present, captures rendered into
    /// these parts get arg-escaped (nginx's `NGX_ESCAPE_ARGS`).
    pub replacement_args: Option<Vec<ValuePart>>,
    pub flag: RewriteFlag,
    pub drop_args: bool,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum RewriteFlag {
    None,
    Last,
    Break,
    Redirect,
    Permanent,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IfGuard {
    VarTruthy(Variable),
    Eq {
        left: Variable,
        right: Vec<ValuePart>,
    },
    NotEq {
        left: Variable,
        right: Vec<ValuePart>,
    },
    Regex {
        left: Variable,
        pattern: String,
        case_insensitive: bool,
        negated: bool,
    },
    FileTest {
        kind: FileTestKind,
        path: Vec<ValuePart>,
        negated: bool,
    },
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum FileTestKind {
    File,
    Dir,
    Exists,
    Exec,
}

/// `ssl_certificate_cache` / `proxy_ssl_certificate_cache max=N
/// [inactive=time] [valid=time]` (#601); times in seconds, as nginx's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SslCertificateCache {
    /// The declaration's: levels that inherit it share one cache.
    pub id: u64,
    pub max: usize,
    pub inactive_secs: u64,
    pub valid_secs: u64,
}

/// A `proxy_ssl_certificate` / `_key` value: a file, resolved against the
/// config directory, or one with variables, rendered and resolved per
/// request (#434).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertPath {
    File(PathBuf),
    Vars {
        raw: String,
        parts: Vec<ValuePart>,
        prefix: Option<PathBuf>,
    },
}

/// A value string as a sequence of literal chunks and `$variable` references.
/// Used by both `add_header` values and `return` bodies so `$uri`, `$host`,
/// and friends resolve the same way in both directives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValuePart {
    Literal(String),
    Var(Variable),
}

/// Variables we recognize inside directive values. Core variables get
/// dedicated variants; `$http_NAME` / `$sent_http_NAME` / `$arg_NAME` go
/// through dynamic variants that carry the name. Anything we can neither
/// resolve nor recognize becomes `Unknown` — nginx renders unknown vars
/// as the empty string at runtime rather than failing the config, and
/// test suites rely on that leniency.
/// Which TLV a `$proxy_protocol_tlv_<name>` reads, resolved from the name
/// when the configuration is parsed (nginx resolves it per request).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyProtocolTlv {
    /// `alpn`, `authority`, `unique_id`, `ssl`, `netns`, or `0xNN`. `None`:
    /// a hex type over `0xff`, which no TLV has.
    Type(Option<u8>),
    /// `ssl_version`, `ssl_cn`, `ssl_cipher`, `ssl_sig_alg`, `ssl_key_alg`,
    /// or `ssl_0xNN`: a sub-TLV of the SSL TLV.
    Ssl(Option<u8>),
    /// `ssl_verify`: the SSL TLV's 32-bit verify field.
    SslVerify,
    /// A name nginx doesn't know: always empty (nginx logs "unknown PROXY
    /// protocol TLV" per request).
    Unknown,
}

/// Which `$connections_*` gauge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionsGauge {
    Active,
    Reading,
    Writing,
    Waiting,
}

/// What `$ssl_client_*` shows of the client's certificate (#114), as
/// nginx's ngx_ssl_get_* functions print it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SslClientField {
    /// `$ssl_client_cert`: the PEM with a TAB after each inner newline.
    Cert,
    /// `$ssl_client_raw_cert`: the PEM.
    RawCert,
    /// `$ssl_client_escaped_cert`: the PEM, URI-escaped.
    EscapedCert,
    /// Subject and issuer DN, RFC 2253 (`CN=subject`) and legacy
    /// (`/CN=subject`).
    SDn,
    SDnLegacy,
    IDn,
    IDnLegacy,
    /// Serial number, uppercase hex.
    Serial,
    /// SHA-1 of the DER, lowercase hex.
    Fingerprint,
    /// notBefore / notAfter as ASN1_TIME_print writes them.
    VStart,
    VEnd,
    /// Whole days until notAfter.
    VRemain,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Variable {
    /// Normalized request URI (no query string).
    Uri,
    /// Raw request URI as received from the request line, including the
    /// query string when present.
    RequestUri,
    /// Lowercased Host, port-stripped, trailing-dot trimmed; empty when
    /// the request is HTTP/1.0 with no Host.
    Host,
    /// First `server_name` of the matched `server {}` block; empty if none.
    ServerName,
    /// Response status as decimal (`200`, `404`, …). Useful in
    /// `add_header X-Status $status;` style tests.
    Status,
    /// Query string after `?`, without the leading question mark.
    Args,
    /// `?` when the request has a non-empty query string, else empty.
    IsArgs,
    /// Value of the named query argument. Missing argument ⇒ empty.
    Arg(String),
    /// `https` for connections accepted on a TLS listener, `http` otherwise.
    Scheme,
    /// `$https`: `on` over TLS, else empty.
    Https,
    /// Negotiated TLS protocol version (`TLSv1.3`, `TLSv1.2`, …). Empty
    /// outside a TLS connection.
    SslProtocol,
    /// Negotiated cipher suite, rendered in the same form nginx exposes:
    /// OpenSSL spelling for TLS 1.2, IANA name for TLS 1.3.
    SslCipher,
    /// Colon-separated list of ciphers available for this SSL connection.
    /// ruxen currently exposes the negotiated cipher as a single-entry list.
    SslCiphers,
    /// SNI hostname from the ClientHello, lowercased by rustls. Empty when
    /// the client didn't send SNI or on plain HTTP.
    SslServerName,
    /// `r` if the TLS session was resumed, `.` for a fresh handshake or a
    /// plain-HTTP connection. Mirrors nginx's `$ssl_session_reused`.
    SslSessionReused,
    /// `$ssl_early_data`: `1` while early data (0-RTT) is in use, else empty.
    SslEarlyData,
    /// Session identifier. ruxen currently renders this empty; rustls does
    /// not expose a stable nginx-style session-id string through the API we use.
    SslSessionId,
    /// Client cert verification result (`NONE`, `SUCCESS`, `FAILED:...`).
    SslClientVerify,
    /// The client certificate's `$ssl_client_*` fields (#114).
    SslClient(SslClientField),
    /// Request body buffered by the parser.
    RequestBody,
    /// `$limit_req_status` (#94).
    LimitReqStatus,
    /// `$limit_conn_status` (#95).
    LimitConnStatus,
    /// `$connections_active`, `_reading`, `_writing`, `_waiting` (#96).
    Connections(ConnectionsGauge),
    /// Path to the spilled request body temp file, when one was created.
    RequestBodyFile,
    /// Client IP address from the accepted peer socket (e.g. `127.0.0.1`,
    /// `::1`). Mirrors nginx's `$remote_addr`.
    RemoteAddr,
    /// `$binary_remote_addr`: the client address as 4 or 16 bytes.
    BinaryRemoteAddr,
    /// Client source port from the accepted peer socket. Mirrors nginx's
    /// `$remote_port`.
    RemotePort,
    /// `$realip_remote_addr` / `$realip_remote_port`: the connection's own
    /// peer, also after the realip module set another client address.
    RealIpRemoteAddr,
    RealIpRemotePort,
    /// Username from successful HTTP Basic auth. Empty when no user was
    /// authenticated for the request.
    RemoteUser,
    /// Machine hostname, lowercased, captured once at startup
    /// (`gethostname`).
    Hostname,
    /// `$pid`: the process ID (#559). ruxen's workers are threads of one
    /// process, so it is the same for all of them; `kill` of it reaches
    /// the server, as of nginx's worker PID.
    Pid,
    /// `$request_id` (#487): 16 random bytes drawn when the request
    /// starts, as 32 lowercase hex digits.
    RequestId,
    /// `$http_NAME` — request header lookup. Name is stored lowercased
    /// with underscores replaced by dashes so a linear scan of the raw
    /// header block compares directly.
    Http(String),
    /// `$sent_http_NAME` — response header lookup. Only valid in contexts
    /// that run after response headers exist (e.g. `add_header`,
    /// `log_format`/`access_log`). Directives rendered before response
    /// header construction reject this variable at parse time.
    SentHttp(String),
    /// `$cookie_NAME` — request cookie lookup. Walks every `Cookie:` header,
    /// splits on `;`, returns the value of the first `name=value` pair whose
    /// (case-insensitive) name matches.
    Cookie(String),
    /// `$content_length` — request `Content-Length` header value.
    ContentLength,
    /// `$content_type` — request `Content-Type` header value (multi-valued
    /// joined with `, ` like other request headers).
    ContentType,
    /// `$upstream_http_NAME` — combined values of a header from the upstream
    /// response. Empty outside a proxy context or when the header is absent.
    UpstreamHttp(String),
    /// `$upstream_cookie_NAME` — value of a named cookie from the upstream
    /// `Set-Cookie` response header(s).
    UpstreamCookie(String),
    /// `$upstream_addr`, `$upstream_status`, `$upstream_connect_time`,
    /// `$upstream_header_time`, `$upstream_bytes_received`,
    /// `$upstream_bytes_sent`: one value per upstream attempt.
    UpstreamAddr,
    UpstreamStatus,
    UpstreamConnectTime,
    UpstreamHeaderTime,
    UpstreamBytesReceived,
    UpstreamBytesSent,
    /// `$upstream_cache_status`: MISS, BYPASS, EXPIRED or HIT (#233).
    UpstreamCacheStatus,
    /// `$upstream_response_length` — total bytes of the upstream response
    /// body (excluding upstream headers). Empty outside a proxy context.
    UpstreamResponseLength,
    /// `$upstream_response_time` — wall-clock seconds (millisecond precision,
    /// `0.000` format) spent waiting on the upstream. Empty outside a proxy
    /// context.
    UpstreamResponseTime,
    /// `$sent_trailer_NAME` — combined values of a trailer added via
    /// `add_trailer`. Empty when no matching trailer was registered.
    SentTrailer(String),
    /// Monotonic per-worker connection counter, incremented once per
    /// accepted connection before the first request on it is served.
    Connection,
    /// Number of requests already completed on this connection at the
    /// moment rendering runs. Zero on the first request.
    ConnectionRequests,
    /// Time since connection accept, in seconds with millisecond
    /// precision (`12.345`). Mirrors nginx's `$connection_time` format.
    ConnectionTime,
    /// Time spent processing this request, in seconds with millisecond
    /// precision (`12.345`). Mirrors nginx's `$request_time` format.
    RequestTime,
    /// Always `0` for now — no rate-limiting subsystem yet.
    LimitRate,
    /// Listening port from `listen NN;` for the matched server.
    ServerPort,
    /// `$server_addr` — the local address of the connection, without
    /// brackets for IPv6 (nginx's ngx_http_variable_server_addr).
    ServerAddr,
    /// The file the URI maps to under the location's root or alias.
    RequestFilename,
    /// The location's root or alias path.
    DocumentRoot,
    /// `DocumentRoot` with symlinks resolved.
    RealpathRoot,
    /// Port part of the request authority — comes from `Host: host:port`
    /// or absolute-form `GET http://host:port/ ...`. Empty if no explicit
    /// port was sent.
    RequestPort,
    /// `:` when `$request_port` is non-empty, else empty. Mirrors nginx's
    /// `$is_args` shape so configs can build optional `:port` strings
    /// without conditionals.
    IsRequestPort,
    /// `p` if this request was already buffered when the previous request
    /// on the same connection completed (pipelined), `.` otherwise.
    /// Mirrors nginx's `r->pipeline`.
    Pipe,
    /// Total bytes received for this request (request line + headers +
    /// body). nginx's `r->request_length`.
    RequestLength,
    /// Total bytes written on the wire for the response (status line +
    /// headers + body). Set by the worker after the response is built.
    BytesSent,
    /// Body bytes only — `$bytes_sent` minus the response-header size.
    BodyBytesSent,
    /// ISO 8601 in local time with the zone's offset
    /// (`2026-04-23T14:34:56+02:00`), as nginx (#614).
    TimeIso8601,
    /// `[28/Sep/1970:08:00:00 +0200]`-style timestamp (Common Log Format
    /// date), local time with the zone's offset, as nginx (#614).
    TimeLocal,
    /// Unix epoch with millisecond fraction (`1234567890.123`).
    Msec,
    /// Numbered regex capture (`$1`..`$9`) from rewrite/location regex
    /// matching.
    Capture(usize),
    /// `$proxy_host` — the host:port (or upstream block name) from the
    /// matched `proxy_pass` URL. Empty outside a proxy context.
    ProxyHost,
    /// `$proxy_port` — the port of the matched `proxy_pass` URL: the one
    /// written in `$proxy_host`, else 80. Empty outside a proxy context.
    ProxyPort,
    /// `$proxy_add_x_forwarded_for` — the incoming `X-Forwarded-For`
    /// header value (if any) followed by `, $remote_addr`. When the
    /// incoming header is absent the value is just `$remote_addr`.
    ProxyAddXForwardedFor,
    /// `$request_method` — uppercase request method bytes from the request
    /// line (`GET`, `POST`, `HEAD`, …). Mirrors nginx's
    /// `r->method_name` rendering.
    RequestMethod,
    /// `$request` — the request line as received, without the CRLF.
    Request,
    /// `$proxy_protocol_addr` / `_port` / `_server_addr` / `_server_port`:
    /// from the connection's PROXY protocol header.
    ProxyProtocolAddr,
    ProxyProtocolPort,
    ProxyProtocolServerAddr,
    ProxyProtocolServerPort,
    /// `$proxy_protocol_tlv_<name>`: a TLV of the connection's PROXY
    /// protocol v2 header.
    ProxyProtocolTlv(ProxyProtocolTlv),
    /// `$server_protocol` — `HTTP/1.0` or `HTTP/1.1` from the request line
    /// (`HTTP/2.0` on an HTTP/2 stream).
    ServerProtocol,
    /// `$http2`: `h2` for HTTP/2 over TLS, `h2c` over plain TCP, else empty.
    Http2,
    /// `$http3`: `h3` on an HTTP/3 stream, else empty.
    Http3,
    /// Unrecognized `$name`. Renders empty at runtime, matching nginx's
    /// lenient lookup: unknown variables don't fail the config.
    Unknown(String),
}

/// How a static-file location maps the request URI onto the configured base
/// path. `root` appends the whole URI; `alias` is resolved in worker prepare:
/// prefix/exact aliases strip the matched prefix, while regex aliases use
/// nginx's `add_uri_to_alias` flow in the resolver.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum PathMapping {
    Root,
    Alias,
}

/// One parsed `server_name` argument, classified by shape so the
/// matcher in `find_config` doesn't re-scan the string per request.
/// Mirrors nginx's `ngx_http_server_name_t` flags
/// (`NGX_HTTP_WILDCARD_HEAD`, `_TAIL`, `*regex`, name-only).
///
/// `display` carries the original spelling — including the `~` prefix on
/// regex names and the `*` on wildcard names — so `$server_name` renders
/// the source form. The `pattern` / matched substring is normalized
/// separately for fast comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerNameSpec {
    /// `localhost`, `www.example.com` — case-insensitive exact match.
    Exact(String),
    /// `*.example.com` — matches `example.com` or any `*.example.com`
    /// subdomain. Stored as the lowercase suffix without the leading
    /// `*.` (here `example.com`); `display` keeps the original.
    WildcardLeading { display: String, suffix: String },
    /// `mail.example.*` — matches a host whose head equals `mail.example`
    /// or starts with `mail.example.`. Stored as the lowercase head
    /// without the trailing `.*`.
    WildcardTrailing { display: String, head: String },
    /// `~^pattern$` — PCRE regex. nginx `~*` is case-insensitive; ruxen
    /// gates that on the `case_insensitive` flag.
    Regex {
        display: String,
        pattern: String,
        case_insensitive: bool,
    },
    /// `""` — matches a request that has no `Host` header. Selected only
    /// when no other server matched and Host is absent.
    Empty,
}

impl ServerNameSpec {
    /// The string `$server_name` should render to when this spec wins
    /// the match. Empty for the empty server.
    pub fn display(&self) -> &str {
        match self {
            Self::Exact(s) => s.as_str(),
            Self::WildcardLeading { display, .. } => display.as_str(),
            Self::WildcardTrailing { display, .. } => display.as_str(),
            Self::Regex { display, .. } => display.as_str(),
            Self::Empty => "",
        }
    }
}

/// `server_tokens off|on|build;` — controls whether the version is exposed
/// in the `Server:` header and the default error-page footer signature.
/// Mirrors nginx's `NGX_HTTP_SERVER_TOKENS_*` constants in
/// `ngx_http_core_module.h`. Default at all scopes is `On`.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ServerTokens {
    /// `Server: nginx`, plain `<center>nginx</center>` body footer.
    Off,
    /// `Server: nginx/<ver>`, `<center>nginx/<ver></center>` body footer.
    On,
    /// `Server: nginx/<ver>` (with build tag in nginx; ruxen has no build
    /// tag so this is identical to `On` today, but we preserve the
    /// distinction so the directive parses and round-trips faithfully).
    Build,
}

/// `if_modified_since off|exact|before;` (ngx_http_test_if_modified):
/// `exact`, nginx's default, takes a date equal to the Last-Modified as
/// unmodified; `before` also one after it; `off` never.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum IfModifiedSince {
    Off,
    Exact,
    Before,
}

/// `autoindex_format html|xml|json|jsonp;`
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum AutoindexFormat {
    Html,
    Xml,
    Json,
    Jsonp,
}

/// `try_files path... fallback;` — a PRECONTENT-phase probe list plus a
/// terminal fallback, mirroring nginx's
/// `ngx_http_try_files_module.c::ngx_http_try_files`. Each probe tests a
/// candidate filesystem path (relative to `root`); the first hit rewrites
/// the request URI and re-enters content dispatch. On full miss the
/// fallback fires — a status code (`=NNN`) or a URI that re-enters
/// location matching.
#[derive(Debug, Clone)]
pub struct TryFiles {
    pub probes: Vec<TryFilesProbe>,
    pub fallback: TryFilesFallback,
}

/// One non-terminal probe. `$uri` is the *only* variable we recognize in
/// M6 (generic variable expansion is deferred). The `_slash` variants
/// mean "candidate ends in `/`, test as a directory, not a file" — nginx
/// encodes this on the probe via `tf->test_dir` (try_files_module.c:318).
#[derive(Debug, Clone)]
pub enum TryFilesProbe {
    /// `$uri` — test file at `<root><uri>`.
    Uri,
    /// `$uri/` — test directory at `<root><uri>`.
    UriSlash,
    /// Literal path (joined with `root`), tested as a file.
    Literal(String),
    /// Literal path ending with `/`, tested as a directory.
    LiteralSlash(String),
    /// Any other value with variables (`$uri.html`, `/cache$uri`), rendered
    /// per request; `dir` when it ends with `/` (tested as a directory).
    Template { parts: Vec<ValuePart>, dir: bool },
}

#[derive(Debug, Clone)]
pub enum TryFilesFallback {
    /// `=NNN` — return this status directly. nginx parses this out of the
    /// final entry when it begins with `=` (try_files_module.c:350–362).
    Status(u16),
    /// A URI that re-enters location matching (internal redirect).
    Uri(String),
    /// A URI with variables (`/index.php?$args`), rendered per request.
    UriTemplate(Vec<ValuePart>),
    /// An internal-only named location target.
    Named(String),
}

/// What a matched location produces. `Return` mirrors nginx's `return <code>
/// "<body>";` — a fixed response. `Root` serves static files rooted at
/// `path`, with `mapping` choosing `root`-style whole-URI append vs `alias`-
/// style matched-prefix stripping.
///
/// These are mutually exclusive inside a single `location` block. If both
/// `return` and `root`/`alias` appear, `return` wins (nginx semantics: the
/// rewrite phase's `return` short-circuits the content phase).
#[derive(Debug, Clone)]
pub enum Handler {
    Return {
        status: u16,
        /// Body, pre-split into literal and `$variable` parts. An empty
        /// vec is a legal "no body" response (`return 200;`), rendered as
        /// `Content-Length: 0` with no body bytes.
        body: Vec<ValuePart>,
    },
    Root {
        path: PathBuf,
        mapping: PathMapping,
    },
    /// `proxy_pass http://...;` — reverse proxy this location to an upstream.
    /// Resolution to a concrete peer happens at prepare time.
    Proxy(ProxyPass),
    /// `stub_status;` — the connection and request counters (#96).
    StubStatus,
    /// `ruxen_metrics;` — the counters in Prometheus text format (#481).
    Metrics,
}

/// Parsed `proxy_pass` argument. nginx allows two forms:
///
/// - `proxy_pass http://NAME[/path];` where `NAME` matches an `upstream {}`
///   block's name → `UpstreamRef { name, request_path }`.
/// - `proxy_pass http://host:port[/path];` → `Direct { addr, host_header,
///   request_path }`. Host must resolve at parse time via `to_socket_addrs`.
///
/// `request_path` is the path part of the proxy_pass URL when present (the
/// "URI" half nginx uses to decide path-rewriting behavior). `None` means
/// "no path on the proxy_pass URL" — forward the client URI as-is.
/// `Some(path)` means "use this prefix" — when a prefix-match location is
/// configured with a proxy_pass URL that has a path, nginx rewrites the
/// outgoing path: strip the matched location prefix from the client URI,
/// prepend `request_path`.
/// The `proxy_redirect` directives of one scope: `off`, or rules tried in
/// order on upstream `Location` / `Refresh` headers.
/// One `proxy_cookie_flags <cookie> <flag>…` line: the cookie by name
/// (with variables, caseless) or by `~` regex (caseless), and its flags,
/// rendered per response (`secure`, `nosecure`, `httponly`, `nohttponly`,
/// `samesite=strict|lax|none`, `nosamesite`).
#[derive(Debug, Clone, PartialEq)]
pub struct CookieFlagsRule {
    pub cookie: CookieName,
    pub flags: Vec<Vec<ValuePart>>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum CookieName {
    Name(Vec<ValuePart>),
    Regex(String),
}

#[derive(Debug, Clone, PartialEq)]
pub enum ProxyRedirect {
    Off,
    Rules(Vec<ProxyRedirectRule>),
}

#[derive(Debug, Clone, PartialEq)]
pub enum ProxyRedirectRule {
    /// `proxy_redirect default;`: derived from `proxy_pass` and the
    /// location at prepare time.
    Default,
    /// A prefix to replace; both sides may contain variables.
    Prefix {
        pattern: Vec<ValuePart>,
        replacement: Vec<ValuePart>,
    },
    /// `~` / `~*`: on a match the whole value becomes `replacement`, which
    /// may use `$1`…`$9`.
    Regex {
        pattern: String,
        case_insensitive: bool,
        replacement: Vec<ValuePart>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyPass {
    UpstreamRef {
        name: String,
        host_header: String,
        request_path: Option<String>,
        /// `https://` (#116).
        tls: bool,
    },
    Direct {
        /// Every address the host resolves to (one for a `unix:` path).
        addrs: Vec<UpstreamAddr>,
        host_header: String,
        request_path: Option<String>,
        /// `https://` (#116).
        tls: bool,
    },
    /// A URL with variables, evaluated per request (#100).
    Variable { url: Vec<ValuePart> },
}
