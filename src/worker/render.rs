//! Variable rendering: `RenderCtx`, `render_parts`, request-header /
//! cookie / arg lookups, and the numeric/time formatters that the variable
//! impls need to push bytes without allocating.

#![allow(unused_imports)]

use std::cell::{Cell, RefCell};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use monoio::RuntimeBuilder;
use monoio::buf::{IoBuf, IoBufMut};
use monoio::fs::File as AsyncFile;
use monoio::io::{AsyncReadRent, AsyncWriteRent, AsyncWriteRentExt};
use monoio::net::{ListenerOpts, TcpListener, TcpStream};

use crate::config::{
    AccessLog, AddHeader, AuthBasic, AutoindexFormat, ErrorLog, ErrorLogLevel,
    ErrorLogSyslogServer, ErrorLogTarget, ErrorPage, ErrorPageAction, FileTestKind, Handler,
    HttpConfig, IfGuard, IndexEntry, KeepaliveDisable, KeepaliveTimeout, Location, LogFormatDef,
    MapBlock, MapExactEntry, MapRegexEntry, MatchMode, PathMapping, ProxyPass, ProxySetHeader,
    RewriteFlag as ConfigRewriteFlag, RewriteOp, RewriteRule, Server, SplitClients, TryFiles,
    TryFilesFallback, TryFilesProbe, ValuePart, Variable,
};
use crate::http::{self, Method, Parse, ParseState, READ_BUF};
use crate::phase::{self, Response};
use crate::{autoindex, file, fs_resolve, uri};

use super::*;

/// Per-request values needed to render `$variable` references. Built in
/// `run_location_handler` once per request; threaded into both `return`
/// body rendering and `add_header` injection.
#[derive(Copy, Clone)]
pub(crate) struct RenderCtx<'a> {
    pub uri: &'a [u8],
    pub request_uri: &'a [u8],
    /// Raw request-line method bytes, uppercase. Empty when no request is
    /// in flight (e.g. some access-log paths reconstruct without it).
    pub request_method: &'a [u8],
    /// The request line without its CRLF (`$request`). Empty where no
    /// request line is at hand.
    pub request_line: &'a [u8],
    pub host: &'a [u8],
    pub remote_addr: &'a [u8],
    pub remote_port: u16,
    pub remote_user: &'a [u8],
    pub server_name: &'a [u8],
    pub status: u16,
    pub args: &'a [u8],
    pub is_args: &'a [u8],
    pub scheme: &'a [u8],
    pub hostname: &'a [u8],
    pub headers_raw: &'a [u8],
    /// Effective server-scope `underscores_in_headers`. Drives whether
    /// `$http_*` / `$cookie_*` lookups skip headers whose names contain
    /// `_`. Defaults to `false` (nginx default) for callers that don't
    /// thread it explicitly.
    pub underscores_in_headers: bool,
    pub sent_headers: &'a [u8],
    pub connection_id: u64,
    /// `$request_id` (#487); 0 when the config doesn't use it.
    pub request_id: u128,
    pub connection_requests: u64,
    pub connection_time_us: u64,
    pub request_time_us: u64,
    /// Listening port from the matched server's `listen` address.
    pub server_port: u16,
    /// Port substring of the request authority — empty when the client
    /// didn't send one in `Host` or absolute-form. Bytes only, no leading
    /// colon.
    pub request_port: &'a [u8],
    /// `p` if pipelined, `.` otherwise. Set from `read_start > 0` at
    /// parse time in the worker loop.
    pub pipe: u8,
    /// Bytes consumed by the parser for this request (request line +
    /// headers + body).
    pub request_length: u64,
    /// Request body bytes buffered for this request.
    pub request_body: &'a [u8],
    /// Temp-file path for a spilled request body. Empty when no file was
    /// created for this request.
    pub request_body_file: &'a [u8],
    /// Total response bytes that will go on the wire. Zero during the
    /// handler — only the access-log render path sees the post-write
    /// value.
    pub bytes_sent: u64,
    /// Body bytes only — `bytes_sent` minus header size.
    pub body_bytes_sent: u64,
    /// Wall-clock seconds since UNIX epoch (whole seconds component).
    /// Captured once per request so `$time_local` / `$time_iso8601` /
    /// `$msec` all agree on the same instant.
    pub epoch_secs: u64,
    /// Millisecond fraction component for `$msec`.
    pub epoch_ms: u16,
    /// Named regex captures from a winning `server_name ~^...$` match.
    /// Empty for non-regex server matches; consulted by `Variable::Unknown`
    /// at render time so `$name` resolves when configs use named groups.
    /// Owned `Vec<u8>` values keep the slice independent of the request
    /// borrow lifetime — see `phase::ServerNameCaptures`.
    pub server_name_captures: &'a [(&'static str, Vec<u8>)],
    /// Per-request rewrite state (`set` variables + `$1..$9` captures).
    pub rewrite_state: Option<&'a RewriteState>,
    /// http-scope split_clients tables keyed by output variable name.
    pub split_clients: Option<&'a std::collections::HashMap<&'static str, PreparedSplitClients>>,
    /// http-scope map programs keyed by output variable name. Consulted
    /// from the `Variable::Unknown` render path, after user vars / server-
    /// name captures / split_clients.
    pub maps: Option<&'a std::collections::HashMap<&'static str, PreparedMap>>,
    /// `$proxy_host` value for the matched location. Empty outside a
    /// proxy context (the location handler doesn't dispatch through
    /// `proxy_pass`).
    pub proxy_host: &'a [u8],
    /// `proxy_pass https://` (#116), for `$proxy_port`'s default.
    pub proxy_tls: bool,
    /// Raw upstream response header block (everything between the status
    /// line CRLF and the empty CRLF that ends the header section, the
    /// trailing CRLF of the last header included). Empty outside a proxy
    /// context. Consulted by `$upstream_http_*` and `$upstream_cookie_*`.
    pub upstream_headers: &'a [u8],
    /// One entry per upstream attempt, for `$upstream_addr`,
    /// `$upstream_status`, `$upstream_response_time` and the rest. Empty
    /// outside a proxy context.
    pub upstream_states: &'a [crate::proxy::UpstreamState],
    /// `$upstream_cache_status`; empty when no cache was looked at.
    pub upstream_cache_status: &'a [u8],
    /// Pre-rendered `add_trailer` lines, joined with CRLF and rendered as
    /// `Name: value\r\n` per entry. Used by `$sent_trailer_*` lookups via
    /// the same scanner that handles request/response headers.
    pub sent_trailers: &'a [u8],
    /// Negotiated TLS handshake info, taken once per connection at
    /// handshake completion. `None` for plain-HTTP. Source for `$scheme`
    /// (renders `https` when present) and the `$ssl_*` family.
    pub tls: Option<&'a crate::tls::HandshakeInfo>,
    /// The connection's PROXY protocol header (`listen … proxy_protocol`),
    /// for `$proxy_protocol_*`.
    /// The connection's PROXY protocol header and `$server_addr`.
    pub conn: &'a phase::ConnInfo,
}

impl RenderCtx<'_> {
    /// `$request_filename`, `$document_root`, `$realpath_root`: the
    /// current location's root or alias (`RewriteState::doc_root`, set
    /// when the location is chosen) and the URI mapped under it, as
    /// nginx's ngx_http_map_uri_to_path. Empty outside request processing.
    #[cold]
    fn write_doc_root_var(&self, v: &Variable, out: &mut Vec<u8>) {
        use std::os::unix::ffi::OsStrExt;
        let Some(doc_root) = self.rewrite_state.and_then(|s| s.doc_root) else {
            return;
        };
        match v {
            Variable::RequestFilename => {
                if self
                    .rewrite_state
                    .is_some_and(|s| doc_root.alias_refused(s))
                {
                    return;
                }
                let root = doc_root.path_for(self);
                let path = crate::fs_resolve::request_filename(doc_root, &root, self.uri);
                out.extend_from_slice(path.as_os_str().as_bytes());
            }
            Variable::DocumentRoot => {
                out.extend_from_slice(doc_root.path_for(self).as_os_str().as_bytes())
            }
            _ => {
                if let Ok(real) = doc_root.path_for(self).canonicalize() {
                    out.extend_from_slice(real.as_os_str().as_bytes());
                }
            }
        }
    }

    /// nginx's `$upstream_*` lists: one value per attempt, `, `-separated.
    fn write_upstream_list(
        &self,
        out: &mut Vec<u8>,
        one: impl Fn(&mut Vec<u8>, &crate::proxy::UpstreamState),
    ) {
        for (i, state) in self.upstream_states.iter().enumerate() {
            if i > 0 {
                out.extend_from_slice(b", ");
            }
            one(out, state);
        }
    }

    pub(crate) fn write_var(&self, var: &Variable, out: &mut Vec<u8>) {
        match var {
            Variable::Uri => out.extend_from_slice(self.uri),
            Variable::RequestUri => {
                out.extend_from_slice(phase::request_uri(self.request_uri, self.request_line))
            }
            Variable::RequestMethod => out.extend_from_slice(self.request_method),
            Variable::Request => out.extend_from_slice(self.request_line),
            Variable::ProxyProtocolAddr
            | Variable::ProxyProtocolPort
            | Variable::ProxyProtocolServerAddr
            | Variable::ProxyProtocolServerPort => {
                let header = self.conn.proxy_protocol.as_ref();
                let addr = match var {
                    Variable::ProxyProtocolAddr | Variable::ProxyProtocolPort => {
                        header.and_then(|h| h.source)
                    }
                    _ => header.and_then(|h| h.destination),
                };
                if let Some(addr) = addr {
                    use std::io::Write;
                    let _ = match var {
                        Variable::ProxyProtocolAddr | Variable::ProxyProtocolServerAddr => {
                            write!(out, "{}", addr.ip())
                        }
                        _ => write!(out, "{}", addr.port()),
                    };
                }
            }
            Variable::ProxyProtocolTlv(tlv) => {
                if let Some(header) = &self.conn.proxy_protocol {
                    crate::proxy_protocol::write_tlv(&header.tlvs, tlv, out);
                }
            }
            Variable::ServerProtocol => out.extend_from_slice(server_protocol(self.request_line)),
            // An HTTP/2 stream's request line says `HTTP/2.0` (`worker::h2`).
            Variable::Http2 => {
                if server_protocol(self.request_line) == b"HTTP/2.0" {
                    out.extend_from_slice(if self.tls.is_some() { b"h2" } else { b"h2c" });
                }
            }
            // An HTTP/3 stream's request line says `HTTP/3.0` (`worker::h3`);
            // nginx expands `$http3` to `"h3"` (or `"hq"` for HTTP/0.9 over QUIC).
            Variable::Http3 => {
                if server_protocol(self.request_line) == b"HTTP/3.0" {
                    out.extend_from_slice(b"h3");
                }
            }
            Variable::Host => out.extend_from_slice(self.host),
            Variable::RemoteAddr => out.extend_from_slice(self.remote_addr),
            // ngx_http_variable_binary_remote_addr: the address bytes; a
            // unix-domain peer gives its text (`unix:`).
            Variable::BinaryRemoteAddr => {
                match std::str::from_utf8(self.remote_addr)
                    .ok()
                    .and_then(|a| a.parse::<std::net::IpAddr>().ok())
                {
                    Some(std::net::IpAddr::V4(ip)) => out.extend_from_slice(&ip.octets()),
                    Some(std::net::IpAddr::V6(ip)) => out.extend_from_slice(&ip.octets()),
                    None => out.extend_from_slice(self.remote_addr),
                }
            }
            // Empty when the realip module took an address without a port.
            Variable::RemotePort if self.remote_port == 0 => {}
            Variable::RemotePort => write_u16_decimal(out, self.remote_port),
            Variable::RealIpRemoteAddr => match &self.conn.realip {
                Some(peer) => out.extend_from_slice(&peer.addr),
                None => out.extend_from_slice(self.remote_addr),
            },
            Variable::RealIpRemotePort => {
                let port = self
                    .conn
                    .realip
                    .as_ref()
                    .map_or(self.remote_port, |p| p.port);
                if port != 0 {
                    write_u16_decimal(out, port);
                }
            }
            Variable::RemoteUser => {
                // Pre-resolved username from a successful auth_basic check
                // wins; otherwise nginx parses the `Authorization: Basic`
                // header on demand (`ngx_http_variable_remote_user`) so
                // `$remote_user` works even on locations without
                // `auth_basic`.
                if !self.remote_user.is_empty() {
                    out.extend_from_slice(self.remote_user);
                } else if let Ok(creds) = crate::auth::decode_basic_authorization(self.headers_raw)
                {
                    out.extend_from_slice(&creds.username);
                }
            }
            Variable::ServerName => out.extend_from_slice(self.server_name),
            Variable::Status => write_u16_decimal(out, self.status),
            Variable::Args => out.extend_from_slice(self.args),
            Variable::IsArgs => out.extend_from_slice(self.is_args),
            // As sent: nginx doesn't decode `%XX` here (ngx_http_arg).
            Variable::Arg(name) => {
                if let Some(value) = request_arg_value(self.args, name.as_bytes()) {
                    out.extend_from_slice(value);
                }
            }
            Variable::Scheme => out.extend_from_slice(self.scheme),
            Variable::Https => {
                if self.tls.is_some() {
                    out.extend_from_slice(b"on");
                }
            }
            Variable::SslProtocol => {
                if let Some(info) = self.tls
                    && let Some(v) = info.protocol_version
                {
                    out.extend_from_slice(crate::tls::protocol_version_str(v).as_bytes());
                }
            }
            Variable::SslCipher => {
                if let Some(info) = self.tls
                    && let Some(s) = info.negotiated_cipher_suite
                {
                    out.extend_from_slice(crate::tls::cipher_suite_iana_name(s).as_bytes());
                }
            }
            Variable::SslCiphers => {
                if let Some(info) = self.tls
                    && let Some(s) = info.negotiated_cipher_suite
                {
                    out.extend_from_slice(crate::tls::cipher_suite_iana_name(s).as_bytes());
                }
            }
            Variable::SslServerName => {
                if let Some(info) = self.tls
                    && let Some(name) = info.server_name.as_deref()
                {
                    out.extend_from_slice(name.as_bytes());
                }
            }
            Variable::SslSessionReused => {
                // nginx renders `r` for resumed, `.` for fresh. Outside a TLS
                // connection the variable expands to empty (`""`), matching
                // nginx's `ngx_ssl_get_session_reused` returning empty when
                // c->ssl is NULL. Source of truth is rustls's HandshakeKind;
                // tests that need a fresh handshake should use a fresh TCP
                // connection (rustls's session cache only resumes on the
                // same client).
                if let Some(info) = self.tls {
                    out.push(if info.session_reused { b'r' } else { b'.' });
                }
            }
            Variable::SslSessionId => {
                // nginx's ngx_ssl_get_session_id: the id in lowercase hex,
                // empty without one (or outside TLS).
                const HEX: &[u8; 16] = b"0123456789abcdef";
                if let Some(id) = self.tls.and_then(|info| info.session_id.as_ref()) {
                    for b in id {
                        out.push(HEX[(b >> 4) as usize]);
                        out.push(HEX[(b & 0xf) as usize]);
                    }
                }
            }
            // nginx's ngx_ssl_get_early_data: `"1"` while TLS 1.3 early data
            // is in use (`SSL_EARLY_DATA_ACCEPTED`), empty otherwise.
            Variable::SslEarlyData => {
                if self.tls.is_some_and(|info| info.is_early_data()) {
                    out.push(b'1');
                }
            }
            // ngx_ssl_get_client_verify: empty outside TLS (#113).
            Variable::SslClientVerify => {
                use crate::client_verify::ClientVerify;
                match self.tls.map(|info| &info.client_verify) {
                    None => {}
                    Some(ClientVerify::None) => out.extend_from_slice(b"NONE"),
                    Some(ClientVerify::Success) => out.extend_from_slice(b"SUCCESS"),
                    Some(ClientVerify::Failed(_, text)) => {
                        out.extend_from_slice(b"FAILED:");
                        out.extend_from_slice(text.as_bytes());
                    }
                    Some(ClientVerify::Revoked(text)) => {
                        out.extend_from_slice(b"FAILED:");
                        out.extend_from_slice(text.as_bytes());
                    }
                    Some(ClientVerify::OcspPending(_)) => {
                        out.extend_from_slice(b"FAILED:");
                        out.extend_from_slice(crate::ocsp::REQUEST_FAILED.as_bytes());
                    }
                }
            }
            // The client certificate, printed as nginx prints it (#114).
            Variable::SslClient(field) => {
                if let Some(der) = self.tls.and_then(|info| info.client_cert.as_deref()) {
                    crate::x509_verify::print_field(der, *field, out);
                }
            }
            Variable::Hostname => out.extend_from_slice(self.hostname),
            // Read when used: a daemon's PID is its child's, after the fork.
            Variable::Pid => write_u64_decimal(out, u64::from(std::process::id())),
            Variable::RequestId => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                out.extend(
                    (0..32)
                        .rev()
                        .map(|i| HEX[(self.request_id >> (i * 4)) as usize & 15]),
                );
            }
            Variable::LimitConnStatus => {
                if let Some(state) = self.rewrite_state {
                    out.extend_from_slice(super::limit_conn::status::text(state.limit_conn_status));
                }
            }
            Variable::LimitReqStatus => {
                if let Some(state) = self.rewrite_state {
                    out.extend_from_slice(super::limit_req::status::text(state.limit_req_status));
                }
            }
            Variable::Connections(gauge) => {
                let t = super::stats::totals();
                let n = match gauge {
                    crate::config::ConnectionsGauge::Active => t.active,
                    crate::config::ConnectionsGauge::Reading => t.reading,
                    crate::config::ConnectionsGauge::Writing => t.writing,
                    crate::config::ConnectionsGauge::Waiting => t.waiting,
                };
                write_u64_decimal(out, n);
            }
            Variable::RequestBody => {
                // nginx leaves `$request_body` empty whenever the body was
                // spilled to disk — readers consult `$request_body_file`
                // to fetch the bytes. Mirror that here even though we
                // still keep the in-memory copy for proxy forwarding.
                if self.request_body_file.is_empty() {
                    out.extend_from_slice(self.request_body);
                }
            }
            Variable::RequestBodyFile => out.extend_from_slice(self.request_body_file),
            Variable::Http(name) => {
                write_all_request_header_values_with_policy(
                    out,
                    self.headers_raw,
                    name.as_bytes(),
                    self.underscores_in_headers,
                );
            }
            Variable::SentHttp(name) => {
                write_all_response_header_values(out, self.sent_headers, name.as_bytes());
            }
            Variable::Cookie(name) => {
                write_request_cookie_value(out, self.headers_raw, name.as_bytes());
            }
            Variable::ContentLength => {
                write_all_request_header_values(out, self.headers_raw, b"content-length");
            }
            Variable::ContentType => {
                write_all_request_header_values(out, self.headers_raw, b"content-type");
            }
            Variable::UpstreamHttp(name) => {
                write_all_request_header_values(out, self.upstream_headers, name.as_bytes());
            }
            Variable::UpstreamCookie(name) => {
                write_upstream_cookie_value(out, self.upstream_headers, name.as_bytes());
            }
            Variable::UpstreamAddr => self.write_upstream_list(out, |out, s| match s.peer {
                crate::proxy::UpstreamPeerName::Addr(addr) => {
                    use std::io::Write;
                    let _ = write!(out, "{addr}");
                }
                crate::proxy::UpstreamPeerName::Group(name) => out.extend_from_slice(name),
            }),
            Variable::UpstreamStatus => self.write_upstream_list(out, |out, s| {
                if s.status == 0 {
                    out.push(b'-');
                } else {
                    write_u64_decimal(out, s.status as u64);
                }
            }),
            Variable::UpstreamConnectTime => {
                self.write_upstream_list(out, |out, s| write_upstream_ms(out, s.connect_ms))
            }
            Variable::UpstreamHeaderTime => {
                self.write_upstream_list(out, |out, s| write_upstream_ms(out, s.header_ms))
            }
            Variable::UpstreamResponseTime => self.write_upstream_list(out, |out, s| {
                write_upstream_ms(out, if s.in_flight { None } else { s.response_ms })
            }),
            Variable::UpstreamResponseLength => {
                self.write_upstream_list(out, |out, s| write_u64_decimal(out, s.response_length))
            }
            Variable::UpstreamBytesReceived => {
                self.write_upstream_list(out, |out, s| write_u64_decimal(out, s.bytes_received))
            }
            Variable::UpstreamBytesSent => {
                self.write_upstream_list(out, |out, s| write_u64_decimal(out, s.bytes_sent))
            }
            Variable::UpstreamCacheStatus => out.extend_from_slice(self.upstream_cache_status),
            Variable::SentTrailer(name) => {
                write_all_request_header_values(out, self.sent_trailers, name.as_bytes());
            }
            Variable::Connection => write_u64_decimal(out, self.connection_id),
            Variable::ConnectionRequests => write_u64_decimal(out, self.connection_requests),
            Variable::ConnectionTime => write_connection_time(out, self.connection_time_us),
            Variable::RequestTime => write_connection_time(out, self.request_time_us),
            // nginx's `r->limit_rate`: what `set $limit_rate` stored, as a
            // size in bytes (0 if it isn't one); 0 until something sets it
            // (`limit_rate` itself applies when the response is written).
            Variable::LimitRate => {
                let rate = self
                    .rewrite_state
                    .and_then(|state| state.user_var("limit_rate"))
                    .and_then(crate::config::parse_size)
                    .unwrap_or(0);
                write_u64_decimal(out, rate);
            }
            Variable::ServerPort => write_u16_decimal(out, self.server_port),
            Variable::ServerAddr => out.extend_from_slice(&self.conn.server_addr),
            Variable::RequestFilename | Variable::DocumentRoot | Variable::RealpathRoot => {
                self.write_doc_root_var(var, out);
            }
            Variable::RequestPort => out.extend_from_slice(self.request_port),
            Variable::IsRequestPort => {
                if !self.request_port.is_empty() {
                    out.push(b':');
                }
            }
            Variable::Pipe => out.push(self.pipe),
            Variable::RequestLength => write_u64_decimal(out, self.request_length),
            Variable::BytesSent => write_u64_decimal(out, self.bytes_sent),
            Variable::BodyBytesSent => write_u64_decimal(out, self.body_bytes_sent),
            Variable::TimeIso8601 => write_time_iso8601(out, self.epoch_secs),
            Variable::TimeLocal => write_time_local(out, self.epoch_secs),
            Variable::Msec => write_msec(out, self.epoch_secs, self.epoch_ms),
            Variable::Capture(n) => {
                if let Some(state) = self.rewrite_state {
                    state.write_numbered_capture(*n, out);
                }
            }
            Variable::ProxyHost => out.extend_from_slice(self.proxy_host),
            Variable::ProxyPort => {
                out.extend_from_slice(proxy_port(self.proxy_host, self.proxy_tls))
            }
            Variable::ProxyAddXForwardedFor => {
                let existing =
                    lookup_request_header(self.headers_raw, b"x-forwarded-for").unwrap_or(b"");
                if !existing.is_empty() {
                    out.extend_from_slice(existing);
                    out.extend_from_slice(b", ");
                }
                out.extend_from_slice(self.remote_addr);
            }
            // Unknown variables fall back to server_name regex captures
            // (`~^(?P<name>...)$` exposes `$name`); anything else still
            // renders empty, matching nginx's lenient lookup.
            Variable::Unknown(name) => {
                for (cap_name, cap_value) in self.server_name_captures {
                    if name.as_bytes() == cap_name.as_bytes() {
                        out.extend_from_slice(cap_value);
                        return;
                    }
                }
                if let Some(state) = self.rewrite_state
                    && let Some(value) = state.user_var(name)
                {
                    out.extend_from_slice(value);
                    return;
                }
                if let Some(state) = self.rewrite_state
                    && state.write_map_named_capture(name, out)
                {
                    return;
                }
                if let Some(split_clients) = self.split_clients
                    && let Some(program) = split_clients.get(name.as_str())
                {
                    let mut key = Vec::with_capacity(32);
                    render_parts(program.key, self, &mut key);
                    let hash = murmur_hash2(&key);
                    for part in program.parts {
                        if part.threshold == 0 || hash < part.threshold {
                            render_parts(part.value, self, out);
                            return;
                        }
                    }
                }
                if let Some(maps) = self.maps
                    && let Some(program) = maps.get(name.as_str())
                {
                    // The first result stays for the rest of the request
                    // (nginx's cacheable variables), unless `volatile`.
                    match self.rewrite_state.filter(|_| program.cached) {
                        Some(state) => {
                            if !state.cached_map(program.slot, out) {
                                let start = out.len();
                                render_map(program, self, out);
                                state.cache_map(program.slot, &out[start..]);
                            }
                        }
                        None => render_map(program, self, out),
                    }
                }
            } // (Vec<u8> values keep the captures slice independent of the
              // request `Host` borrow — see `phase::ServerNameCaptures`.)
        }
    }
}

/// Scan the raw request-header block for a header by (lowercased, dashed)
/// name. Returns the trimmed value slice if found, `None` otherwise. Called
/// at most once per `$http_NAME` reference; test configs hit it rarely and
/// we don't build a lookup table for it.
pub(crate) fn lookup_request_header<'a>(mut block: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    while !block.is_empty() {
        // Each iteration: peel off one line, ending at LF. Lines are
        // guaranteed CRLF-terminated by the parser; the last line also
        // ends in CRLF before the blank-line terminator, and `headers_end`
        // excludes that terminator — but the last real header's CRLF is
        // still inside `block`.
        let line_end = match block.iter().position(|&b| b == b'\n') {
            Some(i) => i,
            None => block.len(),
        };
        let line = &block[..line_end];
        block = &block[(line_end + 1).min(block.len())..];

        // Strip trailing CR and split at the first colon. Silently skip
        // malformed lines — the parser already rejected those at read time.
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let colon = match line.iter().position(|&b| b == b':') {
            Some(i) => i,
            None => continue,
        };
        let header_name = &line[..colon];
        if !header_name_eq_ci(header_name, name) {
            continue;
        }

        // Trim OWS on both sides of the value, matching parse_header_line.
        let mut v = &line[colon + 1..];
        while let Some((&c, rest)) = v.split_first() {
            if c == b' ' || c == b'\t' {
                v = rest;
            } else {
                break;
            }
        }
        while let Some((&c, rest)) = v.split_last() {
            if c == b' ' || c == b'\t' {
                v = rest;
            } else {
                break;
            }
        }
        return Some(v);
    }
    None
}

/// Every value of `name` in the raw header block, trimmed, in order.
pub(crate) fn request_header_values<'a>(
    block: &'a [u8],
    name: &'a [u8],
) -> impl DoubleEndedIterator<Item = &'a [u8]> {
    block.split(|&b| b == b'\n').filter_map(move |line| {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let colon = line.iter().position(|&b| b == b':')?;
        header_name_eq_ci(&line[..colon], name)
            .then(|| line[colon + 1..].trim_ascii_start())
            .map(|v| {
                let end = v
                    .iter()
                    .rposition(|&c| c != b' ' && c != b'\t')
                    .map_or(0, |i| i + 1);
                &v[..end]
            })
    })
}

/// Walk every occurrence of `name` in the raw header block and write each
/// trimmed value into `out`, joined with `, ` (or `; ` for Cookie, matching
/// nginx's `ngx_http_variables.c::ngx_http_variable_headers` /
/// `ngx_http_variable_unknown_header_in`). Empty when the header is absent.
pub(crate) fn write_all_request_header_values(out: &mut Vec<u8>, block: &[u8], name: &[u8]) {
    write_all_header_values_filtered(out, block, name, true);
}

/// Variant that drops headers with `_` in the name when
/// `underscores_in_headers` is false. nginx rejects such headers at parse
/// time so they're invisible to `$http_*` / `$cookie_*` lookups; we apply
/// the filter at iteration time to keep the parser policy-agnostic.
///
/// `$http_*` (#624): a header nginx doesn't serve from `headers_in` is
/// found as ngx_http_variable_unknown_header compares, with the header's
/// `-` and `_` alike, so `$http_x_foo` finds `x_foo` too; the six it
/// does (ngx_http_core_variables) only by their own names.
pub(crate) fn write_all_request_header_values_with_policy(
    out: &mut Vec<u8>,
    block: &[u8],
    name: &[u8],
    underscores_in_headers: bool,
) {
    const HEADERS_IN: [&[u8]; 6] = [
        b"host",
        b"user-agent",
        b"referer",
        b"via",
        b"x-forwarded-for",
        b"cookie",
    ];
    let underscore_is_dash = underscores_in_headers && !HEADERS_IN.contains(&name);
    write_all_header_values_matching(out, block, name, underscores_in_headers, underscore_is_dash);
}

pub(crate) fn write_all_header_values_filtered(
    out: &mut Vec<u8>,
    block: &[u8],
    name: &[u8],
    underscores_in_headers: bool,
) {
    write_all_header_values_matching(out, block, name, underscores_in_headers, false);
}

/// `underscore_is_dash`: a header's `_` matches the `-` of `name`.
fn write_all_header_values_matching(
    out: &mut Vec<u8>,
    mut block: &[u8],
    name: &[u8],
    underscores_in_headers: bool,
    underscore_is_dash: bool,
) {
    let sep: &[u8] = if name == b"cookie" { b"; " } else { b", " };
    let mut first = true;
    while !block.is_empty() {
        let line_end = match block.iter().position(|&b| b == b'\n') {
            Some(i) => i,
            None => block.len(),
        };
        let line = &block[..line_end];
        block = &block[(line_end + 1).min(block.len())..];

        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let colon = match line.iter().position(|&b| b == b':') {
            Some(i) => i,
            None => continue,
        };
        let header_name = &line[..colon];
        if !underscores_in_headers && header_name.contains(&b'_') {
            continue;
        }
        let matches = if underscore_is_dash {
            header_name_eq_var(header_name, name)
        } else {
            header_name_eq_ci(header_name, name)
        };
        if !matches {
            continue;
        }

        let mut v = &line[colon + 1..];
        while let Some((&c, rest)) = v.split_first() {
            if c == b' ' || c == b'\t' {
                v = rest;
            } else {
                break;
            }
        }
        while let Some((&c, rest)) = v.split_last() {
            if c == b' ' || c == b'\t' {
                v = rest;
            } else {
                break;
            }
        }
        if !first {
            out.extend_from_slice(sep);
        }
        out.extend_from_slice(v);
        first = false;
    }
}

pub(crate) fn write_all_response_header_values(out: &mut Vec<u8>, response: &[u8], name: &[u8]) {
    let head_end = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(response.len());
    let mut block = &response[..head_end];

    let line_end = block
        .windows(2)
        .position(|w| w == b"\r\n")
        .map(|i| i + 2)
        .unwrap_or(block.len());
    block = &block[line_end..];

    write_all_request_header_values(out, block, name);
}

/// `$cookie_NAME` lookup: walk every `Cookie:` request header, split each on
/// `;`, and return the first `name=value` pair whose name matches (case-
/// insensitive). Mirrors nginx's `ngx_http_parse_multi_header_lines`.
/// `Cookie` itself is always a syntactically valid header name, so no
/// `underscores_in_headers` filter is needed at the header level.
pub(crate) fn write_request_cookie_value(out: &mut Vec<u8>, mut block: &[u8], name: &[u8]) {
    while !block.is_empty() {
        let line_end = match block.iter().position(|&b| b == b'\n') {
            Some(i) => i,
            None => block.len(),
        };
        let line = &block[..line_end];
        block = &block[(line_end + 1).min(block.len())..];

        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let colon = match line.iter().position(|&b| b == b':') {
            Some(i) => i,
            None => continue,
        };
        if !header_name_eq_ci(&line[..colon], b"cookie") {
            continue;
        }
        let mut v = &line[colon + 1..];
        while let Some((&c, rest)) = v.split_first() {
            if c == b' ' || c == b'\t' {
                v = rest;
            } else {
                break;
            }
        }
        if let Some(value) = find_cookie_pair(v, name) {
            out.extend_from_slice(value);
            return;
        }
    }
}

/// Walk a Cookie-header value splitting on `;` and return the value for the
/// first `name=...` pair whose name matches. Per nginx's behavior, the
/// returned value extends to the next `;` even if it embeds `,`.
pub(crate) fn find_cookie_pair<'a>(mut v: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    while !v.is_empty() {
        let end = v.iter().position(|&b| b == b';').unwrap_or(v.len());
        let pair = &v[..end];
        v = if end < v.len() { &v[end + 1..] } else { &[] };

        let pair = trim_ascii_ws(pair);
        let eq = match pair.iter().position(|&b| b == b'=') {
            Some(i) => i,
            None => continue,
        };
        let pname = trim_ascii_ws(&pair[..eq]);
        if pname.eq_ignore_ascii_case(name) {
            let val = trim_ascii_ws(&pair[eq + 1..]);
            return Some(val);
        }
    }
    None
}

/// `$upstream_cookie_NAME` lookup: walk every `Set-Cookie:` upstream header
/// and return the value of the first cookie whose name matches. Mirrors
/// nginx's `ngx_http_parse_set_cookie_lines`: the cookie name must be a
/// case-insensitive prefix of the header value (after OWS strip), only ' '
/// (not '\t') is skipped before/after '=', and the value extends up to the
/// first ';' without further trimming.
pub(crate) fn write_upstream_cookie_value(out: &mut Vec<u8>, mut block: &[u8], name: &[u8]) {
    while !block.is_empty() {
        let line_end = match block.iter().position(|&b| b == b'\n') {
            Some(i) => i,
            None => block.len(),
        };
        let line = &block[..line_end];
        block = &block[(line_end + 1).min(block.len())..];

        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let colon = match line.iter().position(|&b| b == b':') {
            Some(i) => i,
            None => continue,
        };
        if !header_name_eq_ci(&line[..colon], b"set-cookie") {
            continue;
        }
        // Strip leading HTTP OWS (SP / HTAB) from the field value.
        let mut v = &line[colon + 1..];
        while let Some((&c, rest)) = v.split_first() {
            if c == b' ' || c == b'\t' {
                v = rest;
            } else {
                break;
            }
        }
        if v.len() <= name.len() {
            continue;
        }
        if !v[..name.len()].eq_ignore_ascii_case(name) {
            continue;
        }
        let mut start = name.len();
        while start < v.len() && v[start] == b' ' {
            start += 1;
        }
        if start >= v.len() || v[start] != b'=' {
            continue;
        }
        start += 1;
        while start < v.len() && v[start] == b' ' {
            start += 1;
        }
        let end = v[start..]
            .iter()
            .position(|&b| b == b';')
            .map(|i| start + i)
            .unwrap_or(v.len());
        out.extend_from_slice(&v[start..end]);
        return;
    }
}

pub(crate) fn trim_ascii_ws(mut v: &[u8]) -> &[u8] {
    while let Some((&c, rest)) = v.split_first() {
        if c == b' ' || c == b'\t' {
            v = rest;
        } else {
            break;
        }
    }
    while let Some((&c, rest)) = v.split_last() {
        if c == b' ' || c == b'\t' {
            v = rest;
        } else {
            break;
        }
    }
    v
}

/// Case-insensitive ASCII compare. `name` is raw header-block bytes
/// (mixed-case possible); `target` is already lowercased.
pub(crate) fn header_name_eq_ci(name: &[u8], target: &[u8]) -> bool {
    if name.len() != target.len() {
        return false;
    }
    name.iter()
        .zip(target.iter())
        .all(|(a, b)| a.to_ascii_lowercase() == *b)
}

/// `header_name_eq_ci`, with an `_` in `name` matching a `-` in `target`.
fn header_name_eq_var(name: &[u8], target: &[u8]) -> bool {
    name.len() == target.len()
        && name.iter().zip(target).all(|(&a, &b)| {
            let a = a.to_ascii_lowercase();
            a == b || (a == b'_' && b == b'-')
        })
}

/// nginx's `r->headers_in.msie6`, the same flag `gzip_disable msie6`
/// reads (ngx_http_user_agent).
pub(crate) fn user_agent_is_msie6(ua: &[u8]) -> bool {
    super::gzip::is_msie6(ua)
}

/// nginx's `r->headers_in.safari` (ngx_http_user_agent): `Safari/` and
/// `Mac OS X`, case-sensitive, unless the agent is MSIE (`MSIE ` with three
/// bytes after it), Opera, Gecko (`Gecko/`) or Chrome (`Chrome/`).
pub(crate) fn user_agent_is_safari(ua: &[u8]) -> bool {
    let has = |needle: &[u8]| ua.windows(needle.len()).any(|w| w == needle);
    let msie = ua
        .windows(5)
        .position(|w| w == b"MSIE ")
        .is_some_and(|at| at + 7 < ua.len());
    !msie
        && !has(b"Opera")
        && !has(b"Gecko/")
        && !has(b"Chrome/")
        && has(b"Safari/")
        && has(b"Mac OS X")
}

pub(crate) fn should_disable_keepalive_for_user_agent(
    method_is_post: bool,
    keepalive: phase::KeepaliveMeta,
    user_agent: Option<&[u8]>,
) -> bool {
    let Some(ua) = user_agent else {
        return false;
    };
    if keepalive.disable_msie6 && method_is_post && user_agent_is_msie6(ua) {
        return true;
    }
    keepalive.disable_safari && user_agent_is_safari(ua)
}

pub(crate) fn render_parts(parts: &[PreparedValuePart], ctx: &RenderCtx<'_>, out: &mut Vec<u8>) {
    for p in parts {
        match p {
            PreparedValuePart::Literal(b) => out.extend_from_slice(b),
            PreparedValuePart::Var(v) => ctx.write_var(v, out),
        }
    }
}

/// Milliseconds as nginx's `%T.%03M`, or `-` when the stage wasn't reached.
fn write_upstream_ms(out: &mut Vec<u8>, ms: Option<u64>) {
    let Some(ms) = ms else {
        out.push(b'-');
        return;
    };
    write_u64_decimal(out, ms / 1_000);
    let frac = ms % 1_000;
    out.extend_from_slice(&[
        b'.',
        b'0' + (frac / 100) as u8,
        b'0' + (frac / 10 % 10) as u8,
        b'0' + (frac % 10) as u8,
    ]);
}

/// One `map` lookup: render the source key, try exact → wildcards → regex
/// → default (nginx's `ngx_http_map_module.c` lookup order).
fn render_map(program: &PreparedMap, ctx: &RenderCtx<'_>, out: &mut Vec<u8>) {
    let mut key = Vec::with_capacity(32);
    render_parts(program.key, ctx, &mut key);
    if program.hostnames && key.last() == Some(&b'.') {
        key.pop();
    }
    // The hash lookup is case-insensitive; regexes see the value as it is.
    let lower = key.to_ascii_lowercase();
    if let Some(value) = program.exact.get(lower.as_slice()) {
        render_parts(value, ctx, out);
        return;
    }
    if let Some(value) = map_wildcard(program, &lower) {
        render_parts(value, ctx, out);
        return;
    }
    // One pass over the regex keys (#248), else each in turn.
    let matched = match &program.regex_set {
        Some(set) => set.matches(&key).iter().next().map(|i| &program.regex[i]),
        None => program.regex.iter().find(|e| e.regex.is_match(&key)),
    };
    if let Some(entry) = matched {
        if entry.groups {
            render_map_captures(entry, &key, ctx, out);
        } else {
            // nginx's match leaves no `$1`…`$9` (r->ncaptures = 2).
            if let Some(state) = ctx.rewrite_state {
                state.clear_map_numbered();
            }
            render_parts(entry.value, ctx, out);
        }
        return;
    }
    if let Some(default) = program.default {
        render_parts(default, ctx, out);
    }
}

/// A map regex entry with groups: they become the request's captures
/// (#832), and its value is rendered with them (#800).
#[cold]
#[inline(never)]
fn render_map_captures(
    entry: &PreparedMapRegex,
    key: &[u8],
    ctx: &RenderCtx<'_>,
    out: &mut Vec<u8>,
) {
    let caps = entry.regex.captures(key);
    if let (Some(state), Some(caps)) = (ctx.rewrite_state, &caps) {
        state.set_map_captures(&entry.regex, caps);
    }
    for (i, part) in entry.value.iter().enumerate() {
        match entry.captures.iter().find(|(p, _)| *p == i) {
            Some(&(_, group)) => {
                if let Some(m) = caps.as_ref().and_then(|c| c.get(group)) {
                    out.extend_from_slice(m.as_bytes());
                }
            }
            None => render_parts(std::slice::from_ref(part), ctx, out),
        }
    }
}

/// A `hostnames` map's wildcard match for a lowercased host: the longest
/// `*.suffix` / `.suffix`, then the longest `head.*`.
fn map_wildcard(map: &PreparedMap, host: &[u8]) -> Option<&'static [PreparedValuePart]> {
    let head = map
        .wildcard_head
        .iter()
        .filter(|(suffix, bare, _)| {
            (*bare && host == suffix.as_slice())
                || (host.len() > suffix.len()
                    && host.ends_with(suffix)
                    && host[host.len() - suffix.len() - 1] == b'.')
        })
        .max_by_key(|(suffix, _, _)| suffix.len());
    if let Some((_, _, value)) = head {
        return Some(value);
    }
    map.wildcard_tail
        .iter()
        .filter(|(head, _)| {
            host.len() > head.len() && host.starts_with(head) && host[head.len()] == b'.'
        })
        .max_by_key(|(head, _)| head.len())
        .map(|(_, value)| *value)
}

/// `HTTP/1.x` at the end of a request line, with the spaces after it as
/// nginx keeps them; empty if there is none.
fn server_protocol(request_line: &[u8]) -> &[u8] {
    let end = request_line
        .iter()
        .rposition(|&b| b != b' ')
        .map_or(0, |i| i + 1);
    match request_line[..end].iter().rposition(|&b| b == b' ') {
        Some(i) if request_line[i + 1..].starts_with(b"HTTP/") => &request_line[i + 1..],
        _ => b"",
    }
}

/// Render a `log_format` line the way nginx's log module does: variable
/// values are escaped per `escape=`, and with the default escaping a
/// variable that isn't set is written as `-`.
pub(crate) fn render_log_parts(
    parts: &[PreparedValuePart],
    escape: LogEscape,
    ctx: &RenderCtx<'_>,
    out: &mut Vec<u8>,
) {
    let mut value = Vec::new();
    for p in parts {
        match p {
            PreparedValuePart::Literal(b) => out.extend_from_slice(b),
            PreparedValuePart::Var(v) => {
                value.clear();
                ctx.write_var(v, &mut value);
                if value.is_empty() && unset_when_empty(v) {
                    if escape == LogEscape::Default {
                        out.push(b'-');
                    }
                    continue;
                }
                match escape {
                    LogEscape::Default => log_escape_into(&value, out),
                    LogEscape::Json => json_escape_into(&value, out),
                    LogEscape::None => out.extend_from_slice(&value),
                }
            }
        }
    }
}

/// Variables that nginx reports as "not found", rather than as an empty
/// value, when there is nothing to show: absent headers, cookies and
/// arguments, no authenticated user, no upstream, no TLS, no body.
fn unset_when_empty(v: &Variable) -> bool {
    matches!(
        v,
        Variable::Http(_)
            | Variable::SentHttp(_)
            | Variable::SentTrailer(_)
            | Variable::Cookie(_)
            | Variable::Arg(_)
            | Variable::Args
            | Variable::ContentLength
            | Variable::ContentType
            | Variable::RemoteUser
            | Variable::RequestBody
            | Variable::LimitReqStatus
            | Variable::LimitConnStatus
            | Variable::RequestBodyFile
            | Variable::ProxyHost
            | Variable::ProxyPort
            | Variable::UpstreamHttp(_)
            | Variable::UpstreamCookie(_)
            | Variable::UpstreamResponseLength
            | Variable::UpstreamResponseTime
            | Variable::UpstreamAddr
            | Variable::UpstreamStatus
            | Variable::UpstreamConnectTime
            | Variable::UpstreamHeaderTime
            | Variable::UpstreamBytesReceived
            | Variable::UpstreamBytesSent
            | Variable::UpstreamCacheStatus
            | Variable::SslProtocol
            | Variable::SslCipher
            | Variable::SslCiphers
            | Variable::SslServerName
            | Variable::SslSessionId
            | Variable::SslClientVerify
            | Variable::SslClient(_)
            | Variable::ProxyProtocolAddr
            | Variable::ProxyProtocolPort
            | Variable::ProxyProtocolServerAddr
            | Variable::ProxyProtocolServerPort
            | Variable::ProxyProtocolTlv(_)
    )
}

/// nginx's `ngx_http_log_escape`: `"`, `\`, control bytes, DEL and
/// non-ASCII bytes become `\xHH`.
fn log_escape_into(value: &[u8], out: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in value {
        if !(0x20..0x7f).contains(&b) || b == b'"' || b == b'\\' {
            out.extend_from_slice(&[b'\\', b'x', HEX[(b >> 4) as usize], HEX[(b & 0xf) as usize]]);
        } else {
            out.push(b);
        }
    }
}

/// nginx's `ngx_escape_json`.
fn json_escape_into(value: &[u8], out: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in value {
        match b {
            b'"' | b'\\' => out.extend_from_slice(&[b'\\', b]),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0c => out.extend_from_slice(b"\\f"),
            0..=0x1f => {
                out.extend_from_slice(b"\\u00");
                out.push(HEX[(b >> 4) as usize]);
                out.push(HEX[(b & 0xf) as usize]);
            }
            _ => out.push(b),
        }
    }
}

/// Render a rewrite replacement with its numbered captures (`$1`..`$9`,
/// from the decoded URI) escaped as nginx's `NGX_ESCAPE_ARGS`; literals
/// and other variables pass through. When nginx escapes at all is the
/// caller's (`execute_rewrite_ops`).
pub(crate) fn render_parts_with_arg_escape(
    parts: &[PreparedValuePart],
    ctx: &RenderCtx<'_>,
    out: &mut Vec<u8>,
) {
    for p in parts {
        match p {
            PreparedValuePart::Literal(b) => out.extend_from_slice(b),
            PreparedValuePart::Var(v @ Variable::Capture(_)) => {
                let mut buf = Vec::with_capacity(16);
                ctx.write_var(v, &mut buf);
                escape_args_into(&buf, out);
            }
            PreparedValuePart::Var(v) => ctx.write_var(v, out),
        }
    }
}

/// nginx's `ngx_escape_uri(… NGX_ESCAPE_ARGS)` (ngx_string.c, `args`):
/// control bytes, space, DEL and above, and ``"#%&+;<>?\^`{|}``.
pub(crate) fn escape_args_into(input: &[u8], out: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in input {
        let escape = !(0x21..0x7f).contains(&b) || b"\"#%&+;<>?\\^`{|}".contains(&b);
        if escape {
            out.push(b'%');
            out.push(HEX[(b >> 4) as usize]);
            out.push(HEX[(b & 0x0f) as usize]);
        } else {
            out.push(b);
        }
    }
}

/// nginx's `ngx_escape_uri(... NGX_ESCAPE_URI)` (`src/core/ngx_string.c`):
/// control bytes, space, `"`, `#`, `%`, `<`, `>`, `?`, `\\`, `^`, `` ` ``,
/// `{`, `|`, `}`, DEL and bytes over 0x7f, as `%XX`. The decoded URI goes
/// into an upstream request line through this (#541).
pub(crate) fn escape_uri_into(input: &[u8], out: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in input {
        let escape = b <= 0x20
            || b >= 0x7f
            || matches!(
                b,
                b'"' | b'#' | b'%' | b'<' | b'>' | b'?' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}'
            );
        if escape {
            out.push(b'%');
            out.push(HEX[(b >> 4) as usize]);
            out.push(HEX[(b & 0x0f) as usize]);
        } else {
            out.push(b);
        }
    }
}

pub(crate) fn condition_is_truthy(raw: &[u8]) -> bool {
    let mut s = raw;
    while let Some((&c, rest)) = s.split_first() {
        if c == b' ' || c == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&c, rest)) = s.split_last() {
        if c == b' ' || c == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    !s.is_empty() && s != b"0"
}

pub(crate) fn request_args(request_uri: &[u8]) -> &[u8] {
    match request_uri.iter().position(|&b| b == b'?') {
        Some(i) if i + 1 < request_uri.len() => &request_uri[i + 1..],
        Some(_) | None => &[],
    }
}

pub(crate) fn request_arg_value<'a>(args: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    if args.is_empty() {
        return None;
    }
    for pair in args.split(|&b| b == b'&') {
        let (key, value) = match pair.iter().position(|&b| b == b'=') {
            Some(eq) => (&pair[..eq], &pair[eq + 1..]),
            None => (pair, &[][..]),
        };
        // ngx_http_arg: the name matches whatever its case.
        if key.eq_ignore_ascii_case(name) {
            return Some(value);
        }
    }
    None
}

pub(crate) fn murmur_hash2(data: &[u8]) -> u32 {
    const M: u32 = 0x5bd1e995;
    let mut h = data.len() as u32;
    let mut i = 0usize;
    while i + 4 <= data.len() {
        let mut k = (data[i] as u32)
            | ((data[i + 1] as u32) << 8)
            | ((data[i + 2] as u32) << 16)
            | ((data[i + 3] as u32) << 24);
        k = k.wrapping_mul(M);
        k ^= k >> 24;
        k = k.wrapping_mul(M);

        h = h.wrapping_mul(M);
        h ^= k;
        i += 4;
    }

    match data.len() - i {
        3 => {
            h ^= (data[i + 2] as u32) << 16;
            h ^= (data[i + 1] as u32) << 8;
            h ^= data[i] as u32;
            h = h.wrapping_mul(M);
        }
        2 => {
            h ^= (data[i + 1] as u32) << 8;
            h ^= data[i] as u32;
            h = h.wrapping_mul(M);
        }
        1 => {
            h ^= data[i] as u32;
            h = h.wrapping_mul(M);
        }
        _ => {}
    }

    h ^= h >> 13;
    h = h.wrapping_mul(M);
    h ^= h >> 15;
    h
}

pub(crate) fn write_u16_decimal(out: &mut Vec<u8>, mut n: u16) {
    let mut tmp = [0u8; 5];
    let mut k = tmp.len();
    if n == 0 {
        out.push(b'0');
        return;
    }
    while n > 0 {
        k -= 1;
        tmp[k] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    out.extend_from_slice(&tmp[k..]);
}

pub(crate) fn write_u64_decimal(out: &mut Vec<u8>, mut n: u64) {
    let mut tmp = [0u8; 20];
    let mut k = tmp.len();
    if n == 0 {
        out.push(b'0');
        return;
    }
    while n > 0 {
        k -= 1;
        tmp[k] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    out.extend_from_slice(&tmp[k..]);
}

/// Duration variables (`$connection_time`, `$request_time`) render as
/// `seconds.milliseconds` (e.g. `0.012`, `3.456`). nginx formats both
/// families with 3-digit fractional precision; we match that shape.
pub(crate) fn write_connection_time(out: &mut Vec<u8>, us: u64) {
    let ms_total = us / 1_000;
    let secs = ms_total / 1_000;
    let ms = (ms_total % 1_000) as u32;
    write_u64_decimal(out, secs);
    out.push(b'.');
    out.push(b'0' + ((ms / 100) % 10) as u8);
    out.push(b'0' + ((ms / 10) % 10) as u8);
    out.push(b'0' + (ms % 10) as u8);
}

/// Decompose a Unix-epoch second count into (year, month-1, day-1, hour,
/// minute, second). Mirrors the calendar walk in `file::format_http_date`
/// but returns the raw components so multiple formatters can share it.
pub(crate) fn civil_from_secs(secs: u64) -> (u32, u32, u32, u32, u32, u32) {
    pub(crate) fn is_leap(y: u32) -> bool {
        (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400)
    }
    const DAYS_PER_MONTH: [u32; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let days = secs / 86_400;
    let hms = secs % 86_400;
    let hour = (hms / 3_600) as u32;
    let minute = ((hms % 3_600) / 60) as u32;
    let second = (hms % 60) as u32;

    let mut year: u32 = 1970;
    let mut day_of_year = days;
    loop {
        let yd = if is_leap(year) { 366 } else { 365 } as u64;
        if day_of_year < yd {
            break;
        }
        day_of_year -= yd;
        year += 1;
    }

    let mut mon: u32 = 0;
    loop {
        let md = if mon == 1 && is_leap(year) {
            29
        } else {
            DAYS_PER_MONTH[mon as usize]
        } as u64;
        if day_of_year < md {
            break;
        }
        day_of_year -= md;
        mon += 1;
    }
    (year, mon, day_of_year as u32, hour, minute, second)
}

/// The local zone's offset from UTC at `secs`, in minutes: `tm_gmtoff`
/// from `localtime_r`, as nginx's ngx_time_update takes it (#614). Looked
/// up once a minute per thread, so a DST change shows within the minute.
pub(crate) fn utc_offset_minutes(secs: u64) -> i32 {
    thread_local! {
        static CACHED: std::cell::Cell<(u64, i32)> = const { std::cell::Cell::new((u64::MAX, 0)) };
    }
    let minute = secs / 60;
    CACHED.with(|c| {
        let (at, offset) = c.get();
        if at == minute {
            return offset;
        }
        let offset = local_offset_minutes(secs);
        c.set((minute, offset));
        offset
    })
}

#[cold]
#[inline(never)]
fn local_offset_minutes(secs: u64) -> i32 {
    let t = secs as _;
    // SAFETY: `localtime_r` with pointers to locals.
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&t, &mut tm).is_null() {
            0
        } else {
            (tm.tm_gmtoff / 60) as i32
        }
    }
}

/// `secs` in local time, the zone's offset applied.
pub(crate) fn local_civil(secs: u64) -> ((u32, u32, u32, u32, u32, u32), i32) {
    let offset = utc_offset_minutes(secs);
    let local = (secs as i64 + i64::from(offset) * 60).max(0) as u64;
    (civil_from_secs(local), offset)
}

/// `+hhmm` (or `+hh:mm` with `colon`) for an offset in minutes.
fn write_offset(buf: &mut [u8], offset: i32, colon: bool) {
    buf[0] = if offset < 0 { b'-' } else { b'+' };
    let abs = offset.unsigned_abs();
    write_u2(&mut buf[1..3], abs / 60);
    let at = if colon { 4 } else { 3 };
    write_u2(&mut buf[at..at + 2], abs % 60);
}

/// `2026-04-23T14:34:56+02:00` — local time with the zone's offset, as
/// nginx's `cached_http_log_iso8601`.
pub(crate) fn write_time_iso8601(out: &mut Vec<u8>, secs: u64) {
    let (civil, offset) = local_civil(secs);
    format_time_iso8601(out, civil, offset);
}

fn format_time_iso8601(out: &mut Vec<u8>, civil: (u32, u32, u32, u32, u32, u32), offset: i32) {
    let (year, mon, day, hour, minute, second) = civil;
    let mut buf = *b"0000-00-00T00:00:00+00:00";
    write_u4(&mut buf[0..4], year);
    write_u2(&mut buf[5..7], mon + 1);
    write_u2(&mut buf[8..10], day + 1);
    write_u2(&mut buf[11..13], hour);
    write_u2(&mut buf[14..16], minute);
    write_u2(&mut buf[17..19], second);
    write_offset(&mut buf[19..25], offset, true);
    out.extend_from_slice(&buf);
}

/// `23/Apr/2026:14:34:56 +0200` — the Common Log Format date in local time
/// with the zone's offset, as nginx's `cached_http_log_time`.
pub(crate) fn write_time_local(out: &mut Vec<u8>, secs: u64) {
    let (civil, offset) = local_civil(secs);
    format_time_local(out, civil, offset);
}

fn format_time_local(out: &mut Vec<u8>, civil: (u32, u32, u32, u32, u32, u32), offset: i32) {
    const MON: [&[u8; 3]; 12] = [
        b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov",
        b"Dec",
    ];
    let (year, mon, day, hour, minute, second) = civil;
    let mut buf = *b"00/Mon/0000:00:00:00 +0000";
    write_u2(&mut buf[0..2], day + 1);
    buf[3..6].copy_from_slice(MON[mon as usize]);
    write_u4(&mut buf[7..11], year);
    write_u2(&mut buf[12..14], hour);
    write_u2(&mut buf[15..17], minute);
    write_u2(&mut buf[18..20], second);
    write_offset(&mut buf[21..26], offset, false);
    out.extend_from_slice(&buf);
}

/// `$proxy_port`: the port written in `$proxy_host` (`host:port`,
/// `[v6]:port`), else the scheme's default, as nginx's
/// ngx_http_proxy_set_vars: 443 for `https://`, 80 otherwise. Empty outside
/// a proxy context, like `$proxy_host`.
fn proxy_port(proxy_host: &[u8], tls: bool) -> &[u8] {
    if proxy_host.is_empty() {
        return b"";
    }
    let after_host = match proxy_host.iter().rposition(|&b| b == b']') {
        Some(i) => &proxy_host[i + 1..],
        None => proxy_host,
    };
    match after_host.iter().rposition(|&b| b == b':') {
        Some(i) => &after_host[i + 1..],
        None if tls => b"443",
        None => b"80",
    }
}

/// `Oct  5 09:04:07` — the RFC 3164 timestamp nginx puts in syslog
/// messages (`ngx_cached_syslog_time`: the day space-padded), in local
/// time.
pub(crate) fn write_time_syslog(out: &mut Vec<u8>, secs: u64) {
    const MON: [&[u8; 3]; 12] = [
        b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov",
        b"Dec",
    ];
    let ((_, mon, day, hour, minute, second), _) = local_civil(secs);
    let mut buf = *b"Mon 00 00:00:00";
    buf[0..3].copy_from_slice(MON[mon as usize]);
    write_u2(&mut buf[4..6], day + 1);
    if buf[4] == b'0' {
        buf[4] = b' ';
    }
    write_u2(&mut buf[7..9], hour);
    write_u2(&mut buf[10..12], minute);
    write_u2(&mut buf[13..15], second);
    out.extend_from_slice(&buf);
}

/// `1234567890.123` — UNIX seconds, dot, three-digit ms fraction.
pub(crate) fn write_msec(out: &mut Vec<u8>, secs: u64, ms: u16) {
    write_u64_decimal(out, secs);
    out.push(b'.');
    let ms = ms as u32;
    out.push(b'0' + ((ms / 100) % 10) as u8);
    out.push(b'0' + ((ms / 10) % 10) as u8);
    out.push(b'0' + (ms % 10) as u8);
}

#[inline]
pub(crate) fn write_u2(dst: &mut [u8], n: u32) {
    dst[0] = b'0' + ((n / 10) % 10) as u8;
    dst[1] = b'0' + (n % 10) as u8;
}

#[inline]
pub(crate) fn write_u4(dst: &mut [u8], n: u32) {
    dst[0] = b'0' + ((n / 1000) % 10) as u8;
    dst[1] = b'0' + ((n / 100) % 10) as u8;
    dst[2] = b'0' + ((n / 10) % 10) as u8;
    dst[3] = b'0' + (n % 10) as u8;
}

pub(crate) fn render_variable_to_vec(var: &Variable, ctx: &RenderCtx<'_>) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    ctx.write_var(var, &mut out);
    out
}

#[cfg(test)]
mod escape_uri_tests {
    use super::escape_uri_into;

    /// NGX_ESCAPE_URI (#541): what nginx escapes in an upstream URI.
    #[test]
    fn escapes_as_ngx_escape_uri() {
        let mut out = Vec::new();
        escape_uri_into(b"/a\r\nb c\"#%<>?\\^`{|}\x7f\xc3\xa9\x00", &mut out);
        assert_eq!(
            out,
            b"/a%0D%0Ab%20c%22%23%25%3C%3E%3F%5C%5E%60%7B%7C%7D%7F%C3%A9%00".to_vec()
        );
        out.clear();
        let safe = b"/az-AZ_09.~!$&'()*+,;=:@[]/";
        escape_uri_into(safe, &mut out);
        assert_eq!(out, safe.to_vec());
    }
}

#[cfg(test)]
mod time_format_tests {
    use super::{civil_from_secs, format_time_iso8601, format_time_local};

    /// nginx's `%c%02i%02i` / `%c%02i:%02i` (#614): the sign, then hours
    /// and minutes of the offset's absolute value.
    #[test]
    fn local_times_carry_the_offset() {
        // 2026-10-21 14:00:58 UTC.
        let secs = 1_792_591_258;
        for (offset, local, iso) in [
            (0, "21/Oct/2026:14:00:58 +0000", "2026-10-21T14:00:58+00:00"),
            (
                150,
                "21/Oct/2026:16:30:58 +0230",
                "2026-10-21T16:30:58+02:30",
            ),
            (
                -300,
                "21/Oct/2026:09:00:58 -0500",
                "2026-10-21T09:00:58-05:00",
            ),
            (
                -570,
                "21/Oct/2026:04:30:58 -0930",
                "2026-10-21T04:30:58-09:30",
            ),
        ] {
            let civil = civil_from_secs((secs + i64::from(offset) * 60) as u64);
            let mut out = Vec::new();
            format_time_local(&mut out, civil, offset);
            assert_eq!(String::from_utf8(out).unwrap(), local);
            let mut out = Vec::new();
            format_time_iso8601(&mut out, civil, offset);
            assert_eq!(String::from_utf8(out).unwrap(), iso);
        }
    }
}

#[cfg(test)]
mod user_agent_tests {
    use super::{user_agent_is_msie6, user_agent_is_safari};

    /// `keepalive_disable msie6 | safari` read nginx's ngx_http_user_agent
    /// flags, the same msie6 as `gzip_disable` (#477).
    #[test]
    fn keepalive_user_agents_as_nginx() {
        assert!(user_agent_is_msie6(b"MSIE 5.0"));
        assert!(!user_agent_is_msie6(
            b"Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1)"
        ));
        assert!(!user_agent_is_msie6(b"msie 5.0"));
        assert!(user_agent_is_safari(b"Mac OS X Safari/7534.48.3"));
        // Chrome and Firefox on a Mac aren't Safari to nginx.
        assert!(!user_agent_is_safari(
            b"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
              (KHTML, like Gecko) Chrome/120.0 Safari/537.36"
        ));
        assert!(!user_agent_is_safari(
            b"Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:120.0) Gecko/20100101 Firefox/120.0 Safari/1"
        ));
        assert!(!user_agent_is_safari(b"mac os x safari/1"));
    }
}
