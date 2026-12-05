//! Wire I/O: the `ConnIo` trait that abstracts plain TCP vs TLS, the
//! chunked-body decoder, and the `stream_file` send path.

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

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum RequestTransferEncoding {
    ChunkedOnly,
    Unsupported,
    Invalid,
}

/// Request-body transfer-coding support for inbound client requests.
///
/// ruxen supports exactly one transfer-coding today: `chunked`.
/// Anything else is syntactically valid but unsupported (501), while
/// malformed token lists are rejected as bad requests (400).
pub(crate) fn classify_request_transfer_encoding(value: &[u8]) -> RequestTransferEncoding {
    let n = value.len();
    let mut i = 0usize;
    let mut tokens = 0usize;
    let mut saw_chunked = false;
    while i < n {
        while i < n && matches!(value[i], b' ' | b'\t') {
            i += 1;
        }
        if i >= n {
            break;
        }
        let token_start = i;
        while i < n && value[i] != b',' {
            i += 1;
        }
        let mut token_end = i;
        while token_end > token_start && matches!(value[token_end - 1], b' ' | b'\t') {
            token_end -= 1;
        }
        if token_end == token_start {
            return RequestTransferEncoding::Invalid;
        }
        tokens += 1;
        let token = &value[token_start..token_end];
        if !token.eq_ignore_ascii_case(b"chunked") {
            return RequestTransferEncoding::Unsupported;
        }
        saw_chunked = true;
        if i < n {
            i += 1; // skip comma
        }
    }
    if tokens == 0 {
        return RequestTransferEncoding::Invalid;
    }
    if tokens == 1 && saw_chunked {
        RequestTransferEncoding::ChunkedOnly
    } else {
        RequestTransferEncoding::Unsupported
    }
}

/// Connection I/O abstraction: anything the request loop runs against,
/// be it a raw `TcpStream` or a `ServerTlsStream<TcpStream>`. Plain HTTP
/// uses the per-byte `read`/`write` path; the trait factors out the
/// keep-alive idle wait, which differs by IO type. `Duplex` is for the
/// tunnel after a 101 (#87), a read and a write in flight at once.
pub trait ConnIo: AsyncReadRent + monoio::io::AsyncWriteRent + crate::duplex::Duplex {
    /// Wait until the next request *may* be available, or shutdown / idle
    /// timeout fires. Returns `true` to proceed to the read step, `false`
    /// to drop the connection.
    ///
    /// Plain TCP polls the kernel socket for readability without
    /// allocating a buffer (mirrors nginx's
    /// `keepalive_handler` / `wait_request_handler` split).
    ///
    /// TLS does the same poll, except when the stream already holds input
    /// the socket won't signal again: ciphertext or decrypted bytes left
    /// over from the handshake (TLS 1.3 clients send the first request in
    /// the same flight as Finished) or from a previous read. Then it
    /// proceeds straight to the read.
    async fn idle_wait(
        &self,
        state: &RuntimeState,
        idle: IdleLimits,
        fresh: bool,
        timers: &mut ConnTimers<'_>,
    ) -> bool;

    /// Raw socket fd for the zero-copy `sendfile` path, or `None` when the
    /// transport has to see the bytes (TLS).
    fn sendfile_fd(&self) -> Option<std::os::unix::io::RawFd>;

    /// Wait until the socket accepts more data. Only used by the zero-copy
    /// path, which writes to the fd directly.
    async fn wait_writable(&self) -> std::io::Result<()>;

    /// Raw plain-TCP socket fd for inbound zero-copy `splice()` into a temp
    /// file (`None` on TLS, kTLS, HTTP/2, HTTP/3).
    fn plain_socket_fd(&self) -> Option<std::os::unix::io::RawFd> {
        None
    }

    /// Wait until the plain socket becomes readable for `splice()`.
    async fn wait_readable(&self) -> std::io::Result<()> {
        Err(std::io::ErrorKind::Unsupported.into())
    }

    /// `read` for request body bytes, which go on at once: plain TCP reads
    /// them now (`recv_now`).
    async fn read_now<T: IoBufMut>(&mut self, buf: T) -> monoio::BufResult<usize, T> {
        self.read(buf).await
    }

    /// Drop up to `len` bytes of a discarded body already in the socket,
    /// before the response, as ngx_http_discard_request_body reads what has
    /// arrived. Returns what is left to discard after it.
    fn discard_queued(&mut self, len: u64) -> u64 {
        len
    }

    /// A read of what the socket already holds, without waiting; `None`
    /// when it holds nothing or the transport can't tell (then
    /// `idle_read`). Only io_uring needs it: epoll's next read runs at once
    /// after a read that didn't drain the socket.
    fn read_queued(&mut self, _buf: &mut [u8]) -> Option<std::io::Result<usize>> {
        None
    }

    /// Whether `send_file_body` may take a file body: a plain check, so
    /// that HTTP/1 connections don't pay for the call.
    fn sends_file_bodies(&self) -> bool {
        false
    }

    /// Send a file body itself, when the transport can do better than
    /// `stream_file`'s read-and-write loop: an HTTP/2 stream hands the
    /// bytes to its DATA frames without copying them (#348). `Err`: not
    /// done, use the loop. `aio`: read on that pool. Called only when
    /// `sends_file_bodies`.
    async fn send_file_body(
        &mut self,
        body: phase::FileBody,
        _aio: Option<&'static crate::aio::ThreadPool>,
    ) -> Result<bool, phase::FileBody> {
        Err(body)
    }

    /// Copy what a read would return now into `dst`, leaving it unread:
    /// nginx reads what is there before a body goes unbuffered (#134).
    /// 0 where the transport can't tell (TLS, HTTP/2).
    fn peek_ready(&self, _dst: &mut [u8]) -> usize {
        0
    }

    /// An HTTP/2 stream (`h2::StreamIo`): its request line says `HTTP/2.0`.
    fn h2(&self) -> bool {
        false
    }

    /// For an HTTP/2 stream, the size of its header block as the client
    /// sent it, where nginx's `$request_length` starts there instead of
    /// the HTTP/1.1 head `handle` reads (#409).
    fn h2_header_block(&self) -> Option<u64> {
        None
    }

    /// For an HTTP/2 stream, the largest DATA frame of the response: the
    /// `http2_chunk_size` of the request's location (#594).
    fn set_h2_chunk(&mut self, _chunk: usize) {}

    /// For an HTTP/2 stream, whether its `:authority` and `Host` differ,
    /// which nginx refuses with 400 (#592).
    fn h2_authority_mismatch(&self) -> bool {
        false
    }

    /// For an HTTP/2 stream, the head's lines that aren't fields of the
    /// request as nginx counts them for `max_headers` (#584): the `Host`
    /// made from `:authority`, the joined `Cookie`, `Transfer-Encoding`.
    fn h2_synthetic_lines(&self) -> usize {
        0
    }

    /// For an HTTP/2 stream, its connection's start and the requests it
    /// carried before this one (`$connection_time`, `$connection_requests`).
    fn conn_counters(&self) -> Option<(Instant, u64)> {
        None
    }

    /// Completes once the client has closed the connection (a read would
    /// see EOF), for a response that waits between writes: nginx's
    /// `ngx_http_test_reading` ends the request then (#383). Pending
    /// otherwise, also once bytes arrive (a pipelined request, left for
    /// the next read). Plain TCP and TLS watch the socket, an HTTP/2
    /// stream its reset; other transports never complete.
    async fn peer_closed(&self) {
        std::future::pending::<()>().await
    }

    /// The keep-alive wait for the next request, which may also read its
    /// first bytes into `buf` (from offset 0). By default the readiness
    /// wait of `idle_wait`, after which the caller reads.
    async fn idle_read(
        &mut self,
        buf: Vec<u8>,
        state: &RuntimeState,
        idle: IdleLimits,
        fresh: bool,
        timers: &mut ConnTimers<'_>,
    ) -> (IdleRead, Vec<u8>) {
        let next = if self.idle_wait(state, idle, fresh, timers).await {
            IdleRead::Ready
        } else {
            IdleRead::Close
        };
        (next, buf)
    }
}

/// How a keep-alive wait ended.
pub enum IdleRead {
    /// Drop the connection (timeout, shutdown, reload, a slot needed, EOF).
    Close,
    /// A request may be there: read it.
    Ready,
    /// This many bytes of the next request are already in the buffer.
    Read(usize),
}

impl ConnIo for TcpStream {
    /// The read itself instead of a readiness poll and then a read: one
    /// io_uring operation per keep-alive request instead of two (#145),
    /// like nginx's `c->recv` on a read event.
    async fn idle_read(
        &mut self,
        buf: Vec<u8>,
        state: &RuntimeState,
        idle: IdleLimits,
        fresh: bool,
        timers: &mut ConnTimers<'_>,
    ) -> (IdleRead, Vec<u8>) {
        use monoio::buf::IoBufMut;
        let len = buf.len();
        let (next, buf) =
            read_first_or_shutdown(self, buf.slice_mut(0..len), state, idle, fresh, timers).await;
        (next, buf.map_or_else(Vec::new, |b| b.into_inner()))
    }

    async fn idle_wait(
        &self,
        state: &RuntimeState,
        idle: IdleLimits,
        fresh: bool,
        timers: &mut ConnTimers<'_>,
    ) -> bool {
        wait_readable_or_shutdown(self, state, idle, fresh, timers).await
    }

    fn sendfile_fd(&self) -> Option<std::os::unix::io::RawFd> {
        use std::os::unix::io::AsRawFd;
        Some(self.as_raw_fd())
    }

    async fn wait_writable(&self) -> std::io::Result<()> {
        self.writable(false).await
    }

    fn plain_socket_fd(&self) -> Option<std::os::unix::io::RawFd> {
        use std::os::unix::io::AsRawFd;
        Some(self.as_raw_fd())
    }

    async fn wait_readable(&self) -> std::io::Result<()> {
        self.readable(false).await
    }

    fn peek_ready(&self, dst: &mut [u8]) -> usize {
        use std::os::unix::io::AsRawFd;
        // SAFETY: `dst` is valid for `dst.len()` bytes of writes.
        let n = unsafe {
            libc::recv(
                self.as_raw_fd(),
                dst.as_mut_ptr().cast(),
                dst.len(),
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        n.max(0) as usize
    }

    async fn read_now<T: IoBufMut>(&mut self, buf: T) -> monoio::BufResult<usize, T> {
        recv_now(self, buf).await
    }

    fn discard_queued(&mut self, len: u64) -> u64 {
        use std::os::unix::io::AsRawFd;
        discard_queued_on(self.as_raw_fd(), len)
    }

    fn read_queued(&mut self, buf: &mut [u8]) -> Option<std::io::Result<usize>> {
        use std::os::unix::io::AsRawFd;
        if driver() == Driver::Epoll {
            return None;
        }
        loop {
            // SAFETY: recv writes at most `buf.len()` bytes into `buf`.
            let n = unsafe {
                libc::recv(
                    self.as_raw_fd(),
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n >= 0 {
                return Some(Ok(n as usize));
            }
            let e = std::io::Error::last_os_error();
            match e.kind() {
                std::io::ErrorKind::WouldBlock => return None,
                std::io::ErrorKind::Interrupted => {}
                _ => return Some(Err(e)),
            }
        }
    }

    async fn peer_closed(&self) {
        use std::os::unix::io::AsRawFd;
        loop {
            if self.readable(false).await.is_err() {
                return;
            }
            let mut byte = 0u8;
            // SAFETY: a one-byte peek into our own buffer; MSG_DONTWAIT
            // keeps it from blocking whatever the socket's mode.
            let n = unsafe {
                libc::recv(
                    self.as_raw_fd(),
                    (&raw mut byte).cast(),
                    1,
                    libc::MSG_PEEK | libc::MSG_DONTWAIT,
                )
            };
            match n {
                0 => return,
                // Bytes of a next request: no EOF to see behind them.
                1.. => std::future::pending::<()>().await,
                _ if std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock => {}
                // A reset or another error: the client is gone too.
                _ => return,
            }
        }
    }
}

impl ConnIo for crate::tls::ServerTlsStream<TcpStream> {
    /// The socket read itself, of ciphertext into the stream's own buffer,
    /// instead of a readiness poll and then the read (#145), as plain TCP
    /// does; `Ready` then, and the request read decrypts what came.
    async fn idle_read(
        &mut self,
        buf: Vec<u8>,
        state: &RuntimeState,
        idle: IdleLimits,
        fresh: bool,
        timers: &mut ConnTimers<'_>,
    ) -> (IdleRead, Vec<u8>) {
        if !fresh {
            self.refresh_early_data_flag();
        }
        if self.has_buffered_input() {
            let next = if fresh || idle.min.is_some() || !state.is_shutting_down() {
                IdleRead::Ready
            } else {
                IdleRead::Close
            };
            return (next, buf);
        }
        let ciphertext = self.take_read_buf();
        let (next, ciphertext) =
            read_first_or_shutdown(self.io_mut(), ciphertext, state, idle, fresh, timers).await;
        // A dropped read took the buffer: the next read allocates one.
        self.put_read_buf(ciphertext.unwrap_or_default());
        let next = match next {
            IdleRead::Read(_) => IdleRead::Ready,
            other => other,
        };
        (next, buf)
    }

    async fn idle_wait(
        &self,
        state: &RuntimeState,
        idle: IdleLimits,
        fresh: bool,
        timers: &mut ConnTimers<'_>,
    ) -> bool {
        if self.has_buffered_input() {
            return fresh || idle.min.is_some() || !state.is_shutting_down();
        }
        wait_readable_or_shutdown(self.io(), state, idle, fresh, timers).await
    }

    fn sendfile_fd(&self) -> Option<std::os::unix::io::RawFd> {
        None
    }

    async fn wait_writable(&self) -> std::io::Result<()> {
        Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
    }

    /// The TCP socket under the TLS, as nginx checks a TLS client: on the
    /// raw fd (#489). Bytes there don't end the watch as they do on plain
    /// TCP, since a client that closes cleanly sends a close_notify alert
    /// ahead of its FIN; `POLLRDHUP` sees the FIN behind them, as nginx's
    /// `EPOLLRDHUP` does. What the stream and the socket hold stays for
    /// the next read.
    async fn peer_closed(&self) {
        fin_behind_records(self.io()).await
    }
}

/// `peer_closed` of a TLS connection: the FIN on its socket.
async fn fin_behind_records(io: &TcpStream) {
    use std::os::unix::io::AsRawFd;
    loop {
        if io.readable(false).await.is_err() {
            return;
        }
        let mut fd = libc::pollfd {
            fd: io.as_raw_fd(),
            events: libc::POLLIN | libc::POLLRDHUP,
            revents: 0,
        };
        // SAFETY: one pollfd of our own; a zero timeout doesn't wait.
        let n = unsafe { libc::poll(&mut fd, 1, 0) };
        if n > 0 && fd.revents & (libc::POLLRDHUP | libc::POLLHUP | libc::POLLERR) != 0 {
            return;
        }
        if n != 0 {
            // Bytes and no FIN yet: the readiness wait would complete
            // at once again, so look again a while later.
            monoio::time::sleep(PEER_RECHECK).await;
        }
    }
}

/// A connection on kernel TLS (#673): the socket takes plaintext and
/// `sendfile`, as plain TCP does; what rustls decrypted before the switch
/// is read first.
impl ConnIo for crate::ktls::KtlsStream {
    async fn idle_read(
        &mut self,
        mut buf: Vec<u8>,
        state: &RuntimeState,
        idle: IdleLimits,
        fresh: bool,
        timers: &mut ConnTimers<'_>,
    ) -> (IdleRead, Vec<u8>) {
        if self.has_buffered_input() {
            // As `read_first_or_shutdown`: into `buf[..buf.len()]`.
            // SAFETY: `buf` holds `len` initialized bytes to overwrite.
            let n = unsafe { self.take_into(buf.as_mut_ptr(), buf.len()) };
            let next = if n == 0 {
                IdleRead::Close
            } else {
                IdleRead::Read(n)
            };
            return (next, buf);
        }
        // Our KeyUpdate when due; at the record limit without one, closed.
        if let Err(e) = self.ready_to_write()
            && e.kind() != std::io::ErrorKind::WouldBlock
        {
            return (IdleRead::Close, buf);
        }
        use monoio::buf::IoBufMut;
        loop {
            let len = buf.len();
            // A record other than data fails the read: a close_notify
            // closes, a KeyUpdate is taken and the wait goes on.
            let (next, returned) = read_first_or_shutdown(
                self.io_mut(),
                buf.slice_mut(0..len),
                state,
                idle,
                fresh,
                timers,
            )
            .await;
            let Some(returned) = returned else {
                return (next, Vec::new());
            };
            buf = returned.into_inner();
            if !matches!(next, IdleRead::Close) || !self.idle_control_record() {
                return (next, buf);
            }
        }
    }

    async fn idle_wait(
        &self,
        state: &RuntimeState,
        idle: IdleLimits,
        fresh: bool,
        timers: &mut ConnTimers<'_>,
    ) -> bool {
        if self.has_buffered_input() {
            return fresh || !state.is_shutting_down();
        }
        wait_readable_or_shutdown(self.io(), state, idle, fresh, timers).await
    }

    fn sendfile_fd(&self) -> Option<std::os::unix::io::RawFd> {
        use std::os::unix::io::AsRawFd;
        Some(self.io().as_raw_fd())
    }

    async fn wait_writable(&self) -> std::io::Result<()> {
        self.io().writable(false).await
    }

    async fn peer_closed(&self) {
        fin_behind_records(self.io()).await
    }
}

/// How often a TLS client with bytes waiting in its socket is checked for
/// the FIN behind them (`peer_closed`).
const PEER_RECHECK: Duration = Duration::from_millis(100);

/// A plain TCP connection whose first bytes are already read: plain HTTP
/// sent to an `ssl` port, read by the TLS acceptor (#384). Those bytes
/// come first, then the socket's.
pub(crate) struct Preread {
    io: TcpStream,
    read: Vec<u8>,
    pos: usize,
}

impl Preread {
    pub(crate) fn new(io: TcpStream, read: Vec<u8>) -> Self {
        Preread { io, read, pos: 0 }
    }

    fn has_pending(&self) -> bool {
        self.pos < self.read.len()
    }

    /// Copy what is left of the read bytes to `dst`, as far as it fits.
    ///
    /// # Safety
    /// `dst` is valid for writes of `len` bytes.
    unsafe fn take_into(&mut self, dst: *mut u8, len: usize) -> usize {
        let n = (self.read.len() - self.pos).min(len);
        // SAFETY: `n` bytes from our own buffer into `dst`, which the
        // caller vouches for; the two can't overlap.
        unsafe { std::ptr::copy_nonoverlapping(self.read.as_ptr().add(self.pos), dst, n) };
        self.pos += n;
        n
    }
}

impl AsyncReadRent for Preread {
    async fn read<T: IoBufMut>(&mut self, mut buf: T) -> monoio::BufResult<usize, T> {
        if !self.has_pending() {
            return self.io.read(buf).await;
        }
        // SAFETY: `write_ptr` is valid for `bytes_total` bytes, and the
        // first `n` are initialized once copied.
        unsafe {
            let n = self.take_into(buf.write_ptr(), buf.bytes_total());
            buf.set_init(n);
            (Ok(n), buf)
        }
    }

    async fn readv<T: monoio::buf::IoVecBufMut>(
        &mut self,
        mut buf: T,
    ) -> monoio::BufResult<usize, T> {
        if !self.has_pending() {
            return self.io.readv(buf).await;
        }
        // The first iovec only: a short read, which callers handle.
        // SAFETY: `buf` is owned here and outlives `raw`.
        let res = match unsafe { monoio::buf::RawBuf::new_from_iovec_mut(&mut buf) } {
            Some(raw) => self.read(raw).await.0,
            None => Ok(0),
        };
        if let Ok(n) = res {
            // SAFETY: `n` bytes of the first iovec were just written.
            unsafe { buf.set_init(n) };
        }
        (res, buf)
    }
}

impl AsyncWriteRent for Preread {
    async fn write<T: IoBuf>(&mut self, buf: T) -> monoio::BufResult<usize, T> {
        self.io.write(buf).await
    }

    async fn writev<T: monoio::buf::IoVecBuf>(&mut self, buf: T) -> monoio::BufResult<usize, T> {
        self.io.writev(buf).await
    }

    async fn flush(&mut self) -> std::io::Result<()> {
        self.io.flush().await
    }

    async fn shutdown(&mut self) -> std::io::Result<()> {
        self.io.shutdown().await
    }
}

// SAFETY: a reference to the stream only before the socket's operation,
// which is `TcpStream`'s, on `io` projected without one.
unsafe impl crate::duplex::Duplex for Preread {
    async unsafe fn read_raw<T: IoBufMut>(
        this: std::ptr::NonNull<Self>,
        mut buf: T,
    ) -> monoio::BufResult<usize, T> {
        // SAFETY: valid, and no other reference to it is live
        // (`Duplex::read_raw`); this one ends before the await.
        let s = unsafe { &mut *this.as_ptr() };
        if s.has_pending() {
            // SAFETY: as in `read`.
            unsafe {
                let n = s.take_into(buf.write_ptr(), buf.bytes_total());
                buf.set_init(n);
                return (Ok(n), buf);
            }
        }
        // SAFETY: as above.
        unsafe { TcpStream::read_raw(Self::io_ptr(this), buf) }.await
    }

    unsafe fn write_raw<T: IoBuf>(
        this: std::ptr::NonNull<Self>,
        buf: T,
    ) -> impl std::future::Future<Output = monoio::BufResult<usize, T>> + 'static {
        // SAFETY: the caller's.
        unsafe { TcpStream::write_raw(Self::io_ptr(this), buf) }
    }

    unsafe fn shutdown_raw(
        this: std::ptr::NonNull<Self>,
    ) -> impl std::future::Future<Output = std::io::Result<()>> + 'static {
        // SAFETY: the caller's.
        unsafe { TcpStream::shutdown_raw(Self::io_ptr(this)) }
    }
}

impl Preread {
    /// The socket, projected without a reference to `*this`.
    fn io_ptr(this: std::ptr::NonNull<Self>) -> std::ptr::NonNull<TcpStream> {
        // SAFETY: a field of a valid pointer.
        unsafe { std::ptr::NonNull::new_unchecked(&raw mut (*this.as_ptr()).io) }
    }
}

impl ConnIo for Preread {
    async fn idle_read(
        &mut self,
        mut buf: Vec<u8>,
        state: &RuntimeState,
        idle: IdleLimits,
        fresh: bool,
        timers: &mut ConnTimers<'_>,
    ) -> (IdleRead, Vec<u8>) {
        if !self.has_pending() {
            use monoio::buf::IoBufMut;
            let len = buf.len();
            let (next, buf) = read_first_or_shutdown(
                &mut self.io,
                buf.slice_mut(0..len),
                state,
                idle,
                fresh,
                timers,
            )
            .await;
            return (next, buf.map_or_else(Vec::new, |b| b.into_inner()));
        }
        // As `read_first_or_shutdown`: into `buf[..buf.len()]`.
        // SAFETY: `buf` holds `len` initialized bytes to overwrite.
        let n = unsafe { self.take_into(buf.as_mut_ptr(), buf.len()) };
        (IdleRead::Read(n), buf)
    }

    async fn idle_wait(
        &self,
        state: &RuntimeState,
        idle: IdleLimits,
        fresh: bool,
        timers: &mut ConnTimers<'_>,
    ) -> bool {
        if self.has_pending() {
            return fresh || idle.min.is_some() || !state.is_shutting_down();
        }
        wait_readable_or_shutdown(&self.io, state, idle, fresh, timers).await
    }

    fn sendfile_fd(&self) -> Option<std::os::unix::io::RawFd> {
        use std::os::unix::io::AsRawFd;
        Some(self.io.as_raw_fd())
    }

    async fn wait_writable(&self) -> std::io::Result<()> {
        self.io.writable(false).await
    }
}

/// Upper bound for one `sendfile(2)` call, matching nginx's
/// `sendfile_max_chunk` default (2m since 1.21.4).
const SENDFILE_MAX_CHUNK: usize = 2 * 1024 * 1024;

/// `sendfile on` path for plain TCP: write the response header block, then
/// the file range with `sendfile(2)`, so the body never passes through user
/// space (nginx's `ngx_linux_sendfile_chain`).
///
/// The socket is switched to `O_NONBLOCK` on first use (`nonblocking`
/// remembers that per connection). io_uring ops on the same socket behave
/// the same either way — the kernel arms an internal poll on EAGAIN — so
/// only the direct `send` / `sendfile` calls here see the flag, and they
/// wait for writability instead of blocking the worker.
///
/// Fails on any write error or if the file is shorter than the
/// `Content-Length` already promised, with the bytes that went out (head
/// and file); the caller logs the request and drops the connection.
///
/// `aio`: each `sendfile` runs on that pool (`sendfile_on_pool`).
pub(crate) async fn send_head_and_file<S: ConnIo>(
    stream: &mut S,
    nonblocking: &mut bool,
    head: &[u8],
    body: phase::FileBody,
    mut timer: std::pin::Pin<&mut monoio::time::Sleep>,
    send_timeout: Duration,
    aio: Option<&'static crate::aio::ThreadPool>,
) -> Result<(), u64> {
    use std::os::unix::io::AsRawFd;
    if body.parts.is_some() {
        return Box::pin(send_head_and_parts(
            stream,
            nonblocking,
            head,
            body,
            timer,
            send_timeout,
            aio,
        ))
        .await;
    }
    let Some(sock) = stream.sendfile_fd() else {
        return Err(0);
    };
    if !*nonblocking {
        // SAFETY: fcntl on an fd we own for the connection's lifetime.
        let flags = unsafe { libc::fcntl(sock, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(sock, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(0);
        }
        *nonblocking = true;
    }

    // MSG_MORE holds the header back so the kernel coalesces it with the
    // first file pages instead of pushing a short segment on its own (nginx
    // gets the same effect from `tcp_nopush` + sendfile).
    let mut sent = 0usize;
    while sent < head.len() {
        // SAFETY: the pointer/len pair stays within `head`.
        let n = unsafe {
            libc::send(
                sock,
                head[sent..].as_ptr().cast(),
                head.len() - sent,
                libc::MSG_MORE | libc::MSG_NOSIGNAL,
            )
        };
        if n >= 0 {
            sent += n as usize;
            continue;
        }
        match std::io::Error::last_os_error().kind() {
            std::io::ErrorKind::WouldBlock => {
                // `send_timeout` bounds each wait for the socket to drain,
                // like nginx's timer between two successive sends.
                let ready = with_timeout(timer.as_mut(), send_timeout, stream.wait_writable());
                if !matches!(ready.await, Some(Ok(_))) {
                    return Err(sent as u64);
                }
            }
            std::io::ErrorKind::Interrupted => {}
            _ => return Err(sent as u64),
        }
    }

    if let Some(pool) = aio {
        // Boxed: cold, kept out of every connection's future.
        return Box::pin(sendfile_on_pool(
            stream,
            sock,
            body,
            sent as u64,
            timer,
            send_timeout,
            pool,
        ))
        .await;
    }
    let file = body.fd.as_raw_fd();
    let mut offset = body.offset as libc::off_t;
    let end = offset + body.len as libc::off_t;
    while offset < end {
        let chunk = ((end - offset) as usize).min(SENDFILE_MAX_CHUNK);
        // SAFETY: both fds are open; the kernel advances `offset`.
        let n = unsafe { libc::sendfile(sock, file, &mut offset, chunk) };
        if n > 0 {
            continue;
        }
        if n == 0 {
            // File shrank below the Content-Length we already sent.
            return Err(sent as u64 + (offset as u64 - body.offset));
        }
        match std::io::Error::last_os_error().kind() {
            std::io::ErrorKind::WouldBlock => {
                // `send_timeout` bounds each wait for the socket to drain,
                // like nginx's timer between two successive sends.
                let ready = with_timeout(timer.as_mut(), send_timeout, stream.wait_writable());
                if !matches!(ready.await, Some(Ok(_))) {
                    return Err(sent as u64 + (offset as u64 - body.offset));
                }
            }
            std::io::ErrorKind::Interrupted => {}
            _ => return Err(sent as u64 + (offset as u64 - body.offset)),
        }
    }
    Ok(())
}

/// `send_head_and_file`'s body under `aio threads`, as nginx's
/// `ngx_linux_sendfile_thread`: `sendfile` on the pool, where a page-cache
/// miss blocks a pool thread, not the worker. The socket is non-blocking:
/// EAGAIN waits for room on the worker and posts again. A task outlives
/// a dropped future, so it has its own socket and file descriptors.
#[cold]
async fn sendfile_on_pool<S: ConnIo>(
    stream: &S,
    sock: std::os::unix::io::RawFd,
    body: phase::FileBody,
    head_sent: u64,
    mut timer: std::pin::Pin<&mut monoio::time::Sleep>,
    send_timeout: Duration,
    pool: &'static crate::aio::ThreadPool,
) -> Result<(), u64> {
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
    let start = body.offset;
    let end = body.offset + body.len;
    let mut offset = start;
    // SAFETY: F_DUPFD_CLOEXEC returns a new descriptor or -1.
    let dup = unsafe { libc::fcntl(sock, libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(head_sent);
    }
    // SAFETY: `dup` is ours alone.
    let sock = std::sync::Arc::new(unsafe { OwnedFd::from_raw_fd(dup) });
    let file = std::sync::Arc::new(body.fd);
    while offset < end {
        let chunk = ((end - offset) as usize).min(SENDFILE_MAX_CHUNK);
        let (s, f) = (std::sync::Arc::clone(&sock), std::sync::Arc::clone(&file));
        let res = crate::aio::run(pool, move || {
            let mut off = offset as libc::off_t;
            loop {
                // SAFETY: both descriptors live as long as the task.
                let n = unsafe { libc::sendfile(s.as_raw_fd(), f.as_raw_fd(), &mut off, chunk) };
                if n >= 0 {
                    return Ok(n as u64);
                }
                let err = std::io::Error::last_os_error();
                if err.kind() != std::io::ErrorKind::Interrupted {
                    return Err(err);
                }
            }
        })
        .await;
        match res {
            // The file shrank below the Content-Length already sent.
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => offset += n,
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::WouldBlock => {
                let ready = with_timeout(timer.as_mut(), send_timeout, stream.wait_writable());
                if !matches!(ready.await, Some(Ok(_))) {
                    break;
                }
            }
            _ => break,
        }
    }
    if offset < end {
        return Err(head_sent + (offset - start));
    }
    Ok(())
}

/// `aio threads`: a body small enough to go out with its head
/// (`file::inline_limit` without aio), read on the pool.
#[cold]
pub(crate) async fn read_file_on_pool(
    pool: &'static crate::aio::ThreadPool,
    body: phase::FileBody,
) -> std::io::Result<Vec<u8>> {
    use std::os::unix::io::AsRawFd;
    crate::aio::run(pool, move || {
        let mut buf = vec![0u8; body.len as usize];
        crate::aio::pread_exact(body.fd.as_raw_fd(), &mut buf, body.offset).map(|()| buf)
    })
    .await?
}

/// A file body being streamed: read on the worker, or on an `aio threads`
/// pool, where a task may outlive the stream and so shares the file.
enum BodyFile {
    Local(std::fs::File),
    Pool(
        std::sync::Arc<std::fs::File>,
        &'static crate::aio::ThreadPool,
    ),
}

impl BodyFile {
    fn new(fd: std::os::unix::io::OwnedFd, aio: Option<&'static crate::aio::ThreadPool>) -> Self {
        match aio {
            None => BodyFile::Local(std::fs::File::from(fd)),
            Some(pool) => BodyFile::Pool(std::sync::Arc::new(std::fs::File::from(fd)), pool),
        }
    }
}

/// `read_at` into `buf[..want]` on the pool; `buf` comes back unless the
/// pool refused the task.
#[cold]
async fn read_at_on_pool(
    file: &std::sync::Arc<std::fs::File>,
    pool: &'static crate::aio::ThreadPool,
    buf: &mut Vec<u8>,
    want: usize,
    offset: u64,
) -> std::io::Result<usize> {
    use std::os::unix::fs::FileExt;
    let file = std::sync::Arc::clone(file);
    let mut taken = std::mem::take(buf);
    let (returned, res) = crate::aio::run(pool, move || {
        let res = file.read_at(&mut taken[..want], offset);
        (taken, res)
    })
    .await?;
    *buf = returned;
    res
}

/// `send_head_and_file` for a multipart body (#414): each part's header
/// and range as one head and file, the response head before the first,
/// then the closing boundary, sent without `MSG_MORE` so it isn't held.
/// Each part gets a `dup` of the fd, which `send_head_and_file` closes.
#[cold]
async fn send_head_and_parts<S: ConnIo>(
    stream: &mut S,
    nonblocking: &mut bool,
    head: &[u8],
    body: phase::FileBody,
    mut timer: std::pin::Pin<&mut monoio::time::Sleep>,
    send_timeout: Duration,
    aio: Option<&'static crate::aio::ThreadPool>,
) -> Result<(), u64> {
    let phase::FileParts { parts, trailer } = *body.parts.expect("multipart body");
    let mut sent = 0u64;
    let mut first = Some(head);
    for (part, offset, len) in parts {
        let lead = match first.take() {
            Some(head) => [head, &part].concat(),
            None => part,
        };
        let fd = body.fd.try_clone().map_err(|_| sent)?;
        let range = phase::FileBody {
            fd,
            offset,
            len,
            parts: None,
        };
        send_head_and_file(
            stream,
            nonblocking,
            &lead,
            range,
            timer.as_mut(),
            send_timeout,
            aio,
        )
        .await
        .map_err(|n| sent + n)?;
        sent += lead.len() as u64 + len;
    }
    let len = trailer.len();
    match write_all_now(stream, trailer, len, timer, send_timeout)
        .await
        .0
    {
        Ok(()) => Ok(()),
        Err(n) => Err(sent + n as u64),
    }
}

/// A keep-alive wait's limits: `timeout` ends it (`None`: no limit), and
/// for its first `min` (`keepalive_min_timeout`, #601) shutdown, a reload
/// and a drain don't.
#[derive(Clone, Copy)]
pub(crate) struct IdleLimits {
    pub timeout: Option<Duration>,
    pub min: Option<Duration>,
}

/// A connection's long-lived timers. monoio extends a registered timer
/// lazily when it is moved to a later deadline, so re-arming one of these
/// costs a clock read, where a fresh `sleep`/`timeout` per operation costs
/// a timer-wheel insert and remove. `io` is only ever moved forward on the
/// hot path, by the same client timeouts; `idle` is moved only when it
/// fires before the keep-alive deadline (`arm_idle`). Shutdown, reload and
/// drains wake idle connections directly (#127), so there is no tick.
pub(crate) struct ConnTimers<'a> {
    /// client_header_timeout / client_body_timeout / send_timeout.
    pub io: std::pin::Pin<&'a mut monoio::time::Sleep>,
    /// The keep-alive (or first-request) deadline while idle.
    pub idle: std::pin::Pin<&'a mut monoio::time::Sleep>,
}

/// Run `fut` unless `deadline` passes first, using `timer` (see
/// `ConnTimers`). The operation is polled first, and the timer is armed
/// only once it has to wait: most reads and writes complete on the first
/// poll, and they then cost neither a clock read nor a timer update.
pub(crate) fn with_deadline<F: std::future::Future>(
    timer: std::pin::Pin<&mut monoio::time::Sleep>,
    deadline: monoio::time::Instant,
    fut: F,
) -> Timed<'_, F, impl FnOnce() -> monoio::time::Instant> {
    Timed {
        timer,
        deadline: Some(move || deadline),
        due: None,
        fut,
    }
}

/// `monoio::time::timeout` for an upstream operation, that reads the clock
/// and touches the timer wheel only once `fut` has to wait: a write that
/// the socket takes at once (the request to an upstream, most of the
/// time) costs neither. The timeout runs from that first wait, as nginx
/// arms its timer when a send or read would block.
pub(crate) fn lazy_timeout<F: std::future::Future>(dur: Duration, fut: F) -> LazyTimeout<F> {
    LazyTimeout {
        fut,
        dur,
        sleep: None,
    }
}

/// The future of `lazy_timeout`.
pub(crate) struct LazyTimeout<F> {
    fut: F,
    dur: Duration,
    /// Armed on the first `Pending`.
    sleep: Option<monoio::time::Sleep>,
}

/// `lazy_timeout`'s operation took longer than its duration.
#[derive(Debug)]
pub(crate) struct Elapsed;

impl<F: std::future::Future> std::future::Future for LazyTimeout<F> {
    type Output = Result<F::Output, Elapsed>;

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        use std::task::Poll;
        // SAFETY: neither field is moved out of the pinned struct; `sleep`
        // is only ever set once, in place.
        let this = unsafe { self.get_unchecked_mut() };
        let fut = unsafe { std::pin::Pin::new_unchecked(&mut this.fut) };
        if let Poll::Ready(out) = fut.poll(cx) {
            return Poll::Ready(Ok(out));
        }
        let dur = this.dur;
        let sleep = this.sleep.get_or_insert_with(|| monoio::time::sleep(dur));
        // SAFETY: as above.
        match unsafe { std::pin::Pin::new_unchecked(sleep) }.poll(cx) {
            Poll::Ready(()) => Poll::Ready(Err(Elapsed)),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// `with_deadline` for a timeout that starts when the operation first
/// waits, as nginx arms its timer when a read or send would block.
pub(crate) fn with_timeout<F: std::future::Future>(
    timer: std::pin::Pin<&mut monoio::time::Sleep>,
    timeout: Duration,
    fut: F,
) -> Timed<'_, F, impl FnOnce() -> monoio::time::Instant> {
    Timed {
        timer,
        deadline: Some(move || monoio::time::Instant::now() + timeout),
        due: None,
        fut,
    }
}

/// The future of `with_deadline` / `with_timeout`: `None` when the timer
/// fires first.
pub(crate) struct Timed<'t, F, D> {
    timer: std::pin::Pin<&'t mut monoio::time::Sleep>,
    /// Taken when the timer is armed, on the first `Pending`.
    deadline: Option<D>,
    /// The operation's own deadline, once armed: the timer may be due a
    /// little earlier (kept from the previous operation).
    due: Option<monoio::time::Instant>,
    fut: F,
}

/// How much earlier than an operation's deadline the connection's timer
/// may stay set, rather than being moved for every read and write.
const TIMER_SLACK: Duration = Duration::from_secs(1);

impl<F, D> std::future::Future for Timed<'_, F, D>
where
    F: std::future::Future,
    D: FnOnce() -> monoio::time::Instant,
{
    type Output = Option<F::Output>;

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        use std::task::Poll;
        // SAFETY: `fut` is structurally pinned: it is never moved out of
        // `self`, and `Timed` has no `Drop` impl or `Unpin` impl of its own.
        let this = unsafe { self.get_unchecked_mut() };
        let fut = unsafe { std::pin::Pin::new_unchecked(&mut this.fut) };
        if let Poll::Ready(out) = fut.poll(cx) {
            return Poll::Ready(Some(out));
        }
        if let Some(deadline) = this.deadline.take() {
            let due = deadline();
            this.due = Some(due);
            let set = this.timer.deadline();
            if !this.timer.is_elapsed() && set <= due && set + TIMER_SLACK >= due {
                // Still set (and polled by this connection) for a moment
                // before `due`: an early fire is re-armed below.
                return Poll::Pending;
            }
            this.timer.as_mut().reset(due);
        }
        if this.timer.as_mut().poll(cx).is_ready() {
            match this.due {
                Some(due) if monoio::time::Instant::now() < due => {
                    this.timer.as_mut().reset(due);
                    if this.timer.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(None);
                    }
                }
                _ => return Poll::Ready(None),
            }
        }
        Poll::Pending
    }
}

/// A socket read for bytes that go on at once (a relayed or request body):
/// under io_uring a `recv(MSG_DONTWAIT)` now, waiting for readability only
/// when the socket is empty (#757). An io_uring read copies in the kernel
/// among the other connections' ops, and the bytes are out of the cache
/// when they are written on: a 1 MiB proxied response took 14k LLC misses
/// instead of 1.5k. epoll's read already runs at once.
pub(crate) async fn recv_now<T: IoBufMut>(
    sock: &mut TcpStream,
    mut buf: T,
) -> monoio::BufResult<usize, T> {
    use std::os::unix::io::AsRawFd;
    if driver() == Driver::Epoll {
        return sock.read(buf).await;
    }
    loop {
        // SAFETY: recv writes at most `bytes_total` bytes at `write_ptr`.
        let n = unsafe {
            libc::recv(
                sock.as_raw_fd(),
                buf.write_ptr().cast(),
                buf.bytes_total(),
                libc::MSG_DONTWAIT,
            )
        };
        if n >= 0 {
            // SAFETY: recv initialized the first `n` bytes.
            unsafe { buf.set_init(n as usize) };
            return (Ok(n as usize), buf);
        }
        let e = std::io::Error::last_os_error();
        match e.kind() {
            std::io::ErrorKind::WouldBlock => {
                if let Err(e) = sock.readable(false).await {
                    return (Err(e), buf);
                }
            }
            std::io::ErrorKind::Interrupted => {}
            _ => return (Err(e), buf),
        }
    }
}

/// `ConnIo::discard_queued` on a socket: `recv(MSG_DONTWAIT)` until `len`
/// bytes are gone or the socket is empty; an EOF or error is left to the
/// discard after the response. Read now, while they are fresh, they cost
/// less than after the response (#757: on io_uring, a trip through the ring).
#[inline(never)]
fn discard_queued_on(fd: std::os::unix::io::RawFd, mut len: u64) -> u64 {
    let mut buf = super::take_body_buffer(DISCARD_CHUNK);
    while len > 0 {
        let want = len.min(buf.capacity() as u64) as usize;
        // SAFETY: recv writes at most `want` <= capacity bytes into `buf`.
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), want, libc::MSG_DONTWAIT) };
        if n > 0 {
            len -= n as u64;
        } else if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
        {
            continue;
        } else {
            break;
        }
    }
    drop(super::PooledBody(buf));
    len
}

/// A response: `write_all_now` after a request whose body was read from
/// the socket, else `write_all_timed`. Answering a body request at once
/// spares it a trip through the ring, which cost `proxy_post_64k` about 9%
/// (#289); other responses are cheaper batched in the ring. Both loops are
/// here rather than behind a call: a nested future cost ~130 instructions
/// per `proxy_hello` request.
pub(crate) async fn write_response<S: ConnIo>(
    stream: &mut S,
    mut buf: Vec<u8>,
    len: usize,
    mut timer: std::pin::Pin<&mut monoio::time::Sleep>,
    timeout: Duration,
    after_body: bool,
) -> (Result<(), usize>, Vec<u8>) {
    let sock = match after_body {
        true => stream.sendfile_fd(),
        false => None,
    };
    let Some(sock) = sock else {
        // `write_all_timed`.
        let mut written = 0;
        while written < len {
            let slice = buf.slice(written..len);
            let Some((res, slice)) =
                with_timeout(timer.as_mut(), timeout, stream.write(slice)).await
            else {
                return (Err(written), Vec::new());
            };
            buf = slice.into_inner();
            match res {
                Ok(n) if n > 0 => written += n,
                _ => return (Err(written), buf),
            }
        }
        return (Ok(()), buf);
    };
    let mut sent = 0usize;
    while sent < len {
        // SAFETY: the pointer/len pair stays within `buf[..len]`.
        let r = unsafe {
            libc::send(
                sock,
                buf[sent..len].as_ptr().cast(),
                len - sent,
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        };
        if r > 0 {
            sent += r as usize;
            continue;
        }
        if r == 0 {
            return (Err(sent), buf);
        }
        match std::io::Error::last_os_error().kind() {
            std::io::ErrorKind::WouldBlock => {
                let ready = with_timeout(timer.as_mut(), timeout, stream.wait_writable());
                if !matches!(ready.await, Some(Ok(_))) {
                    return (Err(sent), buf);
                }
            }
            std::io::ErrorKind::Interrupted => {}
            _ => return (Err(sent), buf),
        }
    }
    (Ok(()), buf)
}

/// `write_all_timed`, but on plain TCP the bytes go out at once with
/// `send(MSG_DONTWAIT)`, while they are still in the cache from being
/// read; it waits for writability only when the socket is full (#247).
/// An io_uring write would run at the next submit, after other
/// connections' reads have pushed them out. TLS and HTTP/2 use the
/// io_uring write.
pub(crate) async fn write_all_now<S: ConnIo>(
    stream: &mut S,
    buf: Vec<u8>,
    len: usize,
    timer: std::pin::Pin<&mut monoio::time::Sleep>,
    timeout: Duration,
) -> (Result<(), usize>, Vec<u8>) {
    write_response(stream, buf, len, timer, timeout, true).await
}

/// `write_all` with nginx's `send_timeout`: the connection is given up
/// when one write makes no progress for `timeout`. nginx re-arms the timer
/// after every partial send, so a slow but steady client may take longer
/// than `timeout` in total. Writes `buf[..len]`; on a timeout the buffer
/// is dropped with the write and an empty one comes back. A write that
/// fails says how many bytes went out (nginx's `c->sent`, for the log).
pub(crate) async fn write_all_timed<S: monoio::io::AsyncWriteRent>(
    stream: &mut S,
    mut buf: Vec<u8>,
    len: usize,
    mut timer: std::pin::Pin<&mut monoio::time::Sleep>,
    timeout: Duration,
) -> (Result<(), usize>, Vec<u8>) {
    let mut written = 0;
    while written < len {
        let slice = buf.slice(written..len);
        let Some((res, slice)) = with_timeout(timer.as_mut(), timeout, stream.write(slice)).await
        else {
            return (Err(written), Vec::new());
        };
        buf = slice.into_inner();
        match res {
            Ok(n) if n > 0 => written += n,
            _ => return (Err(written), buf),
        }
    }
    (Ok(()), buf)
}

/// nginx's `lingering_time` default: how long a lingering close, or the
/// discard of a body after the response, reads in all.
pub(crate) const LINGERING_TIME: Duration = Duration::from_secs(30);
/// nginx's `lingering_timeout` default: how long such a read waits.
pub(crate) const LINGERING_TIMEOUT: Duration = Duration::from_secs(5);

/// nginx's lingering close (`ngx_http_set_lingering_close`): after an
/// early answer the client may still be sending the request body, and
/// closing a socket with unread input makes the kernel reset the
/// connection — the client can then lose the response. Stop writing, read
/// and discard until the client is done (EOF), at most `lingering_timeout`
/// (5 s) per read and `lingering_time` (30 s) in total, then close.
pub(crate) async fn lingering_close<S: ConnIo>(stream: &mut S, buf: &mut Vec<u8>) {
    let _ = monoio::io::AsyncWriteRent::shutdown(stream).await;
    let deadline = Instant::now() + LINGERING_TIME;
    let mut scratch = std::mem::take(buf);
    scratch.clear();
    scratch.reserve(16 * 1024);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match monoio::time::timeout(left.min(LINGERING_TIMEOUT), stream.read(scratch)).await {
            Ok((Ok(n), returned)) if n > 0 => {
                scratch = returned;
                scratch.clear();
            }
            Ok((_, returned)) => {
                scratch = returned;
                break;
            }
            // Timed out: the buffer went with the read.
            Err(_) => {
                scratch = Vec::new();
                break;
            }
        }
    }
    scratch.clear();
    *buf = scratch;
}

/// nginx's `limit_rate` pacing (`ngx_http_write_filter`): past
/// `limit_rate_after` bytes the response may have sent at most
/// `rate * (elapsed + 1 s)` more, so writes wait for that.
pub(crate) struct Pacer {
    rate: u64,
    after: u64,
    start: Instant,
    sent: u64,
}

impl Pacer {
    /// `None` for an unlimited response (rate 0), the common case.
    pub(crate) fn new(rate: u64, after: u64, start: Instant) -> Option<Pacer> {
        (rate > 0).then_some(Pacer {
            rate,
            after,
            start,
            sent: 0,
        })
    }

    /// How many of `want` bytes may go now, or how long to wait first.
    fn next(&self, want: usize) -> Result<usize, Duration> {
        let elapsed_ms = self.start.elapsed().as_millis() as u64;
        let allowed = self
            .after
            .saturating_add(self.rate.saturating_mul(elapsed_ms + 1000) / 1000);
        if self.sent < allowed {
            // Small writes keep the pace even, as nginx's `limit`.
            let step = self.rate.clamp(1, 64 * 1024);
            return Ok(((allowed - self.sent).min(step) as usize).min(want));
        }
        let over = self.sent - allowed + 1;
        let wait_ms = (over.saturating_mul(1000)).div_ceil(self.rate).max(1);
        Err(Duration::from_millis(wait_ms))
    }
}

/// `write_all_timed` under `limit_rate`. A client that closes while the
/// response waits for its next write ends it then, not at that write
/// (`ConnIo::peer_closed`).
pub(crate) async fn write_all_paced<S: ConnIo>(
    stream: &mut S,
    mut buf: Vec<u8>,
    len: usize,
    pacer: &mut Pacer,
    mut timer: std::pin::Pin<&mut monoio::time::Sleep>,
    timeout: Duration,
) -> (Result<(), usize>, Vec<u8>) {
    let mut written = 0;
    while written < len {
        let n = match pacer.next(len - written) {
            Ok(n) => n,
            Err(wait) => {
                // Boxed: TLS's watch inline would grow the response
                // writers' futures for every response, paced or not.
                let closed = monoio::select! {
                    _ = monoio::time::sleep(wait) => false,
                    _ = Box::pin(stream.peer_closed()) => true,
                };
                if closed {
                    return (Err(written), buf);
                }
                continue;
            }
        };
        let slice = buf.slice(written..written + n);
        let Some((res, slice)) = with_timeout(timer.as_mut(), timeout, stream.write(slice)).await
        else {
            return (Err(written), Vec::new());
        };
        buf = slice.into_inner();
        match res {
            Ok(n) if n > 0 => {
                written += n;
                pacer.sent += n as u64;
            }
            _ => return (Err(written), buf),
        }
    }
    (Ok(()), buf)
}

/// Fails with the body bytes that went out. `aio`: the reads run on that
/// pool.
pub(crate) async fn stream_file<S: ConnIo>(
    stream: &mut S,
    body: phase::FileBody,
    mut timer: std::pin::Pin<&mut monoio::time::Sleep>,
    send_timeout: Duration,
    mut pacer: Option<&mut Pacer>,
    aio: Option<&'static crate::aio::ThreadPool>,
) -> Result<(), u64> {
    if body.parts.is_some() {
        return Box::pin(stream_parts(stream, body, timer, send_timeout, pacer, aio)).await;
    }
    // The fd is owned by `body` and was already opened + contained by the
    // resolver; wrap it into `std::fs::File` so we get Seek/Read without
    // duplicating the fd. Dropping `file` at the end closes the fd.
    // Positional reads: the fd may be a `dup` of an `alias` file's anchor,
    // whose file offset is shared with every other dup of it.
    use std::os::unix::fs::FileExt;
    let file = BodyFile::new(body.fd, aio);
    let mut offset = body.offset;
    let mut remaining = body.len;
    let chunk = body.len.clamp(1, 65_536) as usize;
    let mut buf: Vec<u8> = vec![0u8; chunk];
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let read = match &file {
            BodyFile::Local(file) => file.read_at(&mut buf[..want], offset),
            BodyFile::Pool(file, pool) => {
                Box::pin(read_at_on_pool(file, pool, &mut buf, want, offset)).await
            }
        };
        let n = match read {
            Ok(0) | Err(_) => return Err(body.len - remaining),
            Ok(n) => n,
        };
        offset += n as u64;
        let (res, returned) = match pacer.as_deref_mut() {
            Some(pacer) => {
                write_all_paced(
                    stream,
                    std::mem::take(&mut buf),
                    n,
                    pacer,
                    timer.as_mut(),
                    send_timeout,
                )
                .await
            }
            // Plain TCP: at once, while the chunk is still in the cache
            // (`write_all_now`, #247).
            None => {
                write_all_now(
                    stream,
                    std::mem::take(&mut buf),
                    n,
                    timer.as_mut(),
                    send_timeout,
                )
                .await
            }
        };
        buf = returned;
        if let Err(n) = res {
            return Err(body.len - remaining + n as u64);
        }
        remaining -= n as u64;
    }
    Ok(())
}

/// `stream_file` for a multipart body (#414): each part's header, its
/// range (through `stream_file`, on a `dup` of the fd), then the closing
/// boundary.
#[cold]
async fn stream_parts<S: ConnIo>(
    stream: &mut S,
    body: phase::FileBody,
    mut timer: std::pin::Pin<&mut monoio::time::Sleep>,
    send_timeout: Duration,
    mut pacer: Option<&mut Pacer>,
    aio: Option<&'static crate::aio::ThreadPool>,
) -> Result<(), u64> {
    let phase::FileParts { parts, trailer } = *body.parts.expect("multipart body");
    let mut sent = 0u64;
    let pieces = parts
        .into_iter()
        .map(|(part, offset, len)| (part, Some((offset, len))))
        .chain(std::iter::once((trailer, None)));
    for (bytes, range) in pieces {
        let n = bytes.len();
        let res = match pacer.as_deref_mut() {
            Some(pacer) => {
                write_all_paced(stream, bytes, n, pacer, timer.as_mut(), send_timeout)
                    .await
                    .0
            }
            None => {
                write_all_now(stream, bytes, n, timer.as_mut(), send_timeout)
                    .await
                    .0
            }
        };
        res.map_err(|k| sent + k as u64)?;
        sent += n as u64;
        let Some((offset, len)) = range else {
            continue;
        };
        let range = phase::FileBody {
            fd: body.fd.try_clone().map_err(|_| sent)?,
            offset,
            len,
            parts: None,
        };
        stream_file(
            stream,
            range,
            timer.as_mut(),
            send_timeout,
            pacer.as_deref_mut(),
            aio,
        )
        .await
        .map_err(|k| sent + k)?;
        sent += len;
    }
    Ok(())
}

/// `stream_file` through the gzip filter: the file is read in 64 KiB
/// blocks, compressed, and sent as HTTP/1.1 chunks (or raw for HTTP/1.0,
/// where the connection closes after). Returns the bytes written, or
/// those that went out before an error or a file shorter than its stat
/// said. `last_chunk`: end the chunks (off when trailers follow).
pub(crate) async fn stream_file_gzip<S: monoio::io::AsyncWriteRent>(
    stream: &mut S,
    body: phase::FileBody,
    gzip: super::gzip::GzipStream,
    mut timer: std::pin::Pin<&mut monoio::time::Sleep>,
    send_timeout: Duration,
    last_chunk: bool,
    aio: Option<&'static crate::aio::ThreadPool>,
) -> Result<u64, u64> {
    use std::os::unix::fs::FileExt;
    let file = BodyFile::new(body.fd, aio);
    let mut deflater = super::gzip::Deflater::new(gzip);
    let mut offset = body.offset;
    let mut remaining = body.len;
    let block = body.len.clamp(1, 65_536) as usize;
    // Pooled buffers (see `gzip::BUFFER_POOL`): grown once, kept.
    let mut input = std::mem::take(&mut deflater.input);
    if input.len() < block {
        input.resize(block, 0);
    }
    // Room for the chunk-size line in front of the compressed bytes.
    const PREFIX: usize = 10;
    let mut out = std::mem::take(&mut deflater.out);
    out.reserve(PREFIX + block.min(16_384));
    let mut sent = 0u64;
    let result = loop {
        let n = if remaining == 0 {
            0
        } else {
            let want = remaining.min(block as u64) as usize;
            let read = match &file {
                BodyFile::Local(file) => file.read_at(&mut input[..want], offset),
                BodyFile::Pool(file, pool) => {
                    Box::pin(read_at_on_pool(file, pool, &mut input, want, offset)).await
                }
            };
            match read {
                Ok(0) | Err(_) => break Err(sent),
                Ok(n) => n,
            }
        };
        offset += n as u64;
        remaining -= n as u64;
        out.clear();
        out.resize(PREFIX, 0);
        deflater.push(&input[..n], &mut out, remaining == 0);
        let data_len = out.len() - PREFIX;
        let start = if gzip.chunked && data_len > 0 {
            // "<hex>\r\n" right before the data, "\r\n" after it.
            let digits = (usize::BITS - data_len.leading_zeros()).div_ceil(4).max(1) as usize;
            let start = PREFIX - (digits + 2);
            for i in 0..digits {
                let nibble = (data_len >> (4 * (digits - 1 - i))) & 0xf;
                out[start + i] = b"0123456789abcdef"[nibble];
            }
            out[PREFIX - 2..PREFIX].copy_from_slice(b"\r\n");
            out.extend_from_slice(b"\r\n");
            start
        } else {
            PREFIX
        };
        if remaining == 0 && gzip.chunked && last_chunk {
            out.extend_from_slice(b"0\r\n\r\n");
        }
        if out.len() > start {
            // Shift so the write starts at the chunk line (a few KiB).
            out.drain(..start);
            let len = out.len();
            let (res, returned) = write_all_timed(
                stream,
                std::mem::take(&mut out),
                len,
                timer.as_mut(),
                send_timeout,
            )
            .await;
            out = returned;
            if let Err(n) = res {
                break Err(sent + n as u64);
            }
            sent += len as u64;
        }
        if remaining == 0 {
            break Ok(sent);
        }
    };
    deflater.input = input;
    deflater.out = out;
    result
}

/// Outcome of decoding a chunked request body.
pub(crate) struct ChunkedBody {
    /// Bytes consumed from the caller's `initial` buffer (the slice we
    /// were handed at body-start). Used to advance `read_start` for the
    /// keep-alive resumption path.
    pub(crate) consumed_initial: usize,
    /// Total raw chunked bytes — chunk sizes, data, CRLFs, trailers — for
    /// `$request_length` accounting.
    pub(crate) raw_consumed: u64,
    /// Bytes that were read from the socket past the chunked terminator.
    /// These belong to the next pipelined request and are spliced back
    /// into the worker's read buffer by the caller.
    pub(crate) pipelined_tail: Vec<u8>,
}

/// Why a chunked body was refused.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ChunkedBodyError {
    /// Over the size limit: 413, as nginx.
    TooLarge,
    /// Malformed framing, a line or trailer block too long, or a failed
    /// temp-file write: 400.
    Invalid,
    /// The input ended (or the read failed) before the body did: from a
    /// connection, a client gone; from `chunked_in_buffer`, a body still
    /// to come.
    Ended,
    /// `client_body_timeout` between reads (#858).
    TimedOut,
}

/// A connection with nothing more to read, for `chunked_in_buffer`.
struct NoMoreInput;

impl AsyncReadRent for NoMoreInput {
    async fn read<T: monoio::buf::IoBufMut>(&mut self, buf: T) -> monoio::BufResult<usize, T> {
        (Ok(0), buf)
    }

    async fn readv<T: monoio::buf::IoVecBufMut>(&mut self, buf: T) -> monoio::BufResult<usize, T> {
        (Ok(0), buf)
    }
}

/// A chunked body nothing reads, as far as it came with the head: nginx's
/// discard parses that before it answers (ngx_http_discard_request_body_filter),
/// a framing error being a 400 then. `Ok` when the whole body is there,
/// `Err(Ended)` when more is to come (`discard_chunked_body` reads it after
/// the response), `Err(Invalid)` for a malformed one. No reads, so the
/// timer is only armed.
pub(crate) async fn chunked_in_buffer(
    initial: &[u8],
    timer: std::pin::Pin<&mut monoio::time::Sleep>,
) -> Result<ChunkedBody, ChunkedBodyError> {
    read_chunked_request_body(
        &mut NoMoreInput,
        initial,
        u64::MAX,
        None::<&mut BodySink<'_>>,
        timer,
        LINGERING_TIMEOUT,
    )
    .await
}

/// The rest of a chunked body nothing reads, after the response, from
/// `initial` (all of it already read) on: read and dropped under nginx's
/// `lingering_timeout` per read and `lingering_time` in all, as its discard
/// does then. The bytes read past it, which start the next request, or
/// `None`: the connection closes.
pub(crate) async fn discard_chunked_body<S: AsyncReadRent>(
    stream: &mut S,
    initial: &[u8],
    timer: std::pin::Pin<&mut monoio::time::Sleep>,
) -> Option<Vec<u8>> {
    let read = read_chunked_request_body(
        stream,
        initial,
        u64::MAX,
        None::<&mut BodySink<'_>>,
        timer,
        LINGERING_TIMEOUT,
    );
    match monoio::time::timeout(LINGERING_TIME, read).await {
        Ok(Ok(body)) => Some(body.pipelined_tail),
        _ => None,
    }
}

/// Maximum length of any single chunk-size or trailer line, including the
/// terminating CRLF. nginx caps the chunk size line at
/// `NGX_HTTP_PARSE_LARGE_CLIENT_HEADER` (8 KiB by default); we use the
/// same. Without this cap a peer can withhold the CRLF and force `raw`
/// to grow unboundedly.
pub(crate) const MAX_CHUNK_LINE_BYTES: usize = 8192;

/// Maximum trailer block size in bytes. Bounds total trailer-line growth.
pub(crate) const MAX_TRAILER_BLOCK_BYTES: usize = 16 * 1024;

/// The buffer a discarded body is read into and dropped.
const DISCARD_CHUNK: usize = 16 * 1024;

/// Read `len` more bytes of a body nothing will read and drop them, through
/// one small pooled buffer (nginx's ngx_http_read_discarded_request_body):
/// no body-sized buffer is held per request (#289). `false` on EOF, an
/// error or `client_body_timeout`.
pub(crate) async fn discard_request_body<S: ConnIo>(
    stream: &mut S,
    mut len: u64,
    mut timer: std::pin::Pin<&mut monoio::time::Sleep>,
    read_timeout: Duration,
) -> bool {
    use monoio::buf::IoBufMut;
    if len == 0 {
        return true;
    }
    let mut buf = super::take_body_buffer(DISCARD_CHUNK);
    let ok = loop {
        // Never past the body, so a pipelined request isn't consumed.
        let want = len.min(DISCARD_CHUNK as u64) as usize;
        let slice = std::mem::take(&mut buf).slice_mut(0..want);
        let Some((res, returned)) =
            with_timeout(timer.as_mut(), read_timeout, stream.read_now(slice)).await
        else {
            break false;
        };
        buf = returned.into_inner();
        match res {
            Ok(0) | Err(_) => break false,
            Ok(n) => {
                len -= n as u64;
                if len == 0 {
                    break true;
                }
            }
        }
    };
    drop(super::PooledBody(buf));
    ok
}

/// Why a request body stopped coming before its end (#866).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BodyCut {
    /// `client_body_timeout`: nginx logs 408.
    TimedOut,
    /// The client closed, or the read failed: 400 and an `[info]` line.
    Closed,
    /// The temp file failed (logged where it did).
    Failed,
}

thread_local! {
    /// Worker-local nonblocking kernel pipe `(read_fd, write_fd)` used by
    /// `read_body_past_buffer` to `splice()` large plain-TCP request bodies
    /// directly from the socket sk_buff into the temp file without copying
    /// bytes through userspace (#289).
    static SPLICE_PIPE: RefCell<Option<(std::os::fd::RawFd, std::os::fd::RawFd)>> =
        const { RefCell::new(None) };
}

const SPLICE_CHUNK_MAX: usize = 256 * 1024;

fn get_or_open_splice_pipe() -> Option<(std::os::fd::RawFd, std::os::fd::RawFd)> {
    SPLICE_PIPE.with(|cell| {
        let mut slot = cell.borrow_mut();
        if let Some(pair) = *slot {
            return Some(pair);
        }
        let mut fds = [0i32; 2];
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if rc != 0 {
            return None;
        }
        unsafe {
            let _ = libc::fcntl(fds[1], libc::F_SETPIPE_SZ, SPLICE_CHUNK_MAX as libc::c_int);
        }
        let pair = (fds[0], fds[1]);
        *slot = Some(pair);
        Some(pair)
    })
}

fn reset_splice_pipe() {
    SPLICE_PIPE.with(|cell| {
        if let Some((r, w)) = cell.borrow_mut().take() {
            unsafe {
                libc::close(r);
                libc::close(w);
            }
        }
    });
}

/// The rest of a body that has grown past `client_body_buffer_size`
/// (`buffer`), through `splice()` into the temp file on plain TCP or a pooled
/// read buffer (#289).
#[cold]
pub(crate) async fn read_body_past_buffer<S: ConnIo>(
    stream: &mut S,
    sink: &mut BodySink<'_>,
    cl: u64,
    buffer: u64,
    started: monoio::time::Instant,
    mut timer: std::pin::Pin<&mut monoio::time::Sleep>,
    read_timeout: Duration,
) -> Result<(), BodyCut> {
    use monoio::buf::IoBufMut;
    let chunk_size = (buffer as usize).clamp(4096, 64 * 1024);
    let mut spill_timer = std::pin::pin!(monoio::time::sleep_until(started + BODY_IN_MEMORY_FOR));
    if sink.must_spill() && !sink.spill() {
        return Err(BodyCut::Failed);
    }
    let mut splice_supported = stream.plain_socket_fd().is_some();
    let mut chunk = Vec::new();
    let ok = loop {
        if sink.len() >= cl {
            break Ok(());
        }
        // Zero-copy kernel `splice(sock -> pipe -> temp_file)` fast path once spilled on plain TCP.
        if splice_supported
            && let (Some(sock_fd), Some(file_fd)) = (stream.plain_socket_fd(), sink.spilled_fd())
            && let Some((pipe_r, pipe_w)) = get_or_open_splice_pipe()
        {
            let want = (cl - sink.len()).min(SPLICE_CHUNK_MAX as u64) as usize;
            let flags = libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK;
            let rc = unsafe {
                libc::splice(
                    sock_fd,
                    std::ptr::null_mut(),
                    pipe_w,
                    std::ptr::null_mut(),
                    want,
                    flags,
                )
            };
            if rc > 0 {
                let mut rem = rc as usize;
                let mut write_failed = false;
                while rem > 0 {
                    let w = unsafe {
                        libc::splice(
                            pipe_r,
                            std::ptr::null_mut(),
                            file_fd,
                            std::ptr::null_mut(),
                            rem,
                            flags,
                        )
                    };
                    if w > 0 {
                        rem -= w as usize;
                        sink.advance_spilled_len(w as u64);
                    } else if w < 0
                        && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
                    {
                        continue;
                    } else {
                        write_failed = true;
                        break;
                    }
                }
                if write_failed {
                    reset_splice_pipe();
                    sink.discard_spilled();
                    break Err(BodyCut::Failed);
                }
                continue;
            } else if rc == 0 {
                break Err(BodyCut::Closed);
            } else {
                let err = std::io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::EINTR) => continue,
                    Some(libc::EAGAIN) => {
                        match with_timeout(timer.as_mut(), read_timeout, stream.wait_readable())
                            .await
                        {
                            Some(Ok(())) => continue,
                            Some(Err(_)) => break Err(BodyCut::Closed),
                            None => break Err(BodyCut::TimedOut),
                        }
                    }
                    Some(libc::EINVAL | libc::ENOSYS) => {
                        splice_supported = false;
                    }
                    _ => break Err(BodyCut::Closed),
                }
            }
        }

        if chunk.capacity() < chunk_size {
            drop(super::PooledBody(std::mem::take(&mut chunk)));
            chunk = super::take_body_buffer(chunk_size);
        }
        let want = (cl - sink.len()).min(chunk_size as u64) as usize;
        chunk.clear();
        let slice = std::mem::take(&mut chunk).slice_mut(0..want);
        let mut read = std::pin::pin!(stream.read_now(slice));
        let mut done = None;
        if sink.past_buffer() {
            monoio::select! {
                r = &mut read => done = Some(r),
                _ = spill_timer.as_mut() => {
                    if !sink.spill() {
                        break Err(BodyCut::Failed);
                    }
                }
            }
        }
        // client_body_timeout between reads.
        let (res, returned) = match done {
            Some(r) => r,
            None => match with_timeout(timer.as_mut(), read_timeout, read).await {
                Some(r) => r,
                None => break Err(BodyCut::TimedOut),
            },
        };
        chunk = returned.into_inner();
        match res {
            Ok(0) | Err(_) => break Err(BodyCut::Closed),
            Ok(n) => {
                if !sink.extend(&chunk[..n]) {
                    break Err(BodyCut::Failed);
                }
            }
        }
    };
    drop(super::PooledBody(chunk));
    ok
}

/// Where a decoded chunked request body goes: memory and a temp file
/// (`BodySink`), or the proxy as it comes (#134).
pub(crate) trait ChunkSink {
    fn len(&self) -> u64;
    /// `false`: the body can't be kept.
    async fn put(&mut self, data: &[u8]) -> bool;
}

impl ChunkSink for BodySink<'_> {
    fn len(&self) -> u64 {
        BodySink::len(self)
    }

    async fn put(&mut self, data: &[u8]) -> bool {
        self.extend(data)
    }
}

/// Read and decode a chunked request body from the connection into `sink`
/// (memory, then a temp file for large bodies). Chunk data is passed on as
/// it arrives and consumed input is dropped, so memory stays bounded
/// whatever the chunk sizes.
/// `sink`: `None` drops the data (a body nothing reads).
pub(crate) async fn read_chunked_request_body<S: AsyncReadRent, K: ChunkSink>(
    stream: &mut S,
    initial: &[u8],
    max_body: u64,
    mut sink: Option<&mut K>,
    mut timer: std::pin::Pin<&mut monoio::time::Sleep>,
    read_timeout: Duration,
) -> Result<ChunkedBody, ChunkedBodyError> {
    use ChunkedBodyError::{Ended, Invalid, TimedOut, TooLarge};

    // `raw[cursor..]` is unread input; `raw_base` is how many stream bytes
    // (counted from `initial[0]`) were dropped from the front of `raw`.
    let mut raw = Vec::with_capacity(initial.len().saturating_add(128));
    raw.extend_from_slice(initial);
    let mut raw_base: u64 = 0;
    let mut cursor: usize = 0;
    let mut trailer_bytes: usize = 0;

    // Drop consumed input, then read more after what's left.
    macro_rules! read_more {
        ($cap:expr) => {{
            if cursor > 0 {
                raw.drain(..cursor);
                raw_base += cursor as u64;
                cursor = 0;
            }
            let chunk: Vec<u8> = vec![0u8; $cap];
            let (res, returned) = with_timeout(timer.as_mut(), read_timeout, stream.read(chunk))
                .await
                .ok_or(TimedOut)?;
            match res {
                Ok(0) | Err(_) => return Err(Ended),
                Ok(n) => raw.extend_from_slice(&returned[..n]),
            }
        }};
    }

    // The next CRLF-terminated line (chunk size or trailer), excluding the
    // CRLF, as an index past `cursor`.
    macro_rules! line_end {
        ($cap:expr) => {{
            loop {
                if let Some(pos) = raw[cursor..].windows(2).position(|w| w == b"\r\n") {
                    break cursor + pos;
                }
                if raw.len() - cursor > MAX_CHUNK_LINE_BYTES {
                    return Err(Invalid);
                }
                read_more!($cap);
            }
        }};
    }

    loop {
        let end = line_end!(4096);
        if end - cursor > MAX_CHUNK_LINE_BYTES {
            return Err(Invalid);
        }
        let chunk_len = http::parse_chunk_size(&raw[cursor..end]).ok_or(Invalid)?;
        cursor = end + 2;

        if chunk_len == 0 {
            // Trailers: zero or more header-style lines, then an empty line.
            loop {
                let end = line_end!(1024);
                // A bare LF or CR in a trailer line is a 400, as in nginx
                // since 1.29.4: `0\r\n\n` must not swallow the next
                // pipelined request as trailer lines (#578).
                if raw[cursor..end].iter().any(|&b| b == b'\r' || b == b'\n') {
                    return Err(Invalid);
                }
                let trailer_len = end - cursor;
                trailer_bytes = trailer_bytes.saturating_add(trailer_len + 2);
                if trailer_bytes > MAX_TRAILER_BLOCK_BYTES {
                    return Err(Invalid);
                }
                cursor = end + 2;
                if trailer_len == 0 {
                    let consumed = raw_base + cursor as u64;
                    let consumed_initial = consumed.min(initial.len() as u64) as usize;
                    // Bytes past the chunked terminator belong to the next
                    // pipelined request. If the terminator landed within
                    // `initial`, those bytes are still in the worker's read
                    // buffer at their original position — leave them there.
                    // If we read past `initial` from the socket, hand the
                    // over-read back to the caller so it can splice them
                    // into the next-request slot.
                    let pipelined_tail = if consumed > initial.len() as u64 {
                        raw[cursor..].to_vec()
                    } else {
                        Vec::new()
                    };
                    return Ok(ChunkedBody {
                        consumed_initial,
                        raw_consumed: consumed,
                        pipelined_tail,
                    });
                }
            }
        }

        let taken = sink.as_ref().map_or(0, |sink| sink.len());
        if chunk_len > max_body.saturating_sub(taken) {
            return Err(TooLarge);
        }
        // Pass the chunk on as it arrives instead of buffering all of it.
        let mut left = chunk_len;
        while left > 0 {
            if cursor == raw.len() {
                read_more!((left.min(64 * 1024)) as usize);
            }
            let take = (left.min((raw.len() - cursor) as u64)) as usize;
            if let Some(sink) = sink.as_deref_mut()
                && !sink.put(&raw[cursor..cursor + take]).await
            {
                return Err(Invalid);
            }
            cursor += take;
            left -= take as u64;
        }
        while raw.len() - cursor < 2 {
            read_more!(64);
        }
        if raw[cursor..cursor + 2] != *b"\r\n" {
            return Err(Invalid);
        }
        cursor += 2;
    }
}
