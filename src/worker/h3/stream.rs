//! One HTTP/3 request stream as an HTTP/1.1 connection carrying one request
//! (`HTTP/3.0`), reusing `worker::handle` unchanged — the HTTP/3 counterpart
//! to `worker::h2::stream`.

use std::cell::RefCell;
use std::future::poll_fn;
use std::io;
use std::rc::Rc;

use bytes::{Buf, Bytes};
use h3::error::Code;
use h3::server::RequestStream;
use monoio::buf::{IoBuf, IoBufMut, IoVecBuf, IoVecBufMut, RawBuf};
use monoio::io::{AsyncReadRent, AsyncWriteRent};

use super::super::{ConnTimers, IdleRead, RuntimeState};
use super::quic_bridge::{QuicBidiStream, QuicRecvStream, QuicSendStream, QuicShared};

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
];

thread_local! {
    static PENDING_BUFS: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

const PENDING_BUFS_KEPT: usize = 512;
const PENDING_BUF_MAX_CAP: usize = 4096;

#[inline]
fn take_pending_buf() -> Vec<u8> {
    PENDING_BUFS
        .with(|pool| pool.borrow_mut().pop())
        .unwrap_or_else(|| Vec::with_capacity(512))
}

#[inline]
fn give_pending_buf(mut buf: Vec<u8>) {
    if buf.capacity() == 0 || buf.capacity() > PENDING_BUF_MAX_CAP {
        return;
    }
    buf.clear();
    let _ = PENDING_BUFS.try_with(|pool| {
        if let Ok(mut pool) = pool.try_borrow_mut()
            && pool.len() < PENDING_BUFS_KEPT
        {
            pool.push(buf);
        }
    });
}

pub(crate) struct StreamIo {
    pending: Vec<u8>,
    pos: usize,
    recv: Option<RequestStream<QuicRecvStream, Bytes>>,
    send: RefCell<Option<RequestStream<QuicSendStream, Bytes>>>,
    shared: Rc<RefCell<QuicShared>>,
    stream_id: quinn_proto::StreamId,
    chunked_in: bool,
    started: bool,
    head_request: bool,
    out: Out,
    head: Vec<u8>,
    counters: (std::time::Instant, u64),
    chunk: usize,
    header_block: u64,
    authority_mismatch: bool,
    synthetic_lines: usize,
}

enum Out {
    Head,
    Length(u64),
    Chunked(Chunked),
    Close,
    Done,
}

enum Chunked {
    Size(u64),
    Ext(u64),
    SizeLf(u64),
    Data(u64),
    DataCr,
    DataLf,
    Trailer(bool),
}

impl StreamIo {
    pub(crate) fn new(
        parts: &http::request::Parts,
        stream: RequestStream<QuicBidiStream, Bytes>,
        shared: Rc<RefCell<QuicShared>>,
        counters: (std::time::Instant, u64),
        chunk: usize,
    ) -> Self {
        let raw_id = stream.id().into_inner();
        let stream_id = quinn_proto::StreamId::from(
            quinn_proto::VarInt::from_u64(raw_id).unwrap_or(quinn_proto::VarInt::from_u32(0)),
        );
        let (send, recv) = stream.split();
        let has_cl = parts.headers.contains_key(http::header::CONTENT_LENGTH);
        // In HTTP/3, body presence isn't signalled on HEADERS without reading
        // the next frame; framing without Content-Length as chunked handles
        // both empty (`0\r\n\r\n` for methods that take bodies) and streamed
        // bodies cleanly. Bodiless GET/HEAD/DELETE/OPTIONS without CL omit TE.
        let method_commonly_bodiless = matches!(
            parts.method,
            http::Method::GET | http::Method::HEAD | http::Method::DELETE | http::Method::OPTIONS
        );
        let chunked_in = !has_cl && !method_commonly_bodiless;
        let mut pending = take_pending_buf();
        let (authority_mismatch, synthetic_lines) = request_head(parts, chunked_in, &mut pending);
        let header_block = pending.len() as u64;
        Self {
            pending,
            pos: 0,
            recv: Some(recv),
            send: RefCell::new(Some(send)),
            shared,
            stream_id,
            chunked_in,
            started: false,
            head_request: parts.method == http::Method::HEAD,
            out: Out::Head,
            head: Vec::new(),
            counters,
            chunk: chunk.max(1),
            header_block,
            authority_mismatch,
            synthetic_lines,
        }
    }

    async fn read_into(&mut self, dst: *mut u8, cap: usize) -> io::Result<usize> {
        while self.pos == self.pending.len() {
            self.pending.clear();
            self.pos = 0;
            let Some(recv) = self.recv.as_mut() else {
                return Ok(0);
            };
            match recv.recv_data().await {
                Ok(Some(mut data)) => {
                    let len = data.remaining();
                    if len == 0 {
                        continue;
                    }
                    if self.chunked_in {
                        self.pending
                            .extend_from_slice(format!("{len:x}\r\n").as_bytes());
                        while data.has_remaining() {
                            let c = data.chunk();
                            self.pending.extend_from_slice(c);
                            let n = c.len();
                            data.advance(n);
                        }
                        self.pending.extend_from_slice(b"\r\n");
                    } else {
                        while data.has_remaining() {
                            let c = data.chunk();
                            self.pending.extend_from_slice(c);
                            let n = c.len();
                            data.advance(n);
                        }
                    }
                }
                Ok(None) => {
                    self.recv = None;
                    if self.chunked_in {
                        self.pending.extend_from_slice(b"0\r\n\r\n");
                    }
                }
                Err(e) => return Err(io::Error::new(io::ErrorKind::ConnectionReset, e)),
            }
        }
        let n = (self.pending.len() - self.pos).min(cap);
        // SAFETY: `dst` is valid for `cap` bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(self.pending.as_ptr().add(self.pos), dst, n);
        }
        self.pos += n;
        Ok(n)
    }

    async fn write_bytes(&mut self, mut data: &[u8]) -> io::Result<()> {
        while !data.is_empty() {
            match &mut self.out {
                Out::Head => {
                    if self.head.is_empty() {
                        if let Some(i) = find(data, b"\r\n\r\n") {
                            let end = i + 4;
                            let head_slice = &data[..end];
                            data = &data[end..];
                            self.send_head(head_slice).await?;
                            continue;
                        }
                        self.head.extend_from_slice(data);
                        return Ok(());
                    }
                    let from = self.head.len().saturating_sub(3);
                    self.head.extend_from_slice(data);
                    let Some(end) = find(&self.head[from..], b"\r\n\r\n").map(|i| from + i + 4)
                    else {
                        return Ok(());
                    };
                    let rest_start = data.len() - (self.head.len() - end);
                    data = &data[rest_start..];
                    let head = std::mem::take(&mut self.head);
                    let res = self.send_head(&head[..end]).await;
                    give_pending_buf(head);
                    res?;
                }
                Out::Length(left) => {
                    let k = (*left).min(data.len() as u64) as usize;
                    *left -= k as u64;
                    let end = *left == 0;
                    self.send_data(&data[..k], end).await?;
                    if end {
                        self.out = Out::Done;
                    }
                    data = &data[k..];
                }
                Out::Close => {
                    self.send_data(data, false).await?;
                    return Ok(());
                }
                Out::Chunked(state) => {
                    let (used, piece, end) = decode_chunked(state, data, &mut self.head);
                    if let Some((from, to)) = piece {
                        self.send_data(&data[from..to], false).await?;
                    }
                    if end {
                        let trailers = std::mem::take(&mut self.head);
                        self.finish_with(&trailers).await?;
                        self.out = Out::Done;
                    }
                    data = &data[used..];
                }
                Out::Done => return Ok(()),
            }
        }
        Ok(())
    }

    async fn send_head(&mut self, head: &[u8]) -> io::Result<()> {
        let (status, fields) = parse_head(head)?;
        if (100..200).contains(&status) {
            if status == 103 {
                let mut resp = http::Response::new(());
                *resp.status_mut() = http::StatusCode::EARLY_HINTS;
                for field in fields {
                    let (name, value) = field?;
                    let name =
                        http::HeaderName::from_bytes(name).map_err(|_| invalid("header name"))?;
                    if HOP_BY_HOP.contains(&name.as_str()) {
                        continue;
                    }
                    let value = http::HeaderValue::from_bytes(value)
                        .map_err(|_| invalid("header value"))?;
                    resp.headers_mut().append(name, value);
                }
                return self
                    .send
                    .get_mut()
                    .as_mut()
                    .ok_or_else(|| invalid("closed stream"))?
                    .send_response(resp)
                    .await
                    .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e));
            }
            for field in fields {
                field?;
            }
            return Ok(());
        }

        let status_code =
            http::StatusCode::from_u16(status).map_err(|_| invalid("response status"))?;
        let mut response = http::Response::new(());
        *response.status_mut() = status_code;
        let mut content_length: Option<u64> = None;
        let mut chunked = false;
        for field in fields {
            let (name, value) = field?;
            let name = http::HeaderName::from_bytes(name).map_err(|_| invalid("header name"))?;
            if name == http::header::TRANSFER_ENCODING {
                chunked = true;
                continue;
            }
            if HOP_BY_HOP.contains(&name.as_str()) {
                continue;
            }
            if name == http::header::CONTENT_LENGTH {
                content_length = std::str::from_utf8(value)
                    .ok()
                    .and_then(|s| s.parse::<u64>().ok());
            }
            let value =
                http::HeaderValue::from_bytes(value).map_err(|_| invalid("header value"))?;
            response.headers_mut().append(name, value);
        }

        let bodiless = self.head_request
            || matches!(status, 100..=199 | 204 | 304)
            || content_length == Some(0);
        let send = self
            .send
            .get_mut()
            .as_mut()
            .ok_or_else(|| invalid("second response"))?;
        send.send_response(response)
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))?;
        if bodiless {
            send.finish()
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))?;
            self.out = Out::Done;
        } else if chunked {
            self.out = Out::Chunked(Chunked::Size(0));
        } else if let Some(len) = content_length {
            self.out = Out::Length(len);
        } else {
            self.out = Out::Close;
        }
        Ok(())
    }

    async fn finish_with(&mut self, trailers: &[u8]) -> io::Result<()> {
        let mut fields = http::HeaderMap::new();
        for line in trailers.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
            let Some(colon) = memchr::memchr(b':', line) else {
                continue;
            };
            if let (Ok(name), Ok(value)) = (
                http::HeaderName::from_bytes(&line[..colon]),
                http::HeaderValue::from_bytes(line[colon + 1..].trim_ascii()),
            ) {
                fields.append(name, value);
            }
        }
        let Some(send) = self.send.get_mut().as_mut() else {
            return Ok(());
        };
        if !fields.is_empty() {
            send.send_trailers(fields)
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))?;
        }
        send.finish()
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))
    }

    async fn send_data_owned(&mut self, mut data: Bytes) -> io::Result<()> {
        let Some(send) = self.send.get_mut().as_mut() else {
            return Ok(());
        };
        let broken = |e: h3::error::StreamError| io::Error::new(io::ErrorKind::BrokenPipe, e);
        while !data.is_empty() {
            let k = data.len().min(self.chunk);
            let piece = data.split_to(k);
            send.send_data(piece).await.map_err(broken)?;
        }
        send.finish().await.map_err(broken)
    }

    async fn send_data(&mut self, mut data: &[u8], end: bool) -> io::Result<()> {
        let Some(send) = self.send.get_mut().as_mut() else {
            return Ok(());
        };
        let broken = |e: h3::error::StreamError| io::Error::new(io::ErrorKind::BrokenPipe, e);
        while !data.is_empty() {
            let k = data.len().min(self.chunk);
            send.send_data(Bytes::copy_from_slice(&data[..k]))
                .await
                .map_err(broken)?;
            data = &data[k..];
        }
        if end {
            send.finish().await.map_err(broken)?;
        }
        Ok(())
    }
}

impl Drop for StreamIo {
    fn drop(&mut self) {
        give_pending_buf(std::mem::take(&mut self.pending));
        give_pending_buf(std::mem::take(&mut self.head));
        if self.recv.take().is_some() {
            let mut s = self.shared.borrow_mut();
            let mut rs = s.conn.recv_stream(self.stream_id);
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
        let Some(mut send) = self.send.get_mut().take() else {
            return;
        };
        match self.out {
            Out::Done => {}
            Out::Close => {
                // Best-effort FIN on close-delimited response.
                let _ = send.as_mut();
            }
            _ => {
                send.stop_stream(Code::H3_INTERNAL_ERROR);
            }
        }
    }
}

fn next_after_size(n: u64) -> Chunked {
    if n == 0 {
        Chunked::Trailer(true)
    } else {
        Chunked::Data(n)
    }
}

fn decode_chunked(
    state: &mut Chunked,
    data: &[u8],
    trailers: &mut Vec<u8>,
) -> (usize, Option<(usize, usize)>, bool) {
    let mut i = 0;
    while i < data.len() {
        let b = data[i];
        match state {
            Chunked::Size(n) => match b {
                b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F' => {
                    let digit = (b as char).to_digit(16).unwrap_or(0) as u64;
                    *n = n.saturating_mul(16).saturating_add(digit);
                }
                b'\r' => *state = Chunked::SizeLf(*n),
                b'\n' => *state = next_after_size(*n),
                _ => *state = Chunked::Ext(*n),
            },
            Chunked::Ext(n) => match b {
                b'\r' => *state = Chunked::SizeLf(*n),
                b'\n' => *state = next_after_size(*n),
                _ => {}
            },
            Chunked::SizeLf(n) => *state = next_after_size(*n),
            Chunked::Data(left) => {
                let k = (*left).min((data.len() - i) as u64) as usize;
                *left -= k as u64;
                if *left == 0 {
                    *state = Chunked::DataCr;
                }
                return (i + k, Some((i, i + k)), false);
            }
            Chunked::DataCr => *state = Chunked::DataLf,
            Chunked::DataLf => *state = Chunked::Size(0),
            Chunked::Trailer(line_empty) => match b {
                b'\r' => {}
                b'\n' if *line_empty => return (i + 1, None, true),
                b'\n' => {
                    trailers.push(b'\n');
                    *line_empty = true;
                }
                _ => {
                    trailers.push(b);
                    *line_empty = false;
                }
            },
        }
        i += 1;
    }
    (i, None, false)
}

pub(crate) fn request_head(
    parts: &http::request::Parts,
    chunked: bool,
    out: &mut Vec<u8>,
) -> (bool, usize) {
    let mut synthetic = usize::from(chunked);
    out.extend_from_slice(parts.method.as_str().as_bytes());
    out.push(b' ');
    let target = parts.uri.path_and_query().map_or("/", |p| p.as_str());
    out.extend_from_slice(target.as_bytes());
    out.extend_from_slice(b" HTTP/3.0\r\n");
    let authority = parts.uri.authority();
    if let Some(authority) = authority {
        out.extend_from_slice(b"Host: ");
        out.extend_from_slice(authority.as_str().as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    let mut cookies = parts
        .headers
        .get_all(http::header::COOKIE)
        .iter()
        .peekable();
    if cookies.peek().is_some() {
        synthetic += 1;
        out.extend_from_slice(b"Cookie: ");
        for (i, c) in cookies.enumerate() {
            if i > 0 {
                out.extend_from_slice(b"; ");
            }
            out.extend_from_slice(c.as_bytes());
        }
        out.extend_from_slice(b"\r\n");
    }
    let mut authority_mismatch = false;
    let mut host_seen = false;
    for (name, value) in &parts.headers {
        if name == http::header::COOKIE {
            continue;
        }
        if name == http::header::HOST
            && let Some(authority) = authority
            && !std::mem::replace(&mut host_seen, true)
        {
            authority_mismatch |= value.as_bytes() != authority.as_str().as_bytes();
            continue;
        }
        out.extend_from_slice(name.as_str().as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if chunked {
        out.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
    }
    out.extend_from_slice(b"\r\n");
    if authority.is_some() && !parts.headers.contains_key(http::header::HOST) {
        synthetic += 1;
    }
    (authority_mismatch, synthetic)
}

struct HeaderLines<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for HeaderLines<'a> {
    type Item = io::Result<(&'a [u8], &'a [u8])>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        while !self.rest.is_empty() {
            let line = match memchr::memchr(b'\n', self.rest) {
                Some(nl) => {
                    let l = &self.rest[..nl];
                    self.rest = &self.rest[nl + 1..];
                    l
                }
                None => std::mem::take(&mut self.rest),
            };
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                continue;
            }
            let Some(colon) = memchr::memchr(b':', line) else {
                return Some(Err(invalid("response field")));
            };
            return Some(Ok((&line[..colon], line[colon + 1..].trim_ascii())));
        }
        None
    }
}

#[inline]
fn parse_head(head: &[u8]) -> io::Result<(u16, HeaderLines<'_>)> {
    let (status_line, rest) = match memchr::memchr(b'\n', head) {
        Some(nl) => (&head[..nl], &head[nl + 1..]),
        None => {
            if head.is_empty() {
                return Err(invalid("response head"));
            }
            (head, &[][..])
        }
    };
    let status_line = status_line.strip_suffix(b"\r").unwrap_or(status_line);
    let status = status_line
        .get(9..12)
        .and_then(|s| std::str::from_utf8(s).ok())
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| invalid("response status"))?;
    Ok((status, HeaderLines { rest }))
}

#[inline]
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    memchr::memmem::find(haystack, needle)
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("HTTP/3: bad {what}"))
}

impl AsyncReadRent for StreamIo {
    async fn read<T: IoBufMut>(&mut self, mut buf: T) -> monoio::BufResult<usize, T> {
        let res = self.read_into(buf.write_ptr(), buf.bytes_total()).await;
        if let Ok(n) = res {
            // SAFETY: `read_into` initialized `n` bytes.
            unsafe { buf.set_init(n) };
        }
        (res, buf)
    }

    async fn readv<T: IoVecBufMut>(&mut self, mut buf: T) -> monoio::BufResult<usize, T> {
        let res = match unsafe { RawBuf::new_from_iovec_mut(&mut buf) } {
            Some(raw) => self.read(raw).await.0,
            None => Ok(0),
        };
        if let Ok(n) = res {
            unsafe { buf.set_init(n) };
        }
        (res, buf)
    }
}

impl AsyncWriteRent for StreamIo {
    async fn write<T: IoBuf>(&mut self, buf: T) -> monoio::BufResult<usize, T> {
        let src = unsafe { std::slice::from_raw_parts(buf.read_ptr(), buf.bytes_init()) };
        let res = self.write_bytes(src).await.map(|()| src.len());
        (res, buf)
    }

    async fn writev<T: IoVecBuf>(&mut self, buf: T) -> monoio::BufResult<usize, T> {
        let iovecs =
            unsafe { std::slice::from_raw_parts(buf.read_iovec_ptr(), buf.read_iovec_len()) };
        let mut total = 0;
        for v in iovecs {
            let src = unsafe { std::slice::from_raw_parts(v.iov_base as *const u8, v.iov_len) };
            if let Err(e) = self.write_bytes(src).await {
                return (Err(e), buf);
            }
            total += src.len();
        }
        (Ok(total), buf)
    }

    async fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        if let Some(mut send) = self.send.get_mut().take()
            && matches!(self.out, Out::Close)
        {
            let _ = send.finish().await;
            self.out = Out::Done;
        }
        Ok(())
    }
}

unsafe impl crate::duplex::Duplex for StreamIo {
    unsafe fn read_raw<T: IoBufMut>(
        _: std::ptr::NonNull<Self>,
        buf: T,
    ) -> impl std::future::Future<Output = monoio::BufResult<usize, T>> + 'static {
        std::future::ready((Err(io::ErrorKind::Unsupported.into()), buf))
    }

    unsafe fn write_raw<T: IoBuf>(
        _: std::ptr::NonNull<Self>,
        buf: T,
    ) -> impl std::future::Future<Output = monoio::BufResult<usize, T>> + 'static {
        std::future::ready((Err(io::ErrorKind::Unsupported.into()), buf))
    }

    unsafe fn shutdown_raw(
        _: std::ptr::NonNull<Self>,
    ) -> impl std::future::Future<Output = io::Result<()>> + 'static {
        std::future::ready(Ok(()))
    }
}

impl super::super::ConnIo for StreamIo {
    async fn idle_wait(
        &self,
        _state: &RuntimeState,
        _idle: super::super::IdleLimits,
        _fresh: bool,
        _timers: &mut ConnTimers<'_>,
    ) -> bool {
        !self.started
    }

    async fn idle_read(
        &mut self,
        mut buf: Vec<u8>,
        _state: &RuntimeState,
        _idle: super::super::IdleLimits,
        _fresh: bool,
        _timers: &mut ConnTimers<'_>,
    ) -> (IdleRead, Vec<u8>) {
        if std::mem::replace(&mut self.started, true) {
            return (IdleRead::Close, buf);
        }
        let n = (self.pending.len() - self.pos).min(buf.len());
        buf[..n].copy_from_slice(&self.pending[self.pos..self.pos + n]);
        self.pos += n;
        (IdleRead::Read(n), buf)
    }

    fn sendfile_fd(&self) -> Option<std::os::unix::io::RawFd> {
        None
    }

    async fn wait_writable(&self) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    async fn peer_closed(&self) {
        let id = self.stream_id;
        poll_fn(|cx| self.shared.borrow_mut().poll_stopped(id, cx)).await
    }

    fn h2(&self) -> bool {
        true
    }

    fn sends_file_bodies(&self) -> bool {
        true
    }

    async fn send_file_body(
        &mut self,
        body: crate::phase::FileBody,
        aio: Option<&'static crate::aio::ThreadPool>,
    ) -> Result<bool, crate::phase::FileBody> {
        use std::os::fd::AsRawFd;
        const MAX: u64 = 1 << 20;
        if self.head_request
            || body.len > MAX
            || body.parts.is_some()
            || !matches!(self.out, Out::Length(n) if n == body.len)
        {
            return Err(body);
        }
        if let Some(pool) = aio {
            let read = Box::pin(crate::aio::run(pool, move || {
                let mut buf = bytes::BytesMut::zeroed(body.len as usize);
                crate::aio::pread_exact(body.fd.as_raw_fd(), &mut buf, body.offset).map(|()| buf)
            }))
            .await;
            let Ok(Ok(buf)) = read else {
                return Ok(false);
            };
            self.out = Out::Done;
            return Ok(self.send_data_owned(buf.freeze()).await.is_ok());
        }
        let len = body.len as usize;
        let mut buf = bytes::BytesMut::with_capacity(len);
        let mut filled = 0;
        while filled < len {
            let n = unsafe {
                libc::pread(
                    body.fd.as_raw_fd(),
                    buf.as_mut_ptr().add(filled).cast(),
                    len - filled,
                    (body.offset + filled as u64) as libc::off_t,
                )
            };
            if n <= 0 {
                return Ok(false);
            }
            filled += n as usize;
        }
        unsafe { buf.set_len(len) };
        self.out = Out::Done;
        Ok(self.send_data_owned(buf.freeze()).await.is_ok())
    }

    fn h2_header_block(&self) -> Option<u64> {
        Some(self.header_block)
    }

    fn set_h2_chunk(&mut self, chunk: usize) {
        self.chunk = chunk.max(1);
    }

    fn h2_authority_mismatch(&self) -> bool {
        self.authority_mismatch
    }

    fn h2_synthetic_lines(&self) -> usize {
        self.synthetic_lines
    }

    fn conn_counters(&self) -> Option<(std::time::Instant, u64)> {
        Some(self.counters)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quinn_proto::ConnectionIdGenerator;

    #[test]
    fn h3_request_head_parses_through_http_parser() {
        let req = http::Request::builder()
            .method("GET")
            .uri("https://example.com:8443/api/v1?foo=bar")
            .header("cookie", "a=1")
            .header("cookie", "b=2")
            .header("x-test", "ok")
            .body(())
            .unwrap();
        let (parts, ()) = req.into_parts();
        let mut raw = Vec::new();
        let (mismatch, synthetic) = request_head(&parts, false, &mut raw);
        assert!(!mismatch);
        assert_eq!(synthetic, 1); // synthesized `host:` from `:authority`

        let mut state = crate::http::ParseState {
            h2: true,
            ..Default::default()
        };
        match crate::http::parse_request(&raw, &mut state) {
            crate::http::Parse::Complete(parsed) => {
                assert_eq!(parsed.consumed, raw.len());
                assert!(parsed.http_11);
                assert_eq!(&raw[parsed.path_start..parsed.path_end], b"/api/v1?foo=bar");
                assert_eq!(
                    &raw[..parsed.headers_start - 2],
                    b"GET /api/v1?foo=bar HTTP/3.0"
                );
            }
            other => panic!("expected Complete, got {other:?}"),
        }
    }

    #[test]
    fn h3_authority_and_host_mismatch_detected() {
        let mismatch_req = http::Request::builder()
            .method("GET")
            .uri("https://one.example/test")
            .header("host", "two.example")
            .body(())
            .unwrap();
        let (parts, ()) = mismatch_req.into_parts();
        let mut out = Vec::new();
        let (mismatch, _) = request_head(&parts, false, &mut out);
        assert!(mismatch);

        let matching_req = http::Request::builder()
            .method("GET")
            .uri("https://One.Example:443/test")
            .header("host", "one.example:443")
            .body(())
            .unwrap();
        let (parts2, ()) = matching_req.into_parts();
        out.clear();
        let (mismatch2, _) = request_head(&parts2, false, &mut out);
        assert!(!mismatch2);
    }

    #[test]
    fn worker_cid_generator_encodes_tag_and_worker_id() {
        let mut cid_gen = super::super::quic_bridge::WorkerCidGenerator {
            cid_tag: 0x5258,
            worker_id: 7,
        };
        assert_eq!(cid_gen.cid_len(), 8);
        let cid = cid_gen.generate_cid();
        assert_eq!(cid.len(), 8);
        assert_eq!(&cid[0..2], &0x5258u16.to_be_bytes());
        assert_eq!(&cid[2..4], &7u16.to_be_bytes());
        assert!(cid_gen.validate(&cid).is_ok());
    }
}
