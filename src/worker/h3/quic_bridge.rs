//! Single-threaded per-worker bridge from `quinn_proto::Connection` to the
//! `h3::quic` traits (`Rc<RefCell<QuicShared>>`, zero `Mutex` overhead).

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

use bytes::{Buf, Bytes};
use h3::quic::{
    self, ConnectionErrorIncoming, InvalidStreamId, StreamErrorIncoming, StreamId as H3StreamId,
    WriteBuf,
};
use quinn_proto::{
    Connection, ConnectionError, ConnectionId, ConnectionIdGenerator, Dir, Event, FinishError,
    InvalidCid, ReadError, ReadableError, StreamEvent, StreamId as QuinnStreamId, VarInt,
    WriteError,
};

/// 8-byte Connection ID generator encoding `[cid_tag: u16, worker_id: u16, random: u32]`.
/// Lets `SO_ATTACH_REUSEPORT_CBPF` steer migrated 1-RTT and Handshake packets
/// back to the worker thread whose `Endpoint` owns the connection.
#[derive(Clone, Copy)]
pub(crate) struct WorkerCidGenerator {
    pub cid_tag: u16,
    pub worker_id: u16,
}

impl ConnectionIdGenerator for WorkerCidGenerator {
    fn generate_cid(&mut self) -> ConnectionId {
        let mut raw = [0u8; 8];
        raw[0..2].copy_from_slice(&self.cid_tag.to_be_bytes());
        raw[2..4].copy_from_slice(&self.worker_id.to_be_bytes());
        let _ = aws_lc_rs::rand::fill(&mut raw[4..8]);
        ConnectionId::new(&raw)
    }

    fn validate(&self, cid: &ConnectionId) -> Result<(), InvalidCid> {
        if cid.len() == 8 && cid[0..2] == self.cid_tag.to_be_bytes() {
            Ok(())
        } else {
            Err(InvalidCid)
        }
    }

    fn cid_len(&self) -> usize {
        8
    }

    fn cid_lifetime(&self) -> Option<std::time::Duration> {
        None
    }
}

fn to_h3_id(id: QuinnStreamId) -> Result<H3StreamId, InvalidStreamId> {
    H3StreamId::try_from(u64::from(id))
}

fn map_conn_err(err: &ConnectionError) -> ConnectionErrorIncoming {
    match err {
        ConnectionError::ApplicationClosed(close) => ConnectionErrorIncoming::ApplicationClose {
            error_code: close.error_code.into_inner(),
        },
        ConnectionError::TimedOut => ConnectionErrorIncoming::Timeout,
        other => ConnectionErrorIncoming::Undefined(std::sync::Arc::new(other.clone())),
    }
}

pub(crate) struct QuicShared {
    pub conn: Connection,
    pub handshake_ready: bool,
    pub connected: bool,
    pub closed_err: Option<ConnectionErrorIncoming>,
    pub handshake_waker: Option<Waker>,
    pub accept_bi_waker: Option<Waker>,
    pub accept_uni_waker: Option<Waker>,
    pub open_bi_waker: Option<Waker>,
    pub open_uni_waker: Option<Waker>,
    pub readable_wakers: HashMap<QuinnStreamId, Waker>,
    pub writable_wakers: HashMap<QuinnStreamId, Waker>,
    pub stopped_wakers: HashMap<QuinnStreamId, Waker>,
    /// Bidirectional streams that arrived in 0-RTT packets before `Event::Connected`.
    pub early_streams: HashSet<QuinnStreamId>,
    pub driver_waker: Option<Waker>,
}

impl QuicShared {
    pub fn new(conn: Connection) -> Self {
        Self {
            conn,
            handshake_ready: false,
            connected: false,
            closed_err: None,
            handshake_waker: None,
            accept_bi_waker: None,
            accept_uni_waker: None,
            open_bi_waker: None,
            open_uni_waker: None,
            readable_wakers: HashMap::new(),
            writable_wakers: HashMap::new(),
            stopped_wakers: HashMap::new(),
            early_streams: HashSet::new(),
            driver_waker: None,
        }
    }

    #[inline]
    pub fn notify_driver(&mut self) {
        if let Some(w) = self.driver_waker.take() {
            w.wake();
        }
    }

    pub fn poll_stopped(&mut self, id: QuinnStreamId, cx: &mut Context<'_>) -> Poll<()> {
        if self.closed_err.is_some() || self.conn.is_closed() {
            return Poll::Ready(());
        }
        match self.conn.send_stream(id).stopped() {
            Ok(Some(_)) | Err(_) => Poll::Ready(()),
            Ok(None) => {
                self.stopped_wakers.insert(id, cx.waker().clone());
                Poll::Pending
            }
        }
    }

    /// Drain pending application events from `self.conn`, waking waiting tasks.
    /// Returns `true` if `Event::Connected` just fired on this pass.
    pub fn dispatch_events(&mut self) -> bool {
        let mut just_connected = false;
        while let Some(ev) = self.conn.poll() {
            match ev {
                Event::HandshakeDataReady => {
                    self.handshake_ready = true;
                    if let Some(w) = self.handshake_waker.take() {
                        w.wake();
                    }
                    // 0-RTT streams may already be queued alongside ClientHello.
                    if let Some(w) = self.accept_bi_waker.take() {
                        w.wake();
                    }
                    if let Some(w) = self.accept_uni_waker.take() {
                        w.wake();
                    }
                }
                Event::Connected => {
                    self.handshake_ready = true;
                    self.connected = true;
                    just_connected = true;
                    if let Some(w) = self.handshake_waker.take() {
                        w.wake();
                    }
                    if let Some(w) = self.accept_bi_waker.take() {
                        w.wake();
                    }
                    if let Some(w) = self.accept_uni_waker.take() {
                        w.wake();
                    }
                    if let Some(w) = self.open_bi_waker.take() {
                        w.wake();
                    }
                    if let Some(w) = self.open_uni_waker.take() {
                        w.wake();
                    }
                }
                Event::ConnectionLost { reason } => {
                    self.closed_err = Some(map_conn_err(&reason));
                    self.wake_all();
                }
                Event::Stream(sev) => match sev {
                    StreamEvent::Opened { dir: Dir::Bi } => {
                        if let Some(w) = self.accept_bi_waker.take() {
                            w.wake();
                        }
                    }
                    StreamEvent::Opened { dir: Dir::Uni } => {
                        if let Some(w) = self.accept_uni_waker.take() {
                            w.wake();
                        }
                    }
                    StreamEvent::Readable { id } => {
                        if !self.connected && self.conn.has_0rtt() {
                            self.early_streams.insert(id);
                        }
                        if let Some(w) = self.readable_wakers.remove(&id) {
                            w.wake();
                        }
                    }
                    StreamEvent::Writable { id } => {
                        if let Some(w) = self.writable_wakers.remove(&id) {
                            w.wake();
                        }
                    }
                    StreamEvent::Stopped { id, .. } => {
                        if let Some(w) = self.writable_wakers.remove(&id) {
                            w.wake();
                        }
                        if let Some(w) = self.stopped_wakers.remove(&id) {
                            w.wake();
                        }
                    }
                    StreamEvent::Finished { .. } => {}
                    StreamEvent::Available { dir: Dir::Bi } => {
                        if let Some(w) = self.open_bi_waker.take() {
                            w.wake();
                        }
                    }
                    StreamEvent::Available { dir: Dir::Uni } => {
                        if let Some(w) = self.open_uni_waker.take() {
                            w.wake();
                        }
                    }
                },
                Event::DatagramReceived | Event::DatagramsUnblocked => {}
            }
        }
        just_connected
    }

    pub fn wake_all(&mut self) {
        if let Some(w) = self.handshake_waker.take() {
            w.wake();
        }
        if let Some(w) = self.accept_bi_waker.take() {
            w.wake();
        }
        if let Some(w) = self.accept_uni_waker.take() {
            w.wake();
        }
        if let Some(w) = self.open_bi_waker.take() {
            w.wake();
        }
        if let Some(w) = self.open_uni_waker.take() {
            w.wake();
        }
        for (_, w) in self.readable_wakers.drain() {
            w.wake();
        }
        for (_, w) in self.writable_wakers.drain() {
            w.wake();
        }
        for (_, w) in self.stopped_wakers.drain() {
            w.wake();
        }
    }
}

#[derive(Clone)]
pub(crate) struct QuicConnection {
    pub shared: Rc<RefCell<QuicShared>>,
}

#[derive(Clone)]
pub(crate) struct QuicOpener {
    pub shared: Rc<RefCell<QuicShared>>,
}

pub(crate) struct QuicRecvStream {
    pub shared: Rc<RefCell<QuicShared>>,
    pub id: QuinnStreamId,
}

pub(crate) struct QuicSendStream {
    pub shared: Rc<RefCell<QuicShared>>,
    pub id: QuinnStreamId,
    pub pending: Option<WriteBuf<Bytes>>,
}

pub(crate) struct QuicBidiStream {
    pub send: QuicSendStream,
    pub recv: QuicRecvStream,
}

impl QuicSendStream {
    pub fn new(shared: Rc<RefCell<QuicShared>>, id: QuinnStreamId) -> Self {
        Self {
            shared,
            id,
            pending: None,
        }
    }

    fn flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        let Some(mut buf) = self.pending.take() else {
            return Poll::Ready(Ok(()));
        };
        let mut s = self.shared.borrow_mut();
        if let Some(err) = s.closed_err.clone() {
            return Poll::Ready(Err(StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: err,
            }));
        }
        let mut wrote_any = false;
        while buf.has_remaining() {
            let chunk = buf.chunk();
            match s.conn.send_stream(self.id).write(chunk) {
                Ok(n) => {
                    buf.advance(n);
                    wrote_any = true;
                }
                Err(WriteError::Blocked) => {
                    s.writable_wakers.insert(self.id, cx.waker().clone());
                    if wrote_any {
                        s.notify_driver();
                    }
                    drop(s);
                    self.pending = Some(buf);
                    return Poll::Pending;
                }
                Err(WriteError::Stopped(code)) => {
                    if wrote_any {
                        s.notify_driver();
                    }
                    return Poll::Ready(Err(StreamErrorIncoming::StreamTerminated {
                        error_code: code.into_inner(),
                    }));
                }
                Err(WriteError::ClosedStream) => {
                    if wrote_any {
                        s.notify_driver();
                    }
                    let err = s
                        .closed_err
                        .clone()
                        .unwrap_or_else(|| ConnectionErrorIncoming::InternalError("closed".into()));
                    return Poll::Ready(Err(StreamErrorIncoming::ConnectionErrorIncoming {
                        connection_error: err,
                    }));
                }
            }
        }
        if wrote_any {
            s.notify_driver();
        }
        Poll::Ready(Ok(()))
    }
}

impl quic::Connection<Bytes> for QuicConnection {
    type RecvStream = QuicRecvStream;
    type OpenStreams = QuicOpener;

    fn poll_accept_recv(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::RecvStream, ConnectionErrorIncoming>> {
        let mut s = self.shared.borrow_mut();
        if let Some(id) = s.conn.streams().accept(Dir::Uni) {
            return Poll::Ready(Ok(QuicRecvStream {
                shared: self.shared.clone(),
                id,
            }));
        }
        if let Some(err) = s.closed_err.clone() {
            return Poll::Ready(Err(err));
        }
        s.accept_uni_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn poll_accept_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, ConnectionErrorIncoming>> {
        let mut s = self.shared.borrow_mut();
        if let Some(id) = s.conn.streams().accept(Dir::Bi) {
            if !s.connected && s.conn.has_0rtt() {
                s.early_streams.insert(id);
            }
            return Poll::Ready(Ok(QuicBidiStream {
                send: QuicSendStream::new(self.shared.clone(), id),
                recv: QuicRecvStream {
                    shared: self.shared.clone(),
                    id,
                },
            }));
        }
        if let Some(err) = s.closed_err.clone() {
            return Poll::Ready(Err(err));
        }
        s.accept_bi_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn opener(&self) -> Self::OpenStreams {
        QuicOpener {
            shared: self.shared.clone(),
        }
    }
}

impl quic::OpenStreams<Bytes> for QuicConnection {
    type BidiStream = QuicBidiStream;
    type SendStream = QuicSendStream;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        QuicOpener {
            shared: self.shared.clone(),
        }
        .poll_open_bidi(cx)
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        QuicOpener {
            shared: self.shared.clone(),
        }
        .poll_open_send(cx)
    }

    fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
        QuicOpener {
            shared: self.shared.clone(),
        }
        .close(code, reason);
    }
}

impl quic::OpenStreams<Bytes> for QuicOpener {
    type BidiStream = QuicBidiStream;
    type SendStream = QuicSendStream;

    fn poll_open_bidi(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::BidiStream, StreamErrorIncoming>> {
        let mut s = self.shared.borrow_mut();
        if let Some(err) = s.closed_err.clone() {
            return Poll::Ready(Err(StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: err,
            }));
        }
        if let Some(id) = s.conn.streams().open(Dir::Bi) {
            s.notify_driver();
            return Poll::Ready(Ok(QuicBidiStream {
                send: QuicSendStream::new(self.shared.clone(), id),
                recv: QuicRecvStream {
                    shared: self.shared.clone(),
                    id,
                },
            }));
        }
        s.open_bi_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn poll_open_send(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, StreamErrorIncoming>> {
        let mut s = self.shared.borrow_mut();
        if let Some(err) = s.closed_err.clone() {
            return Poll::Ready(Err(StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: err,
            }));
        }
        if let Some(id) = s.conn.streams().open(Dir::Uni) {
            s.notify_driver();
            return Poll::Ready(Ok(QuicSendStream::new(self.shared.clone(), id)));
        }
        s.open_uni_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn close(&mut self, code: h3::error::Code, reason: &[u8]) {
        let mut s = self.shared.borrow_mut();
        let code_var = VarInt::from_u64(code.value()).unwrap_or(VarInt::MAX);
        s.conn.close(
            std::time::Instant::now(),
            code_var,
            Bytes::copy_from_slice(reason),
        );
        s.closed_err = Some(ConnectionErrorIncoming::ApplicationClose {
            error_code: code.value(),
        });
        s.wake_all();
        s.notify_driver();
    }
}

impl quic::RecvStream for QuicRecvStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        let mut s = self.shared.borrow_mut();
        let res = {
            let mut recv = s.conn.recv_stream(self.id);
            match recv.read(true) {
                Ok(mut chunks) => {
                    let item = chunks.next(usize::MAX);
                    let transmit = chunks.finalize().should_transmit();
                    Ok((item, transmit))
                }
                Err(ReadableError::ClosedStream) | Err(ReadableError::IllegalOrderedRead) => {
                    Err(())
                }
            }
        };
        match res {
            Ok((Ok(Some(chunk)), transmit)) => {
                if transmit {
                    s.notify_driver();
                }
                Poll::Ready(Ok(Some(chunk.bytes)))
            }
            Ok((Ok(None), transmit)) => {
                if transmit {
                    s.notify_driver();
                }
                Poll::Ready(Ok(None))
            }
            Ok((Err(ReadError::Blocked), transmit)) => {
                if transmit {
                    s.notify_driver();
                }
                if let Some(err) = s.closed_err.clone() {
                    return Poll::Ready(Err(StreamErrorIncoming::ConnectionErrorIncoming {
                        connection_error: err,
                    }));
                }
                s.readable_wakers.insert(self.id, cx.waker().clone());
                Poll::Pending
            }
            Ok((Err(ReadError::Reset(code)), transmit)) => {
                if transmit {
                    s.notify_driver();
                }
                Poll::Ready(Err(StreamErrorIncoming::StreamTerminated {
                    error_code: code.into_inner(),
                }))
            }
            Err(_) => {
                if let Some(err) = s.closed_err.clone() {
                    return Poll::Ready(Err(StreamErrorIncoming::ConnectionErrorIncoming {
                        connection_error: err,
                    }));
                }
                Poll::Ready(Ok(None))
            }
        }
    }

    fn stop_sending(&mut self, error_code: u64) {
        let mut s = self.shared.borrow_mut();
        let code = VarInt::from_u64(error_code).unwrap_or(VarInt::MAX);
        let _ = s.conn.recv_stream(self.id).stop(code);
        s.notify_driver();
    }

    fn recv_id(&self) -> H3StreamId {
        to_h3_id(self.id).expect("valid QUIC stream id")
    }
}

impl quic::SendStream<Bytes> for QuicSendStream {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.flush_pending(cx)
    }

    fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        if self.pending.is_some() {
            return Err(StreamErrorIncoming::ConnectionErrorIncoming {
                connection_error: ConnectionErrorIncoming::InternalError(
                    "send_data called before poll_ready".into(),
                ),
            });
        }
        self.pending = Some(data.into());
        Ok(())
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        match self.flush_pending(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        let mut s = self.shared.borrow_mut();
        match s.conn.send_stream(self.id).finish() {
            Ok(()) | Err(FinishError::ClosedStream) => {
                s.notify_driver();
                Poll::Ready(Ok(()))
            }
            Err(FinishError::Stopped(code)) => {
                s.notify_driver();
                Poll::Ready(Err(StreamErrorIncoming::StreamTerminated {
                    error_code: code.into_inner(),
                }))
            }
        }
    }

    fn reset(&mut self, reset_code: u64) {
        self.pending = None;
        let mut s = self.shared.borrow_mut();
        let code = VarInt::from_u64(reset_code).unwrap_or(VarInt::MAX);
        let _ = s.conn.send_stream(self.id).reset(code);
        s.notify_driver();
    }

    fn send_id(&self) -> H3StreamId {
        to_h3_id(self.id).expect("valid QUIC stream id")
    }
}

impl quic::RecvStream for QuicBidiStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
        self.recv.poll_data(cx)
    }

    fn stop_sending(&mut self, error_code: u64) {
        self.recv.stop_sending(error_code);
    }

    fn recv_id(&self) -> H3StreamId {
        self.recv.recv_id()
    }
}

impl quic::SendStream<Bytes> for QuicBidiStream {
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_ready(cx)
    }

    fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, data: T) -> Result<(), StreamErrorIncoming> {
        self.send.send_data(data)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.send.poll_finish(cx)
    }

    fn reset(&mut self, reset_code: u64) {
        self.send.reset(reset_code);
    }

    fn send_id(&self) -> H3StreamId {
        self.send.send_id()
    }
}

impl quic::BidiStream<Bytes> for QuicBidiStream {
    type SendStream = QuicSendStream;
    type RecvStream = QuicRecvStream;

    fn split(self) -> (Self::SendStream, Self::RecvStream) {
        (self.send, self.recv)
    }
}
