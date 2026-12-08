//! Manages client-side connections to the relay server.
//!
//! based on tailscale/derp/derp_client.go

#[cfg(not(wasm_browser))]
use std::{collections::VecDeque, net::SocketAddr, sync::Arc};
#[cfg(wasm_browser)]
use std::task::ready;
use std::{
    pin::Pin,
    task::{Context, Poll},
};

use iroh_base::SecretKey;
use n0_error::{AnyError, anyerr, ensure, stack_error};
use n0_future::{Sink, Stream};
#[cfg(not(wasm_browser))]
use tracing::debug;
use tracing::trace;

use super::KeyCache;
#[cfg(not(wasm_browser))]
use crate::client::{
    RelayUdpMode,
    streams::{MaybeTlsStream, ProxyStream},
    udp::{UdpClientControl, UdpClientState},
};
use crate::{
    MAX_PACKET_SIZE,
    http::ProtocolVersion,
    protos::{
        handshake,
        relay::{ClientToRelayMsg, Error as ProtoError, RelayToClientMsg},
        streams::WsBytesFramed,
    },
};

/// Error for sending messages to the relay server.
#[stack_error(derive, add_meta, from_sources, std_sources)]
#[allow(missing_docs)]
#[non_exhaustive]
pub enum SendError {
    /// Error returned from the underlying WebSocket stream while sending.
    ///
    /// The concrete error type is `tokio_websockets::Error` on native targets and
    /// `ws_stream_wasm::WsErr` on `wasm_browser` targets. Use [`AnyError::downcast_ref`] to
    /// recover it. Note that the concrete downcast type is not covered by any semver
    /// guarantees and may change between releases.
    #[error("Stream error")]
    StreamError { source: AnyError },
    #[error("Exceeds max packet size ({MAX_PACKET_SIZE}): {size}")]
    ExceedsMaxPacketSize { size: usize },
    /// Deprecated: no longer returned. Will be marked `#[deprecated]` in the next minor release.
    #[error("Attempted to send empty packet")]
    EmptyPacket {},
}

/// Errors when receiving messages from the relay server.
#[stack_error(derive, add_meta, from_sources, std_sources)]
#[allow(missing_docs)]
#[non_exhaustive]
pub enum RecvError {
    #[error(transparent)]
    Protocol { source: ProtoError },
    /// Error returned from the underlying WebSocket stream while receiving.
    ///
    /// The concrete error type is `tokio_websockets::Error` on native targets and
    /// `ws_stream_wasm::WsErr` on `wasm_browser` targets. Use [`AnyError::downcast_ref`] to
    /// recover it. Note that the concrete downcast type is not covered by any semver
    /// guarantees and may change between releases.
    #[error("Stream error")]
    StreamError { source: AnyError },
}

/// A connection to a relay server.
///
/// This holds a connection to a relay server.  It is:
///
/// - A [`Stream`] for [`RelayToClientMsg`] to receive from the server.
/// - A [`Sink`] for [`ClientToRelayMsg`] to send to the server.
#[derive(derive_more::Debug)]
pub(crate) struct Conn {
    #[cfg(not(wasm_browser))]
    #[debug("tokio_websockets::WebSocketStream")]
    pub(crate) conn: WsBytesFramed<MaybeTlsStream<ProxyStream>>,
    #[cfg(wasm_browser)]
    #[debug("ws_stream_wasm::WsStream")]
    pub(crate) conn: WsBytesFramed,
    pub(crate) key_cache: KeyCache,
    pub(crate) protocol_version: ProtocolVersion,
    #[cfg(not(wasm_browser))]
    pub(crate) udp: UdpClientState,
    #[cfg(not(wasm_browser))]
    #[debug("OwnedNotified")]
    wake_waiter: Pin<Box<tokio::sync::futures::OwnedNotified>>,
    #[cfg(not(wasm_browser))]
    prefer_udp_next: bool,
    #[cfg(not(wasm_browser))]
    pending_ws_frames: VecDeque<ClientToRelayMsg>,
    #[cfg(not(wasm_browser))]
    pub(crate) sink_slot_reserved: bool,
    #[cfg(not(wasm_browser))]
    stream_ws_needs_flush: bool,
    #[cfg(not(wasm_browser))]
    sink_ws_needs_flush: bool,
}

impl Conn {
    /// Constructs a new websocket connection, including the initial server handshake.
    ///
    /// `relay_url` is the canonical URL of the relay being dialed (see
    /// [`RelayUrl::signature_canonical`](iroh_base::RelayUrl::signature_canonical)),
    /// required for protocol v3 and later.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn new(
        #[cfg(not(wasm_browser))] io: tokio_websockets::WebSocketStream<
            MaybeTlsStream<ProxyStream>,
        >,
        #[cfg(wasm_browser)] io: ws_stream_wasm::WsStream,
        key_cache: KeyCache,
        secret_key: &SecretKey,
        protocol_version: ProtocolVersion,
        relay_url: Option<&str>,
        #[cfg(not(wasm_browser))] ws_peer_addr: Option<SocketAddr>,
        #[cfg(not(wasm_browser))] udp_mode: RelayUdpMode,
        #[cfg(not(wasm_browser))] prefer_ipv6: bool,
    ) -> Result<Self, handshake::Error> {
        let mut conn = WsBytesFramed::new(io);

        // exchange information with the server
        trace!("server_handshake: started");
        handshake::clientside(&mut conn, secret_key, relay_url).await?;
        trace!("server_handshake: done");

        #[cfg(not(wasm_browser))]
        let udp = UdpClientState::new(udp_mode, ws_peer_addr, prefer_ipv6);
        #[cfg(not(wasm_browser))]
        let wake_waiter = Box::pin(udp.control().wake_stream.clone().notified_owned());

        Ok(Self {
            conn,
            key_cache,
            protocol_version,
            #[cfg(not(wasm_browser))]
            udp,
            #[cfg(not(wasm_browser))]
            wake_waiter,
            #[cfg(not(wasm_browser))]
            prefer_udp_next: false,
            #[cfg(not(wasm_browser))]
            pending_ws_frames: VecDeque::new(),
            #[cfg(not(wasm_browser))]
            sink_slot_reserved: false,
            #[cfg(not(wasm_browser))]
            stream_ws_needs_flush: false,
            #[cfg(not(wasm_browser))]
            sink_ws_needs_flush: false,
        })
    }

    #[cfg(not(wasm_browser))]
    pub(crate) fn udp_control(&self) -> Arc<UdpClientControl> {
        self.udp.control().clone()
    }

    #[cfg(all(test, feature = "server"))]
    pub(crate) fn test(io: tokio::io::DuplexStream, protocol_version: ProtocolVersion) -> Self {
        use crate::protos::relay::MAX_FRAME_SIZE;
        let udp = UdpClientState::new(RelayUdpMode::Disabled, None, false);
        let wake_waiter = Box::pin(udp.control().wake_stream.clone().notified_owned());
        Self {
            conn: WsBytesFramed::new(
                tokio_websockets::ClientBuilder::new()
                    .limits(
                        tokio_websockets::Limits::default().max_payload_len(Some(MAX_FRAME_SIZE)),
                    )
                    .take_over(MaybeTlsStream::Test(io)),
            ),
            key_cache: KeyCache::test(),
            protocol_version,
            udp,
            wake_waiter,
            prefer_udp_next: false,
            pending_ws_frames: VecDeque::new(),
            sink_slot_reserved: false,
            stream_ws_needs_flush: false,
            sink_ws_needs_flush: false,
        }
    }
}

#[cfg(not(wasm_browser))]
enum WsPoll {
    Item(Option<Result<RelayToClientMsg, RecvError>>),
    Pending {
        state_updated: bool,
    },
}

#[cfg(not(wasm_browser))]
impl Conn {
    fn poll_ws_msg(&mut self, cx: &mut Context<'_>) -> WsPoll {
        let mut state_updated = false;
        loop {
            match Pin::new(&mut self.conn).poll_next(cx) {
                Poll::Pending => return WsPoll::Pending { state_updated },
                Poll::Ready(None) => {
                    self.udp.teardown();
                    return WsPoll::Item(None);
                }
                Poll::Ready(Some(Err(e))) => {
                    self.udp.teardown();
                    return WsPoll::Item(Some(Err(anyerr!(e).into())));
                }
                Poll::Ready(Some(Ok(msg))) => {
                    let decoded =
                        RelayToClientMsg::from_bytes(msg, &self.key_cache, self.protocol_version);
                    match decoded {
                        Ok(RelayToClientMsg::UdpSessionConfig(cfg)) if self.udp.is_enabled() => {
                            self.udp.on_session_config(cfg);
                            state_updated = true;
                        }
                        Ok(RelayToClientMsg::UdpSessionControl(ctrl))
                            if self.udp.is_enabled() =>
                        {
                            self.udp.on_session_control(ctrl);
                            state_updated = true;
                        }
                        other => {
                            self.udp.control().set_last_recv_via_udp(false);
                            return WsPoll::Item(Some(other.map_err(Into::into)));
                        }
                    }
                }
            }
        }
    }

    fn collect_udp_ws_reports(&mut self) {
        while let Some(msg) = self.udp.pop_ws_report() {
            self.pending_ws_frames.push_back(msg);
        }
    }

    fn flush_udp_ws_reports(&mut self, cx: &mut Context<'_>) {
        self.collect_udp_ws_reports();
        // Do not touch the underlying WebSocket sink while the ClientSink half holds a
        // reserved `poll_ready` slot, and register only `stream_waker` to avoid clobbering `sink_waker`.
        if self.sink_slot_reserved {
            return;
        }
        while !self.pending_ws_frames.is_empty() {
            match Pin::new(&mut self.conn).poll_ready_from_stream(cx) {
                Poll::Ready(Ok(())) => {
                    let Some(msg) = self.pending_ws_frames.pop_front() else {
                        break;
                    };
                    if let Err(err) = Pin::new(&mut self.conn).start_send(msg.to_bytes().freeze()) {
                        debug!(%err, "failed to write queued WebSocket control frame");
                        break;
                    }
                    self.stream_ws_needs_flush = true;
                }
                Poll::Ready(Err(err)) => {
                    debug!(%err, "WebSocket poll_ready failed for queued frame");
                    self.pending_ws_frames.clear();
                    break;
                }
                Poll::Pending => break,
            }
        }
        if self.stream_ws_needs_flush
            && let Poll::Ready(_) = Pin::new(&mut self.conn).poll_flush_from_stream(cx)
        {
            self.stream_ws_needs_flush = false;
        }
    }

    fn flush_pending_ws_from_sink(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), SendError>> {
        self.collect_udp_ws_reports();
        while !self.pending_ws_frames.is_empty() {
            match Pin::new(&mut self.conn).poll_ready(cx) {
                Poll::Ready(Ok(())) => {
                    let Some(msg) = self.pending_ws_frames.pop_front() else {
                        break;
                    };
                    Pin::new(&mut self.conn).start_send(msg.to_bytes().freeze())?;
                    self.sink_ws_needs_flush = true;
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err.into())),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(not(wasm_browser))]
impl Drop for Conn {
    fn drop(&mut self) {
        self.udp.teardown();
    }
}

impl Stream for Conn {
    type Item = Result<RelayToClientMsg, RecvError>;

    #[cfg(wasm_browser)]
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match ready!(Pin::new(&mut self.conn).poll_next(cx)) {
            Some(Ok(msg)) => {
                let message =
                    RelayToClientMsg::from_bytes(msg, &self.key_cache, self.protocol_version);
                Poll::Ready(Some(message.map_err(Into::into)))
            }
            Some(Err(e)) => Poll::Ready(Some(Err(anyerr!(e).into()))),
            None => Poll::Ready(None),
        }
    }

    #[cfg(not(wasm_browser))]
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        while this.wake_waiter.as_mut().poll(cx).is_ready() {
            this.wake_waiter = Box::pin(this.udp.control().wake_stream.clone().notified_owned());
        }
        if this.udp.control().take_rebind_requested() {
            this.udp.on_network_change();
        }
        this.udp.poll_timers(cx);
        this.flush_udp_ws_reports(cx);

        let ws_first = !this.prefer_udp_next;
        this.prefer_udp_next = !this.prefer_udp_next;

        if ws_first {
            match this.poll_ws_msg(cx) {
                WsPoll::Item(item) => {
                    this.udp.poll_timers(cx);
                    this.flush_udp_ws_reports(cx);
                    return Poll::Ready(item);
                }
                WsPoll::Pending { .. } => {
                    if let Poll::Ready(msg) = this.udp.poll_recv(cx, &this.key_cache) {
                        this.udp.control().set_last_recv_via_udp(true);
                        this.udp.poll_timers(cx);
                        this.flush_udp_ws_reports(cx);
                        return Poll::Ready(Some(Ok(msg)));
                    }
                }
            }
        } else {
            if let Poll::Ready(msg) = this.udp.poll_recv(cx, &this.key_cache) {
                this.udp.control().set_last_recv_via_udp(true);
                this.udp.poll_timers(cx);
                this.flush_udp_ws_reports(cx);
                return Poll::Ready(Some(Ok(msg)));
            }
            match this.poll_ws_msg(cx) {
                WsPoll::Item(item) => {
                    this.udp.poll_timers(cx);
                    this.flush_udp_ws_reports(cx);
                    return Poll::Ready(item);
                }
                WsPoll::Pending { state_updated } => {
                    // If WS updated UDP state (e.g., bound a new UDP socket), arm UDP waker.
                    if state_updated
                        && let Poll::Ready(msg) = this.udp.poll_recv(cx, &this.key_cache)
                    {
                        this.udp.control().set_last_recv_via_udp(true);
                        this.udp.poll_timers(cx);
                        this.flush_udp_ws_reports(cx);
                        return Poll::Ready(Some(Ok(msg)));
                    }
                }
            }
        }

        this.udp.poll_timers(cx);
        this.flush_udp_ws_reports(cx);
        Poll::Pending
    }
}

impl Sink<ClientToRelayMsg> for Conn {
    type Error = SendError;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        #[cfg(not(wasm_browser))]
        {
            if self.udp.owns_datagram_tx() {
                // Do not let WS TCP write backpressure block UDP datagrams; Ping/Pong/control
                // frames sent while WS is congested are queued in `pending_ws_frames`.
                return Poll::Ready(Ok(()));
            }
            match self.flush_pending_ws_from_sink(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
            match Pin::new(&mut self.conn).poll_ready(cx) {
                Poll::Ready(Ok(())) => {
                    self.sink_slot_reserved = true;
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Err(err)) => Poll::Ready(Err(err.into())),
                Poll::Pending => Poll::Pending,
            }
        }
        #[cfg(wasm_browser)]
        {
            Pin::new(&mut self.conn).poll_ready(cx).map_err(Into::into)
        }
    }

    fn start_send(mut self: Pin<&mut Self>, frame: ClientToRelayMsg) -> Result<(), Self::Error> {
        #[cfg(not(wasm_browser))]
        {
            let mut frame = frame;
            if let ClientToRelayMsg::Datagrams {
                dst_endpoint_id,
                ref mut datagrams,
            } = frame
                && self.udp.try_send_datagrams(dst_endpoint_id, datagrams)
            {
                if self.sink_slot_reserved {
                    self.sink_slot_reserved = false;
                    if !self.pending_ws_frames.is_empty() || self.stream_ws_needs_flush {
                        self.udp.control().wake_stream.notify_one();
                    }
                }
                return Ok(());
            }

            let size = frame.encoded_len();
            ensure!(
                size <= MAX_PACKET_SIZE,
                SendError::ExceedsMaxPacketSize { size }
            );

            self.collect_udp_ws_reports();
            if !self.sink_slot_reserved || !self.pending_ws_frames.is_empty() {
                self.pending_ws_frames.push_back(frame);
                self.sink_ws_needs_flush = true;
                self.udp.control().wake_stream.notify_one();
                return Ok(());
            }

            self.sink_slot_reserved = false;
            self.sink_ws_needs_flush = true;
            Pin::new(&mut self.conn)
                .start_send(frame.to_bytes().freeze())
                .map_err(Into::into)
        }
        #[cfg(wasm_browser)]
        {
            let size = frame.encoded_len();
            ensure!(
                size <= MAX_PACKET_SIZE,
                SendError::ExceedsMaxPacketSize { size }
            );
            Pin::new(&mut self.conn)
                .start_send(frame.to_bytes().freeze())
                .map_err(Into::into)
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        #[cfg(not(wasm_browser))]
        {
            let udp_owns_tx = self.udp.owns_datagram_tx();
            if udp_owns_tx
                && !self.sink_ws_needs_flush
                && self.pending_ws_frames.is_empty()
            {
                return Poll::Ready(Ok(()));
            }
            match self.flush_pending_ws_from_sink(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => {
                    if udp_owns_tx && self.pending_ws_frames.len() < 64 {
                        self.stream_ws_needs_flush = true;
                        self.udp.control().wake_stream.notify_one();
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Pending;
                }
            }
            if !self.sink_ws_needs_flush && !self.stream_ws_needs_flush {
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut self.conn).poll_flush(cx) {
                Poll::Ready(Ok(())) => {
                    self.sink_ws_needs_flush = false;
                    self.stream_ws_needs_flush = false;
                    Poll::Ready(Ok(()))
                }
                Poll::Ready(Err(err)) => Poll::Ready(Err(err.into())),
                Poll::Pending => {
                    if udp_owns_tx && self.pending_ws_frames.len() < 64 {
                        self.stream_ws_needs_flush = true;
                        self.udp.control().wake_stream.notify_one();
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    }
                }
            }
        }
        #[cfg(wasm_browser)]
        {
            Pin::new(&mut self.conn).poll_flush(cx).map_err(Into::into)
        }
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        #[cfg(not(wasm_browser))]
        {
            self.sink_slot_reserved = false;
            match self.flush_pending_ws_from_sink(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
            self.udp.teardown();
        }
        Pin::new(&mut self.conn).poll_close(cx).map_err(Into::into)
    }
}
