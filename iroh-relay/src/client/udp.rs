//! Client-side `iroh-relay-v4` dual-path UDP state machine and socket management.

use std::{
    collections::VecDeque,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll},
};

use bytes::Bytes;
use iroh_base::EndpointId;
use n0_future::time::{self, Duration, Instant};
use noq_udp::{RecvMeta, Transmit, UdpSocketState};
use tokio::{
    io::Interest,
    net::UdpSocket,
    sync::Notify,
};
use tracing::{debug, trace, warn};

use super::RelayUdpMode;
use crate::{
    KeyCache,
    protos::{
        relay::{
            ClientToRelayMsg, Datagrams, RelayToClientMsg, UdpEndpointHint, UdpSessionConfig,
            UdpSessionControl, UdpStateReport,
        },
        udp::{
            BIND_REQ_FLAG_REBIND, DATA_HEADER_LEN, PONG_FLAG_ADDR_MISMATCH, UdpBindAck,
            UdpBindChallenge, UdpBindConfirm, UdpBindReq, UdpDataHeader, UdpMsgKind, UdpPing,
            UdpPong, peek_header,
        },
    },
};

const UDP_RECV_BUF_SIZE: usize = 65_536;
const PROBE_RETRY_DELAYS: [Duration; 3] = [
    Duration::from_millis(200),
    Duration::from_millis(500),
    Duration::from_millis(1000),
];
const DEGRADED_BACKOFFS: [Duration; 3] = [
    Duration::from_secs(10),
    Duration::from_secs(30),
    Duration::from_secs(60),
];
const HYSTERESIS_COOLDOWN: Duration = Duration::from_secs(10);
const FAST_PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
const MIN_FAST_SILENCE_WINDOW: Duration = Duration::from_millis(1000);
const MIN_RTT: Duration = Duration::from_millis(10);
const MAX_RTT: Duration = Duration::from_millis(1000);

/// Shared atomic flags & wakeup primitive for a relay client's UDP path.
#[derive(Debug, Default)]
pub(crate) struct UdpClientControl {
    udp_active: AtomicBool,
    dropped_mtu: AtomicU64,
    rebind_requested: AtomicBool,
    last_recv_via_udp: AtomicBool,
    pub(crate) wake_stream: Arc<Notify>,
}

impl UdpClientControl {
    pub(crate) fn is_udp_active(&self) -> bool {
        self.udp_active.load(Ordering::Acquire)
    }

    pub(crate) fn dropped_mtu(&self) -> u64 {
        self.dropped_mtu.load(Ordering::Relaxed)
    }

    pub(crate) fn trigger_rebind(&self) {
        self.rebind_requested.store(true, Ordering::Release);
        self.wake_stream.notify_one();
    }

    pub(crate) fn take_rebind_requested(&self) -> bool {
        self.rebind_requested.swap(false, Ordering::AcqRel)
    }

    pub(crate) fn set_last_recv_via_udp(&self, via_udp: bool) {
        self.last_recv_via_udp.store(via_udp, Ordering::Relaxed);
    }

    pub(crate) fn last_recv_via_udp(&self) -> bool {
        self.last_recv_via_udp.load(Ordering::Relaxed)
    }
}

#[derive(Debug, Clone, Copy)]
struct UdpCreds {
    session_id: u32,
    session_key: [u8; 32],
}

#[derive(Debug, Clone, Copy)]
enum ProbeStage {
    AwaitingChallenge { attempt: usize },
    AwaitingAck { attempt: usize, server_token: u64 },
}

#[derive(Debug)]
struct ProbeState {
    creds: UdpCreds,
    target_idx: usize,
    targets_tried: usize,
    rebind: bool,
    min_sent_nonce: u64,
    last_sent_nonce: u64,
    confirm_sent_at: Option<Instant>,
    stage: ProbeStage,
    retry_at: Instant,
    /// Preserved active UDP session during `RotateCredentials` for zero-drop transition.
    keep_active: Option<ActiveState>,
}

#[derive(Debug, Clone, Copy)]
struct FastProbe {
    ping_id: u64,
    sent_at: Instant,
    attempt: u8,
    deadline: Instant,
}

#[derive(Debug)]
struct ActiveState {
    creds: UdpCreds,
    server_addr: SocketAddr,
    rtt: Duration,
    tx_since_last_rx_at: Option<Instant>,
    fast_probe: Option<FastProbe>,
    next_keepalive_at: Instant,
    keepalive_pending: Option<FastProbe>,
}

#[derive(Debug)]
struct DegradedState {
    creds: Option<UdpCreds>,
    suspended: bool,
    retry_at: Option<Instant>,
}

#[derive(Debug)]
enum UdpPhase {
    WsOnly,
    Probing(ProbeState),
    Active(ActiveState),
    Degraded(DegradedState),
}

#[derive(Debug)]
struct ClientUdpSocket {
    io: UdpSocket,
    state: UdpSocketState,
    is_v6: bool,
}

impl ClientUdpSocket {
    fn try_send(
        &self,
        dst: SocketAddr,
        ecn: Option<noq_proto::EcnCodepoint>,
        contents: &[u8],
    ) -> std::io::Result<()> {
        let destination = if self.is_v6 {
            match dst {
                SocketAddr::V4(v4) => SocketAddr::V6(std::net::SocketAddrV6::new(
                    v4.ip().to_ipv6_mapped(),
                    v4.port(),
                    0,
                    0,
                )),
                SocketAddr::V6(v6) => SocketAddr::V6(v6),
            }
        } else {
            dst
        };
        let transmit = Transmit {
            destination,
            ecn: map_ecn_to_udp(ecn),
            contents,
            segment_size: None,
            src_ip: None,
        };
        // Call `sendmsg` directly on the non-blocking socket rather than `try_io(WRITABLE)`,
        // because a freshly bound `tokio::net::UdpSocket` starts with empty readiness until the
        // reactor polls once, which would otherwise drop the initial synchronous `BindReq`.
        self.state.try_send((&self.io).into(), &transmit)
    }
}

/// Client-side dual-path state machine attached to [`Conn`](super::conn::Conn).
#[derive(Debug)]
pub(crate) struct UdpClientState {
    mode: RelayUdpMode,
    ws_peer_addr: Option<SocketAddr>,
    prefer_ipv6: bool,
    control: Arc<UdpClientControl>,
    targets: Vec<SocketAddr>,
    max_udp_payload: u16,
    keepalive_interval: Duration,
    #[allow(dead_code)]
    session_ttl: Duration,
    next_bind_nonce: u64,
    next_ping_id: u64,
    degraded_backoff_step: usize,
    socket: Option<ClientUdpSocket>,
    phase: UdpPhase,
    timer: Option<(Instant, Pin<Box<time::Sleep>>)>,
    recv_buf: Vec<u8>,
    pending_rx_msgs: VecDeque<RelayToClientMsg>,
    send_buf: Vec<u8>,
    pending_ws_reports: VecDeque<ClientToRelayMsg>,
}

impl UdpClientState {
    pub(crate) fn new(
        mode: RelayUdpMode,
        ws_peer_addr: Option<SocketAddr>,
        prefer_ipv6: bool,
    ) -> Self {
        Self {
            mode,
            ws_peer_addr,
            prefer_ipv6,
            control: Arc::new(UdpClientControl::default()),
            targets: Vec::new(),
            max_udp_payload: crate::protos::udp::DEFAULT_MAX_UDP_PAYLOAD,
            keepalive_interval: crate::defaults::DEFAULT_UDP_KEEPALIVE_INTERVAL,
            session_ttl: crate::defaults::DEFAULT_UDP_SESSION_TTL,
            next_bind_nonce: 1,
            next_ping_id: 1,
            degraded_backoff_step: 0,
            socket: None,
            phase: UdpPhase::WsOnly,
            timer: None,
            recv_buf: vec![0u8; UDP_RECV_BUF_SIZE],
            pending_rx_msgs: VecDeque::new(),
            send_buf: Vec::with_capacity(2048),
            pending_ws_reports: VecDeque::new(),
        }
    }

    pub(crate) fn is_enabled(&self) -> bool {
        self.mode == RelayUdpMode::Auto
    }

    pub(crate) fn owns_datagram_tx(&self) -> bool {
        self.is_enabled()
            && matches!(
                self.phase,
                UdpPhase::Active(_)
                    | UdpPhase::Probing(ProbeState {
                        keep_active: Some(_),
                        ..
                    })
            )
    }

    pub(crate) fn control(&self) -> &Arc<UdpClientControl> {
        &self.control
    }

    pub(crate) fn pop_ws_report(&mut self) -> Option<ClientToRelayMsg> {
        self.pending_ws_reports.pop_front()
    }

    /// Handles `UdpSessionConfig` received over WebSocket after V4 handshake.
    pub(crate) fn on_session_config(&mut self, cfg: UdpSessionConfig) {
        if !self.is_enabled() {
            return;
        }
        let Some(ref hint) = cfg.udp_endpoint else {
            self.teardown();
            return;
        };
        if cfg.session_id == 0 || cfg.max_udp_payload == 0 {
            self.teardown();
            return;
        }

        let targets = resolve_udp_targets(hint, self.ws_peer_addr, self.prefer_ipv6);
        if targets.is_empty() {
            debug!(?hint, ws_peer = ?self.ws_peer_addr, "no permissible UDP relay targets resolved");
            self.teardown();
            return;
        }

        self.targets = targets;
        self.max_udp_payload = cfg.max_udp_payload;
        self.keepalive_interval =
            Duration::from_millis(u64::from(cfg.keepalive_interval_ms)).max(Duration::from_secs(1));
        self.session_ttl =
            Duration::from_millis(u64::from(cfg.session_ttl_ms)).max(Duration::from_secs(5));
        self.next_bind_nonce = 1;
        self.degraded_backoff_step = 0;

        let creds = UdpCreds {
            session_id: cfg.session_id,
            session_key: cfg.session_key,
        };
        self.start_probing(creds, false, None, true, 0);
    }

    /// Handles `UdpSessionControl` directives received over WebSocket.
    pub(crate) fn on_session_control(&mut self, ctrl: UdpSessionControl) {
        if !self.is_enabled() {
            return;
        }
        match ctrl {
            UdpSessionControl::RotateCredentials {
                session_id,
                session_key,
            } => {
                if session_id == 0 || self.targets.is_empty() {
                    return;
                }
                let new_creds = UdpCreds {
                    session_id,
                    session_key,
                };
                self.next_bind_nonce = 1;
                let prev = std::mem::replace(&mut self.phase, UdpPhase::WsOnly);
                match prev {
                    UdpPhase::Active(act) => {
                        let start_idx = self
                            .targets
                            .iter()
                            .position(|t| *t == act.server_addr)
                            .unwrap_or(0);
                        self.start_probing(new_creds, false, Some(act), false, start_idx);
                    }
                    UdpPhase::Probing(probe) => {
                        let start_idx = probe.target_idx;
                        self.start_probing(
                            new_creds,
                            probe.rebind,
                            probe.keep_active,
                            false,
                            start_idx,
                        );
                    }
                    UdpPhase::Degraded(deg) if deg.suspended => {
                        self.phase = UdpPhase::Degraded(DegradedState {
                            creds: Some(new_creds),
                            suspended: true,
                            retry_at: deg.retry_at,
                        });
                    }
                    UdpPhase::Degraded(_) => {
                        self.degraded_backoff_step = 0;
                        self.start_probing(new_creds, false, None, false, 0);
                    }
                    UdpPhase::WsOnly => {
                        self.phase = UdpPhase::WsOnly;
                    }
                }
            }
            UdpSessionControl::RebindRequired => {
                // Honor degraded cooldown/backoff: ignore `RebindRequired` when already in `Degraded`.
                let creds = match &self.phase {
                    UdpPhase::Active(act) => Some(act.creds),
                    UdpPhase::Probing(probe) => Some(probe.creds),
                    _ => None,
                };
                if let Some(creds) = creds
                    && !self.targets.is_empty()
                {
                    self.start_probing(creds, true, None, false, 0);
                }
            }
            UdpSessionControl::SuspendUdp { retry_after_ms } => {
                let creds = self.current_creds();
                let wait = Duration::from_millis(u64::from(retry_after_ms)).max(HYSTERESIS_COOLDOWN);
                self.enter_degraded(creds, true, Some(wait), false);
            }
            UdpSessionControl::ResumeUdp => {
                if let UdpPhase::Degraded(deg) = &self.phase
                    && let Some(creds) = deg.creds
                    && !self.targets.is_empty()
                {
                    self.degraded_backoff_step = 0;
                    self.start_probing(creds, true, None, true, 0);
                }
            }
            UdpSessionControl::Unknown(tag) => {
                debug!(tag, "ignoring unknown UdpSessionControl variant");
            }
        }
    }

    /// Triggers an immediate two-step UDP rebind (called on local `NetworkChange`).
    pub(crate) fn on_network_change(&mut self) {
        if !self.is_enabled() || self.targets.is_empty() {
            return;
        }
        let creds = match &self.phase {
            UdpPhase::Active(act) => Some(act.creds),
            UdpPhase::Probing(probe) => Some(probe.creds),
            UdpPhase::Degraded(deg) if !deg.suspended => deg.creds,
            _ => None,
        };
        if let Some(creds) = creds {
            self.degraded_backoff_step = 0;
            self.start_probing(creds, true, None, true, 0);
        }
    }

    /// Attempts to transmit `datagrams` over the active UDP path.
    ///
    /// Returns `true` if the UDP path owns sending (including dropping segments larger than
    /// `max_udp_payload` without falling back to WebSocket), or `false` if the caller should
    /// send the frame over WebSocket.
    pub(crate) fn try_send_datagrams(&mut self, dst: EndpointId, datagrams: &mut Datagrams) -> bool {
        if !self.is_enabled() {
            return false;
        }
        let (session_id, server_addr) = match &self.phase {
            UdpPhase::Active(act) => (act.creds.session_id, act.server_addr),
            UdpPhase::Probing(probe) => match &probe.keep_active {
                Some(act) => (act.creds.session_id, act.server_addr),
                None => return false,
            },
            UdpPhase::WsOnly | UdpPhase::Degraded(_) => return false,
        };
        let Some(ref sock) = self.socket else {
            return false;
        };

        let mut sent_any = false;
        let mut unreachable_err = false;
        let max_payload = self.max_udp_payload as usize;

        while !datagrams.contents.is_empty() {
            let seg = datagrams.take_segments(1);
            if seg.contents.is_empty() {
                continue;
            }
            if seg.contents.len() > max_payload {
                self.control.dropped_mtu.fetch_add(1, Ordering::Relaxed);
                trace!(
                    len = seg.contents.len(),
                    max_payload,
                    "dropping oversized QUIC datagram on UDP relay path (strict MTU boundary)"
                );
                continue;
            }
            let hdr = UdpDataHeader {
                ecn: seg.ecn,
                flags: 0,
                session_id,
                endpoint_id: dst,
            };
            self.send_buf.resize(DATA_HEADER_LEN + seg.contents.len(), 0);
            let _ = hdr.encode_into(&mut self.send_buf[..DATA_HEADER_LEN]);
            self.send_buf[DATA_HEADER_LEN..].copy_from_slice(&seg.contents);

            match sock.try_send(server_addr, seg.ecn, &self.send_buf) {
                Ok(_) => {
                    sent_any = true;
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    trace!("UDP client socket WouldBlock; dropping datagram");
                }
                Err(err) if is_unreachable_io_err(&err) => {
                    debug!(%err, %server_addr, "ICMP/network error on UDP send, falling back to WS");
                    unreachable_err = true;
                    break;
                }
                Err(err) => {
                    debug!(%err, %server_addr, "transient UDP send error");
                }
            }
        }

        if unreachable_err {
            let creds = self.current_creds();
            self.enter_degraded(creds, false, None, true);
            self.control.wake_stream.notify_one();
            return true;
        }

        if sent_any {
            let now = Instant::now();
            let arm_timer = match &mut self.phase {
                UdpPhase::Active(act)
                | UdpPhase::Probing(ProbeState {
                    keep_active: Some(act),
                    ..
                }) if act.tx_since_last_rx_at.is_none() => {
                    act.tx_since_last_rx_at = Some(now);
                    true
                }
                _ => false,
            };
            if arm_timer {
                self.control.wake_stream.notify_one();
            }
        }

        true
    }

    /// Drives retransmit, keepalive, fast-blackhole, and degraded-retry timers.
    pub(crate) fn poll_timers(&mut self, cx: &mut Context<'_>) {
        loop {
            let Some(deadline) = self.next_deadline() else {
                self.timer = None;
                return;
            };
            let sleep = match &mut self.timer {
                Some((existing, sleep)) if *existing == deadline => sleep,
                _ => {
                    self.timer = Some((deadline, Box::pin(time::sleep_until(deadline))));
                    &mut self.timer.as_mut().expect("just assigned").1
                }
            };
            if sleep.as_mut().poll(cx).is_ready() {
                self.timer = None;
                self.on_timer_fired(Instant::now());
            } else {
                return;
            }
        }
    }

    /// Polls the bound UDP socket for inbound data and control packets.
    ///
    /// Control packets (`BindChallenge`, `BindAck`, `Pong`) advance the internal state machine and
    /// loop so that the socket waker remains registered whenever returning `Poll::Pending`.
    pub(crate) fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        key_cache: &KeyCache,
    ) -> Poll<RelayToClientMsg> {
        if let Some(msg) = self.pending_rx_msgs.pop_front() {
            return Poll::Ready(msg);
        }

        loop {
            let Some(ref sock) = self.socket else {
                return Poll::Pending;
            };
            match sock.io.poll_recv_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => {
                    if is_unreachable_io_err(&err) {
                        debug!(%err, "UDP socket recv unreachable, falling back to WS");
                        let creds = self.current_creds();
                        self.enter_degraded(creds, false, None, true);
                        return Poll::Pending;
                    }
                    trace!(%err, "transient UDP poll_recv_ready error");
                    return Poll::Pending;
                }
                Poll::Ready(Ok(())) => {}
            }

            let mut meta = RecvMeta::default();
            let res = sock.io.try_io(Interest::READABLE, || {
                let mut metas = [RecvMeta::default()];
                let mut slices = [std::io::IoSliceMut::new(&mut self.recv_buf)];
                let count = sock.state.recv((&sock.io).into(), &mut slices, &mut metas)?;
                meta = metas[0];
                Ok(count)
            });

            match res {
                Ok(0) => continue,
                Ok(_) => {
                    if meta.len == 0 {
                        continue;
                    }
                    let from = SocketAddr::new(meta.addr.ip().to_canonical(), meta.addr.port());
                    let inbound_ce = meta.ecn == Some(noq_udp::EcnCodepoint::Ce);
                    let stride = meta.stride.max(1);
                    let mut offset = 0usize;
                    while offset < meta.len {
                        let end = (offset + stride).min(meta.len);
                        if let Some(msg) =
                            self.handle_udp_packet(offset..end, from, inbound_ce, key_cache)
                        {
                            self.pending_rx_msgs.push_back(msg);
                        }
                        offset = end;
                    }
                    if let Some(msg) = self.pending_rx_msgs.pop_front() {
                        return Poll::Ready(msg);
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(err) if is_unreachable_io_err(&err) => {
                    debug!(%err, "UDP socket recv unreachable, falling back to WS");
                    let creds = self.current_creds();
                    self.enter_degraded(creds, false, None, true);
                    return Poll::Pending;
                }
                Err(err) => {
                    trace!(%err, "transient UDP recv error");
                    continue;
                }
            }
        }
    }

    /// Tears down UDP state cleanly (called on WS disconnect/close).
    pub(crate) fn teardown(&mut self) {
        self.socket = None;
        self.phase = UdpPhase::WsOnly;
        self.timer = None;
        self.pending_rx_msgs.clear();
        self.pending_ws_reports.clear();
        self.control.udp_active.store(false, Ordering::Release);
    }

    fn current_creds(&self) -> Option<UdpCreds> {
        match &self.phase {
            UdpPhase::Active(act) => Some(act.creds),
            UdpPhase::Probing(probe) => probe
                .keep_active
                .as_ref()
                .map(|a| a.creds)
                .or(Some(probe.creds)),
            UdpPhase::Degraded(deg) => deg.creds,
            UdpPhase::WsOnly => None,
        }
    }

    fn ensure_socket_for(&mut self, target: SocketAddr, force_rebind: bool) -> bool {
        let want_v6 = target.is_ipv6();
        if !force_rebind && self.socket.as_ref().is_some_and(|s| s.is_v6 == want_v6) {
            return true;
        }
        let bind_addr: SocketAddr = if want_v6 {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        };
        let init = || -> std::io::Result<ClientUdpSocket> {
            let std_sock = std::net::UdpSocket::bind(bind_addr)?;
            std_sock.set_nonblocking(true)?;
            let state = UdpSocketState::new((&std_sock).into())?;
            let io = UdpSocket::from_std(std_sock)?;
            Ok(ClientUdpSocket {
                io,
                state,
                is_v6: want_v6,
            })
        };
        match init() {
            Ok(sock) => {
                self.socket = Some(sock);
                true
            }
            Err(err) => {
                debug!(%bind_addr, %err, "failed to bind client UDP socket");
                false
            }
        }
    }

    fn start_probing(
        &mut self,
        creds: UdpCreds,
        rebind: bool,
        keep_active: Option<ActiveState>,
        force_new_socket: bool,
        start_target_idx: usize,
    ) {
        if keep_active.is_none() {
            self.control.udp_active.store(false, Ordering::Release);
        }
        self.timer = None;

        let start_idx = start_target_idx.min(self.targets.len().saturating_sub(1));
        let target = self.targets[start_idx];
        if !self.ensure_socket_for(target, force_new_socket) {
            self.enter_degraded(
                keep_active.as_ref().map(|a| a.creds).or(Some(creds)),
                false,
                None,
                keep_active.is_some(),
            );
            return;
        }

        let now = Instant::now();
        let nonce = self.alloc_nonce();
        let mut flags = 0;
        if rebind {
            flags |= BIND_REQ_FLAG_REBIND;
        }
        let pkt = UdpBindReq {
            flags,
            session_id: creds.session_id,
            client_nonce: nonce,
        }
        .encode(&creds.session_key);

        if let Some(ref sock) = self.socket {
            let _ = sock.try_send(target, None, &pkt);
        }

        self.phase = UdpPhase::Probing(ProbeState {
            creds,
            target_idx: start_idx,
            targets_tried: 0,
            rebind,
            min_sent_nonce: nonce,
            last_sent_nonce: nonce,
            confirm_sent_at: None,
            stage: ProbeStage::AwaitingChallenge { attempt: 0 },
            retry_at: now + PROBE_RETRY_DELAYS[0],
            keep_active,
        });
    }

    fn enter_degraded(
        &mut self,
        creds: Option<UdpCreds>,
        suspended: bool,
        explicit_wait: Option<Duration>,
        report_to_server: bool,
    ) {
        self.control.udp_active.store(false, Ordering::Release);
        self.timer = None;

        if report_to_server
            && !matches!(
                self.pending_ws_reports.back(),
                Some(ClientToRelayMsg::UdpStateReport(UdpStateReport::DegradedToWs))
            )
        {
            self.pending_ws_reports
                .push_back(ClientToRelayMsg::UdpStateReport(UdpStateReport::DegradedToWs));
        }

        let backoff_idx = self
            .degraded_backoff_step
            .min(DEGRADED_BACKOFFS.len() - 1);
        let wait = explicit_wait
            .unwrap_or(DEGRADED_BACKOFFS[backoff_idx])
            .max(HYSTERESIS_COOLDOWN);
        if explicit_wait.is_none() && self.degraded_backoff_step + 1 < DEGRADED_BACKOFFS.len() {
            self.degraded_backoff_step += 1;
        }

        self.phase = UdpPhase::Degraded(DegradedState {
            creds,
            suspended,
            retry_at: Some(Instant::now() + wait),
        });
    }

    fn next_deadline(&self) -> Option<Instant> {
        match &self.phase {
            UdpPhase::WsOnly => None,
            UdpPhase::Probing(probe) => Some(probe.retry_at),
            UdpPhase::Active(act) => {
                let mut earliest = act.next_keepalive_at;
                if let Some(kp) = act.keepalive_pending {
                    earliest = earliest.min(kp.deadline);
                }
                if let Some(fp) = act.fast_probe {
                    earliest = earliest.min(fp.deadline);
                } else if let Some(t0) = act.tx_since_last_rx_at {
                    let silence_window = act.rtt.saturating_mul(3).max(MIN_FAST_SILENCE_WINDOW);
                    earliest = earliest.min(t0 + silence_window);
                }
                Some(earliest)
            }
            UdpPhase::Degraded(deg) => deg.retry_at,
        }
    }

    fn on_timer_fired(&mut self, now: Instant) {
        enum Action {
            None,
            ProbeTimeout,
            SendFastProbe,
            FastProbeTimeout,
            KeepaliveTimeout,
            SendKeepalive,
            RetryDegraded,
        }

        let action = match &self.phase {
            UdpPhase::WsOnly => Action::None,
            UdpPhase::Probing(probe) if now >= probe.retry_at => Action::ProbeTimeout,
            UdpPhase::Probing(_) => Action::None,
            UdpPhase::Active(act) => {
                if let Some(fp) = act.fast_probe
                    && now >= fp.deadline
                {
                    Action::FastProbeTimeout
                } else if let Some(kp) = act.keepalive_pending
                    && now >= kp.deadline
                {
                    Action::KeepaliveTimeout
                } else if act.fast_probe.is_none()
                    && let Some(t0) = act.tx_since_last_rx_at
                    && now >= t0 + act.rtt.saturating_mul(3).max(MIN_FAST_SILENCE_WINDOW)
                {
                    Action::SendFastProbe
                } else if now >= act.next_keepalive_at {
                    Action::SendKeepalive
                } else {
                    Action::None
                }
            }
            UdpPhase::Degraded(deg) if deg.retry_at.is_some_and(|at| now >= at) => {
                Action::RetryDegraded
            }
            UdpPhase::Degraded(_) => Action::None,
        };

        match action {
            Action::None => {}
            Action::ProbeTimeout => self.handle_probe_timeout(now),
            Action::SendFastProbe => {
                let ping_id = self.alloc_ping_id();
                if let UdpPhase::Active(act) = &mut self.phase
                    && let Some(ref sock) = self.socket
                {
                    let pkt = UdpPing {
                        flags: 0,
                        session_id: act.creds.session_id,
                        ping_id,
                    }
                    .encode(&act.creds.session_key);
                    let _ = sock.try_send(act.server_addr, None, &pkt);
                    act.fast_probe = Some(FastProbe {
                        ping_id,
                        sent_at: now,
                        attempt: 0,
                        deadline: now + FAST_PROBE_TIMEOUT,
                    });
                }
            }
            Action::FastProbeTimeout => {
                let next_attempt = match &self.phase {
                    UdpPhase::Active(act) => act.fast_probe.map(|fp| fp.attempt),
                    _ => None,
                };
                match next_attempt {
                    Some(0) => {
                        let ping_id = self.alloc_ping_id();
                        if let UdpPhase::Active(act) = &mut self.phase
                            && let Some(ref sock) = self.socket
                        {
                            let pkt = UdpPing {
                                flags: 0,
                                session_id: act.creds.session_id,
                                ping_id,
                            }
                            .encode(&act.creds.session_key);
                            let _ = sock.try_send(act.server_addr, None, &pkt);
                            act.fast_probe = Some(FastProbe {
                                ping_id,
                                sent_at: now,
                                attempt: 1,
                                deadline: now + FAST_PROBE_TIMEOUT,
                            });
                        }
                    }
                    Some(_) => {
                        debug!("UDP fast blackhole probe timed out; falling back to WebSocket");
                        let creds = self.current_creds();
                        self.enter_degraded(creds, false, None, true);
                    }
                    None => {}
                }
            }
            Action::KeepaliveTimeout => {
                let next_attempt = match &self.phase {
                    UdpPhase::Active(act) => act.keepalive_pending.map(|kp| kp.attempt),
                    _ => None,
                };
                match next_attempt {
                    Some(0) => {
                        let ping_id = self.alloc_ping_id();
                        if let UdpPhase::Active(act) = &mut self.phase
                            && let Some(ref sock) = self.socket
                        {
                            let pkt = UdpPing {
                                flags: 0,
                                session_id: act.creds.session_id,
                                ping_id,
                            }
                            .encode(&act.creds.session_key);
                            let _ = sock.try_send(act.server_addr, None, &pkt);
                            act.keepalive_pending = Some(FastProbe {
                                ping_id,
                                sent_at: now,
                                attempt: 1,
                                deadline: now + FAST_PROBE_TIMEOUT,
                            });
                        }
                    }
                    Some(_) => {
                        debug!("UDP keepalive probe timed out; falling back to WebSocket");
                        let creds = self.current_creds();
                        self.enter_degraded(creds, false, None, true);
                    }
                    None => {}
                }
            }
            Action::SendKeepalive => {
                let ping_id = self.alloc_ping_id();
                let keepalive_interval = self.keepalive_interval;
                if let UdpPhase::Active(act) = &mut self.phase
                    && let Some(ref sock) = self.socket
                {
                    let pkt = UdpPing {
                        flags: 0,
                        session_id: act.creds.session_id,
                        ping_id,
                    }
                    .encode(&act.creds.session_key);
                    let _ = sock.try_send(act.server_addr, None, &pkt);
                    act.next_keepalive_at = now + keepalive_interval;
                    if act.keepalive_pending.is_none() {
                        act.keepalive_pending = Some(FastProbe {
                            ping_id,
                            sent_at: now,
                            attempt: 0,
                            deadline: now + FAST_PROBE_TIMEOUT,
                        });
                    }
                }
            }
            Action::RetryDegraded => {
                if let UdpPhase::Degraded(deg) = &self.phase
                    && let Some(creds) = deg.creds
                    && !self.targets.is_empty()
                {
                    self.start_probing(creds, true, None, true, 0);
                }
            }
        }
    }

    fn handle_probe_timeout(&mut self, now: Instant) {
        enum Step {
            SendBindReq {
                target_idx: usize,
                targets_tried: usize,
                attempt: usize,
            },
            SendBindConfirm {
                target_idx: usize,
                attempt: usize,
                server_token: u64,
            },
            FallbackDegraded,
        }

        let step = {
            let UdpPhase::Probing(probe) = &self.phase else {
                return;
            };
            match probe.stage {
                ProbeStage::AwaitingChallenge { attempt } => {
                    if attempt + 1 < PROBE_RETRY_DELAYS.len() {
                        Step::SendBindReq {
                            target_idx: probe.target_idx,
                            targets_tried: probe.targets_tried,
                            attempt: attempt + 1,
                        }
                    } else if probe.targets_tried + 1 < self.targets.len() {
                        Step::SendBindReq {
                            target_idx: (probe.target_idx + 1) % self.targets.len(),
                            targets_tried: probe.targets_tried + 1,
                            attempt: 0,
                        }
                    } else {
                        Step::FallbackDegraded
                    }
                }
                ProbeStage::AwaitingAck {
                    attempt,
                    server_token,
                } => {
                    if attempt + 1 < PROBE_RETRY_DELAYS.len() {
                        Step::SendBindConfirm {
                            target_idx: probe.target_idx,
                            attempt: attempt + 1,
                            server_token,
                        }
                    } else if probe.targets_tried + 1 < self.targets.len() {
                        Step::SendBindReq {
                            target_idx: (probe.target_idx + 1) % self.targets.len(),
                            targets_tried: probe.targets_tried + 1,
                            attempt: 0,
                        }
                    } else {
                        Step::FallbackDegraded
                    }
                }
            }
        };

        match step {
            Step::SendBindReq {
                target_idx,
                targets_tried,
                attempt,
            } => {
                let target = self.targets[target_idx];
                if !self.ensure_socket_for(target, false) {
                    let creds = self.current_creds();
                    let had_active = matches!(
                        self.phase,
                        UdpPhase::Probing(ProbeState {
                            keep_active: Some(_),
                            ..
                        })
                    );
                    self.enter_degraded(creds, false, None, had_active);
                    return;
                }
                let nonce = self.alloc_nonce();
                if let UdpPhase::Probing(probe) = &mut self.phase
                    && let Some(ref sock) = self.socket
                {
                    let mut flags = 0;
                    if probe.rebind {
                        flags |= BIND_REQ_FLAG_REBIND;
                    }
                    let pkt = UdpBindReq {
                        flags,
                        session_id: probe.creds.session_id,
                        client_nonce: nonce,
                    }
                    .encode(&probe.creds.session_key);
                    let _ = sock.try_send(target, None, &pkt);
                    if probe.target_idx != target_idx || probe.targets_tried != targets_tried {
                        probe.min_sent_nonce = nonce;
                        probe.confirm_sent_at = None;
                    }
                    probe.target_idx = target_idx;
                    probe.targets_tried = targets_tried;
                    probe.last_sent_nonce = nonce;
                    probe.stage = ProbeStage::AwaitingChallenge { attempt };
                    probe.retry_at = now + PROBE_RETRY_DELAYS[attempt];
                }
            }
            Step::SendBindConfirm {
                target_idx,
                attempt,
                server_token,
            } => {
                let target = self.targets[target_idx];
                if let UdpPhase::Probing(probe) = &mut self.phase
                    && let Some(ref sock) = self.socket
                {
                    let pkt = UdpBindConfirm {
                        flags: 0,
                        session_id: probe.creds.session_id,
                        server_token,
                    }
                    .encode(&probe.creds.session_key);
                    let _ = sock.try_send(target, None, &pkt);
                    probe.confirm_sent_at = Some(now);
                    probe.stage = ProbeStage::AwaitingAck {
                        attempt,
                        server_token,
                    };
                    probe.retry_at = now + PROBE_RETRY_DELAYS[attempt];
                }
            }
            Step::FallbackDegraded => {
                let creds = self.current_creds();
                let had_active = matches!(
                    self.phase,
                    UdpPhase::Probing(ProbeState {
                        keep_active: Some(_),
                        ..
                    })
                );
                self.enter_degraded(creds, false, None, had_active);
            }
        }
    }

    fn handle_udp_packet(
        &mut self,
        pkt_range: std::ops::Range<usize>,
        from: SocketAddr,
        inbound_ce: bool,
        key_cache: &KeyCache,
    ) -> Option<RelayToClientMsg> {
        let pkt = &self.recv_buf[pkt_range];
        let Ok((kind, session_id)) = peek_header(pkt) else {
            return None;
        };

        let expected_server = match &self.phase {
            UdpPhase::Probing(probe) => self.targets.get(probe.target_idx).copied(),
            UdpPhase::Active(act) => Some(act.server_addr),
            UdpPhase::WsOnly | UdpPhase::Degraded(_) => None,
        };
        let keep_active_server = match &self.phase {
            UdpPhase::Probing(probe) => probe.keep_active.as_ref().map(|a| a.server_addr),
            _ => None,
        };

        match kind {
            UdpMsgKind::BindChallenge => {
                if expected_server != Some(from) {
                    return None;
                }
                let UdpPhase::Probing(probe) = &mut self.phase else {
                    return None;
                };
                if session_id != probe.creds.session_id {
                    return None;
                }
                let Ok(chal) = UdpBindChallenge::decode_and_verify(pkt, &probe.creds.session_key)
                else {
                    return None;
                };
                if !(probe.min_sent_nonce..=probe.last_sent_nonce)
                    .contains(&chal.echo_client_nonce)
                {
                    return None;
                }
                let conf = UdpBindConfirm {
                    flags: 0,
                    session_id: probe.creds.session_id,
                    server_token: chal.server_token,
                }
                .encode(&probe.creds.session_key);
                if let Some(ref sock) = self.socket {
                    let _ = sock.try_send(from, None, &conf);
                }
                let now = Instant::now();
                probe.confirm_sent_at = Some(now);
                probe.stage = ProbeStage::AwaitingAck {
                    attempt: 0,
                    server_token: chal.server_token,
                };
                probe.retry_at = now + PROBE_RETRY_DELAYS[0];
                None
            }
            UdpMsgKind::BindAck => {
                if expected_server != Some(from) {
                    return None;
                }
                let (creds, server_addr, initial_rtt) = {
                    let UdpPhase::Probing(probe) = &self.phase else {
                        return None;
                    };
                    let ProbeStage::AwaitingAck { server_token, .. } = probe.stage else {
                        return None;
                    };
                    if session_id != probe.creds.session_id {
                        return None;
                    }
                    let Ok(ack) = UdpBindAck::decode_and_verify(pkt, &probe.creds.session_key)
                    else {
                        return None;
                    };
                    if ack.echo_token != server_token {
                        return None;
                    }
                    let rtt = probe
                        .confirm_sent_at
                        .map(|t0| Instant::now().saturating_duration_since(t0))
                        .unwrap_or(MIN_RTT)
                        .clamp(MIN_RTT, MAX_RTT);
                    (probe.creds, from, rtt)
                };
                let now = Instant::now();
                self.degraded_backoff_step = 0;
                self.phase = UdpPhase::Active(ActiveState {
                    creds,
                    server_addr,
                    rtt: initial_rtt,
                    tx_since_last_rx_at: None,
                    fast_probe: None,
                    next_keepalive_at: now + self.keepalive_interval,
                    keepalive_pending: None,
                });
                self.control.udp_active.store(true, Ordering::Release);
                debug!(%server_addr, session_id = creds.session_id, "UDP relay binding active");
                None
            }
            UdpMsgKind::Pong => {
                let mut rebind_creds = None;
                let mut clear_keep_active = false;
                let now = Instant::now();
                let (act, is_keep_active) = match &mut self.phase {
                    UdpPhase::Active(act)
                        if act.server_addr == from && act.creds.session_id == session_id =>
                    {
                        (act, false)
                    }
                    UdpPhase::Probing(probe) => match &mut probe.keep_active {
                        Some(act)
                            if act.server_addr == from && act.creds.session_id == session_id =>
                        {
                            (act, true)
                        }
                        _ => return None,
                    },
                    _ => return None,
                };
                let Ok(pong) = UdpPong::decode_and_verify(pkt, &act.creds.session_key) else {
                    return None;
                };
                if (pong.flags & PONG_FLAG_ADDR_MISMATCH) != 0 {
                    if is_keep_active {
                        // During RotateCredentials, drop only the stale old active path and keep
                        // probing the new credentials rather than overwriting them with old ones.
                        debug!(
                            %from,
                            "relay reported UDP address mismatch on rotating keep_active path; falling back to WS while new probe continues"
                        );
                        clear_keep_active = true;
                    } else {
                        debug!(%from, "relay reported UDP address mismatch in Pong; rebinding");
                        rebind_creds = Some(act.creds);
                    }
                } else {
                    act.tx_since_last_rx_at = None;
                    if let Some(fp) = act.fast_probe
                        && fp.ping_id == pong.ping_id
                    {
                        let sample = now.saturating_duration_since(fp.sent_at).clamp(MIN_RTT, MAX_RTT);
                        act.rtt = ewma_rtt(act.rtt, sample);
                        act.fast_probe = None;
                    } else if let Some(kp) = act.keepalive_pending
                        && kp.ping_id == pong.ping_id
                    {
                        let sample = now.saturating_duration_since(kp.sent_at).clamp(MIN_RTT, MAX_RTT);
                        act.rtt = ewma_rtt(act.rtt, sample);
                        act.keepalive_pending = None;
                    }
                }
                if clear_keep_active {
                    if let UdpPhase::Probing(probe) = &mut self.phase {
                        probe.keep_active = None;
                        self.control.udp_active.store(false, Ordering::Release);
                    }
                } else if let Some(creds) = rebind_creds {
                    self.start_probing(creds, true, None, false, 0);
                }
                None
            }
            UdpMsgKind::Data => {
                let matches_primary = match &self.phase {
                    UdpPhase::Active(act) => {
                        act.server_addr == from && act.creds.session_id == session_id
                    }
                    UdpPhase::Probing(probe) => probe.keep_active.as_ref().is_some_and(|act| {
                        keep_active_server == Some(from) && act.creds.session_id == session_id
                    }),
                    UdpPhase::WsOnly | UdpPhase::Degraded(_) => false,
                };
                if !matches_primary {
                    return None;
                }
                let Ok((hdr, payload)) = UdpDataHeader::decode_cached(pkt, key_cache) else {
                    return None;
                };
                match &mut self.phase {
                    UdpPhase::Active(act)
                    | UdpPhase::Probing(ProbeState {
                        keep_active: Some(act),
                        ..
                    }) => {
                        act.tx_since_last_rx_at = None;
                        act.fast_probe = None;
                        act.keepalive_pending = None;
                    }
                    _ => {}
                }
                let effective_ecn = match (inbound_ce, hdr.ecn) {
                    (
                        true,
                        Some(noq_proto::EcnCodepoint::Ect0 | noq_proto::EcnCodepoint::Ect1),
                    ) => Some(noq_proto::EcnCodepoint::Ce),
                    (_, ecn) => ecn,
                };
                Some(RelayToClientMsg::Datagrams {
                    remote_endpoint_id: hdr.endpoint_id,
                    datagrams: Datagrams {
                        ecn: effective_ecn,
                        segment_size: None,
                        contents: Bytes::copy_from_slice(payload),
                    },
                })
            }
            UdpMsgKind::BindReq | UdpMsgKind::BindConfirm | UdpMsgKind::Ping => None,
        }
    }

    fn alloc_nonce(&mut self) -> u64 {
        let nonce = self.next_bind_nonce;
        self.next_bind_nonce = self.next_bind_nonce.wrapping_add(1).max(1);
        nonce
    }

    fn alloc_ping_id(&mut self) -> u64 {
        let id = self.next_ping_id;
        self.next_ping_id = self.next_ping_id.wrapping_add(1).max(1);
        id
    }
}

fn is_unreachable_io_err(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::NetworkUnreachable
            | std::io::ErrorKind::HostUnreachable
    )
}

fn map_ecn_to_udp(ecn: Option<noq_proto::EcnCodepoint>) -> Option<noq_udp::EcnCodepoint> {
    ecn.map(|code| match code {
        noq_proto::EcnCodepoint::Ect0 => noq_udp::EcnCodepoint::Ect0,
        noq_proto::EcnCodepoint::Ect1 => noq_udp::EcnCodepoint::Ect1,
        noq_proto::EcnCodepoint::Ce => noq_udp::EcnCodepoint::Ce,
    })
}

fn ewma_rtt(prev: Duration, sample: Duration) -> Duration {
    let prev_us = prev.as_micros() as u64;
    let sample_us = sample.as_micros() as u64;
    let next_us = (prev_us.saturating_mul(7).saturating_add(sample_us)) / 8;
    Duration::from_micros(next_us).clamp(MIN_RTT, MAX_RTT)
}

/// Resolves and SSRF-filters UDP targets advertised in [`UdpEndpointHint`].
pub(crate) fn resolve_udp_targets(
    hint: &UdpEndpointHint,
    ws_peer_addr: Option<SocketAddr>,
    prefer_ipv6: bool,
) -> Vec<SocketAddr> {
    match hint {
        UdpEndpointHint::SameHostPort(port) => {
            if *port == 0 {
                return Vec::new();
            }
            let Some(peer) = ws_peer_addr else {
                return Vec::new();
            };
            vec![SocketAddr::new(peer.ip().to_canonical(), *port)]
        }
        UdpEndpointHint::Explicit(addrs) => {
            // Fail closed: require an explicitly observed non-public WebSocket peer (e.g.
            // loopback/RFC1918 in tests or private deployments) before permitting non-public UDP targets.
            let allow_non_public = ws_peer_addr.is_some_and(|p| !is_public_ip(p.ip()));
            let mut out = Vec::with_capacity(2);
            let mut filtered: Vec<SocketAddr> = addrs
                .iter()
                .filter_map(|addr| {
                    if addr.port() == 0 {
                        return None;
                    }
                    let ip = addr.ip().to_canonical();
                    if !allow_non_public && !is_public_ip(ip) {
                        warn!(%ip, "ignoring non-public UDP endpoint advertised without non-public WS peer");
                        return None;
                    }
                    Some(SocketAddr::new(ip, addr.port()))
                })
                .collect();

            filtered.sort_by_key(|addr| {
                let matches_pref = addr.is_ipv6() == prefer_ipv6;
                !matches_pref
            });

            for addr in filtered {
                if !out.contains(&addr) {
                    out.push(addr);
                    if out.len() >= 2 {
                        break;
                    }
                }
            }
            out
        }
    }
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_cgnat = o[0] == 100 && (o[1] & 0xC0) == 64;
            let is_this_network = o[0] == 0;
            let is_ietf_protocol = o[0] == 192 && o[1] == 0 && o[2] == 0;
            let is_benchmarking = o[0] == 198 && (o[1] & 0xFE) == 18;
            let is_reserved = o[0] >= 240;
            !v4.is_loopback()
                && !v4.is_private()
                && !v4.is_link_local()
                && !v4.is_unspecified()
                && !v4.is_broadcast()
                && !v4.is_multicast()
                && !v4.is_documentation()
                && !is_cgnat
                && !is_this_network
                && !is_ietf_protocol
                && !is_benchmarking
                && !is_reserved
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            let is_documentation = seg[0] == 0x2001 && seg[1] == 0x0db8;
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && !v6.is_unicast_link_local()
                && !v6.is_unique_local()
                && !is_documentation
        }
    }
}

#[cfg(all(test, feature = "server"))]
mod tests {
    use std::{
        net::{Ipv4Addr, SocketAddr},
        num::NonZeroU16,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    };

    use iroh_base::{RelayUrl, SecretKey};
    use iroh_dns::dns::DnsResolver;
    use n0_error::Result;
    use n0_future::{SinkExt, StreamExt};
    use n0_tracing_test::traced_test;
    use rand::{RngExt, SeedableRng};
    use rand_chacha::ChaCha8Rng;
    use tokio::net::UdpSocket;

    use super::*;
    use crate::{
        client::ClientBuilder,
        http::ProtocolVersion,
        protos::relay::{ClientToRelayMsg, Datagrams, RelayToClientMsg, UdpEndpointHint},
        server::{RelayConfig, RelayUrls, Server, ServerConfig, UdpRelayConfig},
        tls::{CaTlsConfig, default_provider},
    };

    fn poll_state_recv_once(state: &mut UdpClientState, key_cache: &KeyCache) -> Poll<RelayToClientMsg> {
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        state.poll_recv(&mut cx, key_cache)
    }

    async fn spawn_v4_udp_server(hint: Option<UdpEndpointHint>) -> Result<Server> {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let http_addr = listener.local_addr()?;
        let mut relay = RelayConfig::from_http_listener(listener)?;
        let url: RelayUrl = format!("http://{http_addr}").parse()?;
        relay.relay_urls = Some(RelayUrls::new([url])?);
        let udp_cfg = UdpRelayConfig::new(
            vec![(Ipv4Addr::LOCALHOST, 0).into()],
            hint.unwrap_or(UdpEndpointHint::SameHostPort(0)),
        );
        Ok(Server::spawn(ServerConfig {
            relay: Some(relay),
            quic: None,
            udp_relay: Some(udp_cfg),
            metrics_addr: None,
        })
        .await?)
    }

    #[test]
    fn ssrf_target_filtering_and_cap() {
        let public_ws: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let hint = UdpEndpointHint::Explicit(vec![
            "0.0.0.1:3341".parse().unwrap(),
            "127.0.0.1:3341".parse().unwrap(),
            "10.0.0.1:3341".parse().unwrap(),
            "169.254.1.1:3341".parse().unwrap(),
            "100.64.1.2:3341".parse().unwrap(),
            "192.0.0.1:3341".parse().unwrap(),
            "198.18.0.1:3341".parse().unwrap(),
            "203.0.113.99:3341".parse().unwrap(),
            "240.0.0.1:3341".parse().unwrap(),
            "[fd00::1]:3341".parse().unwrap(),
            "[fe80::1]:3341".parse().unwrap(),
            "[2001:db8::1]:3341".parse().unwrap(),
            "8.8.8.8:3341".parse().unwrap(),
            "[2606:4700:4700::1111]:3341".parse().unwrap(),
            "1.1.1.1:3341".parse().unwrap(),
        ]);

        // Fail-closed: `ws_peer_addr = None` must also filter non-public targets.
        let none_peer = resolve_udp_targets(&hint, None, false);
        assert_eq!(
            none_peer,
            vec![
                "8.8.8.8:3341".parse().unwrap(),
                "1.1.1.1:3341".parse().unwrap(),
            ]
        );

        // Public WS peer filters all private/loopback/CGNAT/ULA/RFC6890/doc ranges and caps at 2.
        let v4_pref = resolve_udp_targets(&hint, Some(public_ws), false);
        assert_eq!(
            v4_pref,
            vec![
                "8.8.8.8:3341".parse().unwrap(),
                "1.1.1.1:3341".parse().unwrap(),
            ]
        );

        let v6_pref = resolve_udp_targets(&hint, Some(public_ws), true);
        assert_eq!(
            v6_pref,
            vec![
                "[2606:4700:4700::1111]:3341".parse().unwrap(),
                "8.8.8.8:3341".parse().unwrap(),
            ]
        );

        // Localhost WS peer permits loopback explicit targets (still capped at 2).
        let local_ws: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let local_hint = UdpEndpointHint::Explicit(vec![
            "127.0.0.1:3341".parse().unwrap(),
            "127.0.0.1:3342".parse().unwrap(),
            "127.0.0.1:3343".parse().unwrap(),
        ]);
        let local_resolved = resolve_udp_targets(&local_hint, Some(local_ws), false);
        assert_eq!(local_resolved.len(), 2);

        // SameHostPort resolves peer IP + port.
        assert_eq!(
            resolve_udp_targets(&UdpEndpointHint::SameHostPort(3341), Some(public_ws), false),
            vec!["93.184.216.34:3341".parse().unwrap()]
        );
    }

    #[tokio::test]
    #[traced_test]
    async fn client_udp_auto_upgrade_and_forwarding() -> Result {
        let mut rng = ChaCha8Rng::seed_from_u64(100);
        let server = spawn_v4_udp_server(None).await?;
        let url: RelayUrl = format!("http://{}", server.http_addr().unwrap()).parse()?;
        let tls = CaTlsConfig::default().client_config(default_provider())?;

        let sec_a = SecretKey::from_bytes(&rng.random());
        let key_a = sec_a.public();
        let sec_b = SecretKey::from_bytes(&rng.random());
        let key_b = sec_b.public();

        let client_a = ClientBuilder::new(url.clone(), sec_a, DnsResolver::new())
            .tls_client_config(tls.clone())
            .connect()
            .await?;
        let client_b = ClientBuilder::new(url, sec_b, DnsResolver::new())
            .tls_client_config(tls)
            .connect()
            .await?;

        let (mut stream_a, mut sink_a) = client_a.split();
        let (mut stream_b, mut sink_b) = client_b.split();

        let drive = tokio::spawn(async move {
            loop {
                tokio::select! {
                    item = stream_a.next() => {
                        if let Some(Ok(RelayToClientMsg::Datagrams { remote_endpoint_id, datagrams })) = item {
                            return Ok::<_, n0_error::AnyError>((remote_endpoint_id, datagrams));
                        }
                    }
                    item = stream_b.next() => {
                        if let Some(Ok(RelayToClientMsg::Datagrams { remote_endpoint_id, datagrams })) = item {
                            sink_b.send(ClientToRelayMsg::Datagrams {
                                dst_endpoint_id: remote_endpoint_id,
                                datagrams,
                            }).await?;
                        }
                    }
                }
            }
        });

        tokio::time::timeout(Duration::from_secs(3), async {
            while !sink_a.is_udp_active() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("sink_a udp active timeout");

        // Also wait briefly until B is bound so traffic uses UDP in both directions.
        tokio::time::timeout(Duration::from_secs(3), async {
            while server.metrics().server.udp_sessions_active.get() < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("both sessions active timeout");

        sink_a
            .send(ClientToRelayMsg::Datagrams {
                dst_endpoint_id: key_b,
                datagrams: Datagrams::from(b"echo-via-udp"),
            })
            .await?;

        let (from, got) = tokio::time::timeout(Duration::from_secs(3), drive)
            .await
            .expect("echo timeout")
            .expect("join error")?;
        assert_eq!(from, key_b);
        assert_eq!(got, Datagrams::from(b"echo-via-udp"));
        assert_eq!(server.metrics().server.udp_packets_recv_total.get(), 2);
        assert_eq!(server.metrics().server.udp_packets_sent_total.get(), 2);
        assert_eq!(server.metrics().server.send_packets_recv.get(), 0);
        let _ = key_a;

        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn client_udp_strict_mtu_drop_no_ws_fallback() -> Result {
        let mut rng = ChaCha8Rng::seed_from_u64(101);
        let server = spawn_v4_udp_server(None).await?;
        let url: RelayUrl = format!("http://{}", server.http_addr().unwrap()).parse()?;
        let tls = CaTlsConfig::default().client_config(default_provider())?;

        let sec_a = SecretKey::from_bytes(&rng.random());
        let sec_b = SecretKey::from_bytes(&rng.random());
        let key_b = sec_b.public();

        let mut client_a = ClientBuilder::new(url.clone(), sec_a, DnsResolver::new())
            .tls_client_config(tls.clone())
            .connect()
            .await?;
        let mut client_b = ClientBuilder::new(url, sec_b, DnsResolver::new())
            .tls_client_config(tls)
            .connect()
            .await?;

        // Drive streams until both are UDP active.
        tokio::time::timeout(Duration::from_secs(3), async {
            while !(client_a.is_udp_active() && client_b.is_udp_active()) {
                tokio::select! {
                    _ = client_a.next() => {}
                    _ = client_b.next() => {}
                    _ = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
            }
        })
        .await
        .expect("both active");

        // Send a batch containing one small (600B) segment + wait, then one oversized (1400B) segment.
        client_a
            .send(ClientToRelayMsg::Datagrams {
                dst_endpoint_id: key_b,
                datagrams: Datagrams::from(vec![1u8; 600]),
            })
            .await?;
        client_a
            .send(ClientToRelayMsg::Datagrams {
                dst_endpoint_id: key_b,
                datagrams: Datagrams::from(vec![2u8; 1400]),
            })
            .await?;

        let msg = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(Ok(RelayToClientMsg::Datagrams { datagrams, .. })) = client_b.next().await {
                    break datagrams;
                }
            }
        })
        .await
        .expect("B recv small segment timeout");
        assert_eq!(msg.contents.len(), 600);
        // Oversized segment must NOT arrive via WS fallback either.
        assert!(
            tokio::time::timeout(Duration::from_millis(100), client_b.next())
                .await
                .is_err()
        );
        assert_eq!(client_a.udp_packets_dropped_mtu(), 1);
        assert_eq!(server.metrics().server.send_packets_recv.get(), 0);

        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn client_udp_hybrid_auto_and_disabled() -> Result {
        let mut rng = ChaCha8Rng::seed_from_u64(102);
        let server = spawn_v4_udp_server(None).await?;
        let url: RelayUrl = format!("http://{}", server.http_addr().unwrap()).parse()?;
        let tls = CaTlsConfig::default().client_config(default_provider())?;

        let sec_a = SecretKey::from_bytes(&rng.random());
        let key_a = sec_a.public();
        let sec_b = SecretKey::from_bytes(&rng.random());
        let key_b = sec_b.public();

        let mut client_a = ClientBuilder::new(url.clone(), sec_a, DnsResolver::new())
            .tls_client_config(tls.clone())
            .udp_mode(RelayUdpMode::Auto)
            .connect()
            .await?;
        let mut client_b = ClientBuilder::new(url, sec_b, DnsResolver::new())
            .tls_client_config(tls)
            .udp_mode(RelayUdpMode::Disabled)
            .connect()
            .await?;

        // Drive A to UdpActive while draining B's initial UdpSessionConfig frame.
        tokio::time::timeout(Duration::from_secs(3), async {
            while !client_a.is_udp_active() {
                tokio::select! {
                    _ = client_a.next() => {}
                    _ = client_b.next() => {}
                    _ = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
            }
        })
        .await
        .expect("A active timeout");
        assert!(!client_b.is_udp_active());

        // A (UDP) -> B (WS)
        client_a
            .send(ClientToRelayMsg::Datagrams {
                dst_endpoint_id: key_b,
                datagrams: Datagrams::from(b"from-a-udp"),
            })
            .await?;
        let got_b = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(Ok(RelayToClientMsg::Datagrams { remote_endpoint_id, datagrams })) =
                    client_b.next().await
                {
                    break (remote_endpoint_id, datagrams);
                }
            }
        })
        .await
        .expect("B recv timeout");
        assert_eq!(got_b, (key_a, Datagrams::from(b"from-a-udp")));

        // B (WS) -> A (UDP)
        client_b
            .send(ClientToRelayMsg::Datagrams {
                dst_endpoint_id: key_a,
                datagrams: Datagrams::from(b"from-b-ws"),
            })
            .await?;
        let got_a = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(Ok(RelayToClientMsg::Datagrams { remote_endpoint_id, datagrams })) =
                    client_a.next().await
                {
                    break (remote_endpoint_id, datagrams);
                }
            }
        })
        .await
        .expect("A recv timeout");
        assert_eq!(got_a, (key_b, Datagrams::from(b"from-b-ws")));
        assert_eq!(server.metrics().server.udp_to_ws_fallback_packets_total.get(), 1);
        assert_eq!(server.metrics().server.ws_to_udp_packets_total.get(), 1);

        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn client_udp_blackhole_fast_fallback_and_degraded_report() -> Result {
        // Place an in-process UDP forwarder in front of the server UDP port so we can drop UDP
        // mid-flight while keeping the server bound and healthy.
        let server_probe = spawn_v4_udp_server(None).await?;
        let real_udp = server_probe.udp_addrs()[0];

        let proxy_sock = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?);
        let proxy_addr = proxy_sock.local_addr()?;
        drop(server_probe);

        // Start a fresh server advertising `proxy_addr`... wait: bind a new server first, then
        // point forwarder to `server.udp_addrs()[0]`.
        let server = spawn_v4_udp_server(Some(UdpEndpointHint::Explicit(vec![proxy_addr]))).await?;
        let server_udp = server.udp_addrs()[0];
        let drop_udp = Arc::new(AtomicBool::new(false));

        let forwarder = tokio::spawn({
            let sock = proxy_sock.clone();
            let drop_flag = drop_udp.clone();
            async move {
                let mut client_addr: Option<SocketAddr> = None;
                let mut buf = [0u8; 4096];
                loop {
                    let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                        break;
                    };
                    if drop_flag.load(Ordering::Acquire) {
                        continue;
                    }
                    if from == server_udp {
                        if let Some(dst) = client_addr {
                            let _ = sock.send_to(&buf[..n], dst).await;
                        }
                    } else {
                        client_addr = Some(from);
                        let _ = sock.send_to(&buf[..n], server_udp).await;
                    }
                }
            }
        });

        let mut rng = ChaCha8Rng::seed_from_u64(103);
        let url: RelayUrl = format!("http://{}", server.http_addr().unwrap()).parse()?;
        let tls = CaTlsConfig::default().client_config(default_provider())?;

        let sec_a = SecretKey::from_bytes(&rng.random());
        let key_a = sec_a.public();
        let sec_b = SecretKey::from_bytes(&rng.random());
        let key_b = sec_b.public();

        let mut client_a = ClientBuilder::new(url.clone(), sec_a, DnsResolver::new())
            .tls_client_config(tls.clone())
            .connect()
            .await?;
        let mut client_b = ClientBuilder::new(url, sec_b, DnsResolver::new())
            .tls_client_config(tls)
            .udp_mode(RelayUdpMode::Disabled)
            .connect()
            .await?;

        tokio::time::timeout(Duration::from_secs(3), async {
            while !client_a.is_udp_active() {
                tokio::select! {
                    _ = client_a.next() => {}
                    _ = client_b.next() => {}
                    _ = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
            }
        })
        .await
        .expect("A udp active timeout");

        // Trigger UDP blackhole while A sends traffic.
        drop_udp.store(true, Ordering::Release);
        client_a
            .send(ClientToRelayMsg::Datagrams {
                dst_endpoint_id: key_b,
                datagrams: Datagrams::from(b"into-blackhole"),
            })
            .await?;

        // Drive A's stream until fast blackhole probe falls back to WS (~4-5s).
        tokio::time::timeout(Duration::from_secs(7), async {
            let mut ticker = tokio::time::interval(Duration::from_millis(50));
            while client_a.is_udp_active() {
                tokio::select! {
                    _ = client_a.next() => {}
                    _ = ticker.tick() => {
                        // Continue light sending so silence detection stays triggered.
                        let _ = client_a.send(ClientToRelayMsg::Datagrams {
                            dst_endpoint_id: key_b,
                            datagrams: Datagrams::from(b"keep-sending"),
                        }).await;
                    }
                }
            }
        })
        .await
        .expect("fast blackhole fallback timeout");

        // Give A's Stream one poll turn to flush `DegradedToWs` and server to process it.
        tokio::time::timeout(Duration::from_secs(2), async {
            while server.metrics().server.udp_sessions_active.get() != 0 {
                tokio::select! {
                    _ = client_a.next() => {}
                    _ = tokio::time::sleep(Duration::from_millis(20)) => {}
                }
            }
        })
        .await
        .expect("server should clear A UDP binding after DegradedToWs");

        // B -> A traffic now arrives cleanly on A's WebSocket!
        client_b
            .send(ClientToRelayMsg::Datagrams {
                dst_endpoint_id: key_a,
                datagrams: Datagrams::from(b"recovered-on-ws"),
            })
            .await?;
        let recovered = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(Ok(RelayToClientMsg::Datagrams { datagrams, .. })) =
                    client_a.next().await
                    && datagrams == Datagrams::from(b"recovered-on-ws")
                {
                    break datagrams;
                }
            }
        })
        .await
        .expect("A recv recovered WS packet timeout");
        assert_eq!(recovered, Datagrams::from(b"recovered-on-ws"));

        forwarder.abort();
        let _ = real_udp;
        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn client_udp_rebind_on_trigger() -> Result {
        let mut rng = ChaCha8Rng::seed_from_u64(104);
        let server = spawn_v4_udp_server(None).await?;
        let url: RelayUrl = format!("http://{}", server.http_addr().unwrap()).parse()?;
        let tls = CaTlsConfig::default().client_config(default_provider())?;

        let sec_a = SecretKey::from_bytes(&rng.random());
        let mut client_a = ClientBuilder::new(url, sec_a, DnsResolver::new())
            .tls_client_config(tls)
            .connect()
            .await?;

        tokio::time::timeout(Duration::from_secs(3), async {
            while !client_a.is_udp_active() {
                tokio::select! {
                    _ = client_a.next() => {}
                    _ = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
            }
        })
        .await
        .expect("initial bind timeout");
        assert_eq!(server.metrics().server.udp_bind_confirms_total.get(), 1);

        client_a.trigger_udp_rebind();
        tokio::time::timeout(Duration::from_secs(3), async {
            while server.metrics().server.udp_bind_confirms_total.get() < 2 || !client_a.is_udp_active() {
                tokio::select! {
                    _ = client_a.next() => {}
                    _ = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
            }
        })
        .await
        .expect("rebind confirm timeout");

        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn proxy_url_connect_forces_udp_disabled() -> Result {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let server = spawn_v4_udp_server(None).await?;
        let url: RelayUrl = format!("http://{}", server.http_addr().unwrap()).parse()?;
        let tls = CaTlsConfig::default().client_config(default_provider())?;

        let proxy_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let proxy_addr = proxy_listener.local_addr()?;
        let proxy_used = Arc::new(AtomicBool::new(false));
        let proxy_task = tokio::spawn({
            let proxy_used = proxy_used.clone();
            async move {
                let (mut inbound, _) = proxy_listener.accept().await?;
                let mut req_buf = Vec::new();
                let mut byte = [0u8; 1];
                while !req_buf.ends_with(b"\r\n\r\n") && req_buf.len() < 8192 {
                    if inbound.read_exact(&mut byte).await.is_err() {
                        break;
                    }
                    req_buf.push(byte[0]);
                }
                let req_str = String::from_utf8_lossy(&req_buf);
                let first_line = req_str.lines().next().unwrap_or_default();
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or_default();
                let target = parts.next().unwrap_or_default();
                assert_eq!(method, "CONNECT", "expected HTTP CONNECT, got {first_line}");
                proxy_used.store(true, Ordering::Release);
                let mut outbound = tokio::net::TcpStream::connect(target).await?;
                inbound
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                Ok::<(), n0_error::AnyError>(())
            }
        });

        let mut rng = ChaCha8Rng::seed_from_u64(105);
        let sec = SecretKey::from_bytes(&rng.random());
        let mut client = ClientBuilder::new(url, sec, DnsResolver::new())
            .tls_client_config(tls)
            .proxy_url(format!("http://{proxy_addr}").parse().unwrap())
            .connect()
            .await?;

        let _ = tokio::time::timeout(Duration::from_millis(150), client.next()).await;
        assert!(proxy_used.load(Ordering::Acquire));
        assert!(!client.is_udp_active());
        assert_eq!(server.metrics().server.udp_sessions_active.get(), 0);
        let _ = ProtocolVersion::V4;
        let _ = NonZeroU16::new(1);

        proxy_task.abort();
        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn high_rtt_delayed_bind_challenge_and_confirm_rtt() -> Result {
        let server_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let server_addr = server_sock.local_addr()?;
        let key_cache = KeyCache::test();
        let key = [7u8; 32];

        let mut state = UdpClientState::new(RelayUdpMode::Auto, Some(server_addr), false);
        state.on_session_config(UdpSessionConfig {
            udp_endpoint: Some(UdpEndpointHint::Explicit(vec![server_addr])),
            session_id: 42,
            session_key: key,
            keepalive_interval_ms: 15_000,
            session_ttl_ms: 30_000,
            max_udp_payload: 1200,
        });

        let mut buf = [0u8; 256];
        let (n1, client_addr) = server_sock.recv_from(&mut buf).await?;
        let req1 = UdpBindReq::decode_and_verify(&buf[..n1], &key)?;
        assert_eq!(req1.client_nonce, 1);

        // Retry increments `last_sent_nonce` while keeping `min_sent_nonce == 1`.
        state.handle_probe_timeout(Instant::now() + Duration::from_secs(1));
        let (n2, _) = server_sock.recv_from(&mut buf).await?;
        let req2 = UdpBindReq::decode_and_verify(&buf[..n2], &key)?;
        assert_eq!(req2.client_nonce, 2);

        // Delayed BindChallenge echoes `req1.client_nonce` (1).
        let chal = UdpBindChallenge {
            flags: 0,
            session_id: 42,
            echo_client_nonce: req1.client_nonce,
            server_token: 999,
        }
        .encode(&key);
        server_sock.send_to(&chal, client_addr).await?;
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(poll_state_recv_once(&mut state, &key_cache).is_pending());

        let (n3, _) = tokio::time::timeout(Duration::from_secs(1), server_sock.recv_from(&mut buf))
            .await
            .expect("BindConfirm timeout")?;
        let conf = UdpBindConfirm::decode_and_verify(&buf[..n3], &key)?;
        assert_eq!(conf.server_token, 999);

        // Measure 1-RTT from `confirm_sent_at` across a 30ms delay.
        tokio::time::sleep(Duration::from_millis(30)).await;
        let ack = UdpBindAck {
            flags: 0,
            session_id: 42,
            echo_token: 999,
        }
        .encode(&key);
        server_sock.send_to(&ack, client_addr).await?;
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(poll_state_recv_once(&mut state, &key_cache).is_pending());

        assert!(state.control().is_udp_active());
        match &state.phase {
            UdpPhase::Active(act) => assert!(act.rtt >= Duration::from_millis(25)),
            other => panic!("expected Active phase, got {other:?}"),
        }
        Ok(())
    }

    #[tokio::test]
    async fn keepalive_timeout_triggers_retry_and_ws_fallback() -> Result {
        let server_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let server_addr = server_sock.local_addr()?;
        let key_cache = KeyCache::test();
        let key = [8u8; 32];

        let mut state = UdpClientState::new(RelayUdpMode::Auto, Some(server_addr), false);
        state.on_session_config(UdpSessionConfig {
            udp_endpoint: Some(UdpEndpointHint::Explicit(vec![server_addr])),
            session_id: 55,
            session_key: key,
            keepalive_interval_ms: 1_000,
            session_ttl_ms: 30_000,
            max_udp_payload: 1200,
        });

        let mut buf = [0u8; 256];
        let (n1, client_addr) = server_sock.recv_from(&mut buf).await?;
        let req = UdpBindReq::decode_and_verify(&buf[..n1], &key)?;
        let chal = UdpBindChallenge {
            flags: 0,
            session_id: 55,
            echo_client_nonce: req.client_nonce,
            server_token: 777,
        }
        .encode(&key);
        server_sock.send_to(&chal, client_addr).await?;
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(poll_state_recv_once(&mut state, &key_cache).is_pending());
        let _ = server_sock.recv_from(&mut buf).await?;
        let ack = UdpBindAck {
            flags: 0,
            session_id: 55,
            echo_token: 777,
        }
        .encode(&key);
        server_sock.send_to(&ack, client_addr).await?;
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(poll_state_recv_once(&mut state, &key_cache).is_pending());

        let t1 = match &state.phase {
            UdpPhase::Active(act) => act.next_keepalive_at,
            other => panic!("expected Active phase, got {other:?}"),
        };
        state.on_timer_fired(t1);
        let (np1, _) = server_sock.recv_from(&mut buf).await?;
        let ping1 = UdpPing::decode_and_verify(&buf[..np1], &key)?;
        assert_eq!(ping1.session_id, 55);

        // Fire first keepalive deadline -> retry attempt 1.
        let d1 = match &state.phase {
            UdpPhase::Active(act) => act.keepalive_pending.expect("keepalive pending").deadline,
            other => panic!("expected Active phase, got {other:?}"),
        };
        state.on_timer_fired(d1);
        let (np2, _) = server_sock.recv_from(&mut buf).await?;
        let ping2 = UdpPing::decode_and_verify(&buf[..np2], &key)?;
        assert_ne!(ping2.ping_id, ping1.ping_id);

        // Fire retry deadline -> falls back to Degraded + emits DegradedToWs.
        let d2 = match &state.phase {
            UdpPhase::Active(act) => act.keepalive_pending.expect("retry pending").deadline,
            other => panic!("expected Active phase, got {other:?}"),
        };
        state.on_timer_fired(d2);
        assert!(!state.control().is_udp_active());
        assert!(matches!(state.phase, UdpPhase::Degraded(_)));
        assert_eq!(
            state.pop_ws_report(),
            Some(ClientToRelayMsg::UdpStateReport(UdpStateReport::DegradedToWs))
        );
        Ok(())
    }

    #[test]
    fn rebind_required_ignored_during_degraded_cooldown() {
        let mut state =
            UdpClientState::new(RelayUdpMode::Auto, Some("127.0.0.1:443".parse().unwrap()), false);
        state.targets = vec!["127.0.0.1:3341".parse().unwrap()];
        let creds = UdpCreds {
            session_id: 99,
            session_key: [1u8; 32],
        };
        state.enter_degraded(Some(creds), false, None, false);
        assert!(matches!(state.phase, UdpPhase::Degraded(_)));

        state.on_session_control(UdpSessionControl::RebindRequired);
        assert!(matches!(state.phase, UdpPhase::Degraded(_)));
    }

    #[tokio::test]
    async fn rotate_credentials_preserves_non_first_target_and_wraps() -> Result {
        let s0 = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let s1 = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr0 = s0.local_addr()?;
        let addr1 = s1.local_addr()?;
        let key_cache = KeyCache::test();
        let key1 = [2u8; 32];
        let key2 = [3u8; 32];

        let mut state = UdpClientState::new(RelayUdpMode::Auto, Some(addr0), false);
        state.on_session_config(UdpSessionConfig {
            udp_endpoint: Some(UdpEndpointHint::Explicit(vec![addr0, addr1])),
            session_id: 10,
            session_key: key1,
            keepalive_interval_ms: 15_000,
            session_ttl_ms: 30_000,
            max_udp_payload: 1200,
        });

        let mut buf = [0u8; 256];
        let _ = s0.recv_from(&mut buf).await?;
        // Fail over from target 0 to target 1, draining retry BindReqs queued on s0.
        for i in 1..=3 {
            state.handle_probe_timeout(Instant::now() + Duration::from_secs(i));
        }
        while s0.try_recv_from(&mut buf).is_ok() {}
        let (n1, client_addr) = s1.recv_from(&mut buf).await?;
        let req = UdpBindReq::decode_and_verify(&buf[..n1], &key1)?;
        let chal = UdpBindChallenge {
            flags: 0,
            session_id: 10,
            echo_client_nonce: req.client_nonce,
            server_token: 321,
        }
        .encode(&key1);
        s1.send_to(&chal, client_addr).await?;
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(poll_state_recv_once(&mut state, &key_cache).is_pending());
        let _ = s1.recv_from(&mut buf).await?;
        let ack = UdpBindAck {
            flags: 0,
            session_id: 10,
            echo_token: 321,
        }
        .encode(&key1);
        s1.send_to(&ack, client_addr).await?;
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(poll_state_recv_once(&mut state, &key_cache).is_pending());

        // RotateCredentials starts probing on current active target `addr1` (`target_idx == 1`).
        state.on_session_control(UdpSessionControl::RotateCredentials {
            session_id: 20,
            session_key: key2,
        });
        match &state.phase {
            UdpPhase::Probing(probe) => {
                assert_eq!(probe.target_idx, 1);
                assert_eq!(probe.targets_tried, 0);
            }
            other => panic!("expected Probing phase, got {other:?}"),
        }
        let (nr1, _) = tokio::time::timeout(Duration::from_secs(1), s1.recv_from(&mut buf))
            .await
            .expect("expected BindReq on target 1")?;
        assert_eq!(UdpBindReq::decode_and_verify(&buf[..nr1], &key2)?.session_id, 20);

        // Exhaust retries on target 1 -> wraps around to target 0!
        for i in 1..=3 {
            state.handle_probe_timeout(Instant::now() + Duration::from_secs(i));
        }
        match &state.phase {
            UdpPhase::Probing(probe) => {
                assert_eq!(probe.target_idx, 0);
                assert_eq!(probe.targets_tried, 1);
            }
            other => panic!("expected wrapped Probing phase, got {other:?}"),
        }
        let (nr0, _) = tokio::time::timeout(Duration::from_secs(1), s0.recv_from(&mut buf))
            .await
            .expect("expected wrapped BindReq on target 0")?;
        assert_eq!(UdpBindReq::decode_and_verify(&buf[..nr0], &key2)?.session_id, 20);
        Ok(())
    }

    #[tokio::test]
    async fn conn_split_ws_backpressure_does_not_block_udp() -> Result {
        let server_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let server_addr = server_sock.local_addr()?;
        let key_cache = KeyCache::test();
        let key = [4u8; 32];

        // Small duplex buffer so WS writes backpressure when the server peer stops reading.
        let (client_io, _server_io_stalled) = tokio::io::duplex(256);
        let mut conn = crate::client::conn::Conn::test(client_io, ProtocolVersion::V4);
        conn.udp = UdpClientState::new(RelayUdpMode::Auto, Some(server_addr), false);
        conn.udp.on_session_config(UdpSessionConfig {
            udp_endpoint: Some(UdpEndpointHint::Explicit(vec![server_addr])),
            session_id: 77,
            session_key: key,
            keepalive_interval_ms: 15_000,
            session_ttl_ms: 30_000,
            max_udp_payload: 1200,
        });

        let mut buf = [0u8; 512];
        let (n1, client_addr) = server_sock.recv_from(&mut buf).await?;
        let req = UdpBindReq::decode_and_verify(&buf[..n1], &key)?;
        let chal = UdpBindChallenge {
            flags: 0,
            session_id: 77,
            echo_client_nonce: req.client_nonce,
            server_token: 888,
        }
        .encode(&key);
        server_sock.send_to(&chal, client_addr).await?;
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(poll_state_recv_once(&mut conn.udp, &key_cache).is_pending());
        let _ = server_sock.recv_from(&mut buf).await?;
        let ack = UdpBindAck {
            flags: 0,
            session_id: 77,
            echo_token: 888,
        }
        .encode(&key);
        server_sock.send_to(&ack, client_addr).await?;
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(poll_state_recv_once(&mut conn.udp, &key_cache).is_pending());
        assert!(conn.udp_control().is_udp_active());

        let (mut sink, _stream) = n0_future::split::split(conn);

        // Fill WS pipe cleanly into backpressure while `_stream` is not polled.
        tokio::time::timeout(Duration::from_millis(300), async {
            for i in 0..30u8 {
                sink.send(ClientToRelayMsg::Pong([i; 8])).await?;
            }
            Ok::<(), n0_error::AnyError>(())
        })
        .await
        .expect("WS control frames should queue non-blockingly while UDP is active")?;

        // UDP Datagrams must still send immediately on the split sink despite WS backpressure.
        let mut rng = ChaCha8Rng::seed_from_u64(106);
        let peer_id = SecretKey::from_bytes(&rng.random()).public();
        tokio::time::timeout(
            Duration::from_millis(300),
            sink.send(ClientToRelayMsg::Datagrams {
                dst_endpoint_id: peer_id,
                datagrams: Datagrams::from(b"udp-through-ws-backpressure"),
            }),
        )
        .await
        .expect("UDP datagram send must not block on backpressured WS sink")?;

        let (nd, _) = tokio::time::timeout(Duration::from_secs(1), server_sock.recv_from(&mut buf))
            .await
            .expect("UDP server recv timeout")?;
        let (hdr, payload) = UdpDataHeader::decode(&buf[..nd])?;
        assert_eq!(hdr.session_id, 77);
        assert_eq!(hdr.endpoint_id, peer_id);
        assert_eq!(payload, b"udp-through-ws-backpressure");
        Ok(())
    }

    #[tokio::test]
    async fn start_send_udp_fastpath_clears_sink_slot_reserved() -> Result {
        use std::pin::Pin;
        use n0_future::Sink;
        use tokio::io::AsyncReadExt;

        let server_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let server_addr = server_sock.local_addr()?;
        let key_cache = KeyCache::test();
        let key = [5u8; 32];

        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let mut conn = crate::client::conn::Conn::test(client_io, ProtocolVersion::V4);
        conn.udp = UdpClientState::new(RelayUdpMode::Auto, Some(server_addr), false);
        conn.udp.on_session_config(UdpSessionConfig {
            udp_endpoint: Some(UdpEndpointHint::Explicit(vec![server_addr])),
            session_id: 88,
            session_key: key,
            keepalive_interval_ms: 15_000,
            session_ttl_ms: 30_000,
            max_udp_payload: 1200,
        });

        // Reserve WS sink slot while UDP is still `Probing` (not yet `Active`).
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        assert!(Pin::new(&mut conn).poll_ready(&mut cx).is_ready());
        assert!(conn.sink_slot_reserved);

        // Complete UDP handshake to enter `Active`.
        let mut buf = [0u8; 512];
        let (n1, client_addr) = server_sock.recv_from(&mut buf).await?;
        let req = UdpBindReq::decode_and_verify(&buf[..n1], &key)?;
        let chal = UdpBindChallenge {
            flags: 0,
            session_id: 88,
            echo_client_nonce: req.client_nonce,
            server_token: 901,
        }
        .encode(&key);
        server_sock.send_to(&chal, client_addr).await?;
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(poll_state_recv_once(&mut conn.udp, &key_cache).is_pending());
        let _ = server_sock.recv_from(&mut buf).await?;
        let ack = UdpBindAck {
            flags: 0,
            session_id: 88,
            echo_token: 901,
        }
        .encode(&key);
        server_sock.send_to(&ack, client_addr).await?;
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(poll_state_recv_once(&mut conn.udp, &key_cache).is_pending());
        assert!(conn.udp_control().is_udp_active());

        // Sending `Datagrams` on UDP fastpath must clear `sink_slot_reserved`.
        let mut rng = ChaCha8Rng::seed_from_u64(107);
        let peer_id = SecretKey::from_bytes(&rng.random()).public();
        Pin::new(&mut conn).start_send(ClientToRelayMsg::Datagrams {
            dst_endpoint_id: peer_id,
            datagrams: Datagrams::from(b"r2-1-fastpath"),
        })?;
        assert!(!conn.sink_slot_reserved);

        let (nd, _) = tokio::time::timeout(Duration::from_secs(1), server_sock.recv_from(&mut buf))
            .await
            .expect("UDP server recv timeout")?;
        let (_hdr, payload) = UdpDataHeader::decode(&buf[..nd])?;
        assert_eq!(payload, b"r2-1-fastpath");

        // Trigger `DegradedToWs`; `Stream::poll_next` must flush `UdpStateReport` immediately
        // instead of stalling on stale `sink_slot_reserved`.
        conn.udp.enter_degraded(None, false, None, true);
        let (_sink, mut stream) = n0_future::split::split(conn);
        let mut ws_wire = [0u8; 128];
        let n_ws = tokio::time::timeout(Duration::from_millis(300), async {
            loop {
                tokio::select! {
                    _ = stream.next() => {}
                    res = server_io.read(&mut ws_wire) => break res,
                }
            }
        })
        .await
        .expect("Stream must flush DegradedToWs over WS without another sink send")?;
        assert!(n_ws >= 4);
        Ok(())
    }

    #[test]
    fn inbound_ecn_ce_merge_respects_not_ect() {
        let server_addr: SocketAddr = "127.0.0.1:3341".parse().unwrap();
        let key_cache = KeyCache::test();
        let mut rng = ChaCha8Rng::seed_from_u64(108);
        let peer_id = SecretKey::from_bytes(&rng.random()).public();
        let now = Instant::now();

        let mut state = UdpClientState::new(RelayUdpMode::Auto, Some(server_addr), false);
        state.phase = UdpPhase::Active(ActiveState {
            creds: UdpCreds {
                session_id: 91,
                session_key: [6u8; 32],
            },
            server_addr,
            rtt: MIN_RTT,
            tx_since_last_rx_at: None,
            fast_probe: None,
            next_keepalive_at: now + Duration::from_secs(15),
            keepalive_pending: None,
        });

        let cases = [
            (true, None, None),
            (
                true,
                Some(noq_proto::EcnCodepoint::Ect0),
                Some(noq_proto::EcnCodepoint::Ce),
            ),
            (
                true,
                Some(noq_proto::EcnCodepoint::Ect1),
                Some(noq_proto::EcnCodepoint::Ce),
            ),
            (
                false,
                Some(noq_proto::EcnCodepoint::Ect0),
                Some(noq_proto::EcnCodepoint::Ect0),
            ),
        ];

        for (inbound_ce, hdr_ecn, expected_ecn) in cases {
            let pkt = UdpDataHeader {
                ecn: hdr_ecn,
                flags: 0,
                session_id: 91,
                endpoint_id: peer_id,
            }
            .encode_packet(b"ecn-test");
            state.recv_buf[..pkt.len()].copy_from_slice(&pkt);
            let msg = state
                .handle_udp_packet(0..pkt.len(), server_addr, inbound_ce, &key_cache)
                .expect("expected decoded Data msg");
            match msg {
                RelayToClientMsg::Datagrams { datagrams, .. } => {
                    assert_eq!(datagrams.ecn, expected_ecn);
                }
                other => panic!("unexpected msg: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn pong_addr_mismatch_during_rotation_preserves_new_creds() -> Result {
        let server_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let server_addr = server_sock.local_addr()?;
        let key_cache = KeyCache::test();
        let old_key = [1u8; 32];
        let new_key = [2u8; 32];

        let mut state = UdpClientState::new(RelayUdpMode::Auto, Some(server_addr), false);
        state.targets = vec![server_addr];
        let now = Instant::now();
        state.control.udp_active.store(true, Ordering::Release);
        state.phase = UdpPhase::Active(ActiveState {
            creds: UdpCreds {
                session_id: 10,
                session_key: old_key,
            },
            server_addr,
            rtt: MIN_RTT,
            tx_since_last_rx_at: None,
            fast_probe: None,
            next_keepalive_at: now + Duration::from_secs(15),
            keepalive_pending: None,
        });

        // Begin credential rotation (Probing new_creds=20 with keep_active old_creds=10).
        state.on_session_control(UdpSessionControl::RotateCredentials {
            session_id: 20,
            session_key: new_key,
        });

        // Receiving Pong(ADDR_MISMATCH) on old `keep_active` session clears `keep_active` for WS
        // transition but must preserve probing of the new credentials (session_id == 20).
        let pong = UdpPong {
            flags: PONG_FLAG_ADDR_MISMATCH,
            session_id: 10,
            ping_id: 5,
        }
        .encode(&old_key);
        state.recv_buf[..pong.len()].copy_from_slice(&pong);
        assert!(
            state
                .handle_udp_packet(0..pong.len(), server_addr, false, &key_cache)
                .is_none()
        );
        assert!(!state.control().is_udp_active());
        match &state.phase {
            UdpPhase::Probing(probe) => {
                assert_eq!(probe.creds.session_id, 20);
                assert_eq!(probe.creds.session_key, new_key);
                assert!(probe.keep_active.is_none());
            }
            other => panic!("expected Probing phase with new creds preserved, got {other:?}"),
        }
        Ok(())
    }
}
