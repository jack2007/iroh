use std::sync::Arc;

use iroh_metrics::{Counter, Gauge, MetricsGroup, MetricsGroupSet};

/// Metrics tracked for the relay server
#[derive(Debug, Default, MetricsGroup)]
#[metrics(name = "relayserver")]
#[non_exhaustive]
pub struct Metrics {
    /*
     * Metrics about packets
     */
    /// Bytes sent to a client in [`RelayToClientDatagram`] or [`RelayToClientDatagramBatch`] frames.
    ///
    /// [`RelayToClientDatagram`]: crate::protos::common::FrameType::RelayToClientDatagram
    /// [`RelayToClientDatagramBatch`]: crate::protos::common::FrameType::RelayToClientDatagramBatch
    #[metrics(help = "Number of bytes sent.")]
    pub bytes_sent: Counter,
    /// Bytes received from a client in [`ClientToRelayDatagram`] or [`ClientToRelayDatagramBatch`] frames.
    ///
    /// [`ClientToRelayDatagram`]: crate::protos::common::FrameType::ClientToRelayDatagram
    /// [`ClientToRelayDatagramBatch`]: crate::protos::common::FrameType::ClientToRelayDatagramBatch
    #[metrics(help = "Number of bytes received.")]
    pub bytes_recv: Counter,

    /// [`RelayToClientDatagram`] or [`RelayToClientDatagramBatch`] frames sent to a client.
    ///
    /// [`RelayToClientDatagram`]: crate::protos::common::FrameType::RelayToClientDatagram
    /// [`RelayToClientDatagramBatch`]: crate::protos::common::FrameType::RelayToClientDatagramBatch
    #[metrics(help = "Number of 'send' packets relayed.")]
    pub send_packets_sent: Counter,
    /// [`ClientToRelayDatagram`] or [`ClientToRelayDatagramBatch`] frames received from a client.
    ///
    /// [`ClientToRelayDatagram`]: crate::protos::common::FrameType::ClientToRelayDatagram
    /// [`ClientToRelayDatagramBatch`]: crate::protos::common::FrameType::ClientToRelayDatagramBatch
    #[metrics(help = "Number of 'send' packets received.")]
    pub send_packets_recv: Counter,
    /// [`RelayToClientDatagram`] or [`RelayToClientDatagramBatch`] frames dropped instead of being
    /// delivered to a client, because the recipient is not connected or writing to its stream failed.
    ///
    /// Note that frames dropped because the recipient's send queue is full or closed are tracked in
    /// [`Self::send_packets_dropped_recipient_queue`].
    ///
    /// [`RelayToClientDatagram`]: crate::protos::common::FrameType::RelayToClientDatagram
    /// [`RelayToClientDatagramBatch`]: crate::protos::common::FrameType::RelayToClientDatagramBatch
    #[metrics(help = "Number of 'send' packets dropped.")]
    pub send_packets_dropped: Counter,
    /// Frames dropped because the recipient's send queue is full or closed.
    #[metrics(help = "Number of 'send' packets dropped on a full or closed queue.")]
    pub send_packets_dropped_recipient_queue: Counter,

    /// Intended to count sent frames other than datagrams, but currently unused (never incremented).
    #[metrics(help = "Number of packets sent that were not 'send' packets")]
    pub other_packets_sent: Counter,
    /// Intended to count received frames other than datagrams, but currently unused (never incremented).
    #[metrics(help = "Number of packets received that were not 'send' packets")]
    pub other_packets_recv: Counter,
    /// Intended to count dropped frames other than datagrams, but currently unused (never incremented).
    #[metrics(help = "Number of times, non-send packet was dropped.")]
    pub other_packets_dropped: Counter,

    /// Number of [`FrameType::Ping`](crate::protos::common::FrameType::Ping) frames received from a client.
    #[metrics(help = "Number of times the server has received a Ping from a client.")]
    pub got_ping: Counter,
    /// Number of [`FrameType::Pong`](crate::protos::common::FrameType::Pong) frames sent to a client.
    #[metrics(help = "Number of times the server has sent a Pong to a client.")]
    pub sent_pong: Counter,
    /// Intended to count received frames with an unrecognized [`FrameType`](crate::protos::common::FrameType),
    /// but currently unused (never incremented).
    #[metrics(help = "Number of unknown frames sent to this server.")]
    pub unknown_frames: Counter,

    /// Number of bytes received from client connection which have been rate-limited.
    pub bytes_rx_ratelimited_total: Counter,
    /// Number of client connections which have had any frames rate-limited.
    pub conns_rx_ratelimited_total: Counter,

    /*
     * Metrics about peers
     */
    /// Number of times this server has accepted a connection.
    pub accepts: Counter,
    /// Number of times a client connection was disconnected.
    ///
    /// Incremented once per connection, paired with [`Self::accepts`].
    #[metrics(help = "Number of clients that have then disconnected.")]
    pub disconnects: Counter,

    /// Number of unique client keys per day
    pub unique_client_keys: Counter,

    /// Number of times a client was moved into the inactive state.
    ///
    /// A client becomes inactive when a new client connects with the same endpoint id. An inactive
    /// client can still send messages, but won't receive anything. If the currently-active client
    /// disconnects, and if there are inactive clients, the most-recent inactive client becomes
    /// active again.
    ///
    /// The number of inactive clients at any time is `clients_inactive_added` - `clients_inactive_removed`.
    pub clients_inactive_added: Counter,

    /// Number of times a client was removed from the inactive state.
    ///
    /// This is increased whenever a client disconnects while being inactive, or if a client is upgraded to be
    /// active again (happens only when the currently-active client for that endpoint id disconnects).
    ///
    /// See [`Self::clients_inactive_added`] for details on when a client becomes inactive.
    pub clients_inactive_removed: Counter,

    // TODO: only important stat that we cannot track right now
    // pub average_queue_duration:
    //
    /// Number of incoming QAD connections.
    ///
    /// After completion, each is counted in either `qad_incoming_error` or `qad_connections`.
    ///
    /// Thus the number of inflight incomings is `qad_incoming` - `qad_incoming_error` - `qad_connections`.
    pub qad_incoming: Counter,

    /// Number of QAD QUIC connections that aborted before completing the handshake.
    pub qad_incoming_error: Counter,

    /// Number of accepted QAD QUIC connections.
    ///
    /// The number of active connections is `qad_connections` - `qad_connections_closed`.
    pub qad_connections: Counter,

    /// Number of QAD QUIC connections that disconnected after being accepted.
    pub qad_connections_closed: Counter,

    /// Number of QAD QUIC connections that disconnected after being accepted, with an error.
    ///
    /// The number is *included* in `qad_connections_closed` (not in addition to).
    pub qad_connections_errored: Counter,

    /// Number of accepted HTTP(S) connections.
    ///
    /// The number of active connections at any time is `http_connections` - `http_connections_closed`
    pub http_connections: Counter,

    /// Number of terminated HTTP(S) connections.
    pub http_connections_closed: Counter,

    /// Number of HTTP(S) connections that terminated with an error.
    ///
    /// The number is *included* in `http_connections_closed` (not in addition to).
    pub http_connections_errored: Counter,

    /*
     * Metrics about UDP relay data plane (iroh-relay-v4)
     */
    /// Current number of bound active UDP sessions.
    #[metrics(help = "Current number of bound active UDP sessions.")]
    pub udp_sessions_active: Gauge,

    /// Number of UDP BindChallenge packets sent.
    #[metrics(help = "Number of UDP BindChallenge packets sent.")]
    pub udp_bind_challenges_total: Counter,

    /// Number of UDP BindConfirm packets accepted.
    #[metrics(help = "Number of UDP BindConfirm packets accepted.")]
    pub udp_bind_confirms_total: Counter,

    /// Number of rejected UDP bind packets (unknown session, invalid MAC, replay, token/address mismatch).
    #[metrics(help = "Number of rejected UDP bind packets.")]
    pub udp_bind_failures_total: Counter,

    /// Number of rejected UDP bind packets due to invalid or missing MAC verification.
    #[metrics(help = "Number of rejected UDP bind packets caused by invalid MAC.")]
    pub udp_bind_failures_invalid_mac_total: Counter,

    /// Number of rejected UDP bind requests due to replayed nonces.
    #[metrics(help = "Number of rejected UDP bind packets caused by nonce replay.")]
    pub udp_bind_failures_replay_total: Counter,

    /// Number of rejected UDP bind confirmations due to token, expiry, or source address mismatch.
    #[metrics(help = "Number of rejected UDP bind packets caused by token or address mismatch.")]
    pub udp_bind_failures_token_mismatch_total: Counter,

    /// Number of rejected UDP bind packets due to an unknown session_id.
    #[metrics(help = "Number of rejected UDP bind packets caused by unknown session_id.")]
    pub udp_bind_failures_unknown_session_total: Counter,

    /// Number of valid UDP data packets received by the user-space slow path.
    #[metrics(help = "Number of valid UDP data packets received.")]
    pub udp_packets_recv_total: Counter,

    /// Number of UDP data packets transmitted by the user-space slow path.
    #[metrics(help = "Number of UDP data packets transmitted.")]
    pub udp_packets_sent_total: Counter,

    /// Number of UDP data payload bytes received by the user-space slow path.
    #[metrics(help = "Number of UDP data payload bytes received.")]
    pub udp_bytes_recv_total: Counter,

    /// Number of UDP data payload bytes transmitted by the user-space slow path.
    #[metrics(help = "Number of UDP data payload bytes transmitted.")]
    pub udp_bytes_sent_total: Counter,

    /// Number of UDP data packets dropped due to per-client receive rate limiting.
    #[metrics(help = "Number of UDP data packets dropped by rate limiting.")]
    pub udp_packets_ratelimited_total: Counter,

    /// Number of UDP-received packets delivered via recipient WebSocket.
    #[metrics(help = "Number of UDP packets delivered via WebSocket fallback.")]
    pub udp_to_ws_fallback_packets_total: Counter,

    /// Number of WebSocket-received packets delivered via recipient UDP.
    #[metrics(help = "Number of WebSocket packets delivered via UDP.")]
    pub ws_to_udp_packets_total: Counter,

    /// Number of inbound UDP data packets dropped by user space due to unknown session_id.
    #[metrics(help = "Number of UDP packets dropped due to unknown session_id.")]
    pub udp_packets_dropped_unknown_session_total: Counter,

    /// Number of UDP packets dropped because payload size exceeded max_udp_payload.
    #[metrics(help = "Number of UDP packets dropped due to exceeding max_udp_payload.")]
    pub udp_packets_dropped_oversized_total: Counter,

    /*
     * Phase 2 Linux eBPF fastpath metrics
     */
    /// Whether the Linux eBPF fastpath is currently attached (`1`) or disabled (`0`).
    #[metrics(help = "Whether the Linux eBPF fastpath is currently attached (1) or inactive (0).")]
    pub ebpf_fastpath_enabled: Gauge,

    /// Total UDP packets targeting the relay listen port observed by eBPF ingress.
    #[metrics(help = "Total UDP packets observed on the relay listen port by eBPF ingress.")]
    pub ebpf_rx_udp_packets_total: Counter,

    /// Number of UDP packets forwarded directly in the Linux kernel eBPF fastpath.
    #[metrics(help = "Number of UDP packets forwarded by the eBPF kernel fastpath.")]
    pub ebpf_fastpath_tx_packets_total: Counter,

    /// Number of UDP bytes (L4 header + payload) forwarded by the eBPF kernel fastpath.
    #[metrics(help = "Number of UDP bytes forwarded by the eBPF kernel fastpath.")]
    pub ebpf_fastpath_tx_bytes_total: Counter,

    /// Validated UDP control packets passed by eBPF to the user-space slow path.
    #[metrics(help = "Control packets passed by eBPF to user space.")]
    pub ebpf_pass_control_total: Counter,

    /// First data packets of a session pair passed by eBPF to record sent_to state.
    #[metrics(help = "First-packet pair misses passed by eBPF to user space.")]
    pub ebpf_pass_pair_miss_total: Counter,

    /// Packets with drifted source IP/port passed by eBPF to trigger RebindRequired.
    #[metrics(help = "Source address mismatch packets passed by eBPF to user space.")]
    pub ebpf_pass_addr_mismatch_total: Counter,

    /// Packets targeting a non-UDP peer passed by eBPF for WebSocket fallback delivery.
    #[metrics(help = "Packets targeting non-UDP peers passed by eBPF to user space.")]
    pub ebpf_pass_peer_not_udp_total: Counter,

    /// Packets for inactive duplicate sessions passed by eBPF to user space.
    #[metrics(help = "Inactive session packets passed by eBPF to user space.")]
    pub ebpf_pass_inactive_total: Counter,

    /// Cross-address-family packets passed by eBPF to user space.
    #[metrics(help = "Cross-family (IPv4<->IPv6) packets passed by eBPF to user space.")]
    pub ebpf_pass_cross_af_total: Counter,

    /// GSO/GRO-aggregated skbs passed by eBPF to user space.
    #[metrics(help = "GSO/GRO packets passed by eBPF to user space.")]
    pub ebpf_pass_gso_total: Counter,

    /// Packets dropped in kernel due to unknown session_id.
    #[metrics(help = "Packets dropped by eBPF due to unknown session_id.")]
    pub ebpf_drop_unknown_session_total: Counter,

    /// Packets dropped in kernel by per-session or per-IP control rate limiters.
    #[metrics(help = "Packets dropped by eBPF rate limiters.")]
    pub ebpf_drop_ratelimited_total: Counter,

    /// Packets dropped in kernel due to malformed magic, version, or truncated header.
    #[metrics(help = "Malformed packets dropped by eBPF.")]
    pub ebpf_drop_malformed_total: Counter,

    /// Packets dropped in kernel because bpf_redirect_neigh returned an error.
    #[metrics(help = "Packets dropped by eBPF due to redirect_neigh error.")]
    pub ebpf_drop_redirect_err_total: Counter,
}

/// All metrics tracked in the relay server.
#[derive(Debug, Default, Clone, MetricsGroupSet)]
#[metrics(name = "relay")]
#[non_exhaustive]
pub struct RelayMetrics {
    /// Metrics tracked for the relay server.
    pub server: Arc<Metrics>,
}
