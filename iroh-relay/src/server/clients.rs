//! The "Server" side of the client. Uses the `ClientConnManager`.
// Based on tailscale/derp/derp_server.go

use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    sync::{Arc, RwLock, Weak},
    time::Duration,
};

use dashmap::DashMap;
use iroh_base::EndpointId;
use n0_future::IterExt;
use rand::RngExt;
use tokio::sync::{
    mpsc::{self, error::TrySendError},
    watch,
};
use tracing::{debug, trace};

use super::{
    ClientRateLimit, ConnectionId, OnDisconnectGuard,
    client::{Client, Config, ForwardPacketError},
    udp::{UdpRelaySender, UdpTarget},
};
use crate::{
    KeyCache,
    http::ProtocolVersion,
    protos::{
        relay::{Datagrams, RelayToClientMsg, Status, UdpSessionConfig, UdpSessionControl},
        streams::BytesStreamSink,
        udp::{
            BIND_ACK_FLAG_FASTPATH, DATA_HEADER_LEN, PONG_FLAG_ADDR_MISMATCH, UdpBindAck,
            UdpBindChallenge, UdpBindConfirm, UdpBindReq, UdpDataHeader, UdpPing, UdpPong,
            rewrite_data_header_in_place,
        },
    },
    server::{client::SendError, metrics::Metrics},
};

const PENDING_BIND_TTL: Duration = Duration::from_secs(10);
const REBIND_NOTICE_COOLDOWN: Duration = Duration::from_secs(2);
const CREDENTIAL_ROTATION_TRANSITION_WINDOW: Duration = Duration::from_secs(15);
const CREDENTIAL_ROTATION_GRACE_PERIOD: Duration = Duration::from_secs(5);

/// Registry of connected relay clients.
///
/// This type manages the collection of active client connections and
/// handles routing messages between them.
#[derive(Debug, Clone, Default)]
pub struct Clients(Arc<Inner>);

#[derive(Debug, Clone)]
pub(super) struct WeakClients(Weak<Inner>);

impl WeakClients {
    pub(super) fn upgrade(&self) -> Option<Clients> {
        self.0.upgrade().map(Clients)
    }
}

#[derive(Debug, Default)]
struct Inner {
    /// The list of all currently connected clients.
    clients: DashMap<EndpointId, ClientState>,
    /// Map of which client has sent where
    sent_to: DashMap<EndpointId, HashSet<EndpointId>>,
    /// Active UDP sessions indexed by 32-bit `session_id` (`iroh-relay-v4`).
    udp_sessions: DashMap<u32, UdpSessionEntry>,
    /// Outbound UDP relay sender when UDP relaying is enabled on this server.
    udp_relay: Option<UdpRelaySender>,
    /// Live per-client receive rate-limit configuration.
    rate_limit: Option<watch::Receiver<Option<ClientRateLimit>>>,
}

#[derive(Debug, Clone)]
pub(super) struct ByteTokenBucket {
    rate_bps: u64,
    burst_bytes: u64,
    tokens_nano: u128,
    last_refill: tokio::time::Instant,
}

impl ByteTokenBucket {
    pub(super) fn from_limit(limit: ClientRateLimit, now: tokio::time::Instant) -> Self {
        let rate_bps = u32::from(limit.bytes_per_second) as u64;
        let burst_bytes = limit
            .max_burst_bytes
            .map_or((rate_bps / 10).max(1), |b| u32::from(b) as u64);
        Self {
            rate_bps,
            burst_bytes,
            tokens_nano: (burst_bytes as u128).saturating_mul(1_000_000_000),
            last_refill: now,
        }
    }

    pub(super) fn try_consume(&mut self, bytes: u64, now: tokio::time::Instant) -> bool {
        let elapsed_ns = now.saturating_duration_since(self.last_refill).as_nanos();
        if elapsed_ns > 0 {
            let max_tokens = (self.burst_bytes as u128).saturating_mul(1_000_000_000);
            let added = elapsed_ns.saturating_mul(self.rate_bps as u128);
            self.tokens_nano = self.tokens_nano.saturating_add(added).min(max_tokens);
            self.last_refill = now;
        }
        let cost = (bytes as u128).saturating_mul(1_000_000_000);
        if self.tokens_nano >= cost {
            self.tokens_nano -= cost;
            true
        } else {
            false
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct PendingBind {
    addr: SocketAddr,
    local_ip: Option<IpAddr>,
    server_token: u64,
    expires_at: tokio::time::Instant,
}

#[derive(Debug)]
struct UdpSessionEntry {
    endpoint_id: EndpointId,
    session_key: [u8; 32],
    last_bind_nonce: u64,
    pending_bind: Option<PendingBind>,
    last_confirmed_token: Option<u64>,
    bound: Option<UdpTarget>,
    udp_target_slot: Arc<RwLock<Option<UdpTarget>>>,
    udp_session_ids: Arc<RwLock<Vec<u32>>>,
    replaces_session_id: Option<u32>,
    counted_active: bool,
    retire_at: Option<tokio::time::Instant>,
    last_seen: tokio::time::Instant,
    is_active: bool,
    rx_limiter: Option<ByteTokenBucket>,
    active_limit: Option<ClientRateLimit>,
    rate_limit_watcher: Option<watch::Receiver<Option<ClientRateLimit>>>,
    ratelimit_notified: bool,
    last_rebind_notice: Option<tokio::time::Instant>,
    ws_control_tx: mpsc::Sender<RelayToClientMsg>,
}

#[derive(Debug)]
struct ClientState {
    active: Client,
    inactive: Vec<Client>,
}

impl ClientState {
    async fn shutdown_all(mut self) {
        [self.active]
            .into_iter()
            .chain(self.inactive.drain(..))
            .map(Client::shutdown)
            .join_all()
            .await;
    }
}

impl Clients {
    pub(super) fn with_udp_relay(
        udp_relay: Option<UdpRelaySender>,
        rate_limit: Option<watch::Receiver<Option<ClientRateLimit>>>,
    ) -> Self {
        Self(Arc::new(Inner {
            clients: DashMap::new(),
            sent_to: DashMap::new(),
            udp_sessions: DashMap::new(),
            udp_relay,
            rate_limit,
        }))
    }

    pub(super) fn downgrade(&self) -> WeakClients {
        WeakClients(Arc::downgrade(&self.0))
    }

    fn ebpf_handle(&self) -> Option<&super::ebpf::EbpfFastpathHandle> {
        self.0.udp_relay.as_ref().and_then(|u| u.ebpf_handle())
    }

    fn fastpath_enabled(&self) -> bool {
        self.ebpf_handle().is_some_and(|h| h.is_enabled())
    }

    pub(super) fn record_sent_to(&self, src: EndpointId, dst: EndpointId) {
        self.0.sent_to.entry(src).or_default().insert(dst);
    }

    /// Shuts down all connected clients.
    ///
    /// This method gracefully disconnects all active client connections managed by
    /// this registry. It will wait for all clients to complete their shutdown before
    /// returning.
    pub async fn shutdown(&self) {
        let keys: Vec<_> = self.0.clients.iter().map(|x| *x.key()).collect();
        trace!("shutting down {} clients", keys.len());
        let clients = keys.into_iter().filter_map(|k| self.0.clients.remove(&k));
        n0_future::join_all(clients.map(|(_, state)| state.shutdown_all())).await;
    }

    /// Builds the client handler and starts the read & write loops for the connection.
    ///
    /// Once the client disconnects, the [`OnDisconnectGuard`] set in `config` will be dropped,
    /// allowing callers to be notified of the disconnect.
    pub fn register<S>(&self, client_config: Config<S>, metrics: Arc<Metrics>)
    where
        S: BytesStreamSink + Send + 'static,
    {
        let endpoint_id = client_config.guard.endpoint_id;
        let protocol_version = client_config.protocol_version;
        trace!(remote_endpoint = %endpoint_id.fmt_short(), "registering client");

        let udp_target_slot = Arc::new(RwLock::new(None));
        let udp_session_ids = Arc::new(RwLock::new(Vec::new()));
        let client = Client::new(
            client_config,
            self,
            metrics.clone(),
            udp_session_ids.clone(),
            udp_target_slot.clone(),
        );
        let ws_control_tx = client.control_tx();

        if protocol_version >= ProtocolVersion::V4
            && let Some(ref udp_sender) = self.0.udp_relay
        {
            let session_key: [u8; 32] = rand::rng().random();
            let params = udp_sender.params();
            let mut rate_limit_watcher = self.0.rate_limit.clone();
            let now = tokio::time::Instant::now();
            let active_limit = rate_limit_watcher
                .as_mut()
                .and_then(|rx| *rx.borrow_and_update());
            let rx_limiter = active_limit.map(|limit| ByteTokenBucket::from_limit(limit, now));
            let session_id = self.insert_unique_udp_session(|| UdpSessionEntry {
                endpoint_id,
                session_key,
                last_bind_nonce: 0,
                pending_bind: None,
                last_confirmed_token: None,
                bound: None,
                udp_target_slot,
                udp_session_ids: udp_session_ids.clone(),
                replaces_session_id: None,
                counted_active: false,
                retire_at: None,
                last_seen: now,
                is_active: true,
                rx_limiter,
                active_limit,
                rate_limit_watcher,
                ratelimit_notified: false,
                last_rebind_notice: None,
                ws_control_tx: ws_control_tx.clone(),
            });
            udp_session_ids
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(session_id);
            let cfg = UdpSessionConfig {
                udp_endpoint: Some(params.advertised_endpoint.clone()),
                session_id,
                session_key,
                max_udp_payload: params.max_udp_payload,
                keepalive_interval_ms: params
                    .keepalive_interval
                    .as_millis()
                    .min(u32::MAX as u128) as u32,
                session_ttl_ms: params.session_ttl.as_millis().min(u32::MAX as u128) as u32,
            };
            if let Some(ebpf) = self.ebpf_handle() {
                ebpf.register_unbound(session_id, endpoint_id, active_limit);
            }
            let _ = client.try_send_msg(RelayToClientMsg::UdpSessionConfig(cfg));
        }

        let mut deactivated_session_ids = Vec::new();
        match self.0.clients.entry(endpoint_id) {
            dashmap::Entry::Occupied(mut entry) => {
                let state = entry.get_mut();
                let old_client = std::mem::replace(&mut state.active, client);
                debug!(
                    remote_endpoint = %endpoint_id.fmt_short(),
                    "multiple connections found, deactivating old connection",
                );
                old_client
                    .try_send_health(Status::SameEndpointIdConnected)
                    .ok();
                deactivated_session_ids = old_client.udp_session_ids();
                state.inactive.push(old_client);
                metrics.clients_inactive_added.inc();
            }
            dashmap::Entry::Vacant(entry) => {
                entry.insert(ClientState {
                    active: client,
                    inactive: Vec::new(),
                });
            }
        }

        for old_sid in deactivated_session_ids {
            self.set_udp_session_active(old_sid, false);
        }
    }

    /// Removes the client from the map of clients, & sends a notification
    /// to each client that peers has sent data to, to let them know that
    /// peer is gone from the network.
    ///
    /// Must be passed a matching connection_id.
    pub(super) fn unregister(&self, guard: OnDisconnectGuard, metrics: &Metrics) {
        let endpoint_id = guard.endpoint_id;
        let connection_id = guard.connection_id;
        trace!(
            endpoint_id = %endpoint_id.fmt_short(),
            %connection_id, "unregistering client"
        );

        let mut notify_peers = None;
        let mut removed_session_ids = Vec::new();
        let mut promoted_session_ids = Vec::new();

        self.0.clients.remove_if_mut(&endpoint_id, |_id, state| {
            if state.active.connection_id() == connection_id {
                removed_session_ids = state.active.udp_session_ids();
                // The unregistering client is the currently active client
                if let Some(last_inactive_client) = state.inactive.pop() {
                    metrics.clients_inactive_removed.inc();
                    // There is an inactive client, promote to active again.
                    state.active = last_inactive_client;
                    promoted_session_ids = state.active.udp_session_ids();
                    // Inform the old client that it is healthy again.
                    state.active.try_send_health(Status::Healthy).ok();
                    // Don't remove the entry from client map.
                    false
                } else {
                    // No inactive clients: collect sent_to set for peer-gone notifications.
                    notify_peers = self.0.sent_to.remove(&endpoint_id).map(|(_, peers)| peers);
                    // Remove entry from the client map.
                    true
                }
            } else {
                // The unregistering client is already inactive. Remove from the list of inactive clients.
                if let Some(pos) = state
                    .inactive
                    .iter()
                    .position(|client| client.connection_id() == connection_id)
                {
                    let removed = state.inactive.swap_remove(pos);
                    removed_session_ids = removed.udp_session_ids();
                    metrics.clients_inactive_removed.inc();
                }
                // Active client is unmodified: keep entry in map.
                false
            }
        });

        for sid in removed_session_ids {
            self.remove_udp_session(sid, metrics);
        }
        for sid in promoted_session_ids {
            self.set_udp_session_active(sid, true);
        }

        // Inform peers that this endpoint is gone.
        // Done outside the remove_if_mut closure to avoid DashMap deadlocks.
        if let Some(peers) = notify_peers {
            for peer_id in peers {
                if let Some(peer) = self.0.clients.get(&peer_id) {
                    match peer.active.try_send_peer_gone(endpoint_id) {
                        Ok(_) => {}
                        Err(TrySendError::Full(_)) => {
                            debug!(
                                dst = %peer_id.fmt_short(),
                                "client too busy to receive peer gone notification, dropping"
                            );
                        }
                        Err(TrySendError::Closed(_)) => {
                            debug!(
                                dst = %peer_id.fmt_short(),
                                "can no longer write to client, dropping peer gone notification"
                            );
                        }
                    }
                }
            }
        }
    }

    /// Disconnects connections registered for `endpoint_id`.
    ///
    /// With `Some(connection_id)`, disconnects only that connection (active or
    /// an inactive duplicate). With `None`, disconnects every connection for the
    /// endpoint. Returns `true` if a matching connection was found, or `false`
    /// otherwise.
    ///
    /// Shutdown happens asynchronously: each per-connection actor exits its run
    /// loop and unregisters itself after this call returns.
    pub fn disconnect(&self, endpoint_id: EndpointId, connection_id: Option<ConnectionId>) -> bool {
        let Some(state) = self.0.clients.get(&endpoint_id) else {
            return false;
        };
        let mut clients = state.inactive.iter().chain([&state.active]);
        if let Some(id) = connection_id {
            let Some(client) = clients.find(|c| c.connection_id() == id) else {
                return false;
            };
            client.start_shutdown();
        } else {
            for client in clients {
                client.start_shutdown();
            }
        }
        true
    }

    /// Attempt to send a packet to client with [`EndpointId`] `dst`.
    pub(super) fn send_packet(
        &self,
        dst: EndpointId,
        mut data: Datagrams,
        src: EndpointId,
        metrics: &Metrics,
    ) -> Result<(), ForwardPacketError> {
        enum TargetKind {
            Udp(UdpTarget),
            Ws,
        }

        let target_kind = {
            let Some(client) = self.0.clients.get(&dst) else {
                debug!(dst = %dst.fmt_short(), "no connected client, dropped packet");
                metrics.send_packets_dropped.inc();
                return Ok(());
            };

            if self.0.udp_relay.is_some()
                && let Some(target) = client.active.udp_target()
            {
                TargetKind::Udp(target)
            } else {
                TargetKind::Ws
            }
        };

        match target_kind {
            TargetKind::Udp(target) => {
                if data.contents.is_empty() {
                    return Ok(());
                }
                let udp_sender = self
                    .0
                    .udp_relay
                    .as_ref()
                    .expect("checked in target selection");
                let max_payload = udp_sender.params().max_udp_payload as usize;
                let mut sent_any = false;
                let mut stack_buf = [0u8; 2048];
                let mut heap_buf = Vec::new();
                while !data.contents.is_empty() {
                    let seg = data.take_segments(1);
                    if seg.contents.is_empty() {
                        continue;
                    }
                    // Strictly drop segments exceeding max_udp_payload instead of falling back to WS,
                    // preventing PMTUD distortion and cross-path reordering.
                    if seg.contents.len() > max_payload {
                        metrics.udp_packets_dropped_oversized_total.inc();
                        metrics.send_packets_dropped.inc();
                        continue;
                    }
                    let hdr = UdpDataHeader {
                        ecn: seg.ecn,
                        flags: 0,
                        session_id: target.session_id,
                        endpoint_id: src,
                    };
                    let total_len = DATA_HEADER_LEN + seg.contents.len();
                    let pkt_slice: &mut [u8] = if total_len <= stack_buf.len() {
                        &mut stack_buf[..total_len]
                    } else {
                        heap_buf.resize(total_len, 0);
                        &mut heap_buf[..total_len]
                    };
                    let _ = hdr.encode_into(&mut pkt_slice[..DATA_HEADER_LEN]);
                    pkt_slice[DATA_HEADER_LEN..].copy_from_slice(&seg.contents);
                    match udp_sender.try_send_to(
                        target.remote_addr,
                        target.local_ip,
                        seg.ecn,
                        pkt_slice,
                    ) {
                        Ok(()) => {
                            sent_any = true;
                            metrics.ws_to_udp_packets_total.inc();
                            metrics.udp_packets_sent_total.inc();
                            metrics.udp_bytes_sent_total.inc_by(seg.contents.len() as u64);
                        }
                        Err(_) => {
                            metrics.send_packets_dropped.inc();
                        }
                    }
                }
                if sent_any {
                    self.record_sent_to(src, dst);
                }
                Ok(())
            }
            TargetKind::Ws => {
                let Some(client) = self.0.clients.get(&dst) else {
                    debug!(dst = %dst.fmt_short(), "no connected client, dropped packet");
                    metrics.send_packets_dropped.inc();
                    return Ok(());
                };
                match client.active.try_send_packet(src, data) {
                    Ok(_) => {
                        drop(client);
                        self.record_sent_to(src, dst);
                        Ok(())
                    }
                    Err(TrySendError::Full(_)) => {
                        debug!(
                            dst = %dst.fmt_short(),
                            "client too busy to receive packet, dropping packet"
                        );
                        metrics.send_packets_dropped_recipient_queue.inc();
                        Err(ForwardPacketError::new(SendError::Full))
                    }
                    Err(TrySendError::Closed(_)) => {
                        debug!(
                            dst = %dst.fmt_short(),
                            "can no longer write to client, dropping message and pruning connection"
                        );
                        client.active.start_shutdown();
                        metrics.send_packets_dropped_recipient_queue.inc();
                        Err(ForwardPacketError::new(SendError::Closed))
                    }
                }
            }
        }
    }

    /// Initiates a zero-drop UDP credential rotation (`UdpSessionControl::RotateCredentials`)
    /// for a connected `iroh-relay-v4` endpoint.
    ///
    /// Allocates a new `session_id` + `session_key`, pre-registers it as `UNBOUND`, keeps the
    /// old session active for up to 15s while awaiting two-step bind on the new credentials,
    /// and schedules old-session teardown 5s after confirmation.
    pub fn rotate_udp_credentials(
        &self,
        endpoint_id: EndpointId,
        connection_id: Option<ConnectionId>,
    ) -> bool {
        if self.0.udp_relay.is_none() {
            return false;
        }
        let session_ids_handle = {
            let Some(state) = self.0.clients.get(&endpoint_id) else {
                return false;
            };
            let client = if let Some(id) = connection_id {
                let mut all = state.inactive.iter().chain([&state.active]);
                match all.find(|c| c.connection_id() == id) {
                    Some(c) => c,
                    None => return false,
                }
            } else {
                &state.active
            };
            client.udp_session_ids_handle()
        };

        let candidates = session_ids_handle
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if candidates.is_empty() {
            return false;
        }

        // Pick the latest non-retiring session ID for this connection without holding locks across maps.
        let mut old_sid = None;
        for &sid in candidates.iter().rev() {
            if let Some(entry) = self.0.udp_sessions.get(&sid)
                && entry.retire_at.is_none()
            {
                old_sid = Some(sid);
                break;
            }
        }
        let Some(old_sid) = old_sid else {
            return false;
        };

        let cloned_meta = {
            let Some(entry) = self.0.udp_sessions.get(&old_sid) else {
                return false;
            };
            (
                entry.udp_target_slot.clone(),
                entry.udp_session_ids.clone(),
                entry.is_active,
                entry.bound.is_some(),
                entry.active_limit,
                entry.rate_limit_watcher.clone(),
                entry.ws_control_tx.clone(),
            )
        };
        let (
            udp_target_slot,
            udp_session_ids,
            is_active,
            old_was_bound,
            active_limit,
            rate_limit_watcher,
            ws_control_tx,
        ) = cloned_meta;

        let new_key: [u8; 32] = rand::rng().random();
        let now = tokio::time::Instant::now();
        let rx_limiter = active_limit.map(|limit| ByteTokenBucket::from_limit(limit, now));
        // If the old session has no active UDP binding (e.g. Degraded / Suspended), promote `new_sid`
        // as permanent immediately so it is never reaped at 15s while client backoff lasts longer.
        let (replaces_session_id, new_retire_at) = if old_was_bound {
            (Some(old_sid), Some(now + CREDENTIAL_ROTATION_TRANSITION_WINDOW))
        } else {
            (None, None)
        };

        let new_sid = self.insert_unique_udp_session(|| UdpSessionEntry {
            endpoint_id,
            session_key: new_key,
            last_bind_nonce: 0,
            pending_bind: None,
            last_confirmed_token: None,
            bound: None,
            udp_target_slot,
            udp_session_ids: udp_session_ids.clone(),
            replaces_session_id,
            counted_active: false,
            retire_at: new_retire_at,
            last_seen: now,
            is_active,
            rx_limiter,
            active_limit,
            rate_limit_watcher,
            ratelimit_notified: false,
            last_rebind_notice: None,
            ws_control_tx: ws_control_tx.clone(),
        });
        {
            let mut ids = udp_session_ids
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            ids.push(new_sid);
        }

        if let Some(ebpf) = self.ebpf_handle() {
            ebpf.register_unbound(new_sid, endpoint_id, active_limit);
        }

        let ctrl = RelayToClientMsg::UdpSessionControl(UdpSessionControl::RotateCredentials {
            session_id: new_sid,
            session_key: new_key,
        });
        if ws_control_tx.try_send(ctrl).is_err() {
            self.0.udp_sessions.remove(&new_sid);
            udp_session_ids
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .retain(|&id| id != new_sid);
            if let Some(ebpf) = self.ebpf_handle() {
                ebpf.remove_session(new_sid, endpoint_id);
            }
            return false;
        }

        if !old_was_bound
            && let Some(mut old_entry) = self.0.udp_sessions.get_mut(&old_sid)
        {
            old_entry.retire_at = Some(now + CREDENTIAL_ROTATION_GRACE_PERIOD);
        }
        true
    }

    fn insert_unique_udp_session(
        &self,
        build_entry: impl FnOnce() -> UdpSessionEntry,
    ) -> u32 {
        let mut entry = Some(build_entry());
        loop {
            let candidate: u32 = rand::rng().random();
            if candidate == 0 {
                continue;
            }
            if let dashmap::Entry::Vacant(slot) = self.0.udp_sessions.entry(candidate) {
                slot.insert(entry.take().expect("populated once"));
                return candidate;
            }
        }
    }

    pub(super) fn remove_udp_session(&self, session_id: u32, metrics: &Metrics) {
        if let Some((_, entry)) = self.0.udp_sessions.remove(&session_id) {
            {
                let mut slot = entry
                    .udp_target_slot
                    .write()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if slot.is_some_and(|t| t.session_id == session_id) {
                    *slot = None;
                }
            }
            {
                let mut ids = entry
                    .udp_session_ids
                    .write()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                ids.retain(|&id| id != session_id);
            }
            if entry.counted_active {
                metrics.udp_sessions_active.dec();
            }
            if let Some(ebpf) = self.ebpf_handle() {
                ebpf.remove_session(session_id, entry.endpoint_id);
            }
        }
    }

    pub(super) fn clear_udp_binding(&self, session_id: u32, metrics: &Metrics) {
        let mut endpoint_id = None;
        if let Some(mut entry) = self.0.udp_sessions.get_mut(&session_id) {
            {
                let mut slot = entry
                    .udp_target_slot
                    .write()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if slot.is_some_and(|t| t.session_id == session_id) {
                    *slot = None;
                }
            }
            entry.bound = None;
            if std::mem::take(&mut entry.counted_active) {
                metrics.udp_sessions_active.dec();
            }
            entry.pending_bind = None;
            endpoint_id = Some(entry.endpoint_id);
        }
        if let Some(ep) = endpoint_id
            && let Some(ebpf) = self.ebpf_handle()
        {
            ebpf.clear_binding(session_id, ep);
        }
    }

    fn set_udp_session_active(&self, session_id: u32, active: bool) {
        let update = if let Some(mut entry) = self.0.udp_sessions.get_mut(&session_id) {
            entry.is_active = active;
            let bound = if entry.retire_at.is_none() {
                entry.bound.map(|b| {
                    let relay_ip = b
                        .local_ip
                        .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
                    (b.remote_addr, relay_ip)
                })
            } else {
                None
            };
            Some((entry.endpoint_id, bound))
        } else {
            None
        };
        if let Some((ep, bound)) = update
            && let Some(ebpf) = self.ebpf_handle()
        {
            ebpf.set_session_active(session_id, ep, active, bound);
        }
    }

    pub(super) fn reap_expired_udp_sessions(&self, session_ttl: Duration, metrics: &Metrics) {
        let now = tokio::time::Instant::now();
        let mut expired = Vec::new();
        let mut retired = Vec::new();
        for mut item in self.0.udp_sessions.iter_mut() {
            let sid = *item.key();
            let entry = item.value_mut();
            if entry.retire_at.is_some_and(|at| now >= at) {
                retired.push(sid);
                continue;
            }
            if let Some(pending) = entry.pending_bind
                && now >= pending.expires_at
            {
                entry.pending_bind = None;
            }
            if entry.bound.is_some() && now.saturating_duration_since(entry.last_seen) >= session_ttl
            {
                entry.bound = None;
                {
                    let mut slot = entry
                        .udp_target_slot
                        .write()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if slot.is_some_and(|t| t.session_id == sid) {
                        *slot = None;
                    }
                }
                if std::mem::take(&mut entry.counted_active) {
                    metrics.udp_sessions_active.dec();
                }
                expired.push((sid, entry.endpoint_id));
            }
        }
        if !expired.is_empty()
            && let Some(ebpf) = self.ebpf_handle()
        {
            for (sid, ep) in expired {
                ebpf.clear_binding(sid, ep);
            }
        }
        for sid in retired {
            self.remove_udp_session(sid, metrics);
        }
    }

    pub(super) fn handle_udp_bind_req(
        &self,
        pkt: &[u8],
        src_addr: SocketAddr,
        local_ip: Option<IpAddr>,
        sender: &UdpRelaySender,
        metrics: &Metrics,
    ) {
        if pkt.len() < 8 {
            return;
        }
        let session_id = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
        let now = tokio::time::Instant::now();
        let challenge_bytes = {
            let Some(mut entry) = self.0.udp_sessions.get_mut(&session_id) else {
                metrics.udp_bind_failures_total.inc();
                metrics.udp_bind_failures_unknown_session_total.inc();
                return;
            };
            let Ok(req) = UdpBindReq::decode_and_verify(pkt, &entry.session_key) else {
                metrics.udp_bind_failures_total.inc();
                metrics.udp_bind_failures_invalid_mac_total.inc();
                return;
            };
            if req.client_nonce <= entry.last_bind_nonce {
                metrics.udp_bind_failures_total.inc();
                metrics.udp_bind_failures_replay_total.inc();
                return;
            }
            entry.last_bind_nonce = req.client_nonce;
            let server_token: u64 = rand::rng().random();
            entry.pending_bind = Some(PendingBind {
                addr: src_addr,
                local_ip,
                server_token,
                expires_at: now + PENDING_BIND_TTL,
            });
            UdpBindChallenge {
                flags: 0,
                session_id,
                echo_client_nonce: req.client_nonce,
                server_token,
            }
            .encode(&entry.session_key)
        };

        if sender
            .try_send_to(src_addr, local_ip, None, &challenge_bytes)
            .is_ok()
        {
            metrics.udp_bind_challenges_total.inc();
        }
    }

    pub(super) fn handle_udp_bind_confirm(
        &self,
        pkt: &[u8],
        src_addr: SocketAddr,
        local_ip: Option<IpAddr>,
        sender: &UdpRelaySender,
        metrics: &Metrics,
    ) {
        if pkt.len() < 8 {
            return;
        }
        let session_id = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
        let now = tokio::time::Instant::now();
        let mut ebpf_activate = None;
        let mut replaced_old_sid = None;
        let ack_flags = if self.fastpath_enabled() {
            BIND_ACK_FLAG_FASTPATH
        } else {
            0
        };
        let reply = {
            let Some(mut entry) = self.0.udp_sessions.get_mut(&session_id) else {
                metrics.udp_bind_failures_total.inc();
                metrics.udp_bind_failures_unknown_session_total.inc();
                return;
            };
            let Ok(conf) = UdpBindConfirm::decode_and_verify(pkt, &entry.session_key) else {
                metrics.udp_bind_failures_total.inc();
                metrics.udp_bind_failures_invalid_mac_total.inc();
                return;
            };

            if let Some(pending) = entry.pending_bind
                && pending.addr == src_addr
                && pending.server_token == conf.server_token
                && now <= pending.expires_at
            {
                let target = UdpTarget {
                    session_id,
                    remote_addr: src_addr,
                    local_ip: pending.local_ip.or(local_ip),
                };
                entry.bound = Some(target);
                entry.last_seen = now;
                entry.last_confirmed_token = Some(conf.server_token);
                entry.pending_bind = None;
                entry.retire_at = None;
                replaced_old_sid = entry.replaces_session_id.take();
                *entry
                    .udp_target_slot
                    .write()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(target);
                let already_counted = std::mem::replace(&mut entry.counted_active, true);
                metrics.udp_bind_confirms_total.inc();
                let relay_ip = target
                    .local_ip
                    .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
                ebpf_activate = Some((
                    entry.endpoint_id,
                    target.remote_addr,
                    relay_ip,
                    entry.is_active,
                    entry.active_limit,
                ));
                let ack = UdpBindAck {
                    flags: ack_flags,
                    session_id,
                    echo_token: conf.server_token,
                }
                .encode(&entry.session_key);
                Some((target.local_ip, ack, !already_counted))
            } else if entry
                .bound
                .as_ref()
                .is_some_and(|b| b.remote_addr == src_addr)
                && entry.last_confirmed_token == Some(conf.server_token)
            {
                // Idempotent retry in case BindAck was lost.
                entry.last_seen = now;
                let ack = UdpBindAck {
                    flags: ack_flags,
                    session_id,
                    echo_token: conf.server_token,
                }
                .encode(&entry.session_key);
                Some((local_ip, ack, false))
            } else {
                metrics.udp_bind_failures_total.inc();
                metrics.udp_bind_failures_token_mismatch_total.inc();
                None
            }
        };

        let mut transferred_active = false;
        if let Some(old_sid) = replaced_old_sid
            && let Some(mut old_entry) = self.0.udp_sessions.get_mut(&old_sid)
        {
            old_entry.retire_at = Some(now + CREDENTIAL_ROTATION_GRACE_PERIOD);
            transferred_active = std::mem::take(&mut old_entry.counted_active);
        }
        if let Some((_, _, needs_count)) = reply
            && needs_count
            && !transferred_active
        {
            metrics.udp_sessions_active.inc();
        }

        if let Some((endpoint_id, remote_addr, relay_ip, is_active, limit)) = ebpf_activate
            && let Some(ebpf) = self.ebpf_handle()
        {
            ebpf.activate_session(session_id, endpoint_id, remote_addr, relay_ip, is_active, limit);
        }

        if let Some((reply_local_ip, ack_bytes, _)) = reply {
            let _ = sender.try_send_to(src_addr, reply_local_ip, None, &ack_bytes);
        }
    }

    pub(super) fn handle_udp_ping(
        &self,
        pkt: &[u8],
        src_addr: SocketAddr,
        local_ip: Option<IpAddr>,
        sender: &UdpRelaySender,
    ) {
        if pkt.len() < 8 {
            return;
        }
        let session_id = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
        let now = tokio::time::Instant::now();
        let pong_bytes = {
            let Some(mut entry) = self.0.udp_sessions.get_mut(&session_id) else {
                return;
            };
            let Ok(ping) = UdpPing::decode_and_verify(pkt, &entry.session_key) else {
                return;
            };
            let addr_matches = entry
                .bound
                .as_ref()
                .is_some_and(|b| b.remote_addr == src_addr);
            let flags = if addr_matches {
                entry.last_seen = now;
                0
            } else {
                PONG_FLAG_ADDR_MISMATCH
            };
            UdpPong {
                flags,
                session_id,
                ping_id: ping.ping_id,
            }
            .encode(&entry.session_key)
        };
        let _ = sender.try_send_to(src_addr, local_ip, None, &pong_bytes);
    }

    pub(super) fn handle_udp_data(
        &self,
        pkt: &mut [u8],
        src_addr: SocketAddr,
        inbound_ce: bool,
        sender: &UdpRelaySender,
        key_cache: &KeyCache,
        metrics: &Metrics,
    ) {
        let Ok((hdr, payload)) = UdpDataHeader::decode_cached(pkt, key_cache) else {
            metrics.udp_packets_dropped_unknown_session_total.inc();
            return;
        };
        let payload_len = payload.len();
        if payload_len > sender.params().max_udp_payload as usize {
            metrics.udp_packets_dropped_oversized_total.inc();
            return;
        }
        let dst = hdr.endpoint_id;
        let hdr_ecn = hdr.ecn;

        let now = tokio::time::Instant::now();
        let mut rebind_notice_tx = None;
        let mut ratelimit_notice_tx = None;
        let mut rate_limit_update = None;

        let src_endpoint_id = {
            let Some(mut entry) = self.0.udp_sessions.get_mut(&hdr.session_id) else {
                metrics.udp_packets_dropped_unknown_session_total.inc();
                return;
            };
            match entry.bound {
                Some(bound) if bound.remote_addr != src_addr => {
                    metrics.udp_packets_dropped_unknown_session_total.inc();
                    if entry.is_active
                        && entry
                            .last_rebind_notice
                            .is_none_or(|t| {
                                now.saturating_duration_since(t) >= REBIND_NOTICE_COOLDOWN
                            })
                    {
                        entry.last_rebind_notice = Some(now);
                        rebind_notice_tx = Some(entry.ws_control_tx.clone());
                    }
                    None
                }
                None => {
                    metrics.udp_packets_dropped_unknown_session_total.inc();
                    None
                }
                Some(_) => {
                    if let Some(ref mut watcher) = entry.rate_limit_watcher
                        && watcher.has_changed().unwrap_or(false)
                    {
                        let cfg = *watcher.borrow_and_update();
                        entry.active_limit = cfg;
                        entry.rx_limiter = cfg.map(|limit| ByteTokenBucket::from_limit(limit, now));
                        if cfg.is_none() {
                            entry.ratelimit_notified = false;
                        }
                        rate_limit_update = Some(cfg);
                    }
                    if let Some(ref mut limiter) = entry.rx_limiter
                        && !limiter.try_consume(payload_len as u64, now)
                    {
                        metrics.udp_packets_ratelimited_total.inc();
                        metrics.bytes_rx_ratelimited_total.inc_by(payload_len as u64);
                        if !entry.ratelimit_notified {
                            entry.ratelimit_notified = true;
                            metrics.conns_rx_ratelimited_total.inc();
                            ratelimit_notice_tx = Some(entry.ws_control_tx.clone());
                        }
                        None
                    } else {
                        entry.last_seen = now;
                        Some(entry.endpoint_id)
                    }
                }
            }
        };

        if let Some(cfg) = rate_limit_update
            && let Some(ebpf) = self.ebpf_handle()
        {
            ebpf.update_rate_limit(hdr.session_id, cfg);
        }

        if let Some(tx) = rebind_notice_tx {
            let _ = tx.try_send(RelayToClientMsg::UdpSessionControl(
                UdpSessionControl::RebindRequired,
            ));
            return;
        }
        if let Some(tx) = ratelimit_notice_tx {
            let _ = tx.try_send(RelayToClientMsg::Status(Status::RateLimited));
            return;
        }
        let Some(src_endpoint_id) = src_endpoint_id else {
            return;
        };

        metrics.udp_packets_recv_total.inc();
        metrics.udp_bytes_recv_total.inc_by(payload_len as u64);

        let effective_ecn = match (inbound_ce, hdr_ecn) {
            (true, Some(noq_proto::EcnCodepoint::Ect0 | noq_proto::EcnCodepoint::Ect1)) => {
                Some(noq_proto::EcnCodepoint::Ce)
            }
            (_, ecn) => ecn,
        };

        enum Delivery {
            Udp(UdpTarget),
            SentViaWs,
            Drop,
        }

        let delivery = {
            let Some(client) = self.0.clients.get(&dst) else {
                debug!(dst = %dst.fmt_short(), "no connected client, dropped UDP packet");
                metrics.send_packets_dropped.inc();
                return;
            };
            if let Some(target) = client.active.udp_target() {
                Delivery::Udp(target)
            } else {
                let datagrams = Datagrams {
                    ecn: effective_ecn,
                    segment_size: None,
                    contents: bytes::Bytes::copy_from_slice(&pkt[DATA_HEADER_LEN..]),
                };
                match client.active.try_send_packet(src_endpoint_id, datagrams) {
                    Ok(()) => Delivery::SentViaWs,
                    Err(TrySendError::Full(_)) => {
                        debug!(
                            dst = %dst.fmt_short(),
                            "client too busy to receive packet, dropping UDP packet"
                        );
                        metrics.send_packets_dropped_recipient_queue.inc();
                        Delivery::Drop
                    }
                    Err(TrySendError::Closed(_)) => {
                        debug!(
                            dst = %dst.fmt_short(),
                            "can no longer write to client, pruning connection"
                        );
                        client.active.start_shutdown();
                        metrics.send_packets_dropped_recipient_queue.inc();
                        Delivery::Drop
                    }
                }
            }
        };

        match delivery {
            Delivery::Udp(target) => {
                if rewrite_data_header_in_place(pkt, target.session_id, &src_endpoint_id, inbound_ce)
                    .is_err()
                {
                    metrics.send_packets_dropped.inc();
                    return;
                }
                match sender.try_send_to(target.remote_addr, target.local_ip, effective_ecn, pkt) {
                    Ok(()) => {
                        self.record_sent_to(src_endpoint_id, dst);
                        if let Some(ebpf) = self.ebpf_handle() {
                            ebpf.record_pair_seen(hdr.session_id, dst);
                        }
                        metrics.udp_packets_sent_total.inc();
                        metrics.udp_bytes_sent_total.inc_by(payload_len as u64);
                    }
                    Err(_) => {
                        metrics.send_packets_dropped.inc();
                    }
                }
            }
            Delivery::SentViaWs => {
                self.record_sent_to(src_endpoint_id, dst);
                metrics.udp_to_ws_fallback_packets_total.inc();
            }
            Delivery::Drop => {}
        }
    }

    /// Propagates live `rate_limit_watcher` updates into `UdpSessionEntry` and eBPF `SESSION_MAP`.
    pub(super) fn refresh_udp_rate_limits(&self) {
        let now = tokio::time::Instant::now();
        let mut ebpf_updates = Vec::new();
        for mut item in self.0.udp_sessions.iter_mut() {
            let sid = *item.key();
            let entry = item.value_mut();
            if let Some(ref mut watcher) = entry.rate_limit_watcher
                && watcher.has_changed().unwrap_or(false)
            {
                let cfg = *watcher.borrow_and_update();
                entry.active_limit = cfg;
                entry.rx_limiter = cfg.map(|limit| ByteTokenBucket::from_limit(limit, now));
                if cfg.is_none() {
                    entry.ratelimit_notified = false;
                }
                ebpf_updates.push((sid, cfg));
            }
        }
        if !ebpf_updates.is_empty()
            && let Some(ebpf) = self.ebpf_handle()
        {
            for (sid, cfg) in ebpf_updates {
                ebpf.update_rate_limit(sid, cfg);
            }
        }
    }

    /// Collects currently bound `session_id`s for two-phase lock-free eBPF state synchronization.
    #[cfg_attr(
        not(all(target_os = "linux", feature = "ebpf-fastpath")),
        allow(dead_code)
    )]
    pub(super) fn bound_udp_session_ids(&self) -> Vec<u32> {
        self.0
            .udp_sessions
            .iter()
            .filter(|item| item.value().bound.is_some())
            .map(|item| *item.key())
            .collect()
    }

    /// Applies timestamps (`last_seen`) and rate-limit flags fetched from eBPF outside `DashMap` locks.
    #[cfg_attr(
        not(all(target_os = "linux", feature = "ebpf-fastpath")),
        allow(dead_code)
    )]
    pub(super) fn apply_ebpf_session_sync(
        &self,
        updates: &[(u32, tokio::time::Instant, bool)],
        metrics: &Metrics,
    ) -> Vec<mpsc::Sender<RelayToClientMsg>> {
        let mut notify = Vec::new();
        for &(sid, seen_at, ratelimited_hit) in updates {
            if let Some(mut entry) = self.0.udp_sessions.get_mut(&sid) {
                if entry.bound.is_none() {
                    continue;
                }
                if seen_at > entry.last_seen {
                    entry.last_seen = seen_at;
                }
                if ratelimited_hit && !entry.ratelimit_notified {
                    entry.ratelimit_notified = true;
                    metrics.conns_rx_ratelimited_total.inc();
                    notify.push(entry.ws_control_tx.clone());
                }
            }
        }
        notify
    }

    #[cfg(test)]
    fn active_connection_id(&self, endpoint_id: EndpointId) -> Option<ConnectionId> {
        self.0
            .clients
            .get(&endpoint_id)
            .map(|s| s.active.connection_id())
    }

    #[cfg(test)]
    pub(super) fn first_udp_session_id_for_test(&self) -> Option<u32> {
        self.0.udp_sessions.iter().next().map(|item| *item.key())
    }

    #[cfg(test)]
    pub(super) fn has_udp_session_for_test(&self, session_id: u32) -> bool {
        self.0.udp_sessions.contains_key(&session_id)
    }

    #[cfg(test)]
    pub(super) fn bind_udp_session_for_test(
        &self,
        session_id: u32,
        remote_addr: SocketAddr,
        metrics: &Metrics,
    ) {
        if let Some(mut entry) = self.0.udp_sessions.get_mut(&session_id) {
            let target = UdpTarget {
                session_id,
                remote_addr,
                local_ip: None,
            };
            entry.bound = Some(target);
            entry.last_seen = tokio::time::Instant::now();
            *entry
                .udp_target_slot
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(target);
            if !std::mem::replace(&mut entry.counted_active, true) {
                metrics.udp_sessions_active.inc();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use iroh_base::SecretKey;
    use n0_error::{Result, StdResultExt};
    use n0_future::{Stream, StreamExt};
    use n0_tracing_test::traced_test;
    use rand::{RngExt, SeedableRng};

    use super::*;
    use crate::{
        client::conn::Conn,
        http::ProtocolVersion,
        protos::{common::FrameType, relay::RelayToClientMsg, streams::WsBytesFramed},
        server::streams::{MaybeTlsStream, RateLimited, ServerRelayedStream},
    };

    async fn recv_frame<
        E: std::error::Error + Sync + Send + 'static,
        S: Stream<Item = Result<RelayToClientMsg, E>> + Unpin,
    >(
        frame_type: FrameType,
        mut stream: S,
    ) -> Result<RelayToClientMsg> {
        match stream.next().await {
            Some(Ok(frame)) => {
                if frame_type != frame.typ() {
                    n0_error::bail_any!(
                        "Unexpected frame, got {:?}, but expected {:?}",
                        frame.typ(),
                        frame_type
                    );
                }
                Ok(frame)
            }
            Some(Err(err)) => Err(err).anyerr(),
            None => n0_error::bail_any!("Unexpected EOF, expected frame {frame_type:?}"),
        }
    }

    fn test_client_builder(
        key: EndpointId,
    ) -> (Config<WsBytesFramed<RateLimited<MaybeTlsStream>>>, Conn) {
        let (server, client) = tokio::io::duplex(1024);
        let guard = OnDisconnectGuard::empty(key);
        let protocol_version = ProtocolVersion::default();
        let mut config = Config::new(guard, ServerRelayedStream::test(server), protocol_version);
        config.write_timeout = Duration::from_secs(1);
        config.channel_capacity = 10;
        (config, Conn::test(client, protocol_version))
    }

    #[tokio::test]
    #[traced_test]
    async fn test_clients() -> Result {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);
        let a_key = SecretKey::from_bytes(&rng.random()).public();
        let b_key = SecretKey::from_bytes(&rng.random()).public();

        let (builder_a, mut a_rw) = test_client_builder(a_key);

        let clients = Clients::default();
        let metrics = Arc::new(Metrics::default());
        clients.register(builder_a, metrics.clone());

        // send packet
        let data = b"hello world!";
        clients.send_packet(a_key, Datagrams::from(&data[..]), b_key, &metrics)?;
        let frame = recv_frame(FrameType::RelayToClientDatagram, &mut a_rw).await?;
        assert_eq!(
            frame,
            RelayToClientMsg::Datagrams {
                remote_endpoint_id: b_key,
                datagrams: data.to_vec().into(),
            }
        );

        {
            let client = clients.0.clients.get(&a_key).unwrap();
            // shutdown client a, this should trigger the removal from the clients list
            client.active.start_shutdown();
        }

        // need to wait a moment for the removal to be processed
        let c = clients.clone();
        tokio::time::timeout(Duration::from_secs(1), async move {
            loop {
                if !c.0.clients.contains_key(&a_key) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .std_context("timeout")?;
        clients.shutdown().await;

        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_full_queue_drops_are_counted() -> Result {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);
        let a_key = SecretKey::from_bytes(&rng.random()).public();
        let b_key = SecretKey::from_bytes(&rng.random()).public();

        let (builder_a, _a_rw) = test_client_builder(a_key);

        let clients = Clients::default();
        let metrics = Arc::new(Metrics::default());
        clients.register(builder_a, metrics.clone());

        let data = [0u8; 200];
        let mut full = 0;
        for _ in 0..100 {
            match clients.send_packet(a_key, Datagrams::from(&data[..]), b_key, &metrics) {
                Ok(()) => {}
                Err(ForwardPacketError {
                    reason: SendError::Full,
                    ..
                }) => full += 1,
                Err(err) => panic!("unexpected error: {err:#}"),
            }
        }

        assert!(full > 0);
        assert_eq!(metrics.send_packets_dropped_recipient_queue.get(), full);
        assert_eq!(metrics.send_packets_dropped.get(), 0);

        clients.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_clients_same_endpoint_id() -> Result {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);
        let a_key = SecretKey::from_bytes(&rng.random()).public();
        let b_key = SecretKey::from_bytes(&rng.random()).public();

        let (a1_builder, mut a1_rw) = test_client_builder(a_key);

        let clients = Clients::default();
        let metrics = Arc::new(Metrics::default());

        // register client a
        clients.register(a1_builder, metrics.clone());
        let a1_conn_id = clients.active_connection_id(a_key).unwrap();

        // send packet and verify it is send to a1
        let data = b"hello world!";
        clients.send_packet(a_key, Datagrams::from(&data[..]), b_key, &metrics)?;
        let frame = recv_frame(FrameType::RelayToClientDatagram, &mut a1_rw).await?;
        assert_eq!(
            frame,
            RelayToClientMsg::Datagrams {
                remote_endpoint_id: b_key,
                datagrams: data.to_vec().into(),
            }
        );

        // register new client with same endpoint id
        let (a2_builder, mut a2_rw) = test_client_builder(a_key);
        clients.register(a2_builder, metrics.clone());
        let a2_conn_id = clients.active_connection_id(a_key).unwrap();
        assert!(a2_conn_id != a1_conn_id);

        // a1 is marked inactive and should receive a health frame
        let frame = recv_frame(FrameType::Status, &mut a1_rw).await?;
        assert_eq!(
            frame,
            RelayToClientMsg::Status(Status::SameEndpointIdConnected)
        );

        // send packet and verify it is send to a2
        clients.send_packet(a_key, Datagrams::from(&data[..]), b_key, &metrics)?;
        let frame = recv_frame(FrameType::RelayToClientDatagram, &mut a2_rw).await?;
        assert_eq!(
            frame,
            RelayToClientMsg::Datagrams {
                remote_endpoint_id: b_key,
                datagrams: data.to_vec().into(),
            }
        );

        // disconnect a2
        clients
            .0
            .clients
            .get(&a_key)
            .unwrap()
            .active
            .start_shutdown();

        // need to wait a moment for the removal to be processed
        tokio::time::timeout(Duration::from_secs(1), {
            let clients = clients.clone();
            async move {
                // wait until the active connection is no longer a2 (which we unregistered)
                while clients.active_connection_id(a_key) == Some(a2_conn_id) {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        })
        .await
        .std_context("timeout")?;

        // a1 should be marked active again now
        assert_eq!(clients.active_connection_id(a_key), Some(a1_conn_id));

        // a1 is marked active again and should receive a health frame
        let frame = recv_frame(FrameType::Status, &mut a1_rw).await?;
        assert_eq!(frame, RelayToClientMsg::Status(Status::Healthy));

        // a1 should receive packets
        clients.send_packet(a_key, Datagrams::from(&data[..]), b_key, &metrics)?;
        let frame = recv_frame(FrameType::RelayToClientDatagram, &mut a1_rw).await?;
        assert_eq!(
            frame,
            RelayToClientMsg::Datagrams {
                remote_endpoint_id: b_key,
                datagrams: data.to_vec().into(),
            }
        );

        // after shutting down the now-active client, there should no longer be an entry for that endpoint id
        clients
            .0
            .clients
            .get(&a_key)
            .unwrap()
            .active
            .start_shutdown();

        // need to wait a moment for the removal to be processed
        tokio::time::timeout(Duration::from_secs(1), {
            let clients = clients.clone();
            async move {
                // wait until the active connection is no longer a2 (which we unregistered)
                while clients.0.clients.contains_key(&a_key) {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        })
        .await
        .std_context("timeout")?;

        clients.shutdown().await;

        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_peer_gone_notification() -> Result {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);
        let a_key = SecretKey::from_bytes(&rng.random()).public();
        let b_key = SecretKey::from_bytes(&rng.random()).public();

        let clients = Clients::default();
        let metrics = Arc::new(Metrics::default());

        // Register both clients
        let (builder_a, _a_rw) = test_client_builder(a_key);
        let (builder_b, mut b_rw) = test_client_builder(b_key);
        clients.register(builder_a, metrics.clone());
        clients.register(builder_b, metrics.clone());

        // A sends a packet to B (records sent_to[A] = {B})
        let data = b"hello b!";
        clients.send_packet(b_key, Datagrams::from(&data[..]), a_key, &metrics)?;

        // B receives the packet
        let frame = recv_frame(FrameType::RelayToClientDatagram, &mut b_rw).await?;
        assert_eq!(
            frame,
            RelayToClientMsg::Datagrams {
                remote_endpoint_id: a_key,
                datagrams: data.to_vec().into(),
            }
        );

        // Disconnect A
        {
            let client = clients.0.clients.get(&a_key).unwrap();
            client.active.start_shutdown();
        }

        // Wait for A to unregister
        tokio::time::timeout(Duration::from_secs(1), {
            let clients = clients.clone();
            async move {
                while clients.0.clients.contains_key(&a_key) {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        })
        .await
        .std_context("timeout waiting for A to unregister")?;

        // B should receive EndpointGone(a_key): notifying B that A is gone
        let frame = recv_frame(FrameType::EndpointGone, &mut b_rw).await?;
        assert_eq!(frame, RelayToClientMsg::EndpointGone(a_key));

        clients.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    async fn rotate_udp_credentials_send_err_keeps_old_retire_at_none() -> Result {
        use std::net::Ipv4Addr;

        use crate::{
            protos::relay::UdpEndpointHint,
            server::udp::{UdpRelayBound, UdpRelayConfig},
        };

        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(42u64);
        let a_key = SecretKey::from_bytes(&rng.random()).public();
        let (builder_a, _a_rw) = test_client_builder(a_key);

        let udp_bound = UdpRelayBound::bind(UdpRelayConfig::new(
            vec![(Ipv4Addr::LOCALHOST, 0).into()],
            UdpEndpointHint::SameHostPort(0),
        ))?;
        let clients = Clients::with_udp_relay(Some(udp_bound.sender()), None);
        let metrics = Arc::new(Metrics::default());
        clients.register(builder_a, metrics);

        let udp_session_ids = clients
            .0
            .clients
            .get(&a_key)
            .unwrap()
            .active
            .udp_session_ids_handle();
        let udp_target_slot = Arc::new(RwLock::new(None));
        let (ws_control_tx, _ws_rx) = mpsc::channel(1);
        ws_control_tx
            .try_send(RelayToClientMsg::Ping([1u8; 8]))
            .expect("channel capacity is 1");

        let old_sid = 12345u32;
        clients.0.udp_sessions.insert(
            old_sid,
            UdpSessionEntry {
                endpoint_id: a_key,
                session_key: [9u8; 32],
                last_bind_nonce: 0,
                pending_bind: None,
                last_confirmed_token: None,
                bound: None,
                udp_target_slot,
                udp_session_ids: udp_session_ids.clone(),
                replaces_session_id: None,
                counted_active: false,
                retire_at: None,
                last_seen: tokio::time::Instant::now(),
                is_active: true,
                rx_limiter: None,
                active_limit: None,
                rate_limit_watcher: None,
                ratelimit_notified: false,
                last_rebind_notice: None,
                ws_control_tx,
            },
        );
        udp_session_ids
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .push(old_sid);

        // Full channel causes `try_send` failure; rollback must leave `old_sid` unretired.
        assert!(!clients.rotate_udp_credentials(a_key, None));
        let old_entry = clients
            .0
            .udp_sessions
            .get(&old_sid)
            .expect("old_sid must survive failed rotation");
        assert!(old_entry.retire_at.is_none());
        assert_eq!(clients.0.udp_sessions.len(), 1);
        assert_eq!(
            *udp_session_ids.read().unwrap_or_else(|p| p.into_inner()),
            vec![old_sid]
        );
        drop(old_entry);

        clients.shutdown().await;
        Ok(())
    }
}
