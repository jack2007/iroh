//! Shared `#[repr(C)]` ABI types and constants for the `iroh-relay-v4` Linux eBPF fastpath.
//!
//! All structs are `no_std`, fixed-size, pointer-free, and layout-verified against their C
//! counterparts in `iroh-relay-ebpf/src/common.h`.

#![no_std]
#![deny(missing_docs, rustdoc::broken_intra_doc_links, unreachable_pub)]

/// Wire magic byte (`'I'`) for `iroh-relay-v4` UDP packets.
pub const UDP_MAGIC: u8 = 0x49;
/// Wire protocol version (`1`) for `iroh-relay-v4` UDP packets.
pub const UDP_VERSION: u8 = 1;
/// Fixed header size in bytes for `iroh-relay-v4` UDP `Data` packets.
pub const DATA_HEADER_LEN: usize = 40;

/// Wire message type for `Data` packets.
pub const UDP_TYPE_DATA: u8 = 0x1;
/// Wire message type for `BindReq` control packets.
pub const UDP_TYPE_BIND_REQ: u8 = 0x2;
/// Wire message type for `BindConfirm` control packets.
pub const UDP_TYPE_BIND_CONFIRM: u8 = 0x4;
/// Wire message type for `Ping` control packets.
pub const UDP_TYPE_PING: u8 = 0x6;

/// `RelayEbpfConfig::flags` bit enabling the eBPF fastpath (`0` = global bypass returning `TC_ACT_OK`).
pub const CONFIG_FLAG_ENABLED: u32 = 1 << 0;
/// `RelayEbpfConfig::flags` bit enabling IPv6 fastpath packet inspection.
pub const CONFIG_FLAG_ALLOW_IPV6: u32 = 1 << 1;

/// `SessionVal::flags` bit indicating the session is allocated but has not finished 2-step UDP bind.
pub const SESSION_FLAG_UNBOUND: u8 = 1 << 0;
/// `SessionVal::flags` bit indicating the session is active for UDP forwarding.
pub const SESSION_FLAG_ACTIVE: u8 = 1 << 1;

/// `SessionStateVal::state_flags` bit set by the kernel program when a session exceeds its `rate_bps` bucket.
pub const SESSION_STATE_RATELIMITED_HIT: u32 = 1 << 0;

/// `PeerVal::flags` bit indicating the target peer is ready for UDP fastpath delivery.
pub const PEER_FLAG_ACTIVE: u8 = 1 << 0;

/// IPv4 address family discriminant in `SessionVal` and `PeerVal`.
pub const ADDR_FAMILY_V4: u8 = 4;
/// IPv6 address family discriminant in `SessionVal` and `PeerVal`.
pub const ADDR_FAMILY_V6: u8 = 6;

/// ELF map name for [`RelayEbpfConfig`].
pub const MAP_CONFIG: &str = "CONFIG_MAP";
/// ELF map name for lock-free RCU [`SessionVal`] metadata.
pub const MAP_SESSION: &str = "SESSION_MAP";
/// ELF map name for mutable lock-protected [`SessionStateVal`] rate-limiter & liveness state.
pub const MAP_SESSION_STATE: &str = "SESSION_STATE_MAP";
/// ELF map name for [`PeerVal`].
pub const MAP_PEER: &str = "PEER_MAP";
/// ELF map name for `(src_session_id_be, dst_endpoint_id) -> u8` pair registration tracking.
pub const MAP_PAIR_SEEN: &str = "PAIR_SEEN_MAP";
/// ELF map name for per-source-IP control packet token buckets.
pub const MAP_CTRL_RATELIMIT: &str = "CTRL_RATELIMIT_MAP";
/// ELF map name for per-CPU [`FastpathMetrics`].
pub const MAP_METRICS: &str = "METRICS_MAP";
/// ELF program symbol name for the TC ingress entrypoint.
pub const PROG_TC_INGRESS: &str = "iroh_relay_tc_ingress";

/// Kernel-compatible 4-byte placeholder for `struct bpf_spin_lock`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BpfSpinLock {
    /// Opaque kernel spinlock word (always initialized to `0` from user space).
    pub val: u32,
}

/// Global fastpath configuration stored at index `0` of `CONFIG_MAP`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RelayEbpfConfig {
    /// Bitmask of `CONFIG_FLAG_*`.
    pub flags: u32,
    /// Relay UDP listen port in network byte order (big-endian).
    pub listen_port_be: u16,
    /// Maximum allowed UDP payload length in bytes (`0` disables upper bound check).
    pub max_udp_payload: u16,
    /// Minimum interval in nanoseconds before lazily updating `SessionStateVal::last_seen_ns`.
    pub touch_interval_ns: u64,
}

/// Lock-free RCU-replaced per-source-session metadata stored in `SESSION_MAP` (key = `session_id_be: u32`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionVal {
    /// Authenticated sender endpoint public key (32 bytes), written into forwarded headers `[8..40]`.
    pub endpoint_id: [u8; 32],
    /// Authenticated client IP (IPv4 in `ip[0..4]` with `ip[4..16] == 0`, IPv6 in full 16 bytes).
    pub ip: [u8; 16],
    /// Authenticated client UDP port in network byte order.
    pub port_be: u16,
    /// Address family (`ADDR_FAMILY_V4` or `ADDR_FAMILY_V6`).
    pub addr_family: u8,
    /// Bitmask of `SESSION_FLAG_*`.
    pub flags: u8,
    /// Explicit padding aligning `u64` fields to 8-byte boundary.
    pub _pad_u32: u32,
    /// Per-session receive rate limit in bytes per second (`0` = unlimited, skips `bpf_spin_lock`).
    pub rate_bps: u64,
    /// Token bucket burst capacity in bytes.
    pub burst_bytes: u64,
}

/// Mutable per-source-session rate-limiter and liveness state stored in `SESSION_STATE_MAP` (key = `session_id_be: u32`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionStateVal {
    /// In-kernel spinlock protecting token bucket refill/consumption when `rate_bps > 0`.
    pub lock: BpfSpinLock,
    /// Bitmask of `SESSION_STATE_*` protected by `lock`.
    pub state_flags: u32,
    /// Current token count in bytes.
    pub tokens: u64,
    /// Monotonic kernel timestamp (`bpf_ktime_get_ns`) of the last token refill.
    pub last_refill_ns: u64,
    /// Cumulative received inner QUIC payload bytes.
    pub rx_bytes: u64,
    /// Throttled monotonic kernel timestamp (`bpf_ktime_get_ns`) of last valid traffic.
    pub last_seen_ns: u64,
}

/// Destination peer routing state stored in `PEER_MAP` (key = `endpoint_id: [u8; 32]`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PeerVal {
    /// Destination client session identifier in network byte order.
    pub session_id_be: u32,
    /// Destination client public UDP port in network byte order.
    pub port_be: u16,
    /// Address family (`ADDR_FAMILY_V4` or `ADDR_FAMILY_V6`).
    pub addr_family: u8,
    /// Bitmask of `PEER_FLAG_*`.
    pub flags: u8,
    /// Destination client public IP (IPv4 in `ip[0..4]` with `ip[4..16] == 0`).
    pub ip: [u8; 16],
    /// Local relay interface IP that received this peer's `BindReq` (source IP for outbound UDP).
    pub relay_ip: [u8; 16],
    /// Target egress interface index for `bpf_redirect_neigh` (`0` = use `skb->ifindex`).
    pub tx_ifindex: u32,
    /// Explicit padding to 8-byte struct size alignment.
    pub _pad: u32,
}

/// Composite key for `PAIR_SEEN_MAP` ensuring `EndpointGone` registration via slow path on first packet.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PairKey {
    /// Unique per-connection source `session_id` in network byte order.
    pub src_session_id_be: u32,
    /// Destination client `EndpointId` (32 bytes).
    pub dst_endpoint_id: [u8; 32],
}

/// Control-plane token bucket state per source IP in `CTRL_RATELIMIT_MAP`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CtrlRateVal {
    /// Current integer token count.
    pub tokens: u64,
    /// Last refill timestamp from `bpf_ktime_get_ns()`.
    pub last_refill_ns: u64,
}

/// Per-CPU fastpath counters stored at index `0` of `METRICS_MAP`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FastpathMetrics {
    /// Valid UDP packets targeting the relay listen port before fastpath/slowpath branching.
    pub rx_udp_total: u64,
    /// Packets successfully forwarded in kernel via `bpf_redirect_neigh`.
    pub fastpath_tx_ok: u64,
    /// UDP length bytes forwarded in kernel via `bpf_redirect_neigh`.
    pub fastpath_tx_bytes: u64,
    /// Validated control packets (`BindReq` / `BindConfirm` / `Ping`) passed up to user space.
    pub pass_control: u64,
    /// First data packet of a `(src_session_id, dst_endpoint_id)` pair passed up to record `sent_to`.
    pub pass_pair_miss: u64,
    /// Packets whose source IP/port drifted from `SessionVal`, passed up for `RebindRequired`.
    pub pass_addr_mismatch: u64,
    /// Packets targeting a peer not active in `PEER_MAP`, passed up for WS delivery.
    pub pass_peer_not_udp: u64,
    /// Packets whose sender session is not active (`!SESSION_FLAG_ACTIVE`), passed up.
    pub pass_inactive: u64,
    /// Cross-address-family (`IPv4 <-> IPv6`) packets passed up for user-space header translation.
    pub pass_cross_af: u64,
    /// GSO/GRO-aggregated `skb`s passed up to user space / kernel UDP GRO path.
    pub pass_gso: u64,
    /// Packets dropped in kernel because `session_id` was not in `SESSION_MAP`.
    pub drop_unknown_session: u64,
    /// Packets dropped in kernel by per-session or per-IP control rate limiters.
    pub drop_ratelimited: u64,
    /// Packets dropped in kernel due to invalid magic/version/length.
    pub drop_malformed: u64,
    /// Packets dropped in kernel because `bpf_redirect_neigh` returned an error.
    pub drop_redirect_err: u64,
}

#[cfg(test)]
mod tests {
    use core::mem::{align_of, offset_of, size_of};

    use super::*;

    #[test]
    fn abi_sizes_and_offsets_match_c() {
        assert_eq!(size_of::<BpfSpinLock>(), 4);
        assert_eq!(align_of::<BpfSpinLock>(), 4);

        assert_eq!(size_of::<RelayEbpfConfig>(), 16);
        assert_eq!(offset_of!(RelayEbpfConfig, flags), 0);
        assert_eq!(offset_of!(RelayEbpfConfig, listen_port_be), 4);
        assert_eq!(offset_of!(RelayEbpfConfig, max_udp_payload), 6);
        assert_eq!(offset_of!(RelayEbpfConfig, touch_interval_ns), 8);

        assert_eq!(size_of::<SessionVal>(), 72);
        assert_eq!(offset_of!(SessionVal, endpoint_id), 0);
        assert_eq!(offset_of!(SessionVal, ip), 32);
        assert_eq!(offset_of!(SessionVal, port_be), 48);
        assert_eq!(offset_of!(SessionVal, addr_family), 50);
        assert_eq!(offset_of!(SessionVal, flags), 51);
        assert_eq!(offset_of!(SessionVal, _pad_u32), 52);
        assert_eq!(offset_of!(SessionVal, rate_bps), 56);
        assert_eq!(offset_of!(SessionVal, burst_bytes), 64);

        assert_eq!(size_of::<SessionStateVal>(), 40);
        assert_eq!(offset_of!(SessionStateVal, lock), 0);
        assert_eq!(offset_of!(SessionStateVal, state_flags), 4);
        assert_eq!(offset_of!(SessionStateVal, tokens), 8);
        assert_eq!(offset_of!(SessionStateVal, last_refill_ns), 16);
        assert_eq!(offset_of!(SessionStateVal, rx_bytes), 24);
        assert_eq!(offset_of!(SessionStateVal, last_seen_ns), 32);

        assert_eq!(size_of::<PeerVal>(), 48);
        assert_eq!(offset_of!(PeerVal, session_id_be), 0);
        assert_eq!(offset_of!(PeerVal, port_be), 4);
        assert_eq!(offset_of!(PeerVal, addr_family), 6);
        assert_eq!(offset_of!(PeerVal, flags), 7);
        assert_eq!(offset_of!(PeerVal, ip), 8);
        assert_eq!(offset_of!(PeerVal, relay_ip), 24);
        assert_eq!(offset_of!(PeerVal, tx_ifindex), 40);
        assert_eq!(offset_of!(PeerVal, _pad), 44);

        assert_eq!(size_of::<PairKey>(), 36);
        assert_eq!(offset_of!(PairKey, src_session_id_be), 0);
        assert_eq!(offset_of!(PairKey, dst_endpoint_id), 4);

        assert_eq!(size_of::<CtrlRateVal>(), 16);
        assert_eq!(offset_of!(CtrlRateVal, tokens), 0);
        assert_eq!(offset_of!(CtrlRateVal, last_refill_ns), 8);

        assert_eq!(size_of::<FastpathMetrics>(), 112);
        assert_eq!(offset_of!(FastpathMetrics, rx_udp_total), 0);
        assert_eq!(offset_of!(FastpathMetrics, drop_redirect_err), 104);
    }
}
