//! Linux kernel eBPF TC fastpath control plane for `iroh-relay-v4`.
//!
//! Manages loading the compiled eBPF ELF object, attaching `tcx` BPF Links (Linux >= 6.6) or
//! fallback `clsact` TC filters (Linux 5.10..6.5), synchronizing `SESSION_MAP`/`PEER_MAP`/
//! `PAIR_SEEN_MAP` via a dedicated single-threaded actor, dropping Linux capabilities after
//! initialization, and periodically aggregating per-CPU fastpath metrics and TTL/rate-limit state.

use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use iroh_base::EndpointId;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[cfg(all(target_os = "linux", feature = "ebpf-fastpath"))]
use crate::protos::relay::{RelayToClientMsg, Status};
use crate::server::{ClientRateLimit, clients::WeakClients, metrics::Metrics, udp::EbpfFastpathConfig};

/// Commands sent asynchronously from UDP/WS handlers to the dedicated Map Sync Actor.
///
/// Carrying updates through a single MPSC queue guarantees strict serialization of all `bpf()`
/// map mutations and avoids syscalls inside `DashMap` shard locks.
#[derive(Debug)]
#[cfg_attr(
    not(all(target_os = "linux", feature = "ebpf-fastpath")),
    allow(dead_code)
)]
enum EbpfMapCmd {
    RegisterUnbound {
        session_id: u32,
        endpoint_id: EndpointId,
        limit: Option<ClientRateLimit>,
    },
    ActivateSession {
        session_id: u32,
        endpoint_id: EndpointId,
        remote_addr: SocketAddr,
        relay_ip: IpAddr,
        is_active: bool,
        limit: Option<ClientRateLimit>,
    },
    SetSessionActive {
        session_id: u32,
        endpoint_id: EndpointId,
        active: bool,
        bound: Option<(SocketAddr, IpAddr)>,
    },
    ClearBinding {
        session_id: u32,
        endpoint_id: EndpointId,
    },
    RemoveSession {
        session_id: u32,
        endpoint_id: EndpointId,
    },
    RecordPairSeen {
        src_session_id: u32,
        dst_endpoint_id: EndpointId,
    },
    UpdateRateLimit {
        session_id: u32,
        limit: Option<ClientRateLimit>,
    },
    SetBypass {
        enabled: bool,
    },
}

/// Non-blocking handle used by [`Clients`](super::clients::Clients) to enqueue BPF map updates.
#[derive(Debug, Clone)]
pub(crate) struct EbpfFastpathHandle {
    tx: mpsc::UnboundedSender<EbpfMapCmd>,
    enabled: Arc<AtomicBool>,
}

impl EbpfFastpathHandle {
    pub(crate) fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    pub(crate) fn register_unbound(
        &self,
        session_id: u32,
        endpoint_id: EndpointId,
        limit: Option<ClientRateLimit>,
    ) {
        let _ = self.tx.send(EbpfMapCmd::RegisterUnbound {
            session_id,
            endpoint_id,
            limit,
        });
    }

    pub(crate) fn activate_session(
        &self,
        session_id: u32,
        endpoint_id: EndpointId,
        remote_addr: SocketAddr,
        relay_ip: IpAddr,
        is_active: bool,
        limit: Option<ClientRateLimit>,
    ) {
        let _ = self.tx.send(EbpfMapCmd::ActivateSession {
            session_id,
            endpoint_id,
            remote_addr,
            relay_ip,
            is_active,
            limit,
        });
    }

    pub(crate) fn set_session_active(
        &self,
        session_id: u32,
        endpoint_id: EndpointId,
        active: bool,
        bound: Option<(SocketAddr, IpAddr)>,
    ) {
        let _ = self.tx.send(EbpfMapCmd::SetSessionActive {
            session_id,
            endpoint_id,
            active,
            bound,
        });
    }

    pub(crate) fn clear_binding(&self, session_id: u32, endpoint_id: EndpointId) {
        let _ = self.tx.send(EbpfMapCmd::ClearBinding {
            session_id,
            endpoint_id,
        });
    }

    pub(crate) fn remove_session(&self, session_id: u32, endpoint_id: EndpointId) {
        let _ = self.tx.send(EbpfMapCmd::RemoveSession {
            session_id,
            endpoint_id,
        });
    }

    pub(crate) fn record_pair_seen(&self, src_session_id: u32, dst_endpoint_id: EndpointId) {
        let _ = self.tx.send(EbpfMapCmd::RecordPairSeen {
            src_session_id,
            dst_endpoint_id,
        });
    }

    pub(crate) fn update_rate_limit(&self, session_id: u32, limit: Option<ClientRateLimit>) {
        let _ = self
            .tx
            .send(EbpfMapCmd::UpdateRateLimit { session_id, limit });
    }

    pub(crate) fn set_bypass(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Release);
        let _ = self.tx.send(EbpfMapCmd::SetBypass { enabled });
    }
}

#[cfg(all(target_os = "linux", feature = "ebpf-fastpath"))]
mod imp {
    use std::{
        ffi::CStr,
        os::fd::{AsFd, AsRawFd, RawFd},
        time::Duration,
    };

    use aya::{
        Ebpf,
        maps::{Array, HashMap, MapData, PerCpuArray},
        programs::{
            SchedClassifier, TcAttachType,
            tc::{self, SchedClassifierLinkId, TcAttachOptions},
        },
    };
    use iroh_relay_ebpf_common::{
        ADDR_FAMILY_V4, ADDR_FAMILY_V6, BpfSpinLock, CONFIG_FLAG_ALLOW_IPV6, CONFIG_FLAG_ENABLED,
        FastpathMetrics, MAP_CONFIG, MAP_METRICS, MAP_PAIR_SEEN, MAP_PEER, MAP_SESSION,
        MAP_SESSION_STATE, PEER_FLAG_ACTIVE, PROG_TC_INGRESS, PairKey, PeerVal, RelayEbpfConfig,
        SESSION_FLAG_ACTIVE, SESSION_FLAG_UNBOUND, SESSION_STATE_RATELIMITED_HIT, SessionStateVal,
        SessionVal,
    };
    use tracing::{debug, info, warn};

    use super::*;

    const LINUX_BPF_MAP_LOOKUP_ELEM: libc::c_long = 1;
    const LINUX_BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
    const LINUX_BPF_MAP_DELETE_ELEM: libc::c_long = 3;
    const BPF_ANY: u64 = 0;
    const BPF_F_LOCK: u64 = 4;
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    const TOUCH_INTERVAL_NS: u64 = 1_000_000_000;
    const METRICS_SYNC_INTERVAL: Duration = Duration::from_secs(2);

    #[repr(transparent)]
    #[derive(Clone, Copy)]
    struct BpfPod<T: Copy>(T);

    // SAFETY: `iroh_relay_ebpf_common` ABI structs are `#[repr(C)]`, fixed-size, pointer-free,
    // and valid for all bit patterns.
    unsafe impl<T: Copy + 'static> aya::Pod for BpfPod<T> {}

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct BpfMapAttr {
        map_fd: u32,
        _pad0: u32,
        key: u64,
        value_or_next_key: u64,
        flags: u64,
    }

    #[repr(C)]
    struct CapHeader {
        version: u32,
        pid: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct CapData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    fn linux_kernel_version() -> Result<(u32, u32), String> {
        // SAFETY: zeroed `utsname` is initialized by `libc::uname`.
        let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
        // SAFETY: valid pointer to initialized `utsname`.
        let rc = unsafe { libc::uname(&mut uts) };
        if rc != 0 {
            return Err(format!("uname failed: {}", std::io::Error::last_os_error()));
        }
        // SAFETY: `uts.release` is a NUL-terminated C string populated by `uname`.
        let release = unsafe { CStr::from_ptr(uts.release.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        let mut parts = release.split(['.', '-']);
        let major: u32 = parts
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("unable to parse kernel major version from {release:?}"))?;
        let minor: u32 = parts
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("unable to parse kernel minor version from {release:?}"))?;
        Ok((major, minor))
    }

    fn proc_status_field<'a>(status: &'a str, key: &str) -> Option<&'a str> {
        status.lines().find_map(|line| {
            let rest = line.strip_prefix(key)?;
            Some(rest.trim())
        })
    }

    pub(crate) fn drop_process_capabilities(verify_single_thread: bool) -> Result<(), String> {
        let pre_status = std::fs::read_to_string("/proc/self/status")
            .map_err(|err| format!("failed to read /proc/self/status: {err}"))?;
        let threads: usize = proc_status_field(&pre_status, "Threads:")
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| "missing Threads field in /proc/self/status".to_string())?;
        if threads != 1 {
            if verify_single_thread {
                return Err(format!(
                    "refusing to drop capabilities with {threads} OS threads active (expected 1)"
                ));
            }
            warn!(
                threads,
                "drop_process_capabilities called on multi-threaded process; kernel SYS_capset only drops capabilities on the calling thread (use preinit in main() before Tokio runtime creation)"
            );
        }

        // SAFETY: prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) prevents privilege re-escalation.
        let prctl_rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if prctl_rc != 0 {
            return Err(format!(
                "prctl(PR_SET_NO_NEW_PRIVS) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let hdr = CapHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let data = [CapData::default(); 2];
        // SAFETY: passes valid Linux v3 capability header + 2 zeroed CapData structs to `SYS_capset`.
        let rc = unsafe { libc::syscall(libc::SYS_capset, &hdr, data.as_ptr()) };
        if rc != 0 {
            return Err(format!(
                "capset(0) failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        let post_status_path = if std::path::Path::new("/proc/thread-self/status").exists() {
            "/proc/thread-self/status"
        } else {
            "/proc/self/status"
        };
        let post_status = std::fs::read_to_string(post_status_path)
            .map_err(|err| format!("failed to verify {post_status_path} after capset: {err}"))?;
        if proc_status_field(&post_status, "NoNewPrivs:") != Some("1") {
            return Err(format!("NoNewPrivs verification failed in {post_status_path}"));
        }
        for cap_field in ["CapInh:", "CapPrm:", "CapEff:"] {
            let val = proc_status_field(&post_status, cap_field).unwrap_or("");
            if val != "0000000000000000" {
                return Err(format!(
                    "capability verification failed for {cap_field} (got {val:?}, expected all zero)"
                ));
            }
        }
        Ok(())
    }

    fn bpf_map_update_state_locked(
        map_fd: RawFd,
        key: &u32,
        val: &SessionStateVal,
    ) -> std::io::Result<()> {
        let mut attr = BpfMapAttr {
            map_fd: map_fd as u32,
            _pad0: 0,
            key: (key as *const u32) as u64,
            value_or_next_key: (val as *const SessionStateVal) as u64,
            flags: BPF_ANY | BPF_F_LOCK,
        };
        // SAFETY: `attr` points to valid aligned stack `key` and `val` of exact `SESSION_STATE_MAP` sizes.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                LINUX_BPF_MAP_UPDATE_ELEM,
                &mut attr,
                std::mem::size_of::<BpfMapAttr>(),
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    fn bpf_map_lookup_state_locked(
        map_fd: RawFd,
        key: &u32,
    ) -> std::io::Result<Option<SessionStateVal>> {
        let mut val = SessionStateVal::default();
        let mut attr = BpfMapAttr {
            map_fd: map_fd as u32,
            _pad0: 0,
            key: (key as *const u32) as u64,
            value_or_next_key: (&mut val as *mut SessionStateVal) as u64,
            flags: BPF_F_LOCK,
        };
        // SAFETY: `attr` points to valid aligned stack `key` and output `val` of exact `SESSION_STATE_MAP` sizes.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                LINUX_BPF_MAP_LOOKUP_ELEM,
                &mut attr,
                std::mem::size_of::<BpfMapAttr>(),
            )
        };
        if rc == 0 {
            Ok(Some(val))
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                Ok(None)
            } else {
                Err(err)
            }
        }
    }

    fn bpf_map_delete_state(map_fd: RawFd, key: &u32) -> std::io::Result<()> {
        let mut attr = BpfMapAttr {
            map_fd: map_fd as u32,
            _pad0: 0,
            key: (key as *const u32) as u64,
            value_or_next_key: 0,
            flags: 0,
        };
        // SAFETY: `attr` points to valid stack `key`.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                LINUX_BPF_MAP_DELETE_ELEM,
                &mut attr,
                std::mem::size_of::<BpfMapAttr>(),
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                Ok(())
            } else {
                Err(err)
            }
        }
    }

    fn monotonic_now_ns() -> u64 {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` points to valid stack `timespec`.
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
        if rc == 0 {
            (ts.tv_sec as u64)
                .saturating_mul(1_000_000_000)
                .saturating_add(ts.tv_nsec as u64)
        } else {
            0
        }
    }

    fn encode_ip(ip: IpAddr) -> (u8, [u8; 16]) {
        match ip.to_canonical() {
            IpAddr::V4(v4) => {
                let mut bytes = [0u8; 16];
                bytes[..4].copy_from_slice(&v4.octets());
                (ADDR_FAMILY_V4, bytes)
            }
            IpAddr::V6(v6) => (ADDR_FAMILY_V6, v6.octets()),
        }
    }

    fn ifindex_for_local_ip(ip: IpAddr) -> u32 {
        let target = ip.to_canonical();
        if target.is_unspecified() {
            return 0;
        }
        let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
        // SAFETY: `getifaddrs` initializes linked list starting at `addrs`.
        if unsafe { libc::getifaddrs(&mut addrs) } != 0 {
            return 0;
        }
        let mut found = 0u32;
        let mut cur = addrs;
        while !cur.is_null() {
            // SAFETY: `cur` is non-null node from `getifaddrs`.
            let ifa = unsafe { &*cur };
            if !ifa.ifa_addr.is_null() && !ifa.ifa_name.is_null() {
                // SAFETY: `ifa_addr` is non-null socket address.
                let sa_family = unsafe { (*ifa.ifa_addr).sa_family as i32 };
                let matched = match (sa_family, target) {
                    (libc::AF_INET, IpAddr::V4(v4)) => {
                        // SAFETY: family verified as `AF_INET`.
                        let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                        sin.sin_addr.s_addr.to_ne_bytes() == v4.octets()
                    }
                    (libc::AF_INET6, IpAddr::V6(v6)) => {
                        // SAFETY: family verified as `AF_INET6`.
                        let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                        sin6.sin6_addr.s6_addr == v6.octets()
                    }
                    _ => false,
                };
                if matched {
                    // SAFETY: `ifa_name` is non-null C string.
                    found = unsafe { libc::if_nametoindex(ifa.ifa_name) };
                    if found != 0 {
                        break;
                    }
                }
            }
            cur = ifa.ifa_next;
        }
        // SAFETY: frees linked list allocated by `getifaddrs`.
        unsafe { libc::freeifaddrs(addrs) };
        found
    }

    fn limit_params(limit: Option<ClientRateLimit>) -> (u64, u64) {
        match limit {
            Some(l) => {
                let rate = u32::from(l.bytes_per_second) as u64;
                let burst = l
                    .max_burst_bytes
                    .map_or((rate / 10).max(1), |b| u32::from(b) as u64);
                (rate, burst)
            }
            None => (0, 0),
        }
    }

    /// Loaded and attached eBPF fastpath state before spawning async Tokio runtime tasks.
    pub(crate) struct PreattachedEbpf {
        bpf: Ebpf,
        links: Vec<SchedClassifierLinkId>,
        interfaces: Vec<String>,
        allow_ipv6: bool,
        listen_port: u16,
        max_wire_udp_payload: u16,
    }

    impl std::fmt::Debug for PreattachedEbpf {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("PreattachedEbpf")
                .field("interfaces", &self.interfaces)
                .field("allow_ipv6", &self.allow_ipv6)
                .field("listen_port", &self.listen_port)
                .field("max_wire_udp_payload", &self.max_wire_udp_payload)
                .finish()
        }
    }

    impl PreattachedEbpf {
        pub(crate) fn into_runtime(self) -> EbpfFastpathRuntime {
            let (tx, rx) = mpsc::unbounded_channel();
            EbpfFastpathRuntime {
                bpf: self.bpf,
                _links: self.links,
                interfaces: self.interfaces,
                allow_ipv6: self.allow_ipv6,
                listen_port: self.listen_port,
                max_wire_udp_payload: self.max_wire_udp_payload,
                handle: EbpfFastpathHandle {
                    tx,
                    enabled: Arc::new(AtomicBool::new(true)),
                },
                rx,
            }
        }
    }

    pub(crate) struct EbpfFastpathRuntime {
        bpf: Ebpf,
        _links: Vec<SchedClassifierLinkId>,
        interfaces: Vec<String>,
        allow_ipv6: bool,
        listen_port: u16,
        max_wire_udp_payload: u16,
        handle: EbpfFastpathHandle,
        rx: mpsc::UnboundedReceiver<EbpfMapCmd>,
    }

    impl std::fmt::Debug for EbpfFastpathRuntime {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("EbpfFastpathRuntime")
                .field("interfaces", &self.interfaces)
                .field("allow_ipv6", &self.allow_ipv6)
                .field("listen_port", &self.listen_port)
                .field("max_wire_udp_payload", &self.max_wire_udp_payload)
                .finish()
        }
    }

    impl EbpfFastpathRuntime {
        pub(crate) fn handle(&self) -> EbpfFastpathHandle {
            self.handle.clone()
        }

        pub(in crate::server) async fn run(mut self, clients: WeakClients, metrics: Arc<Metrics>, cancel: CancellationToken) {
            metrics.ebpf_fastpath_enabled.set(1);

            let state_fd = self.bpf.map(MAP_SESSION_STATE).and_then(|m| match m {
                aya::maps::Map::HashMap(data) => Some(data.fd().as_fd().as_raw_fd()),
                _ => None,
            });
            let Some(state_fd) = state_fd else {
                warn!("eBPF SESSION_STATE_MAP fd unavailable; disabling fastpath metrics/sync loop");
                metrics.ebpf_fastpath_enabled.set(0);
                return;
            };

            let mut prev_metrics = FastpathMetrics::default();
            let mut sync_interval = tokio::time::interval(METRICS_SYNC_INTERVAL);
            sync_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        break;
                    }
                    maybe_cmd = self.rx.recv() => {
                        let Some(cmd) = maybe_cmd else {
                            break;
                        };
                        self.apply_cmd(state_fd, &metrics, cmd);
                    }
                    _ = sync_interval.tick() => {
                        self.sync_metrics(&metrics, &mut prev_metrics);
                        self.sync_sessions(state_fd, &clients, &metrics);
                    }
                }
            }

            metrics.ebpf_fastpath_enabled.set(0);
            debug!(interfaces = ?self.interfaces, "eBPF Map Sync Actor stopped; releasing TC links");
            // Keep `_links` & `bpf` owned until exit so kernel `tcx` links stay active for server lifetime.
            drop(self);
        }

        fn apply_cmd(&mut self, state_fd: RawFd, metrics: &Metrics, cmd: EbpfMapCmd) {
            match cmd {
                EbpfMapCmd::RegisterUnbound {
                    session_id,
                    endpoint_id,
                    limit,
                } => {
                    let (rate_bps, burst_bytes) = limit_params(limit);
                    let now_ns = monotonic_now_ns();
                    let session_id_be = session_id.to_be();
                    // Initialize SESSION_STATE_MAP first, then publish SESSION_MAP via RCU swap.
                    let state_val = SessionStateVal {
                        lock: BpfSpinLock { val: 0 },
                        state_flags: 0,
                        tokens: burst_bytes,
                        last_refill_ns: now_ns,
                        rx_bytes: 0,
                        last_seen_ns: now_ns,
                    };
                    if let Err(err) = bpf_map_update_state_locked(state_fd, &session_id_be, &state_val) {
                        debug!(session_id, %err, "failed to initialize SESSION_STATE_MAP entry");
                    }
                    let meta_val = BpfPod(SessionVal {
                        endpoint_id: *endpoint_id.as_bytes(),
                        ip: [0u8; 16],
                        port_be: 0,
                        addr_family: 0,
                        flags: SESSION_FLAG_UNBOUND,
                        _pad_u32: 0,
                        rate_bps,
                        burst_bytes,
                    });
                    if let Some(map) = self.bpf.map_mut(MAP_SESSION)
                        && let Ok(mut sess_map) =
                            HashMap::<&mut MapData, u32, BpfPod<SessionVal>>::try_from(map)
                        && let Err(err) = sess_map.insert(session_id_be, meta_val, 0)
                    {
                        debug!(session_id, %err, "failed to write UNBOUND SESSION_MAP entry");
                    }
                }
                EbpfMapCmd::ActivateSession {
                    session_id,
                    endpoint_id,
                    remote_addr,
                    relay_ip,
                    is_active,
                    limit,
                } => {
                    let (af, ip) = encode_ip(remote_addr.ip());
                    let (rate_bps, burst_bytes) = limit_params(limit);
                    let now_ns = monotonic_now_ns();
                    let s_flags = if is_active { SESSION_FLAG_ACTIVE } else { 0 };
                    let session_id_be = session_id.to_be();

                    // First ensure SESSION_STATE_MAP exists, then swap RCU SESSION_MAP with 5-tuple.
                    let state_val = SessionStateVal {
                        lock: BpfSpinLock { val: 0 },
                        state_flags: 0,
                        tokens: burst_bytes,
                        last_refill_ns: now_ns,
                        rx_bytes: 0,
                        last_seen_ns: now_ns,
                    };
                    if let Err(err) = bpf_map_update_state_locked(state_fd, &session_id_be, &state_val) {
                        debug!(session_id, %err, "failed to update SESSION_STATE_MAP on activate");
                        return;
                    }
                    let meta_val = BpfPod(SessionVal {
                        endpoint_id: *endpoint_id.as_bytes(),
                        ip,
                        port_be: remote_addr.port().to_be(),
                        addr_family: af,
                        flags: s_flags,
                        _pad_u32: 0,
                        rate_bps,
                        burst_bytes,
                    });
                    if let Some(map) = self.bpf.map_mut(MAP_SESSION)
                        && let Ok(mut sess_map) =
                            HashMap::<&mut MapData, u32, BpfPod<SessionVal>>::try_from(map)
                    {
                        if let Err(err) = sess_map.insert(session_id_be, meta_val, 0) {
                            debug!(session_id, %err, "failed to activate SESSION_MAP entry");
                            return;
                        }
                    } else {
                        return;
                    }

                    if is_active {
                        self.upsert_peer_if_valid_relay_ip(
                            endpoint_id,
                            session_id_be,
                            remote_addr,
                            relay_ip,
                        );
                    }
                }
                EbpfMapCmd::SetSessionActive {
                    session_id,
                    endpoint_id,
                    active,
                    bound,
                } => {
                    let session_id_be = session_id.to_be();
                    if !active {
                        self.delete_peer_if_matches(endpoint_id, session_id_be);
                    }
                    if let Some(map) = self.bpf.map_mut(MAP_SESSION)
                        && let Ok(mut sess_map) =
                            HashMap::<&mut MapData, u32, BpfPod<SessionVal>>::try_from(map)
                        && let Ok(cur) = sess_map.get(&session_id_be, 0)
                    {
                        let mut updated = cur.0;
                        if active {
                            updated.flags |= SESSION_FLAG_ACTIVE;
                        } else {
                            updated.flags &= !SESSION_FLAG_ACTIVE;
                        }
                        let _ = sess_map.insert(session_id_be, BpfPod(updated), 0);
                    }
                    if active && let Some((remote_addr, relay_ip)) = bound {
                        self.upsert_peer_if_valid_relay_ip(
                            endpoint_id,
                            session_id_be,
                            remote_addr,
                            relay_ip,
                        );
                    }
                }
                EbpfMapCmd::ClearBinding {
                    session_id,
                    endpoint_id,
                } => {
                    let session_id_be = session_id.to_be();
                    // Delete PEER_MAP first to stop downlink traffic immediately, then set UNBOUND.
                    self.delete_peer_if_matches(endpoint_id, session_id_be);
                    if let Some(map) = self.bpf.map_mut(MAP_SESSION)
                        && let Ok(mut sess_map) =
                            HashMap::<&mut MapData, u32, BpfPod<SessionVal>>::try_from(map)
                        && let Ok(cur) = sess_map.get(&session_id_be, 0)
                    {
                        let mut updated = cur.0;
                        updated.flags = SESSION_FLAG_UNBOUND;
                        updated.ip = [0u8; 16];
                        updated.port_be = 0;
                        let _ = sess_map.insert(session_id_be, BpfPod(updated), 0);
                    }
                }
                EbpfMapCmd::RemoveSession {
                    session_id,
                    endpoint_id,
                } => {
                    let session_id_be = session_id.to_be();
                    self.delete_peer_if_matches(endpoint_id, session_id_be);
                    if let Some(map) = self.bpf.map_mut(MAP_SESSION)
                        && let Ok(mut sess_map) =
                            HashMap::<&mut MapData, u32, BpfPod<SessionVal>>::try_from(map)
                    {
                        let _ = sess_map.remove(&session_id_be);
                    }
                    let _ = bpf_map_delete_state(state_fd, &session_id_be);
                }
                EbpfMapCmd::RecordPairSeen {
                    src_session_id,
                    dst_endpoint_id,
                } => {
                    let key = BpfPod(PairKey {
                        src_session_id_be: src_session_id.to_be(),
                        dst_endpoint_id: *dst_endpoint_id.as_bytes(),
                    });
                    if let Some(map) = self.bpf.map_mut(MAP_PAIR_SEEN)
                        && let Ok(mut pair_map) =
                            HashMap::<&mut MapData, BpfPod<PairKey>, u8>::try_from(map)
                    {
                        let _ = pair_map.insert(key, 1u8, 0);
                    }
                }
                EbpfMapCmd::UpdateRateLimit { session_id, limit } => {
                    let session_id_be = session_id.to_be();
                    let (rate_bps, burst_bytes) = limit_params(limit);
                    let Some(map) = self.bpf.map_mut(MAP_SESSION) else {
                        return;
                    };
                    let Ok(mut sess_map) =
                        HashMap::<&mut MapData, u32, BpfPod<SessionVal>>::try_from(map)
                    else {
                        return;
                    };
                    // Check SESSION_MAP first so a race with RemoveSession never creates an orphan
                    // entry in SESSION_STATE_MAP.
                    let Ok(cur) = sess_map.get(&session_id_be, 0) else {
                        return;
                    };
                    let prev_rate_bps = cur.0.rate_bps;

                    if ((prev_rate_bps == 0 && rate_bps > 0) || limit.is_none())
                        && let Ok(Some(mut state)) =
                            bpf_map_lookup_state_locked(state_fd, &session_id_be)
                    {
                        if prev_rate_bps == 0 && rate_bps > 0 {
                            state.tokens = burst_bytes;
                            state.last_refill_ns = monotonic_now_ns();
                        }
                        if limit.is_none() {
                            state.state_flags &= !SESSION_STATE_RATELIMITED_HIT;
                        }
                        if let Err(err) =
                            bpf_map_update_state_locked(state_fd, &session_id_be, &state)
                        {
                            debug!(session_id, %err, "failed to update rate limit in SESSION_STATE_MAP");
                        }
                    }

                    let mut updated = cur.0;
                    updated.rate_bps = rate_bps;
                    updated.burst_bytes = burst_bytes;
                    if let Err(err) = sess_map.insert(session_id_be, BpfPod(updated), 0) {
                        debug!(session_id, %err, "failed to update rate limit in SESSION_MAP");
                    }
                }
                EbpfMapCmd::SetBypass { enabled } => {
                    self.handle.enabled.store(enabled, Ordering::Release);
                    metrics.ebpf_fastpath_enabled.set(i64::from(enabled));
                    let mut flags = if enabled { CONFIG_FLAG_ENABLED } else { 0 };
                    if self.allow_ipv6 {
                        flags |= CONFIG_FLAG_ALLOW_IPV6;
                    }
                    let cfg = BpfPod(RelayEbpfConfig {
                        flags,
                        listen_port_be: self.listen_port.to_be(),
                        max_udp_payload: self.max_wire_udp_payload,
                        touch_interval_ns: TOUCH_INTERVAL_NS,
                    });
                    if let Some(map) = self.bpf.map_mut(MAP_CONFIG)
                        && let Ok(mut cfg_map) =
                            Array::<&mut MapData, BpfPod<RelayEbpfConfig>>::try_from(map)
                    {
                        let _ = cfg_map.set(0, cfg, 0);
                    }
                }
            }
        }

        fn upsert_peer_if_valid_relay_ip(
            &mut self,
            endpoint_id: EndpointId,
            session_id_be: u32,
            remote_addr: SocketAddr,
            relay_ip: IpAddr,
        ) {
            let (af, ip) = encode_ip(remote_addr.ip());
            let canonical_relay = relay_ip.to_canonical();
            let (relay_af, relay_ip_bytes) = encode_ip(canonical_relay);
            if canonical_relay.is_unspecified() || relay_af != af {
                // Avoid publishing 0.0.0.0/:: or cross-family source IPs into PEER_MAP;
                // downlink falls back safely to the user-space socket.
                self.delete_peer_if_matches(endpoint_id, session_id_be);
                return;
            }
            let peer_val = PeerVal {
                session_id_be,
                port_be: remote_addr.port().to_be(),
                addr_family: af,
                flags: PEER_FLAG_ACTIVE,
                ip,
                relay_ip: relay_ip_bytes,
                tx_ifindex: ifindex_for_local_ip(canonical_relay),
                _pad: 0,
            };
            if let Some(map) = self.bpf.map_mut(MAP_PEER)
                && let Ok(mut peer_map) =
                    HashMap::<&mut MapData, [u8; 32], BpfPod<PeerVal>>::try_from(map)
                && let Err(err) = peer_map.insert(*endpoint_id.as_bytes(), BpfPod(peer_val), 0)
            {
                debug!(endpoint = %endpoint_id.fmt_short(), %err, "failed to update PEER_MAP");
            }
        }

        fn delete_peer_if_matches(&mut self, endpoint_id: EndpointId, session_id_be: u32) {
            if let Some(map) = self.bpf.map_mut(MAP_PEER)
                && let Ok(mut peer_map) =
                    HashMap::<&mut MapData, [u8; 32], BpfPod<PeerVal>>::try_from(map)
            {
                let key = *endpoint_id.as_bytes();
                if let Ok(existing) = peer_map.get(&key, 0)
                    && existing.0.session_id_be == session_id_be
                {
                    let _ = peer_map.remove(&key);
                }
            }
        }

        fn sync_metrics(&self, metrics: &Metrics, prev: &mut FastpathMetrics) {
            let Some(map) = self.bpf.map(MAP_METRICS) else {
                return;
            };
            let Ok(percpu) = PerCpuArray::<&MapData, BpfPod<FastpathMetrics>>::try_from(map) else {
                return;
            };
            let Ok(values) = percpu.get(&0, 0) else {
                return;
            };
            let mut sum = FastpathMetrics::default();
            for cpu_val in values.iter() {
                let v = cpu_val.0;
                sum.rx_udp_total = sum.rx_udp_total.saturating_add(v.rx_udp_total);
                sum.fastpath_tx_ok = sum.fastpath_tx_ok.saturating_add(v.fastpath_tx_ok);
                sum.fastpath_tx_bytes = sum.fastpath_tx_bytes.saturating_add(v.fastpath_tx_bytes);
                sum.pass_control = sum.pass_control.saturating_add(v.pass_control);
                sum.pass_pair_miss = sum.pass_pair_miss.saturating_add(v.pass_pair_miss);
                sum.pass_addr_mismatch = sum.pass_addr_mismatch.saturating_add(v.pass_addr_mismatch);
                sum.pass_peer_not_udp = sum.pass_peer_not_udp.saturating_add(v.pass_peer_not_udp);
                sum.pass_inactive = sum.pass_inactive.saturating_add(v.pass_inactive);
                sum.pass_cross_af = sum.pass_cross_af.saturating_add(v.pass_cross_af);
                sum.pass_gso = sum.pass_gso.saturating_add(v.pass_gso);
                sum.drop_unknown_session = sum.drop_unknown_session.saturating_add(v.drop_unknown_session);
                sum.drop_ratelimited = sum.drop_ratelimited.saturating_add(v.drop_ratelimited);
                sum.drop_malformed = sum.drop_malformed.saturating_add(v.drop_malformed);
                sum.drop_redirect_err = sum.drop_redirect_err.saturating_add(v.drop_redirect_err);
            }

            metrics
                .ebpf_rx_udp_packets_total
                .inc_by(sum.rx_udp_total.saturating_sub(prev.rx_udp_total));
            metrics
                .ebpf_fastpath_tx_packets_total
                .inc_by(sum.fastpath_tx_ok.saturating_sub(prev.fastpath_tx_ok));
            metrics
                .ebpf_fastpath_tx_bytes_total
                .inc_by(sum.fastpath_tx_bytes.saturating_sub(prev.fastpath_tx_bytes));
            metrics
                .ebpf_pass_control_total
                .inc_by(sum.pass_control.saturating_sub(prev.pass_control));
            metrics
                .ebpf_pass_pair_miss_total
                .inc_by(sum.pass_pair_miss.saturating_sub(prev.pass_pair_miss));
            metrics
                .ebpf_pass_addr_mismatch_total
                .inc_by(sum.pass_addr_mismatch.saturating_sub(prev.pass_addr_mismatch));
            metrics
                .ebpf_pass_peer_not_udp_total
                .inc_by(sum.pass_peer_not_udp.saturating_sub(prev.pass_peer_not_udp));
            metrics
                .ebpf_pass_inactive_total
                .inc_by(sum.pass_inactive.saturating_sub(prev.pass_inactive));
            metrics
                .ebpf_pass_cross_af_total
                .inc_by(sum.pass_cross_af.saturating_sub(prev.pass_cross_af));
            metrics
                .ebpf_pass_gso_total
                .inc_by(sum.pass_gso.saturating_sub(prev.pass_gso));
            metrics
                .ebpf_drop_unknown_session_total
                .inc_by(sum.drop_unknown_session.saturating_sub(prev.drop_unknown_session));
            metrics
                .ebpf_drop_ratelimited_total
                .inc_by(sum.drop_ratelimited.saturating_sub(prev.drop_ratelimited));
            metrics
                .ebpf_drop_malformed_total
                .inc_by(sum.drop_malformed.saturating_sub(prev.drop_malformed));
            metrics
                .ebpf_drop_redirect_err_total
                .inc_by(sum.drop_redirect_err.saturating_sub(prev.drop_redirect_err));

            *prev = sum;
        }

        fn sync_sessions(&self, state_fd: RawFd, clients: &WeakClients, metrics: &Metrics) {
            let Some(clients) = clients.upgrade() else {
                return;
            };
            // Phase 1: Collect bound session IDs and drop DashMap locks immediately.
            let session_ids = clients.bound_udp_session_ids();
            if session_ids.is_empty() {
                return;
            }
            // Phase 2: Perform SYS_bpf lookups completely outside DashMap shard locks.
            let mono_now_ns = monotonic_now_ns();
            let now = tokio::time::Instant::now();
            let mut updates = Vec::with_capacity(session_ids.len());
            for session_id in session_ids {
                let Ok(Some(val)) = bpf_map_lookup_state_locked(state_fd, &session_id.to_be())
                else {
                    continue;
                };
                let seen_at = if val.last_seen_ns > 0 && mono_now_ns >= val.last_seen_ns {
                    let age = Duration::from_nanos(mono_now_ns - val.last_seen_ns);
                    now.checked_sub(age).unwrap_or(now)
                } else {
                    now
                };
                let hit = (val.state_flags & SESSION_STATE_RATELIMITED_HIT) != 0;
                updates.push((session_id, seen_at, hit));
            }
            // Phase 3: Apply updates back into DashMap without holding locks across syscalls.
            let notify_txs = clients.apply_ebpf_session_sync(&updates, metrics);
            for tx in notify_txs {
                let _ = tx.try_send(RelayToClientMsg::Status(Status::RateLimited));
            }
        }
    }

    pub(crate) fn preattach_ebpf_fastpath(
        cfg: &EbpfFastpathConfig,
        listen_port: u16,
        max_wire_udp_payload: u16,
        allow_ipv6: bool,
    ) -> Result<PreattachedEbpf, String> {
        if cfg.interfaces.is_empty() {
            return Err("udp_relay.ebpf.interfaces must not be empty".into());
        }
        let kernel = linux_kernel_version()?;
        if kernel < (5, 10) {
            return Err(format!(
                "Linux kernel {}.{} is older than 5.10 (eBPF TC redirect_neigh requires >= 5.10)",
                kernel.0, kernel.1
            ));
        }
        let use_tcx = kernel >= (6, 6);
        if !use_tcx && !cfg.allow_legacy_tc {
            return Err(format!(
                "Linux kernel {}.{} is older than 6.6 (tcx links unavailable) and allow_legacy_tc = false",
                kernel.0, kernel.1
            ));
        }

        let mut bpf = Ebpf::load_file(&cfg.elf_path).map_err(|err| {
            format!(
                "failed to load eBPF ELF '{}': {err:#}",
                cfg.elf_path.display()
            )
        })?;

        let mut flags = CONFIG_FLAG_ENABLED;
        if allow_ipv6 {
            flags |= CONFIG_FLAG_ALLOW_IPV6;
        }
        let ebpf_cfg = BpfPod(RelayEbpfConfig {
            flags,
            listen_port_be: listen_port.to_be(),
            max_udp_payload: max_wire_udp_payload,
            touch_interval_ns: TOUCH_INTERVAL_NS,
        });
        {
            let map = bpf
                .map_mut(MAP_CONFIG)
                .ok_or_else(|| format!("missing map {MAP_CONFIG} in eBPF ELF"))?;
            let mut cfg_array = Array::<&mut MapData, BpfPod<RelayEbpfConfig>>::try_from(map)
                .map_err(|err| format!("failed to open {MAP_CONFIG}: {err}"))?;
            cfg_array
                .set(0, ebpf_cfg, 0)
                .map_err(|err| format!("failed to initialize {MAP_CONFIG}: {err}"))?;
        }

        let prog: &mut SchedClassifier = bpf
            .program_mut(PROG_TC_INGRESS)
            .ok_or_else(|| format!("missing program {PROG_TC_INGRESS} in eBPF ELF"))?
            .try_into()
            .map_err(|err| format!("program {PROG_TC_INGRESS} is not SchedClassifier: {err}"))?;
        prog.load()
            .map_err(|err| format!("failed to load {PROG_TC_INGRESS} into kernel: {err:#}"))?;

        let mut links = Vec::with_capacity(cfg.interfaces.len());
        for iface in &cfg.interfaces {
            let link_id = if use_tcx {
                prog.attach_with_options(
                    iface,
                    TcAttachType::Ingress,
                    TcAttachOptions::TcxOrder(Default::default()),
                )
                .map_err(|err| format!("failed to attach tcx ingress to {iface:?}: {err:#}"))?
            } else {
                let _ = tc::qdisc_add_clsact(iface);
                while tc::qdisc_detach_program(iface, TcAttachType::Ingress, PROG_TC_INGRESS)
                    .is_ok()
                {
                    warn!(
                        interface = %iface,
                        program = PROG_TC_INGRESS,
                        "detached stale legacy clsact TC ingress filter prior to re-attach"
                    );
                }
                prog.attach(iface, TcAttachType::Ingress)
                    .map_err(|err| {
                        format!("failed to attach legacy clsact ingress to {iface:?}: {err:#}")
                    })?
            };
            links.push(link_id);
        }

        info!(
            interfaces = ?cfg.interfaces,
            kernel = %format!("{}.{}", kernel.0, kernel.1),
            mode = if use_tcx { "tcx-link" } else { "clsact-legacy" },
            max_wire_udp_payload,
            "eBPF fastpath attached"
        );

        Ok(PreattachedEbpf {
            bpf,
            links,
            interfaces: cfg.interfaces.clone(),
            allow_ipv6,
            listen_port,
            max_wire_udp_payload,
        })
    }

}

#[cfg(not(all(target_os = "linux", feature = "ebpf-fastpath")))]
mod imp {
    use super::*;

    #[derive(Debug)]
    pub(crate) struct PreattachedEbpf;

    impl PreattachedEbpf {
        pub(crate) fn into_runtime(self) -> EbpfFastpathRuntime {
            unreachable!("PreattachedEbpf cannot be constructed without eBPF fastpath enabled")
        }
    }

    #[derive(Debug)]
    pub(crate) struct EbpfFastpathRuntime {
        handle: EbpfFastpathHandle,
        _rx: mpsc::UnboundedReceiver<EbpfMapCmd>,
    }

    impl EbpfFastpathRuntime {
        pub(crate) fn handle(&self) -> EbpfFastpathHandle {
            self.handle.clone()
        }

        #[allow(clippy::unused_async)]
        pub(in crate::server) async fn run(
            self,
            _clients: WeakClients,
            metrics: Arc<Metrics>,
            _cancel: CancellationToken,
        ) {
            metrics.ebpf_fastpath_enabled.set(0);
        }
    }

    pub(crate) fn preattach_ebpf_fastpath(
        _cfg: &EbpfFastpathConfig,
        _listen_port: u16,
        _max_wire_udp_payload: u16,
        _allow_ipv6: bool,
    ) -> Result<PreattachedEbpf, String> {
        Err("eBPF fastpath is not enabled in this build (requires Linux and feature `ebpf-fastpath`)".into())
    }

    pub(crate) fn drop_process_capabilities(_verify_single_thread: bool) -> Result<(), String> {
        Ok(())
    }
}

pub(crate) use imp::{
    EbpfFastpathRuntime, PreattachedEbpf, drop_process_capabilities, preattach_ebpf_fastpath,
};
