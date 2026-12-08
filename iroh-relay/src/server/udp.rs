//! User-space UDP data plane for `iroh-relay-v4`.
//!
//! Manages `SO_REUSEPORT` UDP sockets configured via [`noq_udp::UdpSocketState`] (for
//! `IP_PKTINFO`/`IPV6_RECVPKTINFO`, `IP_RECVTOS`/`IPV6_RECVTCLASS`, DF, and optional UDP GRO),
//! dispatches UDP control and data packets to [`Clients`], and runs a background TTL reaper for
//! idle UDP bindings.

use std::{
    net::{IpAddr, SocketAddr, SocketAddrV6},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use n0_error::{e, ensure, stack_error};
use n0_future::task::AbortOnDropHandle;
use noq_udp::{RecvMeta, Transmit, UdpSocketState};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::{io::Interest, net::UdpSocket, task::JoinSet};
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, debug, info, info_span, trace, warn};

use crate::{
    KeyCache,
    defaults::{DEFAULT_UDP_KEEPALIVE_INTERVAL, DEFAULT_UDP_SESSION_TTL},
    protos::{
        relay::UdpEndpointHint,
        udp::{DEFAULT_MAX_UDP_PAYLOAD, UdpMsgKind, peek_header},
    },
    server::{clients::Clients, ebpf::{self, EbpfFastpathHandle, EbpfFastpathRuntime}, metrics::Metrics},
};

/// Maximum UDP receive buffer size per slot (supports IPv4/IPv6 jumbograms & Linux `UDP_GRO`).
const UDP_RECV_BUF_SIZE: usize = 65_536;
/// Number of buffers polled per `recvmmsg` batch.
const UDP_RECV_BATCH_SIZE: usize = 16;

/// Configuration for the optional Linux kernel eBPF fastpath (Phase 2).
///
/// The configuration struct is compiled on all platforms so callers and TOML configs remain
/// portable; unsupported platforms or builds without `ebpf-fastpath` emit a warning and fall back
/// to Phase 1 unless [`Self::strict`] is `true`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct EbpfFastpathConfig {
    /// Path to the compiled eBPF ELF object file.
    pub elf_path: PathBuf,
    /// Network interfaces to attach the TC/XDP fastpath program to (e.g. `["eth0"]`).
    pub interfaces: Vec<String>,
    /// If `true`, refuse to start when eBPF fastpath cannot be loaded/attached instead of
    /// falling back to the Phase 1 user-space UDP data plane.
    pub strict: bool,
    /// If `true`, allow falling back to legacy `clsact` TC filters on Linux 5.10..6.5 when `tcx`
    /// BPF links (Linux >= 6.6) are unavailable.
    pub allow_legacy_tc: bool,
    /// If `true`, permanently drop effective, permitted, and inheritable Linux capabilities after
    /// loading and attaching the eBPF fastpath program.
    pub drop_capabilities: bool,
}

impl EbpfFastpathConfig {
    /// Creates a new [`EbpfFastpathConfig`] with `strict = false`, `allow_legacy_tc = false`,
    /// and `drop_capabilities = true`.
    pub fn new(elf_path: PathBuf, interfaces: Vec<String>) -> Self {
        Self {
            elf_path,
            interfaces,
            strict: false,
            allow_legacy_tc: false,
            drop_capabilities: true,
        }
    }
}

/// Configuration for the `iroh-relay-v4` UDP data plane.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct UdpRelayConfig {
    /// Local socket addresses to bind the UDP relay workers on (e.g. `[::]:3341`).
    pub bind_addrs: Vec<SocketAddr>,
    /// UDP endpoint hint advertised to `iroh-relay-v4` clients over WebSocket.
    pub advertised_endpoint: UdpEndpointHint,
    /// Maximum inner QUIC datagram payload allowed over UDP (excluding the 40-byte relay header).
    pub max_udp_payload: u16,
    /// Advisory UDP NAT keepalive interval sent to clients.
    pub keepalive_interval: Duration,
    /// Server-side UDP binding inactivity TTL before clearing the binding.
    pub session_ttl: Duration,
    /// Number of `SO_REUSEPORT` worker loops per bind address (must be >= 1).
    pub worker_threads: usize,
    /// Optional Linux kernel eBPF fastpath configuration.
    pub ebpf: Option<EbpfFastpathConfig>,
}

impl UdpRelayConfig {
    /// Creates a [`UdpRelayConfig`] with recommended protocol defaults.
    pub fn new(bind_addrs: Vec<SocketAddr>, advertised_endpoint: UdpEndpointHint) -> Self {
        Self {
            bind_addrs,
            advertised_endpoint,
            max_udp_payload: DEFAULT_MAX_UDP_PAYLOAD,
            keepalive_interval: DEFAULT_UDP_KEEPALIVE_INTERVAL,
            session_ttl: DEFAULT_UDP_SESSION_TTL,
            worker_threads: 1,
            ebpf: None,
        }
    }
}

/// Errors returned when initializing or spawning the UDP relay data plane.
#[stack_error(derive, add_meta)]
#[allow(missing_docs)]
#[non_exhaustive]
pub enum UdpRelaySpawnError {
    #[error("UDP relay bind_addrs must not be empty")]
    EmptyBindAddrs {},
    #[error("Invalid UDP relay configuration: {reason}")]
    InvalidConfig { reason: &'static str },
    #[error("eBPF fastpath required by configuration (strict = true), but not enabled in this build")]
    EbpfNotSupported {},
    #[error("Failed to initialize eBPF fastpath: {reason}")]
    EbpfLoadFailed { reason: String },
    #[error("Failed to bind UDP relay socket on {addr}")]
    BindSocket {
        addr: SocketAddr,
        #[error(std_err)]
        source: std::io::Error,
    },
    #[error("Failed to initialize UDP socket state on {addr}")]
    SocketState {
        addr: SocketAddr,
        #[error(std_err)]
        source: std::io::Error,
    },
}

/// Active UDP return target for a bound client session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct UdpTarget {
    pub(super) session_id: u32,
    pub(super) remote_addr: SocketAddr,
    pub(super) local_ip: Option<IpAddr>,
}

/// Validated runtime parameters shared with WebSocket handlers and UDP workers.
#[derive(Debug, Clone)]
pub(super) struct UdpRelayParams {
    pub(super) advertised_endpoint: UdpEndpointHint,
    pub(super) max_udp_payload: u16,
    pub(super) keepalive_interval: Duration,
    pub(super) session_ttl: Duration,
}

#[derive(Debug)]
struct PreboundUdpSocket {
    std_sock: std::net::UdpSocket,
    state: UdpSocketState,
    local_addr: SocketAddr,
    is_v6: bool,
    only_v6: bool,
}

#[derive(Debug)]
struct BoundUdpSocket {
    socket: UdpSocket,
    state: UdpSocketState,
    local_addr: SocketAddr,
    is_v6: bool,
    only_v6: bool,
}

impl BoundUdpSocket {
    fn from_prebound(prebound: PreboundUdpSocket) -> Result<Self, UdpRelaySpawnError> {
        let local_addr = prebound.local_addr;
        let tokio_sock = UdpSocket::from_std(prebound.std_sock)
            .map_err(|err| e!(UdpRelaySpawnError::BindSocket { addr: local_addr }, err))?;
        Ok(Self {
            socket: tokio_sock,
            state: prebound.state,
            local_addr,
            is_v6: prebound.is_v6,
            only_v6: prebound.only_v6,
        })
    }

    fn try_send_to(
        &self,
        dst: SocketAddr,
        local_ip: Option<IpAddr>,
        ecn: Option<noq_proto::EcnCodepoint>,
        contents: &[u8],
    ) -> std::io::Result<()> {
        let destination = if self.is_v6 {
            match dst {
                SocketAddr::V4(v4) => {
                    SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
                }
                SocketAddr::V6(v6) => SocketAddr::V6(v6),
            }
        } else {
            dst
        };

        let src_ip = local_ip.map(|ip| ip.to_canonical()).filter(|ip| {
            let match_family = matches!(
                (ip, dst),
                (IpAddr::V4(_), SocketAddr::V4(_)) | (IpAddr::V6(_), SocketAddr::V6(_))
            );
            let unspecified_mismatch = ip.is_unspecified();
            match_family && !unspecified_mismatch
        });

        let transmit = Transmit {
            destination,
            ecn: map_ecn_to_udp(ecn),
            contents,
            segment_size: None,
            src_ip,
        };
        self.socket
            .try_io(Interest::WRITABLE, || {
                self.state.try_send((&self.socket).into(), &transmit)
            })
            .inspect_err(|err| {
                trace!(%dst, %err, "udp try_send_to failed");
            })
    }
}

/// Non-blocking outbound handle for sending relayed UDP packets.
#[derive(Debug, Clone)]
pub(crate) struct UdpRelaySender {
    params: Arc<UdpRelayParams>,
    sockets: Arc<Vec<Arc<BoundUdpSocket>>>,
    rr_cursor: Arc<AtomicUsize>,
    ebpf_handle: Option<EbpfFastpathHandle>,
}

impl UdpRelaySender {
    pub(super) fn params(&self) -> &UdpRelayParams {
        &self.params
    }

    pub(super) fn ebpf_handle(&self) -> Option<&EbpfFastpathHandle> {
        self.ebpf_handle.as_ref()
    }

    pub(crate) fn try_send_to(
        &self,
        dst: SocketAddr,
        local_ip: Option<IpAddr>,
        ecn: Option<noq_proto::EcnCodepoint>,
        contents: &[u8],
    ) -> std::io::Result<()> {
        let sock = self.select_socket(dst, local_ip).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "no compatible bound UDP socket for destination family",
            )
        })?;
        sock.try_send_to(dst, local_ip, ecn, contents)
    }

    fn pick_round_robin(
        &self,
        mut pred: impl FnMut(&BoundUdpSocket) -> bool,
    ) -> Option<&BoundUdpSocket> {
        let count = self.sockets.iter().filter(|s| pred(s)).count();
        if count == 0 {
            return None;
        }
        let target = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % count;
        self.sockets
            .iter()
            .filter(|s| pred(s))
            .nth(target)
            .map(Arc::as_ref)
    }

    fn select_socket(&self, dst: SocketAddr, local_ip: Option<IpAddr>) -> Option<&BoundUdpSocket> {
        let want_v4 = dst.is_ipv4();
        let canonical_local = local_ip.map(|ip| ip.to_canonical());

        // 1. Exact local_ip match on matching family (round-robined across worker sockets).
        if let Some(ip) = canonical_local
            && let Some(sock) = self.pick_round_robin(|s| {
                s.local_addr.ip().to_canonical() == ip
                    && ((want_v4 && (!s.is_v6 || !s.only_v6)) || (!want_v4 && s.is_v6))
            })
        {
            return Some(sock);
        }

        // 2. Native family match (IPv4 socket for IPv4 dst, IPv6 socket for IPv6 dst).
        if let Some(sock) = self.pick_round_robin(|s| s.is_v6 == !want_v4) {
            return Some(sock);
        }

        // 3. Fallback: dual-stack IPv6 socket for IPv4 destination.
        if want_v4 {
            return self.pick_round_robin(|s| s.is_v6 && !s.only_v6);
        }

        None
    }
}

/// Synchronously bound UDP sockets and optional pre-attached eBPF state (prior to Tokio runtime startup).
#[derive(Debug)]
pub(crate) struct PreboundUdpRelay {
    config: UdpRelayConfig,
    workers: Vec<PreboundUdpSocket>,
    local_addrs: Vec<SocketAddr>,
    has_v6: bool,
    ebpf: Option<ebpf::PreattachedEbpf>,
}

impl PreboundUdpRelay {
    #[cfg_attr(
        all(unix, not(target_os = "solaris"), not(target_os = "illumos")),
        allow(unused_mut)
    )]
    pub(crate) fn bind_sockets(mut config: UdpRelayConfig) -> Result<Self, UdpRelaySpawnError> {
        ensure!(!config.bind_addrs.is_empty(), UdpRelaySpawnError::EmptyBindAddrs);
        ensure!(
            config.max_udp_payload > 0,
            UdpRelaySpawnError::InvalidConfig {
                reason: "max_udp_payload must be non-zero"
            }
        );
        ensure!(
            !config.session_ttl.is_zero(),
            UdpRelaySpawnError::InvalidConfig {
                reason: "session_ttl must be non-zero"
            }
        );
        ensure!(
            config.worker_threads > 0,
            UdpRelaySpawnError::InvalidConfig {
                reason: "worker_threads must be at least 1"
            }
        );

        #[cfg(not(all(unix, not(target_os = "solaris"), not(target_os = "illumos"))))]
        if config.worker_threads > 1 {
            warn!(
                requested = config.worker_threads,
                "SO_REUSEPORT is unsupported on this platform; clamping udp_relay.worker_threads to 1"
            );
            config.worker_threads = 1;
        }

        let has_explicit_v4 = config.bind_addrs.iter().any(SocketAddr::is_ipv4);
        let has_v6 = config.bind_addrs.iter().any(SocketAddr::is_ipv6);
        let mut workers = Vec::with_capacity(config.bind_addrs.len() * config.worker_threads);
        let mut local_addrs = Vec::with_capacity(config.bind_addrs.len());

        for &raw_addr in &config.bind_addrs {
            let only_v6 = raw_addr.is_ipv6() && has_explicit_v4;

            let first = bind_one_udp_socket_sync(raw_addr, only_v6, config.worker_threads > 1)?;
            let resolved_addr = first.local_addr;
            local_addrs.push(resolved_addr);
            workers.push(first);

            for _ in 1..config.worker_threads {
                let extra = bind_one_udp_socket_sync(resolved_addr, only_v6, true)?;
                workers.push(extra);
            }
        }

        if config.ebpf.is_some() {
            let first_port = local_addrs[0].port();
            ensure!(
                local_addrs.iter().all(|addr| addr.port() == first_port),
                UdpRelaySpawnError::InvalidConfig {
                    reason: "all udp_relay.bind_addrs must share the same port when ebpf fastpath is enabled"
                }
            );
        }

        Ok(Self {
            config,
            workers,
            local_addrs,
            has_v6,
            ebpf: None,
        })
    }

    pub(crate) fn attach_ebpf(
        &mut self,
        drop_capabilities: bool,
        verify_single_thread: bool,
    ) -> Result<(), UdpRelaySpawnError> {
        if self.ebpf.is_some() {
            return Ok(());
        }
        let Some(ref ebpf_cfg) = self.config.ebpf else {
            return Ok(());
        };
        let max_wire_udp_payload = self
            .config
            .max_udp_payload
            .saturating_add(crate::protos::udp::DATA_HEADER_LEN as u16);
        match ebpf::preattach_ebpf_fastpath(
            ebpf_cfg,
            self.local_addrs[0].port(),
            max_wire_udp_payload,
            self.has_v6,
        ) {
            Ok(attached) => {
                self.ebpf = Some(attached);
                disable_socket_udp_gro(&self.workers);
                if drop_capabilities && ebpf_cfg.drop_capabilities {
                    ebpf::drop_process_capabilities(verify_single_thread).map_err(|reason| {
                        e!(UdpRelaySpawnError::EbpfLoadFailed { reason })
                    })?;
                    info!("dropped Linux process capabilities after socket bind and eBPF attach");
                }
                Ok(())
            }
            Err(reason) => {
                if ebpf_cfg.strict {
                    #[cfg(all(target_os = "linux", feature = "ebpf-fastpath"))]
                    return Err(e!(UdpRelaySpawnError::EbpfLoadFailed { reason }));
                    #[cfg(not(all(target_os = "linux", feature = "ebpf-fastpath")))]
                    {
                        let _ = reason;
                        return Err(e!(UdpRelaySpawnError::EbpfNotSupported));
                    }
                }
                warn!(
                    elf = %ebpf_cfg.elf_path.display(),
                    interfaces = ?ebpf_cfg.interfaces,
                    %reason,
                    "eBPF fastpath initialization failed; falling back to Phase 1 user-space UDP relay"
                );
                if drop_capabilities && ebpf_cfg.drop_capabilities {
                    ebpf::drop_process_capabilities(verify_single_thread).map_err(|reason| {
                        e!(UdpRelaySpawnError::EbpfLoadFailed { reason })
                    })?;
                    info!("dropped Linux process capabilities after eBPF fallback to Phase 1 user-space UDP relay");
                }
                Ok(())
            }
        }
    }
}

#[cfg(all(target_os = "linux", feature = "ebpf-fastpath"))]
fn disable_socket_udp_gro(workers: &[PreboundUdpSocket]) {
    use std::os::fd::AsRawFd;

    // Linux uapi <linux/udp.h> socket option `UDP_GRO = 104`.
    const UDP_GRO: libc::c_int = 104;
    let disable: libc::c_int = 0;
    let mut disabled = 0usize;

    for w in workers {
        let rc = unsafe {
            libc::setsockopt(
                w.std_sock.as_raw_fd(),
                libc::IPPROTO_UDP,
                UDP_GRO,
                (&raw const disable).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            disabled += 1;
        } else {
            let err = std::io::Error::last_os_error();
            warn!(addr = %w.local_addr, %err, "failed to disable UDP_GRO on relay socket");
        }
    }

    if disabled > 0 {
        info!(
            sockets = disabled,
            "disabled socket-level UDP_GRO for eBPF fastpath"
        );
    }
}

#[cfg(not(all(target_os = "linux", feature = "ebpf-fastpath")))]
fn disable_socket_udp_gro(_workers: &[PreboundUdpSocket]) {}

/// Pre-bound UDP relay sockets ready to be spawned once [`Clients`] is created.
#[derive(Debug)]
pub(crate) struct UdpRelayBound {
    workers: Vec<Arc<BoundUdpSocket>>,
    sender: UdpRelaySender,
    local_addrs: Vec<SocketAddr>,
    ebpf_runtime: Option<EbpfFastpathRuntime>,
}

impl UdpRelayBound {
    pub(crate) fn from_prebound(prebound: PreboundUdpRelay) -> Result<Self, UdpRelaySpawnError> {
        let mut workers = Vec::with_capacity(prebound.workers.len());
        for w in prebound.workers {
            workers.push(Arc::new(BoundUdpSocket::from_prebound(w)?));
        }

        let ebpf_runtime = prebound.ebpf.map(ebpf::PreattachedEbpf::into_runtime);
        let ebpf_handle = ebpf_runtime.as_ref().map(EbpfFastpathRuntime::handle);

        let advertised_endpoint = match prebound.config.advertised_endpoint {
            UdpEndpointHint::SameHostPort(0) => {
                UdpEndpointHint::SameHostPort(prebound.local_addrs[0].port())
            }
            other => other,
        };

        let params = Arc::new(UdpRelayParams {
            advertised_endpoint,
            max_udp_payload: prebound.config.max_udp_payload,
            keepalive_interval: prebound.config.keepalive_interval,
            session_ttl: prebound.config.session_ttl,
        });

        let sender = UdpRelaySender {
            params,
            sockets: Arc::new(workers.clone()),
            rr_cursor: Arc::new(AtomicUsize::new(0)),
            ebpf_handle,
        };

        Ok(Self {
            workers,
            sender,
            local_addrs: prebound.local_addrs,
            ebpf_runtime,
        })
    }

    /// Validates `config` and binds all `SO_REUSEPORT` UDP sockets upfront.
    #[cfg(test)]
    pub(crate) fn bind(config: UdpRelayConfig) -> Result<Self, UdpRelaySpawnError> {
        let mut prebound = PreboundUdpRelay::bind_sockets(config)?;
        prebound.attach_ebpf(true, false)?;
        Self::from_prebound(prebound)
    }

    pub(crate) fn sender(&self) -> UdpRelaySender {
        self.sender.clone()
    }

    pub(crate) fn local_addrs(&self) -> &[SocketAddr] {
        &self.local_addrs
    }

    /// Spawns UDP worker loops and the session TTL reaper.
    pub(crate) fn spawn(
        self,
        clients: Clients,
        key_cache: KeyCache,
        metrics: Arc<Metrics>,
    ) -> UdpRelayServer {
        let cancel = CancellationToken::new();
        let worker_count = self.workers.len();
        let sender = self.sender.clone();
        let session_ttl = sender.params.session_ttl;
        let local_addrs = self.local_addrs.clone();

        for &addr in &local_addrs {
            info!("[UDP] relay: serving on {addr} ({worker_count} worker socket(s))");
        }

        let ebpf_handle = sender.ebpf_handle().cloned();
        let task_cancel = cancel.clone();
        let task = tokio::spawn(
            async move {
                let mut set = JoinSet::new();

                for (idx, sock) in self.workers.into_iter().enumerate() {
                    let clients = clients.clone();
                    let sender = sender.clone();
                    let key_cache = key_cache.clone();
                    let metrics = metrics.clone();
                    let cancel = task_cancel.clone();
                    let addr = sock.local_addr;
                    set.spawn(
                        run_udp_worker(sock, clients, sender, key_cache, metrics, cancel)
                            .instrument(info_span!("udp-worker", worker = idx, %addr)),
                    );
                }

                {
                    let clients = clients.clone();
                    let metrics = metrics.clone();
                    let cancel = task_cancel.clone();
                    set.spawn(
                        run_ttl_reaper(clients, session_ttl, metrics, cancel)
                            .instrument(info_span!("udp-ttl-reaper")),
                    );
                }

                if let Some(ebpf_runtime) = self.ebpf_runtime {
                    let clients = clients.downgrade();
                    let metrics = metrics.clone();
                    let cancel = task_cancel.clone();
                    set.spawn(
                        ebpf_runtime
                            .run(clients, metrics, cancel)
                            .instrument(info_span!("udp-ebpf-sync")),
                    );
                }

                tokio::select! {
                    biased;
                    _ = task_cancel.cancelled() => {},
                    Some(res) = set.join_next() => {
                        if let Err(err) = res && err.is_panic() {
                            std::panic::resume_unwind(err.into_panic());
                        }
                    }
                }
                task_cancel.cancel();
                set.shutdown().await;
                debug!("UDP relay server stopped");
            }
            .instrument(info_span!("relay-udp-serve")),
        );

        UdpRelayServer {
            cancel,
            task: AbortOnDropHandle::new(task),
            ebpf_handle,
        }
    }
}

/// Running handle for the background UDP relay worker tasks.
#[derive(Debug)]
pub(crate) struct UdpRelayServer {
    cancel: CancellationToken,
    task: AbortOnDropHandle<()>,
    ebpf_handle: Option<EbpfFastpathHandle>,
}

impl UdpRelayServer {
    pub(crate) fn handle(&self) -> UdpRelayHandle {
        UdpRelayHandle {
            cancel: self.cancel.clone(),
            ebpf_handle: self.ebpf_handle.clone(),
        }
    }

    pub(crate) fn shutdown(&self) {
        self.cancel.cancel();
    }

    pub(crate) fn task_handle(&mut self) -> &mut AbortOnDropHandle<()> {
        &mut self.task
    }
}

/// Lightweight shutdown handle for [`UdpRelayServer`].
#[derive(Debug, Clone)]
pub(crate) struct UdpRelayHandle {
    cancel: CancellationToken,
    ebpf_handle: Option<EbpfFastpathHandle>,
}

impl UdpRelayHandle {
    pub(crate) fn set_ebpf_fastpath_enabled(&self, enabled: bool) -> bool {
        let Some(ref ebpf) = self.ebpf_handle else {
            return false;
        };
        ebpf.set_bypass(enabled);
        true
    }

    pub(crate) fn is_ebpf_fastpath_enabled(&self) -> bool {
        self.ebpf_handle
            .as_ref()
            .is_some_and(EbpfFastpathHandle::is_enabled)
    }

    pub(crate) fn shutdown(&self) {
        self.cancel.cancel();
    }
}

fn bind_one_udp_socket_sync(
    addr: SocketAddr,
    only_v6: bool,
    reuse_port: bool,
) -> Result<PreboundUdpSocket, UdpRelaySpawnError> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|err| e!(UdpRelaySpawnError::BindSocket { addr }, err))?;

    if addr.is_ipv6() {
        if only_v6 {
            sock.set_only_v6(true)
                .map_err(|err| e!(UdpRelaySpawnError::BindSocket { addr }, err))?;
        } else {
            let _ = sock.set_only_v6(false);
        }
    }

    #[cfg(all(unix, not(target_os = "solaris"), not(target_os = "illumos")))]
    if reuse_port {
        sock.set_reuse_port(true)
            .map_err(|err| e!(UdpRelaySpawnError::BindSocket { addr }, err))?;
    }
    #[cfg(not(all(unix, not(target_os = "solaris"), not(target_os = "illumos"))))]
    let _ = reuse_port;

    sock.bind(&addr.into())
        .map_err(|err| e!(UdpRelaySpawnError::BindSocket { addr }, err))?;
    sock.set_nonblocking(true)
        .map_err(|err| e!(UdpRelaySpawnError::BindSocket { addr }, err))?;

    let std_sock: std::net::UdpSocket = sock.into();
    let local_addr = std_sock
        .local_addr()
        .map_err(|err| e!(UdpRelaySpawnError::BindSocket { addr }, err))?;
    let state = UdpSocketState::new((&std_sock).into())
        .map_err(|err| e!(UdpRelaySpawnError::SocketState { addr: local_addr }, err))?;

    Ok(PreboundUdpSocket {
        std_sock,
        state,
        local_addr,
        is_v6: local_addr.is_ipv6(),
        only_v6,
    })
}

async fn run_udp_worker(
    sock: Arc<BoundUdpSocket>,
    clients: Clients,
    sender: UdpRelaySender,
    key_cache: KeyCache,
    metrics: Arc<Metrics>,
    cancel: CancellationToken,
) {
    let mut bufs: [Vec<u8>; UDP_RECV_BATCH_SIZE] =
        std::array::from_fn(|_| vec![0u8; UDP_RECV_BUF_SIZE]);
    let mut metas = [RecvMeta::default(); UDP_RECV_BATCH_SIZE];

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            res = sock.socket.readable() => {
                if let Err(err) = res {
                    warn!(%err, "UDP socket readable error");
                    break;
                }
            }
        }

        loop {
            let recv_res = sock.socket.try_io(Interest::READABLE, || {
                let mut slices = bufs
                    .each_mut()
                    .map(|b| std::io::IoSliceMut::new(b.as_mut_slice()));
                sock.state
                    .recv((&sock.socket).into(), &mut slices, &mut metas)
            });

            let count = match recv_res {
                Ok(n) => n,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(err) => {
                    debug!(%err, "UDP recvmmsg transient error");
                    break;
                }
            };

            for idx in 0..count {
                let meta = metas[idx];
                if meta.len == 0 {
                    continue;
                }
                let src_addr = SocketAddr::new(meta.addr.ip().to_canonical(), meta.addr.port());
                let local_ip = meta.dst_ip.map(|ip| ip.to_canonical());
                let inbound_ce = meta.ecn == Some(noq_udp::EcnCodepoint::Ce);
                let stride = meta.stride.max(1);
                let packet_buf = &mut bufs[idx][..meta.len];

                for pkt in packet_buf.chunks_mut(stride) {
                    dispatch_udp_packet(
                        pkt,
                        src_addr,
                        local_ip,
                        inbound_ce,
                        &clients,
                        &sender,
                        &key_cache,
                        &metrics,
                    );
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_udp_packet(
    pkt: &mut [u8],
    src_addr: SocketAddr,
    local_ip: Option<IpAddr>,
    inbound_ce: bool,
    clients: &Clients,
    sender: &UdpRelaySender,
    key_cache: &KeyCache,
    metrics: &Metrics,
) {
    let Ok((kind, _session_id)) = peek_header(pkt) else {
        return;
    };

    match kind {
        UdpMsgKind::BindReq => {
            clients.handle_udp_bind_req(pkt, src_addr, local_ip, sender, metrics);
        }
        UdpMsgKind::BindConfirm => {
            clients.handle_udp_bind_confirm(pkt, src_addr, local_ip, sender, metrics);
        }
        UdpMsgKind::Ping => {
            clients.handle_udp_ping(pkt, src_addr, local_ip, sender);
        }
        UdpMsgKind::Data => {
            clients.handle_udp_data(pkt, src_addr, inbound_ce, sender, key_cache, metrics);
        }
        UdpMsgKind::BindChallenge | UdpMsgKind::BindAck | UdpMsgKind::Pong => {}
    }
}

async fn run_ttl_reaper(
    clients: Clients,
    session_ttl: Duration,
    metrics: Arc<Metrics>,
    cancel: CancellationToken,
) {
    let sweep_interval = (session_ttl / 3).clamp(Duration::from_millis(100), Duration::from_secs(5));
    let mut ticker = tokio::time::interval(sweep_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = ticker.tick() => {
                clients.reap_expired_udp_sessions(session_ttl, &metrics);
            }
        }
    }
}

pub(super) fn map_ecn_to_udp(ecn: Option<noq_proto::EcnCodepoint>) -> Option<noq_udp::EcnCodepoint> {
    ecn.map(|code| match code {
        noq_proto::EcnCodepoint::Ect0 => noq_udp::EcnCodepoint::Ect0,
        noq_proto::EcnCodepoint::Ect1 => noq_udp::EcnCodepoint::Ect1,
        noq_proto::EcnCodepoint::Ce => noq_udp::EcnCodepoint::Ce,
    })
}

#[cfg(test)]
mod tests {
    use std::{
        net::{Ipv4Addr, Ipv6Addr, SocketAddr},
        num::NonZeroU16,
        path::PathBuf,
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
        protos::{
            relay::{
                ClientToRelayMsg, Datagrams, RelayToClientMsg, Status, UdpEndpointHint,
                UdpSessionConfig, UdpSessionControl, UdpStateReport,
            },
            udp::{
                PONG_FLAG_ADDR_MISMATCH, UdpBindAck, UdpBindChallenge, UdpBindConfirm, UdpBindReq,
                UdpDataHeader, UdpPing, UdpPong,
            },
        },
        server::{ClientRateLimit, Limits, RelayConfig, RelayUrls, Server, ServerConfig, clients::ByteTokenBucket},
        tls::{CaTlsConfig, default_provider},
    };

    async fn spawn_udp_test_server(
        bind_addr: SocketAddr,
        limit: Option<ClientRateLimit>,
    ) -> Result<Server> {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let http_addr = listener.local_addr()?;
        let mut relay = RelayConfig::from_http_listener(listener)?;
        let url: RelayUrl = format!("http://{http_addr}").parse()?;
        relay.relay_urls = Some(RelayUrls::new([url])?);
        relay.limits = Limits {
            client_rx: limit,
            ..Default::default()
        };
        let udp_cfg = UdpRelayConfig::new(vec![bind_addr], UdpEndpointHint::SameHostPort(0));
        let server = Server::spawn(ServerConfig {
            relay: Some(relay),
            quic: None,
            udp_relay: Some(udp_cfg),
            metrics_addr: None,
        })
        .await?;
        Ok(server)
    }

    async fn connect_v4_client(
        server: &Server,
        secret: SecretKey,
    ) -> Result<(crate::client::Client, UdpSessionConfig)> {
        let url: RelayUrl = format!("http://{}", server.http_addr().expect("http addr")).parse()?;
        let tls = CaTlsConfig::default().client_config(default_provider())?;
        let mut client = ClientBuilder::new(url, secret, DnsResolver::new())
            .tls_client_config(tls)
            .min_protocol_version(ProtocolVersion::V4)
            .udp_mode(crate::client::RelayUdpMode::Disabled)
            .connect()
            .await?;
        let cfg = loop {
            let msg = tokio::time::timeout(Duration::from_secs(3), client.next())
                .await
                .expect("timed out waiting for UdpSessionConfig")
                .expect("stream ended")?;
            if let RelayToClientMsg::UdpSessionConfig(cfg) = msg {
                break cfg;
            }
        };
        Ok((client, cfg))
    }

    async fn bind_udp_peer(
        sock: &UdpSocket,
        server_udp: SocketAddr,
        cfg: &UdpSessionConfig,
        nonce: u64,
    ) -> Result<()> {
        let req = UdpBindReq {
            flags: 0,
            session_id: cfg.session_id,
            client_nonce: nonce,
        }
        .encode(&cfg.session_key);
        sock.send_to(&req, server_udp).await?;

        let mut buf = [0u8; 256];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
            .await
            .expect("BindChallenge timeout")?;
        let chal = UdpBindChallenge::decode_and_verify(&buf[..n], &cfg.session_key)?;
        assert_eq!(chal.echo_client_nonce, nonce);

        let conf = UdpBindConfirm {
            flags: 0,
            session_id: cfg.session_id,
            server_token: chal.server_token,
        }
        .encode(&cfg.session_key);
        sock.send_to(&conf, server_udp).await?;

        let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
            .await
            .expect("BindAck timeout")?;
        let ack = UdpBindAck::decode_and_verify(&buf[..n], &cfg.session_key)?;
        assert_eq!(ack.echo_token, chal.server_token);
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn udp_two_step_bind_and_security_rejections() -> Result {
        let mut rng = ChaCha8Rng::seed_from_u64(10);
        let server = spawn_udp_test_server((Ipv4Addr::LOCALHOST, 0).into(), None).await?;
        let server_udp = server.udp_addrs()[0];

        let (_ws_a, cfg_a) = connect_v4_client(&server, SecretKey::from_bytes(&rng.random())).await?;
        assert_ne!(cfg_a.session_id, 0);
        assert_eq!(
            cfg_a.udp_endpoint,
            Some(UdpEndpointHint::SameHostPort(server_udp.port()))
        );

        let sock_a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let sock_other = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let mut buf = [0u8; 256];

        // 1. Unknown session_id rejected without reply.
        let unknown = UdpBindReq {
            flags: 0,
            session_id: cfg_a.session_id.wrapping_add(1),
            client_nonce: 1,
        }
        .encode(&cfg_a.session_key);
        sock_a.send_to(&unknown, server_udp).await?;
        assert!(tokio::time::timeout(Duration::from_millis(80), sock_a.recv_from(&mut buf)).await.is_err());

        // 2. Bad MAC rejected without reply.
        let mut bad_mac = UdpBindReq {
            flags: 0,
            session_id: cfg_a.session_id,
            client_nonce: 1,
        }
        .encode(&cfg_a.session_key);
        bad_mac[47] ^= 0xFF;
        sock_a.send_to(&bad_mac, server_udp).await?;
        assert!(tokio::time::timeout(Duration::from_millis(80), sock_a.recv_from(&mut buf)).await.is_err());
        assert_eq!(server.metrics().server.udp_bind_failures_total.get(), 2);
        assert_eq!(
            server.metrics().server.udp_bind_failures_unknown_session_total.get(),
            1
        );
        assert_eq!(
            server.metrics().server.udp_bind_failures_invalid_mac_total.get(),
            1
        );

        // 3. Step 1 valid BindReq -> BindChallenge, then wrong-source BindConfirm rejected.
        let req1 = UdpBindReq {
            flags: 0,
            session_id: cfg_a.session_id,
            client_nonce: 5,
        }
        .encode(&cfg_a.session_key);
        sock_a.send_to(&req1, server_udp).await?;
        let (n, _) = sock_a.recv_from(&mut buf).await?;
        let chal = UdpBindChallenge::decode_and_verify(&buf[..n], &cfg_a.session_key)?;
        assert_eq!(server.metrics().server.udp_bind_challenges_total.get(), 1);
        assert_eq!(server.metrics().server.udp_sessions_active.get(), 0);

        let conf = UdpBindConfirm {
            flags: 0,
            session_id: cfg_a.session_id,
            server_token: chal.server_token,
        }
        .encode(&cfg_a.session_key);
        sock_other.send_to(&conf, server_udp).await?;
        assert!(
            tokio::time::timeout(Duration::from_millis(80), sock_other.recv_from(&mut buf))
                .await
                .is_err()
        );
        assert_eq!(server.metrics().server.udp_sessions_active.get(), 0);

        // Wrong token from sock_a is also rejected.
        let bad_token_conf = UdpBindConfirm {
            flags: 0,
            session_id: cfg_a.session_id,
            server_token: chal.server_token ^ 1,
        }
        .encode(&cfg_a.session_key);
        sock_a.send_to(&bad_token_conf, server_udp).await?;
        assert!(tokio::time::timeout(Duration::from_millis(80), sock_a.recv_from(&mut buf)).await.is_err());
        assert_eq!(server.metrics().server.udp_sessions_active.get(), 0);

        // Replayed nonce <= 5 rejected.
        let replay = UdpBindReq {
            flags: 0,
            session_id: cfg_a.session_id,
            client_nonce: 5,
        }
        .encode(&cfg_a.session_key);
        sock_a.send_to(&replay, server_udp).await?;
        assert!(tokio::time::timeout(Duration::from_millis(80), sock_a.recv_from(&mut buf)).await.is_err());

        // 4. Valid BindConfirm from sock_a activates session + idempotent retry returns BindAck.
        sock_a.send_to(&conf, server_udp).await?;
        let (n, _) = sock_a.recv_from(&mut buf).await?;
        let ack = UdpBindAck::decode_and_verify(&buf[..n], &cfg_a.session_key)?;
        assert_eq!(ack.echo_token, chal.server_token);
        assert_eq!(ack.flags & crate::protos::udp::BIND_ACK_FLAG_FASTPATH, 0);
        assert_eq!(server.metrics().server.udp_sessions_active.get(), 1);
        assert_eq!(server.metrics().server.udp_bind_confirms_total.get(), 1);
        assert_eq!(server.metrics().server.udp_bind_failures_total.get(), 5);
        assert_eq!(
            server.metrics().server.udp_bind_failures_token_mismatch_total.get(),
            2
        );
        assert_eq!(server.metrics().server.udp_bind_failures_replay_total.get(), 1);

        // Idempotent retry.
        sock_a.send_to(&conf, server_udp).await?;
        let (n, _) = sock_a.recv_from(&mut buf).await?;
        let ack2 = UdpBindAck::decode_and_verify(&buf[..n], &cfg_a.session_key)?;
        assert_eq!(ack2.echo_token, chal.server_token);
        assert_eq!(server.metrics().server.udp_sessions_active.get(), 1);

        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn udp_forwarding_and_endpoint_gone() -> Result {
        let mut rng = ChaCha8Rng::seed_from_u64(20);
        let server = spawn_udp_test_server((Ipv4Addr::LOCALHOST, 0).into(), None).await?;
        let server_udp = server.udp_addrs()[0];

        let sec_a = SecretKey::from_bytes(&rng.random());
        let key_a = sec_a.public();
        let sec_b = SecretKey::from_bytes(&rng.random());
        let key_b = sec_b.public();

        let (mut ws_a, cfg_a) = connect_v4_client(&server, sec_a).await?;
        let (mut ws_b, cfg_b) = connect_v4_client(&server, sec_b).await?;

        let sock_a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let sock_b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        bind_udp_peer(&sock_a, server_udp, &cfg_a, 1).await?;
        bind_udp_peer(&sock_b, server_udp, &cfg_b, 1).await?;
        assert_eq!(server.metrics().server.udp_sessions_active.get(), 2);

        let pkt = UdpDataHeader {
            ecn: Some(noq_proto::EcnCodepoint::Ect0),
            flags: 0,
            session_id: cfg_a.session_id,
            endpoint_id: key_b,
        }
        .encode_packet(b"hello-udp-fast");
        sock_a.send_to(&pkt, server_udp).await?;

        let mut buf = [0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock_b.recv_from(&mut buf))
            .await
            .expect("B UDP recv timeout")?;
        let (hdr, payload) = UdpDataHeader::decode(&buf[..n])?;
        assert_eq!(hdr.session_id, cfg_b.session_id);
        assert_eq!(hdr.endpoint_id, key_a);
        assert_eq!(hdr.ecn, Some(noq_proto::EcnCodepoint::Ect0));
        assert_eq!(payload, b"hello-udp-fast");
        assert_eq!(server.metrics().server.udp_packets_recv_total.get(), 1);
        assert_eq!(server.metrics().server.udp_packets_sent_total.get(), 1);

        // Disconnect A -> B must receive EndpointGone(key_a) over WS, and active UDP sessions drops.
        ws_a.close().await?;
        let gone = tokio::time::timeout(Duration::from_secs(2), ws_b.next())
            .await
            .expect("EndpointGone timeout")
            .expect("WS closed")?;
        assert_eq!(gone, RelayToClientMsg::EndpointGone(key_a));

        tokio::time::timeout(Duration::from_secs(2), async {
            while server.metrics().server.udp_sessions_active.get() != 1 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("udp_sessions_active should decrement");

        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn udp_ws_hybrid_and_degraded_to_ws() -> Result {
        let mut rng = ChaCha8Rng::seed_from_u64(30);
        let server = spawn_udp_test_server((Ipv4Addr::LOCALHOST, 0).into(), None).await?;
        let server_udp = server.udp_addrs()[0];

        let sec_a = SecretKey::from_bytes(&rng.random());
        let key_a = sec_a.public();
        let sec_b = SecretKey::from_bytes(&rng.random());
        let key_b = sec_b.public();

        let (mut ws_a, cfg_a) = connect_v4_client(&server, sec_a).await?;
        let (mut ws_b, _cfg_b) = connect_v4_client(&server, sec_b).await?;

        let sock_a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        bind_udp_peer(&sock_a, server_udp, &cfg_a, 1).await?;

        // 1. UDP -> WS: A sends via UDP to WS-only B.
        let pkt = UdpDataHeader {
            ecn: None,
            flags: 0,
            session_id: cfg_a.session_id,
            endpoint_id: key_b,
        }
        .encode_packet(b"udp-to-ws");
        sock_a.send_to(&pkt, server_udp).await?;

        let msg_b = tokio::time::timeout(Duration::from_secs(2), ws_b.next())
            .await
            .expect("B WS recv timeout")
            .expect("B WS ended")?;
        assert_eq!(
            msg_b,
            RelayToClientMsg::Datagrams {
                remote_endpoint_id: key_a,
                datagrams: Datagrams::from(b"udp-to-ws"),
            }
        );
        assert_eq!(server.metrics().server.udp_to_ws_fallback_packets_total.get(), 1);

        // 2. WS -> UDP (batched 2 segments): B sends over WS, A receives over UDP.
        ws_b.send(ClientToRelayMsg::Datagrams {
            dst_endpoint_id: key_a,
            datagrams: Datagrams {
                ecn: Some(noq_proto::EcnCodepoint::Ect1),
                segment_size: NonZeroU16::new(4),
                contents: bytes::Bytes::from_static(b"aaaabbbb"),
            },
        })
        .await?;

        let mut buf = [0u8; 256];
        let mut got_payloads = Vec::new();
        for _ in 0..2 {
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock_a.recv_from(&mut buf))
                .await
                .expect("A UDP recv timeout")?;
            let (hdr, payload) = UdpDataHeader::decode(&buf[..n])?;
            assert_eq!(hdr.session_id, cfg_a.session_id);
            assert_eq!(hdr.endpoint_id, key_b);
            assert_eq!(hdr.ecn, Some(noq_proto::EcnCodepoint::Ect1));
            got_payloads.push(payload.to_vec());
        }
        assert_eq!(got_payloads, vec![b"aaaa".to_vec(), b"bbbb".to_vec()]);
        assert_eq!(server.metrics().server.ws_to_udp_packets_total.get(), 2);

        // 3. A sends UdpStateReport::DegradedToWs -> downlink reverts to A's WS.
        ws_a.send(ClientToRelayMsg::UdpStateReport(UdpStateReport::DegradedToWs))
            .await?;
        tokio::time::timeout(Duration::from_secs(2), async {
            while server.metrics().server.udp_sessions_active.get() != 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("DegradedToWs did not clear active UDP session");

        ws_b.send(ClientToRelayMsg::Datagrams {
            dst_endpoint_id: key_a,
            datagrams: Datagrams::from(b"after-degrade"),
        })
        .await?;
        let msg_a = tokio::time::timeout(Duration::from_secs(2), ws_a.next())
            .await
            .expect("A WS fallback timeout")
            .expect("A WS closed")?;
        assert_eq!(
            msg_a,
            RelayToClientMsg::Datagrams {
                remote_endpoint_id: key_b,
                datagrams: Datagrams::from(b"after-degrade"),
            }
        );

        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn udp_nat_drift_ping_mismatch_and_rebind_required() -> Result {
        let mut rng = ChaCha8Rng::seed_from_u64(40);
        let server = spawn_udp_test_server((Ipv4Addr::LOCALHOST, 0).into(), None).await?;
        let server_udp = server.udp_addrs()[0];

        let sec_a = SecretKey::from_bytes(&rng.random());
        let key_b = SecretKey::from_bytes(&rng.random()).public();
        let (mut ws_a, cfg_a) = connect_v4_client(&server, sec_a).await?;

        let sock1 = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let sock2 = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        bind_udp_peer(&sock1, server_udp, &cfg_a, 1).await?;

        // Ping from matching port -> flags == 0.
        let mut buf = [0u8; 128];
        let ping_ok = UdpPing {
            flags: 0,
            session_id: cfg_a.session_id,
            ping_id: 11,
        }
        .encode(&cfg_a.session_key);
        sock1.send_to(&ping_ok, server_udp).await?;
        let (n, _) = sock1.recv_from(&mut buf).await?;
        let pong1 = UdpPong::decode_and_verify(&buf[..n], &cfg_a.session_key)?;
        assert_eq!(pong1.flags, 0);

        // Ping from drifted port -> PONG_FLAG_ADDR_MISMATCH.
        let ping_drift = UdpPing {
            flags: 0,
            session_id: cfg_a.session_id,
            ping_id: 12,
        }
        .encode(&cfg_a.session_key);
        sock2.send_to(&ping_drift, server_udp).await?;
        let (n, _) = sock2.recv_from(&mut buf).await?;
        let pong2 = UdpPong::decode_and_verify(&buf[..n], &cfg_a.session_key)?;
        assert_eq!(pong2.flags & PONG_FLAG_ADDR_MISMATCH, PONG_FLAG_ADDR_MISMATCH);

        // Data from drifted port -> RebindRequired sent via WS (rate-limited).
        let data = UdpDataHeader {
            ecn: None,
            flags: 0,
            session_id: cfg_a.session_id,
            endpoint_id: key_b,
        }
        .encode_packet(b"drifted");
        sock2.send_to(&data, server_udp).await?;
        sock2.send_to(&data, server_udp).await?;

        let ctrl = tokio::time::timeout(Duration::from_secs(2), ws_a.next())
            .await
            .expect("RebindRequired timeout")
            .expect("WS ended")?;
        assert_eq!(
            ctrl,
            RelayToClientMsg::UdpSessionControl(UdpSessionControl::RebindRequired)
        );
        // Second immediate packet was rate-limited -> no second RebindRequired yet.
        assert!(tokio::time::timeout(Duration::from_millis(80), ws_a.next()).await.is_err());

        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn udp_rate_limit_drops_and_notifies_once() -> Result {
        let mut rng = ChaCha8Rng::seed_from_u64(50);
        let mut limit = ClientRateLimit::new(100.try_into().unwrap());
        limit.max_burst_bytes = Some(100.try_into().unwrap());
        let server = spawn_udp_test_server((Ipv4Addr::LOCALHOST, 0).into(), Some(limit)).await?;
        let server_udp = server.udp_addrs()[0];

        let sec_a = SecretKey::from_bytes(&rng.random());
        let key_b = SecretKey::from_bytes(&rng.random()).public();
        let (mut ws_a, cfg_a) = connect_v4_client(&server, sec_a).await?;

        let sock_a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        bind_udp_peer(&sock_a, server_udp, &cfg_a, 1).await?;

        let pkt = UdpDataHeader {
            ecn: None,
            flags: 0,
            session_id: cfg_a.session_id,
            endpoint_id: key_b,
        }
        .encode_packet(&[9u8; 80]);

        for _ in 0..3 {
            sock_a.send_to(&pkt, server_udp).await?;
        }

        let status = tokio::time::timeout(Duration::from_secs(2), ws_a.next())
            .await
            .expect("Status::RateLimited timeout")
            .expect("WS closed")?;
        assert_eq!(status, RelayToClientMsg::Status(Status::RateLimited));

        // Only notified once per connection.
        assert!(tokio::time::timeout(Duration::from_millis(80), ws_a.next()).await.is_err());
        assert!(server.metrics().server.udp_packets_ratelimited_total.get() >= 1);
        assert!(server.metrics().server.bytes_rx_ratelimited_total.get() >= 80);

        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn byte_token_bucket_and_ttl_reaper_deterministic() -> Result {
        let now = tokio::time::Instant::now();
        let mut limit = ClientRateLimit::new(1000.try_into().unwrap());
        limit.max_burst_bytes = Some(500.try_into().unwrap());
        let mut bucket = ByteTokenBucket::from_limit(limit, now);
        assert!(bucket.try_consume(400, now));
        assert!(!bucket.try_consume(200, now));
        assert!(bucket.try_consume(200, now + Duration::from_millis(100)));

        let bound = UdpRelayBound::bind(UdpRelayConfig::new(
            vec![(Ipv4Addr::LOCALHOST, 0).into()],
            UdpEndpointHint::SameHostPort(0),
        ))?;
        let sender = bound.sender();
        let clients = Clients::with_udp_relay(Some(sender.clone()), None);
        let metrics = Arc::new(Metrics::default());

        let (server_io, _client_io) = tokio::io::duplex(1024);
        let key = SecretKey::from_bytes(&[7u8; 32]).public();
        let guard = crate::server::OnDisconnectGuard::empty(key);
        let stream = crate::server::streams::ServerRelayedStream::test(server_io);
        let cfg = crate::server::client::Config::new(guard, stream, ProtocolVersion::V4);
        clients.register(cfg, metrics.clone());

        let sid = clients.first_udp_session_id_for_test().expect("registered v4 udp session");
        let target_addr: SocketAddr = "127.0.0.1:44444".parse().unwrap();
        clients.bind_udp_session_for_test(sid, target_addr, &metrics);
        assert_eq!(metrics.udp_sessions_active.get(), 1);

        // Before TTL expires, session stays active.
        tokio::time::advance(Duration::from_secs(30)).await;
        clients.reap_expired_udp_sessions(Duration::from_secs(45), &metrics);
        assert_eq!(metrics.udp_sessions_active.get(), 1);

        // Past TTL (45s), reaper clears binding and decrements active gauge.
        tokio::time::advance(Duration::from_secs(16)).await;
        clients.reap_expired_udp_sessions(Duration::from_secs(45), &metrics);
        assert_eq!(metrics.udp_sessions_active.get(), 0);

        // Rotate credentials while unbound (e.g. Suspended/Degraded): old sid retires after 5s grace,
        // while new permanent sid survives past the 15s transition window so SuspendUdp can recover.
        assert!(clients.rotate_udp_credentials(key, None));
        assert!(clients.has_udp_session_for_test(sid));
        tokio::time::advance(Duration::from_secs(16)).await;
        clients.reap_expired_udp_sessions(Duration::from_secs(45), &metrics);
        assert!(!clients.has_udp_session_for_test(sid), "old unbound sid should retire");
        assert!(
            clients.first_udp_session_id_for_test().is_some(),
            "new unbound rotated sid must survive >15s backoff"
        );
        assert_eq!(metrics.udp_sessions_active.get(), 0);

        clients.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn udp_server_rotate_credentials_zero_drop() -> Result {
        let mut rng = ChaCha8Rng::seed_from_u64(77);
        let server = spawn_udp_test_server((Ipv4Addr::LOCALHOST, 0).into(), None).await?;
        let url: RelayUrl = format!("http://{}", server.http_addr().expect("http")).parse()?;
        let tls = CaTlsConfig::default().client_config(default_provider())?;

        let sec_a = SecretKey::from_bytes(&rng.random());
        let key_a = sec_a.public();
        let sec_b = SecretKey::from_bytes(&rng.random());
        let key_b = sec_b.public();

        let client_a = ClientBuilder::new(url.clone(), sec_a, DnsResolver::new())
            .tls_client_config(tls.clone())
            .min_protocol_version(ProtocolVersion::V4)
            .udp_mode(crate::client::RelayUdpMode::Auto)
            .connect()
            .await?;
        let client_b = ClientBuilder::new(url, sec_b, DnsResolver::new())
            .tls_client_config(tls)
            .min_protocol_version(ProtocolVersion::V4)
            .udp_mode(crate::client::RelayUdpMode::Auto)
            .connect()
            .await?;

        let (mut stream_a, mut sink_a) = client_a.split();
        let (mut stream_b, mut sink_b) = client_b.split();
        let (rx_a_tx, mut rx_a_rx) = tokio::sync::mpsc::channel(16);
        let (rx_b_tx, mut rx_b_rx) = tokio::sync::mpsc::channel(16);

        let drv_a = tokio::spawn(async move {
            while let Some(item) = stream_a.next().await {
                if let Ok(msg) = item
                    && rx_a_tx.send(msg).await.is_err()
                {
                    break;
                }
            }
        });
        let drv_b = tokio::spawn(async move {
            while let Some(item) = stream_b.next().await {
                if let Ok(msg) = item
                    && rx_b_tx.send(msg).await.is_err()
                {
                    break;
                }
            }
        });

        tokio::time::timeout(Duration::from_secs(3), async {
            while !sink_a.is_udp_active() || !sink_b.is_udp_active() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("clients failed to bind UDP");

        sink_a
            .send(ClientToRelayMsg::Datagrams {
                dst_endpoint_id: key_b,
                datagrams: Datagrams::from(b"before-rotate"),
            })
            .await?;
        let msg = tokio::time::timeout(Duration::from_secs(2), rx_b_rx.recv())
            .await
            .expect("B recv timeout")
            .expect("B stream ended");
        assert_eq!(
            msg,
            RelayToClientMsg::Datagrams {
                remote_endpoint_id: key_a,
                datagrams: Datagrams::from(b"before-rotate"),
            }
        );

        let confirms_before = server.metrics().server.udp_bind_confirms_total.get();
        let clients = server.relay_service().expect("relay service").clients().clone();
        assert!(clients.rotate_udp_credentials(key_a, None));

        tokio::time::timeout(Duration::from_secs(3), async {
            while server.metrics().server.udp_bind_confirms_total.get() <= confirms_before {
                assert!(sink_a.is_udp_active(), "UDP dropped during rotation");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("rotated session failed to confirm");
        assert!(sink_a.is_udp_active());

        sink_a
            .send(ClientToRelayMsg::Datagrams {
                dst_endpoint_id: key_b,
                datagrams: Datagrams::from(b"after-rotate-a2b"),
            })
            .await?;
        sink_b
            .send(ClientToRelayMsg::Datagrams {
                dst_endpoint_id: key_a,
                datagrams: Datagrams::from(b"after-rotate-b2a"),
            })
            .await?;

        let msg_b = tokio::time::timeout(Duration::from_secs(2), rx_b_rx.recv())
            .await
            .expect("B post-rotate timeout")
            .expect("B ended");
        assert_eq!(
            msg_b,
            RelayToClientMsg::Datagrams {
                remote_endpoint_id: key_a,
                datagrams: Datagrams::from(b"after-rotate-a2b"),
            }
        );
        let msg_a = tokio::time::timeout(Duration::from_secs(2), rx_a_rx.recv())
            .await
            .expect("A post-rotate timeout")
            .expect("A ended");
        assert_eq!(
            msg_a,
            RelayToClientMsg::Datagrams {
                remote_endpoint_id: key_b,
                datagrams: Datagrams::from(b"after-rotate-b2a"),
            }
        );
        assert_eq!(
            server.metrics().server.udp_to_ws_fallback_packets_total.get(),
            0
        );
        assert_eq!(server.metrics().server.ws_to_udp_packets_total.get(), 0);

        drv_a.abort();
        drv_b.abort();
        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn dual_stack_v6_accepts_ipv4_client() -> Result {
        // Bind `[::]:0`; skip gracefully if IPv6 is disabled on the host.
        let Ok(probe) = std::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)) else {
            return Ok(());
        };
        drop(probe);

        let mut rng = ChaCha8Rng::seed_from_u64(60);
        let server = spawn_udp_test_server((Ipv6Addr::UNSPECIFIED, 0).into(), None).await?;
        let server_v4_udp = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), server.udp_addrs()[0].port());

        let sec_a = SecretKey::from_bytes(&rng.random());
        let (_ws_a, cfg_a) = connect_v4_client(&server, sec_a).await?;
        let sock_a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        bind_udp_peer(&sock_a, server_v4_udp, &cfg_a, 1).await?;
        assert_eq!(server.metrics().server.udp_sessions_active.get(), 1);

        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    async fn ebpf_strict_fails_non_strict_warns() -> Result {
        let relay = RelayConfig::new((Ipv4Addr::LOCALHOST, 0));
        let mut udp = UdpRelayConfig::new(
            vec![(Ipv4Addr::LOCALHOST, 0).into()],
            UdpEndpointHint::SameHostPort(0),
        );
        let mut ebpf = EbpfFastpathConfig::new(PathBuf::from("/nonexistent.o"), vec!["lo".into()]);
        ebpf.strict = true;
        udp.ebpf = Some(ebpf.clone());

        let res = Server::spawn(ServerConfig {
            relay: Some(relay),
            quic: None,
            udp_relay: Some(udp),
            metrics_addr: None,
        })
        .await;
        assert!(res.is_err(), "ebpf.strict = true must fail when unavailable");

        let relay2 = RelayConfig::new((Ipv4Addr::LOCALHOST, 0));
        ebpf.strict = false;
        let mut udp2 = UdpRelayConfig::new(
            vec![(Ipv4Addr::LOCALHOST, 0).into()],
            UdpEndpointHint::SameHostPort(0),
        );
        udp2.ebpf = Some(ebpf.clone());
        let srv = Server::spawn(ServerConfig {
            relay: Some(relay2),
            quic: None,
            udp_relay: Some(udp2),
            ..Default::default()
        })
        .await?;
        #[cfg(all(target_os = "linux", feature = "ebpf-fastpath"))]
        {
            let status = std::fs::read_to_string("/proc/thread-self/status")?;
            assert!(status.contains("NoNewPrivs:\t1"), "status missing NoNewPrivs=1:\n{status}");
            assert!(
                status.contains("CapEff:\t0000000000000000"),
                "status still has non-zero CapEff:\n{status}"
            );

            let mut udp3 = UdpRelayConfig::new(
                vec![(Ipv4Addr::LOCALHOST, 0).into()],
                UdpEndpointHint::SameHostPort(0),
            );
            udp3.ebpf = Some(ebpf);
            let mut prebound = PreboundUdpRelay::bind_sockets(udp3)?;
            assert!(
                prebound.attach_ebpf(true, true).is_err(),
                "non-strict fallback must enforce verify_single_thread cap drop when requested"
            );
        }
        srv.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn v1_v2_v3_udp_state_report_disconnects_client() -> Result {
        use n0_error::StdResultExt;

        use crate::protos::streams::WsBytesFramed;

        let mut rng = ChaCha8Rng::seed_from_u64(81);
        for version in [ProtocolVersion::V1, ProtocolVersion::V2, ProtocolVersion::V3] {
            let clients = Clients::default();
            let metrics = Arc::new(Metrics::default());
            let key = SecretKey::from_bytes(&rng.random()).public();
            let (server_io, client_io) = tokio::io::duplex(4096);
            let cfg = crate::server::client::Config::new(
                crate::server::OnDisconnectGuard::empty(key),
                crate::server::streams::ServerRelayedStream::test(server_io),
                version,
            );
            clients.register(cfg, metrics.clone());

            let mut ws = WsBytesFramed::new(
                tokio_websockets::ClientBuilder::new().take_over(
                    crate::client::streams::MaybeTlsStream::<tokio::net::TcpStream>::Test(
                        client_io,
                    ),
                ),
            );
            let frame = bytes::Bytes::from(
                ClientToRelayMsg::UdpStateReport(UdpStateReport::DegradedToWs).to_bytes(),
            );
            ws.send(frame).await?;

            let res = tokio::time::timeout(Duration::from_secs(2), ws.next())
                .await
                .std_context("timed out waiting for disconnect")?;
            assert!(
                res.is_none() || matches!(res, Some(Err(_))),
                "version {version:?} should disconnect on UdpStateReport, got {res:?}"
            );
            clients.shutdown().await;
        }
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn ws_to_udp_oversized_drops_without_ws_fallback() -> Result {
        let mut rng = ChaCha8Rng::seed_from_u64(82);
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let http_addr = listener.local_addr()?;
        let mut relay = RelayConfig::from_http_listener(listener)?;
        let url: RelayUrl = format!("http://{http_addr}").parse()?;
        relay.relay_urls = Some(RelayUrls::new([url])?);
        let mut udp_cfg = UdpRelayConfig::new(
            vec![(Ipv4Addr::LOCALHOST, 0).into()],
            UdpEndpointHint::SameHostPort(0),
        );
        udp_cfg.max_udp_payload = 512;
        let server = Server::spawn(ServerConfig {
            relay: Some(relay),
            quic: None,
            udp_relay: Some(udp_cfg),
            ..Default::default()
        })
        .await?;
        let server_udp = server.udp_addrs()[0];

        let sec_a = SecretKey::from_bytes(&rng.random());
        let key_a = sec_a.public();
        let sec_b = SecretKey::from_bytes(&rng.random());

        let (mut ws_a, cfg_a) = connect_v4_client(&server, sec_a).await?;
        let (mut ws_b, _cfg_b) = connect_v4_client(&server, sec_b).await?;

        let sock_a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        bind_udp_peer(&sock_a, server_udp, &cfg_a, 1).await?;

        // 600B exceeds max_udp_payload=512: must be dropped, never sent over UDP OR WS.
        ws_b.send(ClientToRelayMsg::Datagrams {
            dst_endpoint_id: key_a,
            datagrams: Datagrams::from(vec![0xAB; 600]),
        })
        .await?;

        let mut buf = [0u8; 2048];
        assert!(tokio::time::timeout(Duration::from_millis(80), sock_a.recv_from(&mut buf)).await.is_err());
        assert!(tokio::time::timeout(Duration::from_millis(80), ws_a.next()).await.is_err());
        assert!(server.metrics().server.udp_packets_dropped_oversized_total.get() >= 1);
        assert_eq!(server.metrics().server.ws_to_udp_packets_total.get(), 0);

        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn degraded_session_ignores_spoofed_data_and_counts_drops() -> Result {
        let mut rng = ChaCha8Rng::seed_from_u64(83);
        let server = spawn_udp_test_server((Ipv4Addr::LOCALHOST, 0).into(), None).await?;
        let server_udp = server.udp_addrs()[0];

        let sec_a = SecretKey::from_bytes(&rng.random());
        let key_b = SecretKey::from_bytes(&rng.random()).public();
        let (mut ws_a, cfg_a) = connect_v4_client(&server, sec_a).await?;

        let sock_a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        bind_udp_peer(&sock_a, server_udp, &cfg_a, 1).await?;

        ws_a.send(ClientToRelayMsg::UdpStateReport(UdpStateReport::DegradedToWs))
            .await?;
        tokio::time::timeout(Duration::from_secs(2), async {
            while server.metrics().server.udp_sessions_active.get() != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("DegradedToWs did not clear session");

        // Spoofed/delayed UDP Data for cleared session_id must NOT trigger RebindRequired and must
        // increment `udp_packets_dropped_unknown_session_total`.
        let pkt = UdpDataHeader {
            ecn: None,
            flags: 0,
            session_id: cfg_a.session_id,
            endpoint_id: key_b,
        }
        .encode_packet(b"late-pkt");
        sock_a.send_to(&pkt, server_udp).await?;
        assert!(tokio::time::timeout(Duration::from_millis(80), ws_a.next()).await.is_err());
        tokio::time::timeout(Duration::from_secs(2), async {
            while server.metrics().server.udp_packets_dropped_unknown_session_total.get() < 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("unbound/degraded session drop metric not incremented");

        // Unknown session_id increments drop counter as well.
        let unknown_pkt = UdpDataHeader {
            ecn: None,
            flags: 0,
            session_id: cfg_a.session_id.wrapping_add(99),
            endpoint_id: key_b,
        }
        .encode_packet(b"unknown");
        sock_a.send_to(&unknown_pkt, server_udp).await?;
        tokio::time::timeout(Duration::from_secs(2), async {
            while server.metrics().server.udp_packets_dropped_unknown_session_total.get() < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("unknown session drop metric not incremented");

        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn duplicate_endpoint_preemption_and_promotion_udp_routing() -> Result {
        let mut rng = ChaCha8Rng::seed_from_u64(84);
        let server = spawn_udp_test_server((Ipv4Addr::LOCALHOST, 0).into(), None).await?;
        let server_udp = server.udp_addrs()[0];

        let sec_a = SecretKey::from_bytes(&rng.random());
        let key_a = sec_a.public();
        let sec_b = SecretKey::from_bytes(&rng.random());
        let key_b = sec_b.public();

        let (mut ws_a1, cfg_a1) = connect_v4_client(&server, sec_a.clone()).await?;
        let sock_a1 = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        bind_udp_peer(&sock_a1, server_udp, &cfg_a1, 1).await?;

        let (mut ws_a2, cfg_a2) = connect_v4_client(&server, sec_a).await?;
        let sock_a2 = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        bind_udp_peer(&sock_a2, server_udp, &cfg_a2, 1).await?;

        let status = tokio::time::timeout(Duration::from_secs(2), ws_a1.next())
            .await
            .expect("SameEndpointIdConnected timeout")
            .expect("ws_a1 closed")?;
        assert_eq!(
            status,
            RelayToClientMsg::Status(Status::SameEndpointIdConnected)
        );

        let (_ws_b, cfg_b) = connect_v4_client(&server, sec_b).await?;
        let sock_b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        bind_udp_peer(&sock_b, server_udp, &cfg_b, 1).await?;

        // Active client A2 receives B's UDP packet.
        let pkt1 = UdpDataHeader {
            ecn: None,
            flags: 0,
            session_id: cfg_b.session_id,
            endpoint_id: key_a,
        }
        .encode_packet(b"to-active-a2");
        sock_b.send_to(&pkt1, server_udp).await?;
        let mut buf = [0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock_a2.recv_from(&mut buf))
            .await
            .expect("A2 recv timeout")?;
        let (_, payload) = UdpDataHeader::decode(&buf[..n])?;
        assert_eq!(payload, b"to-active-a2");

        // Close A2 -> A1 is promoted back to active (Healthy) and receives UDP packets!
        ws_a2.close().await?;
        let healthy = tokio::time::timeout(Duration::from_secs(2), ws_a1.next())
            .await
            .expect("Healthy promotion timeout")
            .expect("ws_a1 closed")?;
        assert_eq!(healthy, RelayToClientMsg::Status(Status::Healthy));

        let pkt2 = UdpDataHeader {
            ecn: None,
            flags: 0,
            session_id: cfg_b.session_id,
            endpoint_id: key_a,
        }
        .encode_packet(b"back-to-a1");
        sock_b.send_to(&pkt2, server_udp).await?;
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock_a1.recv_from(&mut buf))
            .await
            .expect("A1 promoted recv timeout")?;
        let (hdr, payload) = UdpDataHeader::decode(&buf[..n])?;
        assert_eq!(hdr.endpoint_id, key_b);
        assert_eq!(payload, b"back-to-a1");

        server.shutdown().await?;
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn rotate_credentials_keeps_active_gauge_single_counted() -> Result {
        let mut rng = ChaCha8Rng::seed_from_u64(85);
        let server = spawn_udp_test_server((Ipv4Addr::LOCALHOST, 0).into(), None).await?;
        let server_udp = server.udp_addrs()[0];

        let sec_a = SecretKey::from_bytes(&rng.random());
        let key_a = sec_a.public();
        let (mut ws_a, cfg_a) = connect_v4_client(&server, sec_a).await?;
        let sock1 = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        bind_udp_peer(&sock1, server_udp, &cfg_a, 1).await?;
        assert_eq!(server.metrics().server.udp_sessions_active.get(), 1);

        let clients = server.relay_service().expect("relay").clients().clone();
        assert!(clients.rotate_udp_credentials(key_a, None));
        let msg = tokio::time::timeout(Duration::from_secs(2), ws_a.next())
            .await
            .expect("RotateCredentials timeout")
            .expect("WS closed")?;
        let RelayToClientMsg::UdpSessionControl(UdpSessionControl::RotateCredentials {
            session_id,
            session_key,
        }) = msg
        else {
            panic!("expected RotateCredentials, got {msg:?}");
        };

        let new_cfg = UdpSessionConfig {
            udp_endpoint: cfg_a.udp_endpoint,
            session_id,
            session_key,
            max_udp_payload: cfg_a.max_udp_payload,
            keepalive_interval_ms: cfg_a.keepalive_interval_ms,
            session_ttl_ms: cfg_a.session_ttl_ms,
        };
        bind_udp_peer(&sock1, server_udp, &new_cfg, 1).await?;
        // During the 5s overlap grace window where both sessions remain usable, active gauge stays 1.
        assert_eq!(server.metrics().server.udp_sessions_active.get(), 1);

        server.shutdown().await?;
        Ok(())
    }
}
