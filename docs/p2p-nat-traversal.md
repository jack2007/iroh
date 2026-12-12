# `iroh` 直连探测、NAT 穿透与直连升级机制全景说明

> **适用版本**：当前仓库 `iroh 1.7.0`（参考 [`iroh/Cargo.toml`](../iroh/Cargo.toml) 与 [`docs/iroh-system-architecture.md`](./iroh-system-architecture.md)）  
> **核心定位**：梳理本项目中所有用于**发现直连 IP、穿透 NAT/防火墙、发起 UDP 直连建连、竞速择优及切网自愈**的探测手段、协议实现、触发条件、超时参数与能力边界。

---

## 一、总体概览与探测全景图

在当前版本的 `iroh` 中，P2P 直连不再使用传统的外部独立 STUN 服务与明文 DISCO `CallMeMaybe` 控制帧，而是全面演进为**以 QUIC 原生能力（QAD + QUIC Multipath + QNT）为核心、配合操作系统网卡感知（`netmon`）与路由器端口映射（`portmapper`）的多层直连探测体系**。

整个直连探测与升级流程按生命周期分为五个阶段：

```mermaid
flowchart TB
    subgraph S1["阶段一：本端直连候选探测 (Socket Actor + NetReport)"]
        L["1. Local 本地网卡枚举 (IPv4 / IPv6 全局与局域网地址)"]
        P["2. Portmapper 路由器映射 (UPnP / PCP / NAT-PMP)"]
        Q["3. QAD (QUIC Address Discovery) 探测公网映射与 Hard NAT"]
        G["4. Qad4LocalPort 推测 (Hard NAT + 固定本地端口猜想)"]
        C["5. Config 人工配置外部地址 (external_addr)"]
    end

    subgraph S2["阶段二：远端地址发现 (AddressLookup / App)"]
        D["EndpointAddr 直传 / MemoryLookup / DNS TXT / Pkarr HTTP"]
    end

    subgraph S3["阶段三：首包竞速 (RemoteStateActor)"]
        I["QUIC Initial 并发扇出到全部已知 IP + Relay + Custom (3s)"]
    end

    subgraph S4["阶段四：连接内协同打洞 (QNT)"]
        E["经既有加密连接交换 NAT 候选地址 (max 32 个)"]
        H["最小 ConnId 客户端同步发起双向 PATH_CHALLENGE / PATH_RESPONSE"]
    end

    subgraph S5["阶段五：路径择优与切网自愈"]
        SEL["BiasedRttPathSelector 择优: IP(Primary, IPv6 -3ms) 优于 Relay(Backup)"]
        NM["netmon 感知网络切换: rebind() + Re-QAD + 立即重触发 QNT"]
    end

    L --> I
    P --> I
    Q --> I
    G --> I
    C --> I
    S2 --> I
    I -->|"若 Initial 直连成功 (handshake_migration)"| SEL
    I -->|"若 Relay 先通 / 需要继续提升"| E
    E --> H
    H -->|"PATH_RESPONSE 互认打通"| SEL
    NM -->|"每 20~26s / 切网 / 60s 巡检"| Q
    NM --> H
```

### 全链路直连探测手段总览表

| 探测阶段 | 具体探测手段 | 协议 / 端口 / 机制 | 触发时机 | 核心源码位置 |
| :--- | :--- | :--- | :--- | :--- |
| **本端地址发现** | **本地网卡 IP 枚举（`Local`）** | `netwatch::netmon` + 已绑定 `IpTransport` 端口 | 启动、切网、手动刷新 | [`socket.rs`](../iroh/src/socket.rs)、[`ip.rs`](../iroh/src/socket/transports/ip.rs) |
| **本端地址发现** | **路由器端口映射（`Portmapped`）** | UPnP IGD（SSDP multicast）、PCP、NAT-PMP | 启动、生成 `net_report`、IPv4 本地端口绑定后 | [`portmapper.rs`](../iroh/src/portmapper.rs)、[`socket.rs`](../iroh/src/socket.rs) |
| **本端地址发现** | **QUIC 地址发现（`Qad`）** | 复用业务 UDP 套接字的 QUIC（ALPN `/iroh-qad/0`，默认 `:7842/UDP`） | 启动、`20~26s` 随机周期、切网、Portmap 更新 | [`net_report.rs`](../iroh/src/net_report.rs)、[`quic.rs`](../iroh-relay/src/quic.rs) |
| **本端地址发现** | **Hard NAT 固定端口推测（`Qad4LocalPort`）** | 将 QAD 公网 IP 与本端显式固定的本地端口组合 | 检测到 `mapping_varies_by_dest == true` 且绑定了非零固定端口 | [`socket.rs`](../iroh/src/socket.rs) |
| **本端地址发现** | **用户配置外部地址（`Config`）** | 显式静态传入公网 `SocketAddr`（适用于云主机 / 静态 DNAT） | 构建 `Endpoint` 或运行时 `add_external_addr` | [`endpoint.rs`](../iroh/src/endpoint.rs)、[`socket.rs`](../iroh/src/socket.rs) |
| **远端地址获取** | **并发地址查找（`AddressLookup`）** | `EndpointAddr` 直传、`MemoryLookup`、DNS `TXT`（错峰查询）、Pkarr `GET` | 拨号未知直达路径时按需触发 | [`address_lookup.rs`](../iroh/src/address_lookup.rs)、[`dns.rs`](../iroh/src/address_lookup/dns.rs) |
| **建连首包探测** | **QUIC `Initial` 全路径并发扇出** | 向所有已知 `Ip` / `Relay` / `Custom` 并发发送 `Initial`，配合 `server_handshake_migration(true)` | 未选出 `selected_path` 时发送首包 | [`remote_state.rs`](../iroh/src/socket/remote_map/remote_state.rs)、[`quic.rs`](../iroh/src/endpoint/quic.rs) |
| **连接内打洞** | **QNT 协同双向打洞（QUIC NAT Traversal）** | 基于 QUIC Multipath 与 `draft-seemann-quic-nat-traversal-02`（`ADD_ADDRESS` + `PATH_CHALLENGE`/`PATH_RESPONSE`） | 建连完成、双端候选变化、主网切换、`60s` 周期升级巡检 | [`remote_state.rs`](../iroh/src/socket/remote_map/remote_state.rs)、[`quic.rs`](../iroh/src/endpoint/quic.rs) |
| **切网自愈探测** | **主动探活与快速恢复（`netmon` + `path.ping()`）** | 网卡事件监听 + 网关退避轮询 + 现有路径发送 QUIC `PING` 探测存活与重打洞 | 操作系统链路/IP/路由发生变化 | [`socket.rs`](../iroh/src/socket.rs)、[`switch-uplink.rs`](../iroh/tests/patchbay/switch-uplink.rs) |

---

## 二、本端直连候选地址探测手段（`net_report` + 5 类 `DirectAddrType`）

`Actor::update_direct_addresses`（[`iroh/src/socket.rs`](../iroh/src/socket.rs)）将五类来源收集到的候选地址去重汇总为 `BTreeSet<DirectAddr>`（自动过滤带 `Ipv6AddrFlags::deprecated` 标记的废弃 IPv6 地址），存入 `Socket::direct_addrs`。每条候选地址均带有 [`DirectAddrType`](../iroh/src/socket.rs) 来源标记：

```rust
pub enum DirectAddrType {
    Unknown,
    Local,         // 本地网卡地址 + 监听端口
    Qad,           // 通过 Relay QUIC Address Discovery 观测到的公网反射地址
    Portmapped,    // 通过 UPnP / PCP / NAT-PMP 向路由器申请映射得到的公网 IPv4 地址
    Qad4LocalPort, // 对称/Hard NAT 下将 QAD 公网 IP 与本端固定监听端口组合猜测的候选地址
    Config,        // 用户通过 API 显式指定的静态外部地址
}
```

### 2.1 本地网卡与监听端口枚举（`DirectAddrType::Local`）

- **源码实现**：`Actor::collect_local_addresses`（[`iroh/src/socket.rs`](../iroh/src/socket.rs)）与 `IpTransports`（[`iroh/src/socket/transports/ip.rs`](../iroh/src/socket/transports/ip.rs)）。
- **探测逻辑**：
  1. 默认绑定一个 IPv4 通配套接字（`0.0.0.0:0`）及一个可选 IPv6 通配套接字（`[::]:0`，非强制）。
  2. 当监听地址为未指定地址（`0.0.0.0` / `::`）时，向 `netwatch::netmon::Monitor` 查询当前主机所有常规物理/虚拟网卡地址（`LocalAddresses::regular`），排除被标记为 `deprecated` 的 IPv6 临时地址，为每个可用本地 IP 配对对应 IPv4/IPv6 UDP 套接字的实际绑定端口生成 `SocketAddr`。
  3. **纯离线 / 无网口兜底**：若当前设备没有任何常规网卡地址且此前候选集为空，自动回退纳入 `loopback`（`127.0.0.1` / `::1`），保证单机或离线测试环境仍可直连。
  4. 若用户指定绑定了具体网卡 IP（非 unspecified），则直接收录该精确的本地 `SocketAddr`。
- **适用场景**：**同一局域网 / 同 VPC / 拥有公网直连 IP（无 NAT）以及 IPv6 全局单播互通**时，通常在首包即可直接靠 `Local` 地址完成直连。

### 2.2 路由器主动端口映射探测（`DirectAddrType::Portmapped`）

- **源码实现**：[`iroh/src/portmapper.rs`](../iroh/src/portmapper.rs) 与 [`iroh/src/socket.rs`](../iroh/src/socket.rs)。
- **协议机制**：封装 [`portmapper`](../iroh/Cargo.toml) crate（默认 Cargo feature `portmapper` 开启，非 WASM 浏览器环境可用），在局域网路由器上尝试三种标准端口映射协议：
  - **UPnP IGD**（通过 SSDP 组播发现网关并申请外网端口映射）；
  - **PCP**（Port Control Protocol，RFC 6887）；
  - **NAT-PMP**（NAT Port Mapping Protocol，RFC 6886）。
- **触发与生命周期**：
  1. `EndpointInner::bind` 创建 `IpTransports` 后提取已绑定的本地 IPv4 UDP 端口，调用 `port_mapper.update_local_port(v4_port)` 告知待映射的内部端口。
  2. 每次 `DirectAddrUpdateState::run` 启动网络探测时调用 `port_mapper.procure_mapping()`，同时统计 `net_report.portmap_attempts`。
  3. `Actor::run` 通过 `port_mapper.watch_external_address()` 监听网关返回的外部 IPv4 映射地址；一旦发生变化（`portmap_external_address_updated` 计数递增），立即把该外网 `SocketAddrV4` 加入 `DirectAddrType::Portmapped` 并调用 `re_stun(UpdateReason::PortmapUpdated)` 重新更新直接地址与 QNT 候选集。
- **可控开关与平台注意**：支持通过 `Builder::portmapper_config(PortmapperConfig::Disabled)` 关闭；由于 UPnP 依赖 SSDP 组播，在部分桌面系统（尤其是 macOS）可能触发系统防火墙授权弹窗，闭环内网或无需家庭路由映射的场景可按需禁用。

### 2.3 QUIC 地址发现探测 —— QAD（`DirectAddrType::Qad`）

> 现网代码已用 **QAD（QUIC Address Discovery）** 替代早期基于独立 STUN UDP 包的 `netcheck`：在服务端复用 Relay 节点的 QUIC 端口（[`iroh-relay/src/quic.rs`](../iroh-relay/src/quic.rs)），在客户端**直接复用本端 `noq::Endpoint` 的同一个 UDP 套接字**，因此探测出的 NAT 映射端口与真实 P2P 直连流量所经历的 NAT 状态完全一致。

- **源码实现**：[`iroh/src/net_report.rs`](../iroh/src/net_report.rs)、[`reportgen.rs`](../iroh/src/net_report/reportgen.rs)、[`report.rs`](../iroh/src/net_report/report.rs)、[`probes.rs`](../iroh/src/net_report/probes.rs)、[`defaults.rs`](../iroh/src/net_report/defaults.rs)、[`iroh-relay/src/quic.rs`](../iroh-relay/src/quic.rs)。
- **协议握手与报文特征**：
  1. 向 `RelayMap` 中最多前 `MAX_RELAYS = 5` 台配置了 `quic` 端口（默认 `DEFAULT_RELAY_QUIC_PORT = 7842/UDP`）的 Relay 并发发起 QUIC 连接（使用专用 ALPN `/iroh-qad/0`，基于 `DNS_TIMEOUT = 3s` 与 `DNS_STAGGERING_MS` 错峰解析 Relay 的 A/AAAA 记录）。
  2. 该 QUIC 连接禁用了流与 Datagram（`max_concurrent_uni_streams = 0`、`max_concurrent_bidi_streams = 0`、`datagram_receive_buffer_size = None`），仅在传输参数中开启 `receive_observed_address_reports(true)`；Relay 侧开启 `send_observed_address_reports(true)`，并在服务端收到客户端数据包后通过 QUIC **Observed Address** 扩展帧向客户端回告观测到的公网 `IP:Port`。
  3. 关键超时与保活参数（见 [`iroh-relay/src/quic.rs`](../iroh-relay/src/quic.rs)）：
     - `initial_rtt = 111ms`（使得断连或被阻断时能在 `999ms` 内快速收尾，不卡死单次报告）；
     - `keep_alive_interval = 25s`、`max_idle_timeout = 35s`：维持首条 IPv4 / IPv6 QAD 长连 `qad_conns.v4` / `qad_conns.v6` 存活，后续增量报告优先读取该常驻连接的最新 RTT 与观测地址。
- **Symmetric / Hard NAT 检测**：
  - 全量探测期待拿到多台 Relay 的观测结果（`ENOUGH_ENDPOINTS = 3`；IPv4/IPv6 各需至少 `1–2` 个成功样本，[`net_report.rs`](../iroh/src/net_report.rs) `have_enough_reports`）。
  - `Report::update` 比对不同 Relay 返回的公网 `SocketAddr`：只要同一地址族出现两个不一致的 `IP:Port`，即判定 **`mapping_varies_by_dest_ipv4 = Some(true)`** 或 **`mapping_varies_by_dest_ipv6 = Some(true)`**（即终端位于端口随目标变化的 Symmetric NAT / EDM 网关后）。
- **周期性触发与 NAT 保活机制**：
  - `new_re_stun_timer`（[`iroh/src/socket.rs`](../iroh/src/socket.rs)）采用 **`20..=26s` 随机周期**（刻意小于 Linux 等常见路由器 `30s` UDP NAT 映射过期时间）触发 `UpdateReason::Periodic`，防止 NAT 映射老化失效。
  - 每经过 `FULL_REPORT_INTERVAL = 5 minutes`，或发生重大网络变更（`LinkChangeMajor` / `RelayMapChange`），会清空 `qad_conns` 并强制对全量 Relay 重新做一轮完整 QAD 扫描；每次报告受限于 `PROBES_TIMEOUT = 3s` 与 `OVERALL_REPORT_TIMEOUT = 5s`。
- **同阶段辅助网络探测（不直接产生直连 IP，但决定 QAD 与中继健康判定）**：
  - **HTTPS 延迟探测（`Probe::Https`）**：[`probes.rs`](../iroh/src/net_report/probes.rs) 对每个 Relay 延时 `HTTPS_OFFSET = 200ms` 后以 `100ms` 间隔发起最多 3 次 `GET /ping` 测速，当网络阻断 UDP/QUIC 时作为选路兜底。
  - **强制门户检测（`CaptivePortal`）**：[`reportgen.rs`](../iroh/src/net_report/reportgen.rs) 在首次全量探测延迟 `CAPTIVE_PORTAL_DELAY = 200ms` 后（超时 `CAPTIVE_PORTAL_TIMEOUT = 2s`），向 Relay 请求 `http://<host>/generate_204` 并校验 `X-Iroh-Challenge` / `X-Iroh-Response` 响应头；**一旦所有 UDP QAD 探测成功，立即取消门户探测以节省资源**。

### 2.4 Hard NAT 固定端口静态映射推测（`DirectAddrType::Qad4LocalPort`）

- **源码实现**：`Actor::update_direct_addresses`（[`iroh/src/socket.rs`](../iroh/src/socket.rs)）。
- **触发条件（同时满足以下两项）**：
  1. 节点绑定了**非零的固定本地端口**（`addr.port() != 0`，即用户手动配置了固定监听端口而非系统随机分配）；
  2. `net_report.mapping_varies_by_dest()` 返回 `true`（表明路由器 NAT 映射端口会随目的地址变化）。
- **推测方法**：保留 QAD 测出的公网 IPv4 地址，将端口替换为本机固定的本地监听端口，合成候选地址 `(global_v4.ip(), local_fixed_port)` 并标记为 `DirectAddrType::Qad4LocalPort`。若运维/用户在 Hard NAT 路由器上人工配置过“一对一固定端口转发（Static Port Forwarding / DMZ）”，对端即可靠此地址穿透原本无法打洞的 Symmetric NAT；若未配置，最坏情况仅是多一次并发探测，不会破坏建连。

### 2.5 人工静态配置的外部地址（`DirectAddrType::Config`）

- **源码实现**：[`iroh/src/endpoint.rs`](../iroh/src/endpoint.rs)（`Builder::external_addr`、`Endpoint::add_external_addr`、`Endpoint::remove_external_addr`）与 [`iroh/src/socket.rs`](../iroh/src/socket.rs)。
- **机制说明**：允许业务层在构建或运行期注入/移除已知的外部 `SocketAddr`（触发 `ActorMessage::DirectAddrRefresh`），以最高显式来源身份 `DirectAddrType::Config` 进入候选地址列表，常用于云环境弹性公网 IP（EIP）、SLB/DNAT 或内网固定网关穿透。

---

## 三、远端直连地址发现渠道（`AddressLookup`）

本端探测出自身的候选直连地址后，另一端可通过以下渠道在**建连前**或**建连中**获知这些候选 IP（[`iroh/src/address_lookup.rs`](../iroh/src/address_lookup.rs)）：

1. **带外显式传入 `EndpointAddr`（`Source::App`）**：
   - 调用方在 `Endpoint::connect(endpoint_addr, alpn)` 时直接附带对端通过二维码、信令服务器或配置文件交换来的 `TransportAddr::Ip(SocketAddr)`；`RemoteStateActor::handle_msg_resolve_remote` 收到后会直接写入 `RemotePathState` 参与首包并发试连。
2. **进程内静态地址簿（[`MemoryLookup`](../iroh/src/address_lookup/memory.rs)）**：
   - 应用层将已交换的 `EndpointInfo`（包含直连 IP 与 Relay URL）存入本地内存目录供 `AddressLookupServices` 检索。
3. **DNS 与 Pkarr 发布/解析（[`PkarrPublisher`](../iroh/src/address_lookup/pkarr.rs) / [`PkarrResolver`](../iroh/src/address_lookup/pkarr.rs) / [`DnsAddressLookup`](../iroh/src/address_lookup/dns.rs)）**：
   - `AddressLookupServices` 支持并发查询所有注册服务并采用 `MergeBounded` 归并流，任一服务产出结果即可立即用于试连。
   - **关键隐私过滤默认行为（必须注意）**：[`PkarrPublisherBuilder`](../iroh/src/address_lookup/pkarr.rs) 与 [`AddrFilter`](../iroh-dns/src/endpoint_info.rs) **默认使用 `AddrFilter::relay_only()`**，**即默认不会把本机内网/公网 IP 发布到公网 DNS / Pkarr 服务器**（避免暴露客户端 IP），因此建连前仅能从 DNS 拿到 Relay URL，直连 IP 主要依赖连接建立后的 **QNT 带内加密交换**（见第五章）。仅当业务侧显式配置 `AddrFilter::unfiltered()` 或 `AddrFilter::ip_only()` 时，直连 IP 才会出现在 DNS `TXT`（`ip=...`）中供首包直接尝试。
   - DNS 查询采用错峰并发重试：`DNS_STAGGERING_MS = &[200, 300, 600, 1000, 2000, 3000]`（单次查询超时 `3s`，总止损 `6s`）。
4. **独立扩展发现 crate（本核心仓库之外的可选服务）**：
   - [`iroh/src/address_lookup.rs`](../iroh/src/address_lookup.rs) 文档注释明确指出了局域网组播发现（`iroh-mdns-address-lookup`）与 Mainline DHT 发现（`iroh-mainline-address-lookup`）已解耦为外部独立 crate，核心仓库默认不包含 mDNS 广播逻辑。

---

## 四、建连首包直连竞速（QUIC `Initial` 全路径并发扇出）

当本端对远端尚无 `selected_path` 时（新发起 `Endpoint::connect` 阶段），`RemoteStateActor::handle_msg_send_datagram`（[`iroh/src/socket/remote_map/remote_state.rs`](../iroh/src/socket/remote_map/remote_state.rs)）会在拿到已知地址的瞬间执行**全路径并发竞速（Direct + Relay Parallel Race）**：

1. **并发目标构造**：
   - 遍历 `RemotePathState::addrs()` 中的**所有已知地址**（包括应用直传的 `Addr::Ip`、AddressLookup 返回的 IP、已知 `Addr::Relay` 以及 `Addr::Custom`）。
   - **自环回过滤**：若某 `Addr::Ip` 命中本端当前 `local_direct_addrs`，则自动跳过，避免自己给自己发包。
2. **并发发送与隔离阻塞**：
   - 调用 `send_datagram_to_targets` 启动最多 `MAX_DATAGRAM_SEND_TASKS = 16` 个有界并发发送任务（单次发送超时 `DATAGRAM_SEND_TIMEOUT = 3s`），向上述所有 IP 与 Relay **同时**投递 QUIC `Initial` 报文。
   - **阻塞隔离**：如单元测试 `blocked_relay_does_not_delay_direct_initial` 所验证，即使某个队列（如 Relay 发送队列）已满或卡住，直连 UDP 目标的 `Initial` 仍会并发发出，不会被队列顺序阻塞。
3. **握手期间迁移与直连兜底**：
   - [`QuicTransportConfigBuilder`](../iroh/src/endpoint/quic.rs) 默认开启 `server_handshake_migration(true)`，允许服务端在握手阶段平滑承接首包竞速中获胜的直连路径。
   - 若直连 IP 率先完成首包建连（`PathId::ZERO` 不是 Relay 路径），客户端 `handle_msg_add_connection` 会**主动逆向补充打开已知 Relay 路径作为热备（`PathStatus::Backup`）**，防止随后直连突然中断无备用路径可退。

---

## 五、连接内核心 NAT 穿透：QNT（QUIC NAT Traversal）协同打洞

> 当远端 IP 在建连前不可见（如默认 `AddrFilter::relay_only()` 仅发布 Relay），或双方位于 NAT 后无法靠单边 `Initial` 直接命中时，双方会先经由 Relay 完成首条 QUIC 加密连接（或已通的旧路径），随后完全依靠 **QNT（QUIC NAT Traversal）** 在连接内部全自动完成双向 UDP 打洞并升级为 L0 直连。

### 5.1 协议栈基础与配置阈值

在 [`iroh/src/endpoint/quic.rs`](../iroh/src/endpoint/quic.rs) 的 `QuicTransportConfigBuilder::new()` 中默认启用以下两组 QUIC 扩展：
1. **QUIC Multipath（`draft-ietf-quic-multipath`）**：
   - `max_concurrent_multipath_paths(MAX_MULTIPATH_PATHS)`，`MAX_MULTIPATH_PATHS = 8`（同时允许最多 8 条活跃并发路径，留足 `1` 条 Relay + 多条 IPv4/IPv6 + 切网迁移裕量）。
2. **n0 QUIC NAT Traversal（基于 `draft-seemann-quic-nat-traversal-02`）**：
   - `max_remote_nat_traversal_addresses(MAX_QNT_ADDRESSES)`，`MAX_QNT_ADDRESSES = 32`（充分兼容 macOS/Linux 等启用了数十个 Docker/VPN 虚拟网卡的设备）。
   - 单路径默认保活 `HEARTBEAT_INTERVAL = 5s`（路径空闲 `5s` 发 QUIC `PING`），直连路径空闲超时 `PATH_MAX_IDLE_TIMEOUT = 15s`，Relay 路径空闲超时 `RELAY_PATH_MAX_IDLE_TIMEOUT = 30s`。

### 5.2 带内候选地址同步（Candidate Exchange）

- 源码函数：`update_qnt_candidates`（[`iroh/src/socket/remote_map/remote_state.rs`](../iroh/src/socket/remote_map/remote_state.rs)）。
- **同步流向**：
  1. 新连接加入（`handle_msg_add_connection`）或本端 `local_direct_addrs` 发生任意新增/移除时，立即读取第 2 章汇总的全部 `DirectAddr`（即 `Local` + `Portmapped` + `Qad` + `Qad4LocalPort` + `Config`）。
  2. 通过 `noq::Connection` 的 `add_nat_traversal_address(addr)` / `remove_nat_traversal_address(addr)` 将本端增删差量经 **QUIC 加密帧（与 RFC 草案对应的 `ADD_ADDRESS` / 移除通告）** 可靠同步给对端。
  3. 对端 `noq` 协议栈收到候选地址更新事件后，通过 `conn.nat_traversal_updates()`（合并为 `AddrEvents` 流）唤醒 `RemoteStateActor`，驱动新一轮打洞探测。

### 5.3 协同双向打洞流程（Synchronized Holepunching）与时序图

```mermaid
sequenceDiagram
    participant A as "Peer A (Client, Moderate NAT)"
    participant R as "Home Relay"
    participant B as "Peer B (Server, Moderate NAT)"

    Note over A,B: 前置: 各自经 QAD(:7842) / netmon / portmapper 收集 DirectAddr
    A->>R: 1. 经 Relay 完成 QUIC + TLS 1.3 RPK 握手 (PathId=0, Backup 状态可用)
    B->>R: (PathId=0 建立完毕)

    Note over A,B: QNT 候选地址加密带内交换
    A<<-->>B: 2. 经已加密 Relay 连接调用 update_qnt_candidates() 互传 Local / Portmapped / Qad 候选集合

    Note over A,B: 协同打洞 (最小 ConnId 的客户端连接发起)
    A->>A: 3. trigger_holepunching() 调用 conn.initiate_nat_traversal_round()
    A-->>B: 4. 加密通道下发同步打洞协调轮次指令
    par 同步窗口并发互发 UDP 探测包
        A->>B: 5a. 向 B 的候选 IP:Port 发送 QUIC PATH_CHALLENGE (A 侧 NAT 打开出站放行)
    and
        B->>A: 5b. 向 A 的候选 IP:Port 发送 QUIC PATH_CHALLENGE (穿透 B 侧 APDF 并互答 PATH_RESPONSE)
    end

    A<<-->>B: 6. 某对四元组完成 PATH_CHALLENGE + PATH_RESPONSE 双向验证 -> PathEvent::Established
    A->>A: 7. BiasedRttPathSelector 判定 Direct IP(Primary) 优于 Relay(Backup)
    A->>A: 8. 将直连路径设为 Available，Relay 降为 Backup，多余 IP 关闭收敛为最优 1 条
```

**关键工程调度规则（[`iroh/src/socket/remote_map/remote_state.rs`](../iroh/src/socket/remote_map/remote_state.rs)）**：
1. **协同角色选取**：仅在属于客户端角色（`conn.side().is_client()`）的连接中取 **`ConnId`（`noq::Connection::stable_id`）最小的那 1 条连接**调用 `conn.initiate_nat_traversal_round()`；若双方彼此互连各有客户端连接，两侧各自的主客户端连接可协同触发；打通后的最优直连路径随后会通过 `open_path_on_all_conns` 复制应用到对同一远端的其余所有活跃连接上。
2. **五大触发时机**：
   - **(a) 新连接建立完成**：`handle_msg_add_connection` 末尾立即调用 `trigger_holepunching()`；
   - **(b) 对端候选地址更新**：收到 `conn.nat_traversal_updates()`（`AddrEvents`）立即触发；
   - **(c) 本端候选地址更新**：`local_direct_addrs.updated()`（含周期性 QAD 发现新映射、Portmap 成功等）立即触发；
   - **(d) 主网链路剧变**：`RemoteStateMessage::NetworkChange { is_major: true }` 触发重新打洞；
   - **(e) 周期性质量巡检与被动保底**：`RemoteStateActor` 每隔 **`UPGRADE_INTERVAL = 60s`** 执行 `check_connections()`——只要任意连接的直连 IP 路径缺失、或最优直连 IP RTT 劣于 **`GOOD_ENOUGH_LATENCY = 10ms`**，就再次尝试 `trigger_holepunching()` 寻找更优直连路径。
3. **防抖限频与异常重试**：
   - 若本端和远端候选集合均未出现任何新地址（是上次尝试的子集），则不会无节制发包，而是强制对齐至少 **`HOLEPUNCH_ATTEMPTS_INTERVAL = 5s`** 的冷却调度窗口（`scheduled_holepunch`）；仅当出现新候选地址时才立即打破冷却发起下一轮。
   - 若因暂缺 CID 或 Multipath 状态未就绪返回 `Error::Multipath` / `Error::NotEnoughAddresses`，自动调度 `100ms` 后重试；
   - 若通过 `open_path_ensure` 打开已有路径时遇到 `PathError::RemoteCidsExhausted` / `MaxPathIdReached`，自动入队 `pending_open_paths` 并于 `333ms` 后重试。

### 5.4 连接级别可选的对端地址反告（Observed Address Extension）

在 [`iroh/src/endpoint/quic.rs`](../iroh/src/endpoint/quic.rs) 中，`QuicTransportConfigBuilder` 同时公开了底层 `noq` 的 `send_observed_address_reports(bool)` 与 `receive_observed_address_reports(bool)` 调优接口。目前默认由 Relay 的 QAD 服务器（`/iroh-qad/0`）稳定开启向客户端上报外网地址；普通 Peer 之间默认依靠 QAD + `update_qnt_candidates` 交换候选集合。

---

## 六、直连路径择优、冗余路径收敛与切网自愈

一旦多种直连探测（Initial 竞速或 QNT 打洞）成功建立一条或多条路径，系统进入持续的路径管理与自愈阶段：

### 6.1 `BiasedRttPathSelector` 分层与粘滞择优（[`biased_rtt_path_selector.rs`](../iroh/src/socket/biased_rtt_path_selector.rs)）

- **两层刚性分级**：
  - `TransportType::Primary`：`AddrKind::IpV4`、`AddrKind::IpV6`（享有 **`IPV6_RTT_ADVANTAGE = 3ms`** 偏置，同 RTT 优先 IPv6）以及 `Custom` 传输；
  - `TransportType::Backup`：`AddrKind::Relay`。
- **择优铁律**：
  1. **跨层级无条件优先直连**：即使 Relay RTT 只有 `1ms` 而直连 IP RTT 高达 `1000ms`，只要存在可用的 `Primary` 路径，`BiasedRttPathSelector` 也**无条件切向直连 IP**（以 RTT 作为次级排序依据）；
  2. **同层级 `5ms` 防抖切换**：当多条直连路径（例如 IPv4 与 IPv6、或多网卡多 IP）并存时，仅当新路径的偏置后 RTT 比当前路径至少优 **`RTT_SWITCHING_MIN = 5ms`** 时才发生切换，避免公网微弱抖动引发流路由震荡。

### 6.2 活跃路径精简与失败剪枝（`apply_selected_path` + [`path_state.rs`](../iroh/src/socket/remote_map/remote_state/path_state.rs)）

1. **多直连收敛为单直连（节省状态与 CID）**：
   - `apply_selected_path` 将选中路径置为 `PathStatus::Available`，其余路径置为 `PathStatus::Backup`。
   - **仅由客户端侧**关闭多余的未选中直连 IP 路径（每条连接最多保留 `1` 条活跃直连 IP 路径 + 保持 `Relay` 路径开启不关，防止客户端与服务端并发错关导致最后一条活路径丢失）。
2. **死路径与上限剪枝（`prune_non_relay_paths`）**：
   - 当某一远端的非 Relay 路径数达到 `MAX_NON_RELAY_PATHS = 30` 时触发剪枝：优先清除所有标记为 `PathStatus::Unusable`（打洞失败过）的地址，仅保留最多 `MAX_INACTIVE_NON_RELAY_PATHS = 10` 个最近曾打通过但后被关闭的历史地址，避免大量无效 IPv6/虚拟网卡地址膨胀内存与探针风暴。

### 6.3 切网检测与快速自愈探测（[`socket.rs`](../iroh/src/socket.rs)）

当本机发生 Wi-Fi 切换、4G/5G 漫游、网线重插或内网 IP 更换时，`Actor::handle_network_change` 按以下链路执行快速重探与无缝迁移：

1. **网卡监控即时感知**：`netwatch::netmon::Monitor` 捕获接口/路由变更并判定 `state.is_major_change(...)`。
2. **重大变更立即动作（`is_major = true`）**：
   - 调用 `transports_network_change.rebind()` 重绑本地 UDP 套接字及更新 Relay 绑定；
   - 调用 `check_relay_connection()` 基于 RTT 加速校验 Relay 保活；
   - 重置 DNS 缓存（`dns_resolver.reset()`）并触发 `re_stun(UpdateReason::LinkChangeMajor)`（若配置了无 Relay 纯局域网模式，则**直接同步枚举网卡更新 `DirectAddr` 并立即发布**，无需等待周期定时器，见测试 [`network-switch-no-wan.rs`](../iroh/tests/patchbay/network-switch-no-wan.rs)）。
3. **网关就绪退避轮询 + QUIC 层主动 `path.ping()`**：
   - 若切网瞬间默认路由/IP 尚未分配就绪，通过 `PendingNetworkChangeNotify` 以 **`100ms -> 200ms -> 400ms -> 800ms -> 1s`**（最长 `MAX_WAIT = 5s`）退避等待默认路由恢复；
   - 随后通过 `NetworkChangeHint` 通知 `noq`（判定旧本地 IP 是否还在可用网卡列表中：Relay 路径恒定视为可恢复，失效 IP 则标记不可恢复），并调用 `RemoteStateMessage::NetworkChange` 对所有现存路径调用 **`path.ping()`** 加速丢包检测、同时立即调用 `trigger_holepunching()` 对新网段发起新一轮 QNT 打洞，实现连接零中断迁至新直连 IP（见测试 [`switch-uplink.rs`](../iroh/tests/patchbay/switch-uplink.rs)）。

---

## 七、NAT 穿透能力矩阵、弱网边界与当前未内置手段

### 7.1 4×4 NAT 穿透实测矩阵（源自 [`iroh/tests/patchbay/nat.rs`](../iroh/tests/patchbay/nat.rs)）

仓库集成测试基于 `patchbay` 网络仿真器，在 4 类经典 NAT 组合（共 16 种场景）下验证了“初始走 Relay → QNT 打洞直连升级”的能力边界：

| 服务端 NAT \ 客户端 NAT | `None`（无 NAT/公网） | `Open`（EIM + EIF，全锥型） | `Moderate`（EIM + APDF，端口受限锥 / 典型家用路由） | `Strict`（EDM 随机端口 + APDF，对称型 NAT） |
| :--- | :---: | :---: | :---: | :---: |
| **`None`**（公网可达） | ✅ 可直连 | ✅ 可直连 | ✅ 可直连 | ✅ 可直连（客户端主动出洞可直击服务端固定公网口） |
| **`Open`**（全锥型） | ✅ 可直连 | ✅ 可直连 | ✅ 可直连 | ✅ 可直连（一旦客户端发包或 QAD 建映射，全锥不限来源） |
| **`Moderate`**（家用端口受限） | ✅ 可直连 | ✅ 可直连 | ✅ 可直连 | ❌ 仅走 Relay（`#[ignore]`，无端口猜测） |
| **`Strict`**（对称 NAT） | ✅ 可直连 | ✅ 可直连 | ❌ 仅走 Relay（`#[ignore]`，无端口猜测） | ❌ 仅走 Relay（`#[ignore]`，必须依赖 Relay 中转） |

> 统计：**16 种组合中有 13 种在当前实现下稳定升级为直连 UDP**；仅当 **Symmetric（Strict）对阵端口受限锥（Moderate）或对称对对称（Strict×Strict）** 且双方均未部署 UPnP/静态端口转发（`Qad4LocalPort` / `Portmapped` 未命中）时，保留由 Home Relay 承担通信。

### 7.2 弱网劣化边界（源自 [`iroh/tests/patchbay/degrade.rs`](../iroh/tests/patchbay/degrade.rs)）

在 `Moderate × Moderate` 家用 NAT 模型与 `Gilbert-Elliott` 突发丢包仿真下：
- **稳定打通直连**：`good-wifi`（16ms / 0.1%）、`congested-wifi`（40ms / 1%）、`weak-4g`（90ms / 2%）、`slow-3g`（200ms / 3%）、以及 `satellite`（**600ms 地球同步卫星高延迟 + 1.5% 丢包**）均稳定完成 QNT 打洞升级。
- **临界抖动/受限**：高突发丢包弱网如 `congested-cellular`（300ms / 5% / burst 12）与 `very-bad-cellular`（450ms / 8% / burst 20）在部分方向存在波动（服务端用例标注 `#[ignore = "flaky"]`），而极端恶劣链路（`barely-usable` 12% 丢包、25% 丢包）会无法在超时前完成打洞升级（保持走 Relay 或连接超时）。

### 7.3 本项目明确不具备 / 已淘汰或外置的探测手段

核查源码确认，当前 `iroh` 仓库**不包含**以下机制，设计运维或排障时需知悉：
1. **不支持对称 NAT 端口猜测 / 生日攻击爆破（Birthday Attack / Port Prediction）**：[`nat.rs`](../iroh/tests/patchbay/nat.rs) 已明确注释 `Moderate×Strict` / `Strict×Strict` 因未实现端口递增猜测或生日攻击而无法直连；唯一的窄口应对方案是固定本地端口后的静态端口猜测 `Qad4LocalPort`。
2. **已移除经典 UDP STUN（RFC 5389/8489）与明文 DISCO（`CallMeMaybe`/`Pong`）**：外网地址与 RTT 探测已完全由 QUIC `/iroh-qad/0` 接管；带内打洞控制面完全位于 QUIC 加密帧（QNT + Multipath `PATH_CHALLENGE`）中，防火墙抓包无法再以特征明文魔数拦截打洞信令。
3. **无内置 TURN 转发服务器与 ICE-TCP 候选**：当所有直连探测均失败时，不经通用 TURN 协议中继，而是直接通过基于 WebSocket + `iroh-relay-v4` UDP 的专属 `Relay` 路径传输 QUIC 流量（纯防火墙封死 UDP 的极端环境仍可无缝回落 HTTPS/WSS TCP Relay 互通）。
4. **LAN mDNS / Mainline DHT 默认不在核心 crate**：默认 `Endpoint` 不会主动在局域网发送 mDNS UDP 组播探针，需额外集成外部 `iroh-mdns-address-lookup` crate。
5. **WASM 浏览器限制**：在 `wasm_browser` 编译目标下，受限于浏览器沙盒无法使用裸 UDP 套接字，[`IpTransports`](../iroh/src/socket/transports/ip.rs)、`Portmapper` 与 `Probe::QadIpv4/6` 均被条件编译禁用，仅运行 `Probe::Https` 与基于 WSS 的 Relay 通道。

---

## 八、关键参数与源码索引汇总

| 常量 / 配置项 | 默认值 | 作用说明 | 源码位置 |
| :--- | :--- | :--- | :--- |
| `DEFAULT_RELAY_QUIC_PORT` | `7842` | QAD QUIC 探测默认目标端口 | [`iroh-relay/src/defaults.rs`](../iroh-relay/src/defaults.rs) |
| `ALPN_QUIC_ADDR_DISC` | `b"/iroh-qad/0"` | QAD 专用 QUIC ALPN | [`iroh-relay/src/quic.rs`](../iroh-relay/src/quic.rs) |
| `MAX_RELAYS` (QAD) | `5` | 每轮 QAD 最多并发探测的 Relay 数量 | [`iroh/src/net_report.rs`](../iroh/src/net_report.rs) |
| `ENOUGH_ENDPOINTS` | `3` | QAD 提前收敛截止的已测 Relay 阈值 | [`iroh/src/net_report.rs`](../iroh/src/net_report.rs) |
| `PROBES_TIMEOUT` / `TIMEOUT` | `3s` / `5s` | 单探针超时 / 单次 `net_report` 总超时 | [`iroh/src/net_report/defaults.rs`](../iroh/src/net_report/defaults.rs) |
| `new_re_stun_timer` | `20s ~ 26s` 随机 | 周期性 QAD 探测防 NAT 表老化刷新间隔 | [`iroh/src/socket.rs`](../iroh/src/socket.rs) |
| `FULL_REPORT_INTERVAL` | `5 min` | 强制执行全量 Relay QAD 重扫周期 | [`iroh/src/net_report.rs`](../iroh/src/net_report.rs) |
| `MAX_MULTIPATH_PATHS` | `8` | 单连接最大并发 QUIC Multipath 路径数 | [`iroh/src/socket.rs`](../iroh/src/socket.rs) |
| `MAX_QNT_ADDRESSES` | `32` | 允许远端通告的最大 QNT 候选地址数 | [`iroh/src/socket.rs`](../iroh/src/socket.rs) |
| `DATAGRAM_SEND_TIMEOUT` | `3s` | 建连首包 `Initial` 全路径并发发送超时 | [`iroh/src/socket/remote_map/remote_state.rs`](../iroh/src/socket/remote_map/remote_state.rs) |
| `HOLEPUNCH_ATTEMPTS_INTERVAL` | `5s` | 无新候选地址时的 QNT 打洞最小间隔 | [`iroh/src/socket/remote_map/remote_state.rs`](../iroh/src/socket/remote_map/remote_state.rs) |
| `UPGRADE_INTERVAL` | `60s` | 缺少/劣于 10ms 直连时周期重触发 QNT 间隔 | [`iroh/src/socket/remote_map/remote_state.rs`](../iroh/src/socket/remote_map/remote_state.rs) |
| `GOOD_ENOUGH_LATENCY` | `10ms` | 免除周期升级巡检的直连延迟满意阈值 | [`iroh/src/socket/remote_map/remote_state.rs`](../iroh/src/socket/remote_map/remote_state.rs) |
| `HEARTBEAT_INTERVAL` / `PATH_MAX_IDLE_TIMEOUT` | `5s` / `15s` | 单路径 QUIC `PING` 保活间隔与空闲拆除超时 | [`iroh/src/socket.rs`](../iroh/src/socket.rs) |
| `IPV6_RTT_ADVANTAGE` / `RTT_SWITCHING_MIN` | `3ms` / `5ms` | IPv6 选路优惠偏置 / 同层切路最小 RTT 差值 | [`iroh/src/socket/biased_rtt_path_selector.rs`](../iroh/src/socket/biased_rtt_path_selector.rs) |
| `MAX_NON_RELAY_PATHS` / `MAX_INACTIVE_NON_RELAY_PATHS` | `30` / `10` | 每远端非 Relay 路径及历史不活跃路径剪枝上限 | [`iroh/src/socket/remote_map/remote_state/path_state.rs`](../iroh/src/socket/remote_map/remote_state/path_state.rs) |
