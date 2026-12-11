# 全球多区域（美/欧/中）Dual-Home Relay 与跨中继专线保底转发架构设计

> **状态**：架构设计草案（面向实施评审）  
> **适用范围**：`iroh`、`iroh-relay`、`iroh-base`、`iroh-relay-ebpf-common`、`iroh-relay-ebpf`、`iroh-dns-server`  
> **目标协议版本**：`iroh-relay-v5`（向下完全兼容 `v1` / `v2` / `v3` / `v4`）  
> **基线版本**：当前仓库 `iroh 1.6.0` + `iroh-relay-v4` UDP 数据面与 Linux TC eBPF 快路径（参考 [`docs/iroh-system-architecture.md`](./iroh-system-architecture.md) 与 [`docs/udp-relay-ebpf-design.md`](./udp-relay-ebpf-design.md)）

---

## 1. 背景、全球运营场景与设计目标

### 1.1 全球运营拓扑与核心矛盾

在实际全球运营场景中，系统需要同时服务**美国（US）、欧洲（EU）、中国（CN）**三大区域的用户，并支撑高频跨洲 P2P 建连（典型如 **US Peer ↔ CN Peer**、**EU Peer ↔ CN Peer**、**US Peer ↔ EU Peer**）：

1. **三地独立集群规模**：在 US、EU、CN 分别部署 **4–8 台 `iroh-relay`**（全网共 **12–24 台**），每地同时部署本地化 `iroh-dns-server` 入口。
2. **跨境公网不可靠性**：
   - 受限于跨境公网路由抖动、防火墙策略、运营商 QoS 或单机/单线故障，**US Peer 在公网上直连 `Relay_CN` 经常出现超时或完全不可达**（反之 `CN Peer` 直连 `Relay_US` 亦然）。
   - 而在服务器侧，US、EU、CN 集群机房之间可以采购稳定可控的**云厂商跨境专线（如 CEN / CCN / 全球加速或自建 BGP 专线）**实现低丢包内网互通。

### 1.2 现网源码行为与痛点分析

结合当前仓库 `iroh 1.6.0` 实现，存在三类明确缺口：

1. **单 Home Relay 脆弱性**：`net_report::Client::add_report_history_and_set_preferred_relay`（[`iroh/src/net_report.rs`](../iroh/src/net_report.rs)）仅选出单个 `Report.preferred_relay`（[`iroh/src/net_report/report.rs`](../iroh/src/net_report/report.rs)）。若该节点或对应公网线路发生局部阻断，远端发起拨号即直接失败。
2. **非 Home Relay 拨号失败黑盒盲等 30 秒**：
   - 在 [`iroh/src/socket/transports/relay/actor.rs`](../iroh/src/socket/transports/relay/actor.rs) 中，非 Home `ActiveRelayActor` 单次拨号超时为 `CONNECT_TIMEOUT = 10s`，失败后在本地无限指数退避（`10ms ~ 16s`），且 `HomeRelayWatch::set_status` 会静默过滤非当前 Home Relay 的状态更新。
   - `RelaySender::poll_send`（[`iroh/src/socket/transports/relay.rs`](../iroh/src/socket/transports/relay.rs)）入队即返回 `Ok(())`，导致 `RemoteStateActor` 与 `noq` 无法感知 `Relay_B` 不可达，只能白白等到 `QuicTransportConfig` 默认 `max_idle_timeout = 30s` 超时失败。
3. **Shared-Nothing 无保底兜底**：[`iroh-relay/src/server/clients.rs`](../iroh-relay/src/server/clients.rs) 的 `Clients` 仅维护本机在线客户端映射，当美→中直拨 `Relay_CN` 失败时，本地 `Relay_US` 无法代为转发至 `Relay_CN`，导致建连彻底中断。

### 1.3 设计目标与非目标

#### 设计目标（L0 / L1 / L2 三层自动降级模型）

| 路径层级 | 路径形态 | 触发条件与目标 |
| :--- | :--- | :--- |
| **L0（最优卸载）** | **QNT 打洞直连 UDP** | 只要双端 NAT 允许，建连后由 QNT 自动探测升级至直连路径，**100% 卸载中继与跨境专线带宽** |
| **L1（常规主力）** | **Dual-Home 单跳直拨** | Peer B 同时注册并保活跨故障域主备 2 个 Home Relay；Peer A 就近/错峰直拨，单线或单机故障时 2~3s 内自动切备 |
| **L2（保底兜底）** | **原生显式下一跳跨中继专线两跳转发（`iroh-relay-v5`）** | 当 L1 主备 Relay 均不可达时，Peer A 复用已连好的 `Relay_US`，通过预热好的 `Relay_US ══专线══ Relay_CN` QUIC Datagram 隧道送达 Peer B，并严格保证对称回程 |

#### 非目标与已接受权衡

1. **不做全网 `EndpointId` Gossip 状态同步 Mesh**：传统全互联 Mesh（如 DERP Mesh）需要在所有中继节点间实时同步全网百万级节点在线位置，耦合高且破坏单区扩展性。本方案利用 **DNS/Pkarr 已告知目标所在 `Relay_B` URL** 这一前提，采用**显式下一跳（Explicit Next-Hop）**设计：任何 Relay 不需要知道全局 `EndpointId -> Relay` 路由表，只需维护最多 12–24 台集群 Relay 之间的拓扑连接。
2. **L2 跨境流走用户态专线引擎，不强行塞入单机 eBPF 内核直转**：单机内同区单跳流量继续 100% 保持 [`docs/udp-relay-ebpf-design.md`](./udp-relay-ebpf-design.md) 的 `v4` eBPF 内核直转；L2 跨境流量在 **Peer ↔ 本区 Relay** 段依然使用 `v4/v5` UDP（零 TCP-over-TCP），在 eBPF 命中认证后直接 `TC_ACT_OK` 放行交由用户态专线引擎处理限速、成本治理与 QUIC Datagram 跨区转发。
3. **物理跳数受控**：逻辑上始终为“发起端 → 入口 Relay →（跨境专线）→ 出口 Relay → 接收端”，即使底层采用区域 Hub 汇聚，也由服务端静态路由控制且物理 Relay 间跳数严格上限 `<= 3`，不开放客户端自定义多跳源路由。

---

## 2. 总体架构与全球部署拓扑

### 2.1 全球三区域部署拓扑图

```mermaid
flowchart TB
    subgraph US["美国区域 US (4-8 台 Relay + DNS)"]
        US_PEER["US Peer (iroh::Endpoint)"]
        US_R1["US Relay 1 (Edge/Hub, relay_id=101)"]
        US_R2["US Relay 2 (Backup AZ/ISP, relay_id=102)"]
        US_DNS["US iroh-dns-server + Sync Gateway"]
    end

    subgraph EU["欧洲区域 EU (4-8 台 Relay + DNS)"]
        EU_R1["EU Relay 1 (Hub, relay_id=201)"]
        EU_R2["EU Relay 2 (Backup, relay_id=202)"]
        EU_DNS["EU iroh-dns-server + Sync Gateway"]
    end

    subgraph CN["中国区域 CN (4-8 台 Relay + DNS)"]
        CN_PEER["CN Peer (iroh::Endpoint)"]
        CN_R1["CN Relay 1 (Primary/Hub, relay_id=301)"]
        CN_R2["CN Relay 2 (Backup ISP, relay_id=302)"]
        CN_DNS["CN iroh-dns-server + Sync Gateway"]
    end

    US_PEER <-->|"L0: QNT 打洞直连 UDP (成功后卸载 L1/L2)"| CN_PEER

    US_PEER <-->|"常驻 Home Relay (WSS + v4/v5 UDP)"| US_R1
    US_PEER -.->|"L1 主备单跳试拨 (失败 2.5~3s 快速触发 L2)"| CN_R1
    US_PEER -.->|"L1 Backup 单跳试拨"| CN_R2

    CN_PEER <-->|"Home Primary (WSS + v4/v5 UDP)"| CN_R1
    CN_PEER <-->|"Home Backup (反亲和双活)"| CN_R2

    US_R1 <==>|"L2 跨境专线隧道: QUIC + RFC 9221 Datagram + mTLS"| CN_R1
    US_R1 <==>|"跨境专线隧道"| EU_R1
    EU_R1 <==>|"跨境专线隧道"| CN_R1

    US_DNS <-->|"SignedPacket 异步多写全量同步"| EU_DNS
    EU_DNS <-->|"SignedPacket 异步多写全量同步"| CN_DNS
    US_DNS <-->|"SignedPacket 异步多写全量同步"| CN_DNS
```

### 2.2 三层路径路由与成本特性矩阵

| 层级 | 路径标识 (`FourTuple` / `AddrKind`) | `BiasedRttPathSelector` 层级 | 数据面协议栈 | eBPF 快路径命中 | 首包额外握手开销 | 跨境专线成本 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **L0** | `Ip { remote, local }` | `Primary`（IPv6 享有 `3ms` 偏置） | 原生 UDP QUIC | 不经过 Relay | 无（建连后 QNT 打洞升级） | **0** |
| **L1** | `Relay { url, endpoint_id }` | `Backup` | Peer ↔ `Relay_B`（`v4` UDP / WS） | 若 A、B 均在 `Relay_B` 走单机 eBPF；跨节点同区单跳 | 需按需拨号 `Relay_B`（若尚未连接） | **0**（公网直连目标 Relay） |
| **L2** | `RelayTransit { ingress, egress, endpoint_id }` | `TransitBackup`（最低优先级） | Peer ↔ 本地 Relay（`v5` UDP/WS）+ Relay ↔ Relay（QUIC Datagram 专线） | 入口段认证/放行后用户态处理 | **0 额外建连 RTT**（全部三段均为预热常驻连接） | **高（严格限流 + 自动卸载）** |

### 2.3 骨干网物理拓扑支持（双模式统一抽象）

12–24 台 Relay 在不同云网络条件下的骨干物理互联，抽象为同一套**静态集群路由表（Static Cluster Topology）**，客户端完全无感：

1. **模式 1：云内网/CEN 全互联直连（首选）**
   - 当 US、EU、CN 三地 VPC/机房已通过云企业网（CEN / Transit Gateway）实现任意节点三层私网互通时，每台 Relay 按需与目标 `relay_id` 建立直连骨干 QUIC 隧道（`12–24` 台全量不过数十条空闲隧道，内存与心跳开销极低）。
   - **优势**：1 逻辑跳 = 1 物理专线跳，端到端延迟最优，无 Hub 单点瓶颈。
2. **模式 2：区域 Dual-Hub 汇聚转发（专线入口集中时适用）**
   - 若仅少数节点拥有跨境专线出口（例如每区指定 `2` 台 **Hub Relay** 挂载专线，其余 `2–6` 台 **Edge Relay** 仅内网直连本区 Hub）：
   - `US Edge` 收到发往 `CN_R2` 的报文后，按静态路由表转发给 `US Hub` → `CN Hub` → `CN_R2`（物理跳数上限 3 跳）。
   - **硬性防环约束**：下一跳严格由服务端静态路由表决策，客户端在协议中**只能填写最终目标 `dst_relay_id`**，绝不允许指定中间路由路径。

---

## 3. 模块一：区域感知 Dual-Home（主备双活 Home Relay）

本模块依托仓库现有能力扩展：[`iroh-dns/src/endpoint_info.rs`](../iroh-dns/src/endpoint_info.rs) 的 `EndpointData::addrs`（`Vec<TransportAddr>`）已原生支持编码多条 `relay=<url>`，[`iroh/src/socket/transports.rs`](../iroh/src/socket/transports.rs) 已预留 `relay: Vec<RelayTransport>`，[`Endpoint::online`](../iroh/src/endpoint.rs#L1444-L1459) 也已采用 `any(|status| status.is_connected())` 语义。

### 3.1 `RelayConfig` 拓扑元数据扩展

在 [`iroh-relay/src/relay_map.rs`](../iroh-relay/src/relay_map.rs) 的 `RelayConfig`（向后兼容新增可选字段）补充区域与故障域元信息：

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord)]
#[non_exhaustive]
pub struct RelayConfig {
    pub url: RelayUrl,
    #[serde(default = "quic_config")]
    pub quic: Option<RelayQuicConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_token: Option<String>,
    /// 集群内全局唯一的 16-bit 节点 ID（用于 v5 显式下一跳与定长 UDP 头）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_id: Option<u16>,
    /// 区域标签，如 "us" / "eu" / "cn"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// 故障域标识（机房/可用区/运营商线路），如 "cn-bj-ct" / "cn-sh-cu" / "us-west-1a"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_domain: Option<String>,
    /// 是否允许作为客户端发起 L2 跨区中转的入口节点
    #[serde(default)]
    pub transit_capable: bool,
}
```

### 3.2 `net_report` 反亲和 Top-2 选路算法

在 [`iroh/src/net_report/report.rs`](../iroh/src/net_report/report.rs) 与 [`iroh/src/net_report.rs`](../iroh/src/net_report.rs) 中扩展 `Report`：

```rust
pub struct Report {
    // ... 既有字段保持不变 ...
    /// 主选 Home Relay（等于 home_relays.first().cloned()，保持向后兼容）
    pub preferred_relay: Option<RelayUrl>,
    /// 按优先级排序的活跃 Home Relay 列表（Dual-Home 下最多 2 个：[Primary, Backup]）
    pub home_relays: Vec<RelayUrl>,
}
```

**选路与防抖规则**：
1. **Primary 选择**：沿用 [`Client::add_report_history_and_set_preferred_relay`](../iroh/src/net_report.rs#L749-L822) 的最近 5 分钟历史最优延迟与 `2/3` 粘滞切换阈值，保证本地用户首选最低 RTT 的本区节点。
2. **Backup 反亲和筛选**：
   - **严格排除**：跳过已选为 Primary 的节点，以及与 Primary 拥有相同 `failure_domain` 的节点（防止主备落在同一机房、同一 BGP 出口或同一运营商，从而同生共死）。
   - **跨区友好模式（`BackupPolicy`）**：
     - `SameRegionDiffDomainFirst`（默认）：优先选**同区异故障域**的最低 RTT 节点；若本区无可用异故障域节点，再选跨区最低 RTT 节点（例如香港/新加坡/美西友好节点）。
     - `CrossRegionGatewayPreferred`：针对经常需要跨境被访问的节点（如 CN 节点需高频服务 US/EU 访问），允许在阈值范围内（如 `rtt <= 220ms`）优先选一个可达的跨境网关区 Relay 作为 Backup，使大量跨洲流量在 **L1 单跳**即可完成互通，大幅降低 L2 专线负载。
3. **Backup 粘滞防抖**：同样对 Backup 施加 `2/3` RTT 切换阈值与最小保持时间（`60s`），避免 `home_relays` 频繁抖动导致 DNS 记录反复重发布。

### 3.3 双活保活与地址发布（`RelayActor` + `PkarrPublisher`）

1. **双 Home 长连保活**（[`iroh/src/socket/transports/relay/actor.rs`](../iroh/src/socket/transports/relay/actor.rs)）：
   - 将 `RelayActor::on_network_change` 与 `set_home_relay` 从单 `Option<RelayUrl>` 升级为 `Vec<RelayUrl>`（默认上限 `max_home_relays = 2`）。
   - 同时将 Primary 与 Backup 对应的 `ActiveRelayActor` 标记 `is_home_relay = true`，其余曾按需拨号的非 Home Relay 保持 `is_home_relay = false`（`60s` 闲置自动回收）。
   - `HomeRelayWatch` 跟踪 `home_relays` 状态集合：只要**至少 1 个 Home Relay 处于 `Connected`**，`Endpoint::online().await` 即返回就绪。
2. **多地址一次签发**（[`iroh/src/socket/transports.rs`](../iroh/src/socket/transports.rs)、[`iroh/src/address_lookup/pkarr.rs`](../iroh/src/address_lookup/pkarr.rs)）：
   - `Transports::local_addrs_watch` 按 `[Primary, Backup]` 顺序输出所有已连接（或正在主备协商）的 Home Relay URL。
   - `PkarrPublisher` 将 `[Primary, Backup]` 一并写入 `EndpointInfo` 并签名为一条 `SignedPacket`（含 2 条短域名 Relay URL 的数据包约 100–140 字节，远低于标准 DNS UDP 512 字节与 `SignedPacket::MAX_BYTES = 1000` 字节限制）。

### 3.4 发起端选路、Happy Eyeballs 错峰与非 Home 快速失败上报

```mermaid
stateDiagram-v2
    [*] --> L1_TryFirst: 解析得到目标 Relay_B1 (Primary), Relay_B2 (Backup)
    L1_TryFirst --> L1_Connected: B1 建连并完成 QUIC 握手
    L1_TryFirst --> L1_RaceBackup: 400ms 未成或收到 B1 DialError
    L1_RaceBackup --> L1_Connected: B1 或 B2 任一建连成功
    L1_RaceBackup --> L2_Transit: B1 与 B2 均失败或超过 L2_FALLBACK_DELAY (2.5s)
    L2_Transit --> L2_Connected: 复用本地 Home Relay 发送 TransitData
    L1_Connected --> L0_Direct: QNT 打洞成功 (BiasedRttPathSelector 切 Primary)
    L2_Connected --> L0_Direct: QNT 打洞成功 (L2 退为 Backup 热备)
    L2_Connected --> L1_Connected: 后台周期重探 L1 单跳恢复并平滑迁移
```

**关键机制细节**：
1. **发起端亲和排序**：US Peer 收到 `[Relay_B1, Relay_B2]` 后，先对照本地 `RelayMap` 与最近 `net_report` 延迟：若其中一个位于本区（或 RTT 更低），优先将其排在第一位；否则按 `[Primary, Backup]` 原序。
2. **Happy Eyeballs 错峰**：先向排名第 1 的 Relay 发起按需拨号与 QUIC `Initial`；若在 `400ms`（`HAPPY_EYEBALLS_RELAY_DELAY`）内未建连成功或收到快速失败事件，立刻并行启动排名第 2 的 Relay，避免正常场景产生双倍连接和首包流量。
3. **非 Home 拨号独立超时与错误事件通道**：
   - 将非 Home `ActiveRelayActor` 的首次拨号超时设为 **`NON_HOME_INITIAL_CONNECT_TIMEOUT = 3s`**（Home Relay 保持 `10s`，避免刚启动弱网误判）。
   - 在 `RelayActor` 新增 `RelayDialEvent { url: RelayUrl, outcome: DialOutcome }` 广播通知给 `RemoteStateActor`：当发生 `TcpConnectRefused`、`NetworkUnreachable`、TLS/Auth 错误或超过 `3s` 超时，立即上报 `RemoteStateActor`。
4. **触发 L2 兜底与 DNS 刷新**：
   - 当 `RemoteStateActor` 观察到 L1 全部候选 `RelayUrl` 均返回 `DialError`，或从首次发送 QUIC `Initial` 起累计 `L2_FALLBACK_DELAY = 2.5s` 仍未收到对端响应且本地已有可用的 `v5` Home Relay 时：
     1. 并发触发一次后台 `AddressLookup` 刷新（防止 Peer B 刚切换 Home Relay 但本地缓存旧记录）；
     2. 立即构造 `Addr::RelayTransit { ingress: my_home_relay, egress: peer_primary_relay, endpoint_id }`，直接经本地 Home Relay 发送首包，不等待 30 秒 QUIC 超时。

---

## 4. 模块二：`iroh-relay-v5` 协议规范（向下兼容 v1–v4）

### 4.1 协议版本协商（`iroh-relay/src/http.rs`）

在 [`iroh-relay/src/http.rs`](../iroh-relay/src/http.rs) 中扩展 `ProtocolVersion`：

- 新增枚举变体：`ProtocolVersion::V5`（`#[strum(serialize = "iroh-relay-v5")]`）。
- 调整优先级列表：`ProtocolVersion::ALL = &[Self::V5, Self::V4, Self::V3, Self::V2, Self::V1]`。
- **继承前置约束**：
  - `ProtocolVersion::binds_relay_url()` 对 `V5` 返回 `true`，延续 `V3/V4` 的 URL 绑定防重放挑战签名；未配置 `relay_urls` 的服务端不得提供 `V5`。
  - **完整继承 `V4` UDP 数据面**：`V5` 客户端照常接收 `UdpSessionConfig(14)`、`UdpSessionControl(15)` 与上报 `UdpStateReport(16)`，运行既有两步 UDP 绑定与 eBPF 快路径。
  - 若服务端未启用 `[transit]` 模块但协商了 `V5`，仅不下发 `TransitDirectory`（或下发空目录），L2 能力视为未开启，其他行为与 `V4` 完全一致。

### 4.2 WebSocket 控制面与兜底数据面新增帧（`common.rs` / `relay.rs`）

在 [`iroh-relay/src/protos/common.rs`](../iroh-relay/src/protos/common.rs) 的 `FrameType`（当前已使用 `0..=16`）中顺序追加以下 VarInt 帧类型，并在 [`iroh-relay/src/protos/relay.rs`](../iroh-relay/src/protos/relay.rs) 中实现编解码（控制帧使用 `postcard` 编码且携带 `Unknown(u32)` 前向兼容占位）：

| `FrameType` | ID | 方向 | 负载结构与用途 |
| :--- | :--- | :--- | :--- |
| `TransitDirectory` | `17` | Server → Client | 鉴权成功后由服务端下发本节点 `self_relay_id`、`max_transit_payload` 及当前可代为中转的远端目标 Relay 目录；支持专线状态变化时增量/全量实时推送 |
| `ClientToRelayTransitDatagram` | `18` | Client → Server | WS 兜底跨区单包发送：`[2B dst_relay_id BE][32B dst_endpoint_id][1B ecn][payload]` |
| `ClientToRelayTransitDatagramBatch` | `19` | Client → Server | WS 兜底跨区 GSO 批量发送：`[2B dst_relay_id BE][32B dst_endpoint_id][1B ecn][2B segment_size BE][payload]` |
| `RelayToClientTransitDatagram` | `20` | Server → Client | WS 兜底跨区单包接收：`[2B src_relay_id BE][32B src_endpoint_id][1B ecn][payload]` |
| `RelayToClientTransitDatagramBatch` | `21` | Server → Client | WS 兜底跨区批量接收：`[2B src_relay_id BE][32B src_endpoint_id][1B ecn][2B segment_size BE][payload]` |
| `TransitEndpointGone` | `22` | Server → Client | 对端已在远端 `remote_relay_id` 离线：`[2B remote_relay_id BE][32B endpoint_id]` |
| `TransitStatus` | `23` | Server → Client | 跨区中转控制/告警状态（`postcard` 编码）：目标中继不可达、目标未在线、跨区限速等 |

#### 关键控制帧 Rust 结构定义

```rust
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TransitTarget {
    /// 集群分配的 16-bit 目标 Relay ID
    pub relay_id: u16,
    /// 目标 Relay 的规范化 URL（与 DNS TXT / EndpointAddr 一致）
    pub url: RelayUrl,
    /// 目标所属区域标签（"us" / "eu" / "cn"）
    pub region: String,
    /// 当前经本地中继到目标中继的专线隧道是否可达
    pub reachable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TransitDirectory {
    /// 当前所连本机 Relay 的 relay_id（0 为保留无效值）
    pub self_relay_id: u16,
    /// 当前所连本机 Relay 的区域标签
    pub self_region: String,
    /// L2 中转允许的单包最大内层 QUIC 载荷（默认 1240B，不含 44B UDP 中转头）
    pub max_transit_payload: u16,
    /// 允许通过本节点中转的目标 Relay 列表
    pub targets: Vec<TransitTarget>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub enum TransitStatus {
    /// 目标 Relay 专线隧道当前不可达（触发客户端切换另一条 L2 入口或上报错误）
    TargetRelayUnreachable { relay_id: u16 },
    /// 目标 EndpointId 未在目标 Relay 上在线（按源/目标限频推送，避免放大）
    TargetEndpointNotFound {
        relay_id: u16,
        endpoint_id: EndpointId,
    },
    /// 客户端触发了 L2 跨区中转速率限制
    TransitRateLimited,
    /// 服务端运维熔断：已关闭跨区中转能力
    TransitDisabled,
    /// 前向兼容占位
    Unknown(u32),
}
```

### 4.3 `v4/v5` UDP 数据面扩展：`TransitData` 报文（`ver_type = 0x18`）

为了确保 L2 保底流量在 **Peer ↔ 本地 Home Relay** 段依然走裸 UDP、**彻底避免 TCP-over-TCP**，在 [`iroh-relay/src/protos/udp.rs`](../iroh-relay/src/protos/udp.rs)（`UDP_WIRE_VERSION = 1`）扩展 `msg_type = 0x8`（`VER_TYPE_TRANSIT_DATA = 0x18`），采用固定 **44 字节** 头部：

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  magic=0x49   | ver_type=0x18 |      ecn      |   flags (0)   |  [0..4]
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        session_id (u32 BE)                    |  [4..8]
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      peer_relay_id (u16 BE)   |         reserved (0)          |  [8..12]
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                                                               +
|                   endpoint_id (32 bytes)                      |  [12..44]
+                  上行: dst_endpoint_id                        +
|                  下行: src_endpoint_id                        |
+                                                               +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                内层加密 QUIC Datagram Payload                  |  [44..44+N]
|                 (1 <= N <= max_transit_payload)               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

**字段与 MTU 对齐规则**：
- **上行（Peer A → `Relay_US`）**：`session_id` 为 Peer A 在 `Relay_US` 的 UDP 会话 ID，`peer_relay_id` 为目标 `Relay_CN` 的 `relay_id`，`endpoint_id` 为 `Peer_B`。
- **下行（`Relay_CN` → Peer B）**：`session_id` 为 Peer B 在 `Relay_CN` 的 UDP 会话 ID，`peer_relay_id` 为来源 `Relay_US` 的 `relay_id`，`endpoint_id` 为 `Peer_A`。
- **与现有 Linux TC eBPF 快路径无缝共存**（[`iroh-relay-ebpf/src/common.h`](../iroh-relay-ebpf/src/common.h)、[`iroh-relay-ebpf/src/relay_tc.bpf.c`](../iroh-relay-ebpf/src/relay_tc.bpf.c)、[`iroh-relay-ebpf-common/src/lib.rs`](../iroh-relay-ebpf-common/src/lib.rs)）：
  1. 在 `common.h` 与 `iroh-relay-ebpf-common` 中新增 `UDP_TYPE_TRANSIT_DATA = 0x8`，并在 `FastpathMetrics` 新增 `pass_transit: u64`（结构体大小从 112B 增至 120B，同步更新 `_Static_assert`）。
  2. 在 `relay_tc.bpf.c` 第 4 步查 `SESSION_MAP` 命中之后、且在进入 `CTRL_RATELIMIT_MAP`（控制包 50 pps 限速表）**之前**，单独处理 `msg_type == UDP_TYPE_TRANSIT_DATA`：
     - 校验 `!(session->flags & SESSION_FLAG_UNBOUND)`（未完成两步绑定的会话禁止发中转数据）；
     - 校验 `udp_payload_len >= TRANSIT_DATA_HEADER_LEN + 1`（`44 + 1 = 45B`）；
     - 递增 `m->pass_transit += 1` 并直接返回 `TC_ACT_OK` 交用户态 `UdpRelaySender` 慢路径处理（**不进 50 pps 控制包限速表**，由用户态执行完整的源地址校验、跨境令牌桶限速与专线转发）。
  3. 长度兼容：`44 + max_transit_payload(1240) = 1284 <= max_wire_udp_payload(1320)`，直接通过 eBPF 第 3 步 `RelayEbpfConfig::max_udp_payload` 线缆长度校验，不需放宽现有单机 eBPF 上限。
  4. **严格 MTU 保护**：客户端在 L2 `UdpActive` 状态下，单包内层载荷超过 `max_transit_payload`（默认 `1240`）时，同样**直接丢弃并计入 `relay_udp_packets_dropped_mtu`**，严禁静默回落 WS。

---

## 5. 模块三：Relay 间骨干隧道与显式下一跳转发引擎

### 5.1 骨干传输协议选型（QUIC + RFC 9221 Datagram + mTLS）

任意两台互联 Relay 之间（`Relay_US ↔ Relay_CN` 或 `Edge ↔ Hub ↔ Hub`）采用 **`noq` QUIC** 承载骨干专线隧道：

1. **为什么选 QUIC Datagram + Reliable Stream**：
   - **彻底消除跨用户队头阻塞（HOL Blocking）**：所有业务用户的跨区 QUIC 数据报通过外层骨干连接的 **RFC 9221 `Unreliable DATAGRAM`** 帧传输；单个物理丢包不会阻塞同一隧道上其他用户的报文，也不会触发外层 TCP 重传与内层 `noq` 重传振荡。
   - **原生加密与双向认证**：基于 `rustls` + 集群私有骨干 Root CA（独立于面向公网客户的 ACME/Let's Encrypt 证书）实施 **mTLS 双向证书校验**，每台 Relay 证书 SAN/CN 携带自身 `relay_id` 与域名，防止未授权节点接入专线隧道。
   - **控制与数据分离**：同一条骨干 QUIC 连接内，既承载不可靠 `DATAGRAM` 数据面，又承载多路复用双向/单向 QUIC Stream 用于控制信令与健康检查。
2. **多连接池避免单五元组瓶颈**：
   - 对高吞吐跨洋区域对（如 `US ↔ CN`），每个目标可配置 `backbone_pool_size = 2..=4` 条并行 QUIC 连接，按 `(src_endpoint_id, dst_endpoint_id)` 一致性哈希分片，既保持单条连接内不乱序，又充分利用多核收发与 ECMP 多路径。

### 5.2 骨干线缆格式与全链路 MTU 预算

#### 1) 骨干 `DATAGRAM` 数据报格式（固定 72 字节头部）

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  magic=0x49   |  proto_ver=1  |   hop_count   |   ecn_flags   |  [0..4]
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|      src_relay_id (u16 BE)    |      dst_relay_id (u16 BE)    |  [4..8]
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
|                 src_endpoint_id (32 bytes)                    |  [8..40]
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
|                 dst_endpoint_id (32 bytes)                    |  [40..72]
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|              内层 Peer QUIC Datagram Payload                  |  [72..72+N]
|                 (1 <= N <= max_transit_payload)               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- `hop_count`：入口 Relay 发送时填 `1`，每经过一次 Hub 转发加 `1`；若接收方发现 `hop_count > max_physical_hops`（默认 `3`）立即丢弃并告警。
- `ecn_flags`：低 2 位承载 ECN（与入口 IP/中转头合并后的有效 ECN）；bit2 保留为高优先级控制标记（如区分 Initial/Handshake 与普通数据）。

#### 2) 骨干控制流消息（Reliable QUIC Stream，length-prefixed `postcard`）

- `BackboneHello { relay_id: u16, region: String, protocol_ver: u16 }`：建连校验，核对与 mTLS 证书一致的 `relay_id`。
- `BackboneHealth { load_pct: u8, queue_depth: u16, disabled: bool }`：周期或状态变化时上报负载与熔断状态。
- `BackboneEndpointGone { src_relay_id: u16, endpoint_id: EndpointId, target_endpoint_id: EndpointId }`：通知入口 Relay 某目标已下线。
- `BackboneEndpointNotFound { target_relay_id: u16, src_endpoint_id: EndpointId, dst_endpoint_id: EndpointId }`：出口 Relay 查不到目标在线连接时回推通知（限频）。

#### 3) 全链路 MTU 预算表（确保 1200B QUIC Initial 零分片）

| 传输段 | 内层载荷上限 | 封装头开销 | 外层 IP/UDP 总长（IPv4） | 外层 IP/UDP 总长（IPv6） |
| :--- | :--- | :--- | :--- | :--- |
| **Peer ↔ 本地 Relay (`v5` UDP)** | `1240 B`（完整覆盖 1200B QUIC Initial） | `44 B` (`TransitData`) | `1240 + 44 + 28 = 1312 B` | `1240 + 44 + 48 = 1332 B` |
| **Relay ↔ Relay（骨干 QUIC Datagram）** | `1240 B` | `72 B` (骨干头) + `~30 B` (QUIC Short Header + Datagram Frame + AEAD) | `1240 + 72 + 30 + 28 = 1370 B` | `1240 + 72 + 30 + 48 = 1390 B` |

> 全链路外层包长均控制在 **1390 B 以内**，在标准以太网 `1500 B` 及绝大多数云专线隧道（如 `1420–1450 B`）下**不会触发分片**。

### 5.3 服务端转发引擎 `TransitManager` 设计

在 `iroh-relay/src/server/` 下新增 `transit/` 子模块（核心结构体 `TransitManager` 挂载于 `Clients` / `Server`）：

#### 1) 入口节点处理流程（Ingress，如 `Relay_US`）
1. **强制来源鉴权**：从已通过签名认证的本机客户端会话提取 `src_endpoint_id`（`UdpSessionEntry.endpoint_id` 或 WS `Client.endpoint_id()`）与本机 `self_relay_id`，**绝对不信任客户端包内任何自报来源字段**。
2. **目标与权限校验**：
   - 检查 `dst_relay_id != self_relay_id`（同节点转发拒绝走 L2）且 `dst_relay_id` 存在于已配置且 `enabled == true` 的集群路由表中；否则回推限频的 `TransitStatus::TargetRelayUnreachable`（或 `TransitDisabled`）。
   - 检查该客户端是否具备跨区权限（可按 `AccessControl` 或接入策略控制）。
3. **三级限速与优先级入队**（详见 §8.2）：依次校验“单客户端跨境令牌桶”与“目标区域对出口总令牌桶”，超限直接丢包并按连接至多通知一次 `TransitStatus::TransitRateLimited`。
4. **选择下一跳发送**：
   - 查询静态路由表找到下一跳 `next_hop_relay_id`（模式 1 直达 `dst_relay_id`，模式 2 发往本区或目标区 Hub）；
   - 封装 72B `BackboneDatagramHeader`（`hop_count = 1`），调用 `noq::Connection::send_datagram` 发出（非阻塞，发送缓冲满即丢弃并计数，绝不反压本机常规单跳业务）。

#### 2) 中间 Hub 转发流程（仅模式 2 触发）
1. 仅当配置的静态路由允许本节点作为中转 Hub，且 `hdr.dst_relay_id != self_relay_id` 时进入 Hub 转发。
2. 校验 `hdr.hop_count < config.max_physical_hops`（默认 `3`），且查表得到的 `next_hop` 不等于入站隧道对应的 `peer_relay_id`（防乒乓环路）。
3. 将 `hop_count += 1`，递减 Hub 转发限速器后，通过到 `next_hop` 的骨干隧道 `send_datagram` 发出。

#### 3) 出口节点处理流程（Egress，如 `Relay_CN`）
1. **严格终止原则（结构性防环）**：一旦 `hdr.dst_relay_id == self_relay_id`，**只查本机 `Clients` 在线表**（[`iroh-relay/src/server/clients.rs`](../iroh-relay/src/server/clients.rs)）；查不到时**严禁**再转发回骨干网。
2. **双通道透明投递（UDP 优先 / WS 兜底）**：
   - 若目标 `dst_endpoint_id` 在本机且已绑定活跃 `v4/v5` UDP（`client.active.udp_target()` 存在）：
     - 校验 `payload.len() <= max_transit_payload`；
     - 构造 44B `TransitData(0x18)` 头（`session_id = target.session_id`，`peer_relay_id = hdr.src_relay_id`，`endpoint_id = hdr.src_endpoint_id`），通过 `UdpRelaySender::try_send_to` 下发；
     - 在 `Clients` 中登记跨区通知关系：`transit_sent_to[dst_endpoint_id].insert((hdr.src_relay_id, hdr.src_endpoint_id))`。
   - 若目标仅处于 WS 状态或未启用 UDP：
     - 发送 `RelayToClientMsg::TransitDatagrams { src_relay_id: hdr.src_relay_id, remote_endpoint_id: hdr.src_endpoint_id, datagrams }`（帧 `20/21`）；若目标客户端为 `v4` 及以下旧版本不支持 L2 帧，则计数并丢弃。
3. **离线与下线联动通知**：
   - **投递时目标不在线**：按 `(src_relay_id, src_endpoint_id, dst_endpoint_id)` 做 `2s` 冷却限频，经骨干控制流回传 `BackboneEndpointNotFound`，入口 Relay 据此向源客户端发送 `TransitStatus::TargetEndpointNotFound`。
   - **目标后续主动断开（`Clients::unregister`）**：清理 `transit_sent_to[dst_endpoint_id]`，按 `src_relay_id` 聚合后经骨干控制流回推 `BackboneEndpointGone`，由入口 Relay 转为 `RelayToClientMsg::TransitEndpointGone(22)` 下发源客户端清理路径缓存。

---

## 6. 模块四：客户端 Multipath 集成与对称回程设计

### 6.1 ULA 映射空间与传输地址建模

在 [`iroh/src/socket/mapped_addrs.rs`](../iroh/src/socket/mapped_addrs.rs) 中，当前已定义：
- `ENDPOINT_ID_SUBNET = [0x00, 0x00]`（`fd15:70a:510b::/64`）
- `RELAY_MAPPED_SUBNET = [0x00, 0x01]`（`fd15:70a:510b:1::/64`）
- `CUSTOM_MAPPED_SUBNET = [0x00, 0x03]`（`fd15:70a:510b:3::/64`）

**恰好空出 `0x0002` 子网！** 本设计直接启用该预留子网定义 `RelayTransitMappedAddr`：
- `RELAY_TRANSIT_SUBNET: [u8; 2] = [0x00, 0x02]`（`fd15:70a:510b:2::/64`）。
- 在 `MappedAddrs`（[`iroh/src/socket/remote_map.rs`](../iroh/src/socket/remote_map.rs)）新增双向映射：
  `transit_addrs: AddrMap<(RelayUrl /* ingress_relay */, RelayUrl /* egress_relay */, EndpointId), RelayTransitMappedAddr>`。
- 在 [`iroh/src/socket/transports.rs`](../iroh/src/socket/transports.rs) 中同步扩展：
  - `Addr::RelayTransit { ingress: RelayUrl, egress: RelayUrl, endpoint_id: EndpointId }`
  - `FourTuple::RelayTransit { ingress: RelayUrl, egress: RelayUrl, endpoint_id: EndpointId }`
  - `AddrKind::RelayTransit`
  - `LocalTransportAddr::RelayTransit { ingress: RelayUrl, egress: RelayUrl }`

### 6.2 `BiasedRttPathSelector` 三层选路与成本保护

在 [`iroh/src/socket/biased_rtt_path_selector.rs`](../iroh/src/socket/biased_rtt_path_selector.rs) 中，将 `TransportType` 从 2 级扩展为 3 级：

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum TransportType {
    /// L0: 直连 IPv4 / IPv6 / Custom 路径
    Primary,
    /// L1: 单跳 Relay 路径
    Backup,
    /// L2: 跨区专线两跳 RelayTransit 路径（严格最低优先级）
    TransitBackup,
}
```

默认 `biases` 映射：
- `AddrKind::IpV4` → `TransportBias::primary()`
- `AddrKind::IpV6` → `TransportBias::primary().with_rtt_advantage(IPV6_RTT_ADVANTAGE)`（`3ms`）
- `AddrKind::Relay` → `TransportBias::backup()`
- `AddrKind::RelayTransit` → `TransportBias::transit_backup()`

**为什么必须新增第 3 级 `TransitBackup`**：
由于跨境专线路由通常比公网直连或公网绕路 RTT 更低、更稳定，如果把 `RelayTransit` 放在与 `Relay` 同级的 `Backup` 层，一旦专线路径 RTT 比 L1 公网 Relay 低 `5ms` 以上，`BiasedRttPathSelector` 就会**反向把本来可走公网 L1 的流量吸进昂贵的跨境专线**。分为 3 级后：
- 只要 L0（`Primary`）可用 → 永远切 L0；
- 只要 L1（`Backup`）可用 → 永远用 L1，绝不用 L2；
- 仅当 L0 与 L1 均不可用时，才驻留在 L2（`TransitBackup`），将成本严格锁死在“纯兜底流量”。

### 6.3 对称回程（Symmetric Return Path）与端到端建连时序

对称回程是保证 US ↔ CN 互通的核心：当 A 无法直连 `Relay_CN` 时，如果 B 的回包试图直接拨 `Relay_US`，也可能同样受跨境防火墙阻断而失败。通过 `RelayTransit` 编码 `(ingress, egress)`，**B 的回包将自动沿原跨境专线原路返回**：

```mermaid
sequenceDiagram
    participant A as "US Peer A"
    participant R_US as "Relay_US (id=101)"
    participant R_CN as "Relay_CN (id=301)"
    participant B as "CN Peer B"

    Note over A,B: 前置: A 连在 Relay_US (v5)，B 双活连在 Relay_CN1/CN2 (v5)
    A->>A: 解析 CN DNS 得到 Peer B [Relay_CN1, Relay_CN2]
    A--xR_CN: 1. L1 Happy Eyeballs 试拨 Relay_CN1/CN2 (失败 / 超 2.5s)
    A->>A: RemoteStateActor 注入 Addr::RelayTransit(ingress=Relay_US, egress=Relay_CN1, B)

    Note over A,B: L2 跨区专线两跳转发建连
    A->>R_US: 2. UDP TransitData(0x18, dst_relay=301, dst=B, QUIC Initial)
    R_US->>R_US: 鉴权 src=A, 查白名单, 扣减跨境令牌桶, 封装 72B 骨干头
    R_US->>R_CN: 3. 骨干 QUIC Datagram (src_relay=101, dst_relay=301, src=A, dst=B)
    R_CN->>R_CN: 查本地 Clients[B] 命中并记录 transit_sent_to[B] <- (101, A)
    R_CN->>B: 4. UDP TransitData(0x18, src_relay=101, src=A, QUIC Initial)

    Note over B: 对称回程自动绑定 (零额外配置)
    B->>B: RelayTransport::poll_recv 映射为 RelayTransitMappedAddr(ingress=Relay_CN1, egress=Relay_US, A)
    B->>R_CN: 5. noq 向该 MappedAddr 回复 QUIC Handshake -> TransitData(dst_relay=101, dst=A)
    R_CN->>R_US: 6. 骨干 QUIC Datagram 原路返回 (src_relay=301, dst_relay=101, src=B, dst=A)
    R_US->>A: 7. UDP TransitData(0x18, src_relay=301, src=B)
    A<-->>B: 8. 端到端 QUIC + TLS 1.3 RPK 双向认证完成 (L2 路径稳定可用)

    Note over A,B: 后续后台升级与自愈
    A<<-->>B: 9. 经 L2 通道执行 QNT 候选交换与并发打洞
    alt 直连打洞成功 (L0)
        A->>B: 10a. 直连路径设为 Available, L2 退为 PathStatus::Backup 热备
    else 周期重探 L1 单跳恢复
        A->>B: 10b. Multipath 打开 L1 路径，自动切回 L1 释放专线
    end
```

### 6.4 L2 → L1/L0 后台自愈与专线卸载

在 [`iroh/src/socket/remote_map/remote_state.rs`](../iroh/src/socket/remote_map/remote_state.rs) 中：
1. **QNT 优先卸载（L2 → L0）**：L2 建连瞬间与正常连接一样执行 `update_qnt_candidates` 与 `initiate_nat_traversal_round()`；一旦直连 UDP 建立，`BiasedRttPathSelector` 立即将其切为主路径，L2 降为 `PathStatus::Backup` 热备（仅保活、零业务流量）。
2. **L1 周期性低频恢复（L2 → L1）**：当连接长时间停留在 L2（双端严格 NAT 无法打洞）时，按较低频率（如每 `120s`）对目标的 L1 单跳 Relay 发起一次探测；若跨境公网抖动恢复，客户端侧调用 `conn.open_path_ensure(...)` 验证通过后由 `BiasedRttPathSelector` 自动从 `TransitBackup` 切回 `Backup`，主动释放昂贵专线。

---

## 7. 配套设计：三地 `iroh-dns-server` 全量同步架构

如果 US Peer 连查 CN Peer 的 Home Relay 信息都因为跨洋查询 `CN DNS` 而超时，则后续 L1/L2 无从谈起。结合 [`docs/iroh-system-architecture.md`](./iroh-system-architecture.md) 第 4.1 节分析的现状（`iroh-dns-server` 为单机 `redb` 存储，禁用 `AXFR`，且 `GET /pkarr/{key}` 不回源 DHT），三地运营必须配套部署**本地化全量 DNS/Pkarr 服务**：

1. **部署形态**：US、EU、CN 每区各部署一套（或多活）`iroh-dns-server` + 前置轻网关（`dns-sync-gateway`）。
2. **写路径同步（最终一致全量副本）**：
   - Peer 默认向本区最近的 `PkarrPublisher` 端点发起 `PUT /pkarr/<z32>`。
   - 本区网关**同步写入本区 `iroh-dns-server`** 后立即返回 `204 No Content`（保证 Peer 上线不因跨洋等待而卡顿）；
   - 同时将原始二进制 `SignedPacket` 载荷放入**持久化异步复制队列**，经**三地跨境专线**扇出重试 `PUT /pkarr/<z32>` 至另外两个区域的 `iroh-dns-server`。
   - **天然幂等性**：`SignedPacket` 自带发布方 Ed25519 签名与微秒时间戳，远端 `SignedPacketStore`（[`iroh-dns-server/src/store/signed_packets.rs`](../iroh-dns-server/src/store/signed_packets.rs)）通过 `existing.more_recent_than(&packet)` 自动忽略乱序到达的旧包，无需分布式锁或强一致共识（Raft）。
3. **读路径容灾**：
   - 客户端 `AddressLookupServices`（[`iroh/src/address_lookup.rs`](../iroh/src/address_lookup.rs)）主配置本区 `PkarrResolver` + `DnsAddressLookup`，可按需副配邻区地址作为容灾备份。
   - 当某区副本同步存在短暂几百毫秒延迟、或刚发生 Dual-Home 切换时，US Peer 本地即可毫秒级拿到 CN Peer 的 `[Primary, Backup]` Relay 列表。

---

## 8. 安全模型、防滥用与跨境成本治理

### 8.1 安全威胁与缓解措施

| 威胁类型 | 攻击手法 | 防护机制 |
| :--- | :--- | :--- |
| **路由环路与报文放大** | 伪造多跳循环或利用 Relay 间互相踢包放大流量 | 1. 客户端帧中**仅指定终点 `dst_relay_id`**，不接受源路由列表<br>2. 出口节点严格只查本地 `Clients`，**绝不回注骨干网**<br>3. 骨干头携带 `hop_count`，超 `max_physical_hops (3)` 硬丢弃 |
| **开放代理 / SSRF** | 恶意客户端传入任意外部域名/IP 作为中转目标 | `dst_relay_id` 必须在服务端静态配置的集群白名单内；与公网互联端口完全隔离，骨干连接仅接受集群私有 CA 签发的 mTLS 证书 |
| **源身份伪造** | 恶意客户端 A 在数据包中伪造 `src_endpoint_id = X` 投递给 B | 入口节点忽略任何客户端声明的来源，**强制从已认证连接/会话覆盖写入 `src_endpoint_id` 与 `src_relay_id`** |
| **未授权访问 / 零信任破坏** | 试图利用中转绕过目标 Relay 的准入策略或窥探载荷 | 内层依然是 Peer ↔ Peer TLS 1.3 RPK 双向认证与业务 `EndpointHooks`；入口节点可执行区域中转权限校验；Relay 永远无法解密 QUIC 载荷 |
| **恶意刷爆跨境专线带宽** | 单个恶意客户端全速灌包走 L2 耗尽昂贵跨境专线 | **三级令牌桶限速 + 双优先级队列 + 区域熔断开关**（见 §8.2） |

### 8.2 三级限速、优先级调度与运营熔断

1. **Level 1 — 每客户端跨境限速（`per_client_transit_rx`）**：
   - 独立于单机 `Limits::client_rx`（本地流量可放开到 50–100+ Mbps，而单客户端走 L2 跨境保底默认可限制为如 `2 ~ 10 Mbps`、`burst = 256 KiB`），既保障正常业务与打洞信令，又防止单节点恶意独占专线。
2. **Level 2 — 每区域对总带宽限速（`per_region_pair_tx`）**：
   - 针对高成本链路（例如 `us -> cn`、`eu -> cn`）配置总出口带宽上限（如单机分配固定专线配额 `500 Mbps`），防止全区故障切换时把物理专线打爆导致控制面丢包。
3. **Level 3 — 骨干队列双优先级调度（防止拥塞死锁）**：
   - 当骨干隧道发送拥塞时，把小包/控制帧（骨干控制流、`EndpointGone`、`QUIC Initial` / `Handshake` / `QNT` 小包）划入**高优队列**，常规大块业务数据划入**普通队列**；优先丢弃普通队列尾包，确保即便跨境专线处于高水位，**新连接的建立与 QNT 打洞升级（卸载专线）依然能成功**。
4. **运营一键熔断（Kill Switch）**：
   - 支持配置热加载或信号（如管理端口/配置文件变更）临时关闭指定目标区域中转（如 `us -> cn: enabled = false`），立刻向在线客户端广播 `TransitDirectory` 更新 `reachable = false`，阻止新流量继续涌入 L2。

---

## 9. 服务端配置规范、可观测性与运维基线

### 9.1 服务端 TOML 配置示例（贴合 `iroh-relay/src/main.rs`）

以下展示**模式 1（全三层互通）**与**模式 2（Edge + Hub）**下 `config.toml` 新增的 `[transit]` 配置段示例：

```toml
enable_relay = true
http_bind_addr = "[::]:443"
enable_quic_addr_discovery = true
relay_urls = ["https://us-1.relay.example.com/"]
min_protocol_version = "iroh-relay-v3" # 客户端支持 v5 时自动协商 iroh-relay-v5

[udp_relay]
advertised_same_host_port = 3341
max_udp_payload = 1280

# --- 新增: 跨中继骨干转发配置 ---
[transit]
enabled = true
self_relay_id = 101
self_region = "us"
role = "edge_and_transit"          # 可选: "edge" | "hub" | "edge_and_transit"
backbone_bind_addr = "10.10.1.101:9443" # 绑定到内网/专线 VPC 网卡，绝不暴露公网
max_transit_payload = 1240
max_physical_hops = 3
backbone_pool_size = 2             # 每对端保持 2 条并行 QUIC 骨干隧道

[transit.tls]
ca_cert_path = "/etc/iroh-relay/backbone-ca.crt"
cert_path = "/etc/iroh-relay/backbone-101.crt"
key_path = "/etc/iroh-relay/backbone-101.key"

[transit.limits.per_client_rx]
bytes_per_second = 1_250_000       # 单客户端 L2 上限 10 Mbps
max_burst_bytes = 262_144          # 256 KiB

[transit.limits.region_tx.cn]
bytes_per_second = 62_500_000      # 本机发往 CN 总带宽上限 500 Mbps
max_burst_bytes = 2_097_152

[[transit.peers]]
relay_id = 102
region = "us"
url = "https://us-2.relay.example.com/"
backbone_addr = "10.10.1.102:9443"

[[transit.peers]]
relay_id = 301
region = "cn"
url = "https://cn-1.relay.example.com/"
backbone_addr = "10.30.1.301:9443" # 专线私网直连 (若为模式 2 Edge 节点，可填 next_hop_relay_id = 101 经 Hub)
```

### 9.2 Prometheus 可观测性指标与告警基线

在 [`iroh-relay/src/server/metrics.rs`](../iroh-relay/src/server/metrics.rs) 与 [`iroh/src/socket/metrics.rs`](../iroh/src/socket/metrics.rs) 新增核心指标：

| 归属 | 指标名 | 类型 | 含义与告警用途 |
| :--- | :--- | :--- | :--- |
| **服务端 (`relayserver_*`)** | `relayserver_transit_rx_packets_total` / `bytes_total` | `Counter` | 本机作为入口接收的 L2 跨区包数/字节数 |
| **服务端** | `relayserver_transit_egress_packets_total` / `bytes_total` | `Counter` | 本机作为出口向本地客户端投递的 L2 包数/字节数 |
| **服务端** | `relayserver_transit_dropped_ratelimit_total` | `Counter` | 触发客户端/区域级跨区限速丢包数（突发飙升说明专线容量告警） |
| **服务端** | `relayserver_transit_dropped_unreachable_total` | `Counter` | 目标中继不可达丢包数 |
| **服务端** | `relayserver_backbone_tunnel_up{peer_relay_id,region}` | `Gauge` | 骨干专线隧道状态（`1=Up, 0=Down`，任一长期为 0 立即告警） |
| **服务端** | `relayserver_backbone_rtt_ms{peer_relay_id,region}` | `Gauge/Histogram` | 骨干隧道往返时延（监测跨境专线劣化） |
| **服务端 (eBPF)** | `relayserver_ebpf_pass_transit_total` | `Counter` | 内核 eBPF 放行交由用户态处理的 `TransitData` 包数 |
| **客户端 (`socket_*`)** | `socket_relay_l1_dial_fast_fail` | `Counter` | 非 Home Relay 拨号快速失败触发次数 |
| **客户端 (`socket_*`)** | `socket_relay_l2_fallback_triggered` | `Counter` | 从 L1 降级触发 L2 专线保底次数（若全局比例突增，说明跨境公网或对端集群异常） |
| **客户端 (`socket_*`)** | `socket_relay_l2_upgraded_to_l1` / `l0` | `Counter` | L2 成功卸载回 L1 或 QNT 直连 L0 的次数 |

### 9.3 跨洋场景关键超时与参数基线

考虑美↔中跨境 RTT（`150ms ~ 250ms`，极值波动 `350ms`）与欧↔中 RTT（`130ms ~ 200ms`），建议参数基线如下：

| 参数 | 位置 | 建议值 | 说明 |
| :--- | :--- | :--- | :--- |
| `CONNECT_TIMEOUT`（Home Relay） | `actor.rs` | `10s` | 保持不变，防止弱网刚上线误判 |
| `NON_HOME_INITIAL_CONNECT_TIMEOUT` | `actor.rs`（新增） | **`3s`** | 跨区直拨单跳若 3s 未连上立即上报 `DialError`，不拖延触发 L2 |
| `HAPPY_EYEBALLS_RELAY_DELAY` | `remote_state.rs`（新增） | **`400ms`** | 主 Relay 400ms 未通即并行拉起 Backup Relay |
| `L2_FALLBACK_DELAY` | `remote_state.rs`（新增） | **`2.5s`** | 所有 L1 均失败或 2.5s 无回包即切 L2（保证总首包建连控制在 3s 左右） |
| `PING_INTERVAL` | `actor.rs` / `relay.rs` | `15s` | 保持不变，对跨洋专线抖动有足够余量 |
| `PATH_MAX_IDLE_TIMEOUT` | `socket.rs` | `15s` | 保持不变，容纳无线切网与跨洋瞬断 |
| `RELAY_PATH_MAX_IDLE_TIMEOUT` | `socket.rs` | `30s` | 保持不变，与默认连接级 `max_idle_timeout` 一致 |
| `BACKBONE_KEEPALIVE_INTERVAL` | `transit`（新增） | `5s` | 骨干隧道 QUIC 保活间隔，配合 `15s` 空闲超时实现秒级专线故障感知 |

---

## 10. 代码改造范围、分阶段实施路线与验证计划

### 10.1 仓库文件改造清单

| Crate / 模块 | 目标文件 | 核心改动内容 |
| :--- | :--- | :--- |
| **`iroh-relay`** | `src/relay_map.rs` | `RelayConfig` 增加 `relay_id`、`region`、`failure_domain`、`transit_capable` |
| **`iroh-relay`** | `src/http.rs` | 新增 `ProtocolVersion::V5`（`"iroh-relay-v5"`） |
| **`iroh-relay`** | `src/protos/common.rs`<br>`src/protos/relay.rs` | 新增 `FrameType` `17..=23` 及 `TransitDirectory`、WS `TransitDatagram*`、`TransitEndpointGone`、`TransitStatus` 编解码与测试 |
| **`iroh-relay`** | `src/protos/udp.rs` | 新增 `VER_TYPE_TRANSIT_DATA = 0x18`（44B 头）`UdpTransitDataHeader` |
| **`iroh-relay`** | `src/client.rs`<br>`src/client/conn.rs`<br>`src/client/udp.rs` | 支持发送/接收 `TransitData(0x18)` 与 WS 兜底帧 `18..=21`，暴露 `TransitDirectory` 缓存与严格 `max_transit_payload` MTU 边界 |
| **`iroh-relay`** | `src/server/transit/`（新增）<br>`src/server.rs`<br>`src/server/clients.rs`<br>`src/server/metrics.rs`<br>`src/main.rs` | 实现 `TransitManager`、骨干 QUIC RFC 9221 隧道池、三级限速与双优队列、`transit_sent_to` 联动、TOML `[transit]` 解析与 Prometheus 指标 |
| **`iroh-relay-ebpf*`** | `iroh-relay-ebpf-common/src/lib.rs`<br>`iroh-relay-ebpf/src/common.h`<br>`iroh-relay-ebpf/src/relay_tc.bpf.c`<br>`iroh-relay/src/server/ebpf.rs` | 新增 `UDP_TYPE_TRANSIT_DATA = 0x8` 与 `FastpathMetrics::pass_transit`；eBPF 验证会话与长度后直接 `TC_ACT_OK` 放行用户态（跳过控制包 50pps 限速） |
| **`iroh`** | `src/net_report/report.rs`<br>`src/net_report.rs` | `Report` 新增 `home_relays`；实现反亲和 Top-2 选路与 `BackupPolicy` |
| **`iroh`** | `src/socket/mapped_addrs.rs`<br>`src/socket/transports.rs` | 启用 `0x0002` ULA 子网为 `RelayTransitMappedAddr`；扩展 `Addr` / `FourTuple` / `AddrKind` |
| **`iroh`** | `src/socket/biased_rtt_path_selector.rs` | 扩展 3 级 `TransportType`（`Primary > Backup > TransitBackup`） |
| **`iroh`** | `src/socket/transports/relay.rs`<br>`src/socket/transports/relay/actor.rs` | 双 Home Relay 并行保活、`NON_HOME_INITIAL_CONNECT_TIMEOUT = 3s`、`RelayDialEvent` 上报、处理 `RelayTransit` 收发映射与对称回程 |
| **`iroh`** | `src/socket/remote_map.rs`<br>`src/socket/remote_map/remote_state.rs`<br>`src/socket/metrics.rs` | 实施 L1 亲和排序与 Happy Eyeballs、2.5s/全失败触发 L2 保底与 DNS 刷新、L2→L1 周期恢复探针及客户端指标 |

### 10.2 分阶段实施路线

1. **Milestone 1（Dual-Home 与非 Home 快速失败，无服务端改动）**：
   - 完成 `RelayConfig` 元数据、`net_report` 反亲和 Top-2 选路、`RelayActor` 双活保活、`NON_HOME_INITIAL_CONNECT_TIMEOUT = 3s` 与 `RelayDialEvent` 上报、以及发起端 Happy Eyeballs。
   - **可独立上线验证**：显著降低单台 Relay 故障及跨区单线抖动导致的 30s 超时问题。
2. **Milestone 2（`iroh-relay-v5` 显式下一跳转发与对称回程）**：
   - 完成 `v5` 帧扩展、`TransitData(0x18)` UDP 与 eBPF `pass_transit` 放行、`TransitManager` 骨干 QUIC Datagram 隧道池、客户端 `0x0002` 子网对称回程与三级 `BiasedRttPathSelector`、三级限速与优先级队列。
   - **可独立灰度验证**：打通“美↔中 L1 全阻断”时的 L2 专线无缝保底与 QNT 卸载。
3. **Milestone 3（三地 DNS 全量同步与全球灰度运营）**：
   - 上线 US / EU / CN 三地 `iroh-dns-server` 异步全量同步网关；
   - 基于 `tc netem` / `iptables` 模拟跨境阻断与高丢包完成压测，按灰度开关放量。

### 10.3 验收与故障注入测试矩阵

| 用例编号 | 故障注入 / 测试场景 | 预期行为与关键验收标准 |
| :--- | :--- | :--- |
| **T1** | **单台 `Relay_CN1` 进程被强杀或端口阻断** | CN Peer 仍在 `Relay_CN2` 在线；US Peer L1 Happy Eyeballs 400ms~1s 内自动切至 `Relay_CN2` 完成 1 跳建连，**不触发 L2** |
| **T2** | **US Peer 防火墙拦截对所有 CN Relay (`CN1`+`CN2`) 的 TCP/UDP，但 `US ↔ CN` 专线正常** | US Peer 2.5s~3s 内感知 L1 不可达并触发 L2；经 `Relay_US ══专线══ Relay_CN1` 建连成功；CN Peer 自动沿对称回程回复，业务 Stream/Datagram 正常 |
| **T3** | **双向严格隔离（US Peer 仅连 `Relay_US`，CN Peer 仅连 `Relay_CN`，双端互相屏蔽对方 Relay）** | 双方均仅通过各自本地 Home Relay 收发 `TransitData(0x18)`，端到端 QUIC + TLS 1.3 RPK 握手成功且持续稳定传输 |
| **T4** | **L2 建连后放开双端 UDP 直连（QNT 打洞测试）** | QNT 成功后 `BiasedRttPathSelector` 立即将流迁至 L0 直连 `Primary`，L2 退为 `Backup` 热备，专线带宽归零 |
| **T5** | **移除 L1 防火墙阻断后观察自愈** | 周期重探（120s）后自动打开 L1 `Backup` 路径并从 `TransitBackup` 平滑切回 L1，业务连接零断流 |
| **T6** | **跨境专线注入 220ms RTT + 3% 丢包 + 高水位限速** | 控制面与 `QUIC Initial` / `Handshake` / `QNT` 优先通过不被饿死；单客户端突发灌包触发 `per_client_transit_rx` 与 `TransitRateLimited`，不拖垮同节点单跳客户与单机 eBPF 快路径 |
| **T7** | **eBPF 与用户态混合验证（Linux ≥ 6.6）** | 同机房单跳 UDP 流量继续命中 `ebpf_fastpath_tx_packets_total`；`TransitData(0x18)` 递增 `ebpf_pass_transit_total` 并由用户态正确投递至骨干隧道，无错误计入 `ebpf_drop_malformed` 或 `CTRL_RATELIMIT_MAP` 误限速 |
| **T8** | **三地 DNS 不同步与切网场景** | US Peer 通过本地 US DNS 解析得到 CN Peer 双活记录；CN Peer 切换 Home Relay 后 2s 内 US / EU / CN 副本完成最终一致覆盖 |
