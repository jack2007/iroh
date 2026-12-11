# 全球多区域（美/欧/中）Dual-Home Relay 与跨中继专线保底转发架构设计

> **状态**：架构设计草案（面向实施评审）  
> **适用范围**：`iroh`、`iroh-relay`、`iroh-base`、`iroh-relay-ebpf-common`、`iroh-relay-ebpf`、`iroh-dns-server`、`dns-sync-gateway`（新增伴生服务）  
> **目标协议版本**：`iroh-relay-v4`（直接合入当前尚未部署的 `v4`，向下完全兼容 `v1` / `v2` / `v3`）  
> **基线版本**：当前仓库 `iroh 1.6.0` + `iroh-relay-v4` UDP 数据面与 Linux TC eBPF 快路径（参考 [`docs/iroh-system-architecture.md`](./iroh-system-architecture.md) 与 [`docs/udp-relay-ebpf-design.md`](./udp-relay-ebpf-design.md)）

---

## 1. 背景、全球运营场景与设计目标

### 1.1 全球运营拓扑与核心矛盾

在实际全球运营场景中，系统需要同时服务**美国（US）、欧洲（EU）、中国（CN）**三大区域的用户，并支撑高频跨洲 P2P 建连（典型如 **US Peer ↔ CN Peer**、**EU Peer ↔ CN Peer**、**US Peer ↔ EU Peer**）：

1. **三地独立集群规模与全互联私网**：在 US、EU、CN 分别部署 **4–8 台 `iroh-relay`**（全网共 **12–24 台**），每地同时部署本地化 `iroh-dns-server` 与同步网关。**所有集群 Relay 节点之间通过云企业网（CEN / CCN / BGP 跨境专线）实现任意节点三层私网直连互通**，无需经中间 Hub 多次跳转。
2. **跨境公网不可靠性**：
   - 受限于跨境公网路由抖动、防火墙策略、运营商 QoS 或单机/单线故障，**US Peer 在公网上直连 `Relay_CN` 经常出现超时或完全不可达**（反之 `CN Peer` 直连 `Relay_US` 亦然）。
   - 相比之下，客户端连向本区 Home Relay 极稳定，且服务器间三层跨境专线可控、低丢包。

### 1.2 现网源码行为与痛点分析

结合当前仓库 `iroh 1.6.0` 实现，存在三类明确缺口：

1. **单 Home Relay 脆弱性**：`net_report::Client::add_report_history_and_set_preferred_relay`（[`iroh/src/net_report.rs`](../iroh/src/net_report.rs)）仅选出单个 `Report.preferred_relay`（[`iroh/src/net_report/report.rs`](../iroh/src/net_report/report.rs)）。若该节点或对应公网线路发生局部阻断，远端发起拨号即直接失败。
2. **非 Home Relay 拨号失败黑盒盲等 30 秒**：
   - 在 [`iroh/src/socket/transports/relay/actor.rs`](../iroh/src/socket/transports/relay/actor.rs) 中，非 Home `ActiveRelayActor` 单次拨号超时为 `CONNECT_TIMEOUT = 10s`，失败后在本地无限指数退避（`10ms ~ 16s`），且 `HomeRelayWatch::set_status` 会静默过滤非当前 Home Relay 的状态更新。
   - `RelaySender::poll_send`（[`iroh/src/socket/transports/relay.rs`](../iroh/src/socket/transports/relay.rs)）入队即返回 `Ok(())`，导致 `RemoteStateActor` 与 `noq` 无法感知 `Relay_B` 不可达，只能白白等到 `QuicTransportConfig` 默认 `max_idle_timeout = 30s`（[`iroh/src/endpoint/quic.rs`](../iroh/src/endpoint/quic.rs)）超时失败。
3. **Shared-Nothing 无保底兜底**：[`iroh-relay/src/server/clients.rs`](../iroh-relay/src/server/clients.rs) 的 `Clients` 仅维护本机在线客户端映射，当美→中直拨 `Relay_CN` 失败时，本地 `Relay_US` 无法代为转发至 `Relay_CN`，导致建连彻底中断。

### 1.3 设计目标与非目标

#### 设计目标（L0 / L1 / L2 三层自动降级模型）

| 路径层级 | 路径形态 | 触发条件与目标 |
| :--- | :--- | :--- |
| **L0（最优卸载）** | **QNT 打洞直连 UDP** | 只要双端 NAT 允许，建连后由 QNT 自动探测升级至直连路径，**100% 卸载中继与跨境专线带宽** |
| **L1（常规主力）** | **Dual-Home 单跳直拨** | Peer B 同时注册并保活跨故障域主备 2 个 Home Relay；Peer A 就近/错峰直拨，单线或单机故障时 2~3s 内自动切备 |
| **L2（保底兜底）** | **原生显式下一跳直连 UDP 跨中继保底转发（`iroh-relay-v4`）** | 当 L1 主备 Relay 均不可达时，Peer A 复用已连好的 `Relay_US`，经一跳直连 `Relay_US ══专线UDP══ Relay_CN` 送达 Peer B，并严格保证对称回程 |

#### 非目标与已接受权衡

1. **不做全网 `EndpointId` Gossip 状态同步 Mesh**：传统全互联 Mesh（如 DERP Mesh）需要在所有中继节点间实时同步全网百万级节点在线位置，耦合高且破坏单区扩展性。本方案利用 **DNS/Pkarr 已告知目标所在 `Relay_B` URL** 这一前提，采用**显式下一跳（Explicit Next-Hop）**设计：任何 Relay 只需维护最多 12–24 台集群 Relay 的静态私网映射。
2. **仅面向 Relay 间三层直连，不做多跳 Hub 转发**：任意两台 Relay 间在私网三层直达，L2 逻辑转发严格等于 **1 跳骨干传输（Ingress Relay → Egress Relay）**，彻底消除中间 Hub 队列开销、TTL/跳数复杂性与多跳转发环路风险。
3. **L2 直接合入 `iroh-relay-v4`，不再新开 `v5`**：仓库内 [`ProtocolVersion::V4`](../iroh-relay/src/http.rs) 尚未正式发布部署，因此将跨中继中转帧直接并入 `iroh-relay-v4`，线上仅需保持对既有 `v1` / `v2` / `v3` 客户端的向下兼容。
4. **L2 跨境流走用户态直连 UDP 转发引擎，同区单跳继续保持单机 eBPF**：同机房单跳流量继续 100% 走 [`docs/udp-relay-ebpf-design.md`](./udp-relay-ebpf-design.md) 的 eBPF 内核直转；L2 跨境流量在 **Peer ↔ 本区 Relay** 段依然使用 `v4` UDP（零 TCP-over-TCP），在 eBPF 命中认证后 `TC_ACT_OK` 放行交由用户态引擎完成限速、MAC 签名与专线 UDP 直转。

---

## 2. 总体架构与全球部署拓扑

### 2.1 全球三区域全互联部署拓扑图

```mermaid
flowchart TB
    subgraph US["美国区域 US (4-8 台 Relay + DNS/SyncGW)"]
        US_PEER["US Peer (iroh::Endpoint)"]
        US_R1["US Relay 1 (id=101, us-west-az1)"]
        US_R2["US Relay 2 (id=102, us-east-az1)"]
        US_DNS["US DNS + dns-sync-gateway"]
    end

    subgraph EU["欧洲区域 EU (4-8 台 Relay + DNS/SyncGW)"]
        EU_R1["EU Relay 1 (id=201, eu-fra-az1)"]
        EU_R2["EU Relay 2 (id=202, eu-ams-az1)"]
        EU_DNS["EU DNS + dns-sync-gateway"]
    end

    subgraph CN["中国区域 CN (4-8 台 Relay + DNS/SyncGW)"]
        CN_PEER["CN Peer (iroh::Endpoint)"]
        CN_R1["CN Relay 1 (id=301, cn-bj-ct)"]
        CN_R2["CN Relay 2 (id=302, cn-sh-cu)"]
        CN_DNS["CN DNS + dns-sync-gateway"]
    end

    US_PEER <-->|"L0: QNT 打洞直连 UDP (成功后卸载 L1/L2)"| CN_PEER

    US_PEER <-->|"常驻 Home Relay (WSS + v4 UDP)"| US_R1
    US_PEER -.->|"L1 Primary 试拨 (失败 2.5~3s 切 L2)"| CN_R1
    US_PEER -.->|"L1 Backup 试拨 (Happy Eyeballs 400ms)"| CN_R2

    CN_PEER <-->|"Home Primary (WSS + v4 UDP)"| CN_R1
    CN_PEER <-->|"Home Backup (反亲和双活)"| CN_R2

    US_R1 <==>|"L2 骨干全互联专线: 直连 UDP + 16B BLAKE3 MAC"| CN_R1
    US_R1 <==>|"骨干直连 UDP"| CN_R2
    US_R1 <==>|"骨干直连 UDP"| EU_R1
    EU_R1 <==>|"骨干直连 UDP"| CN_R1

    US_DNS <-->|"SignedPacket 专线异步批量复制"| EU_DNS
    EU_DNS <-->|"SignedPacket 专线异步批量复制"| CN_DNS
    US_DNS <-->|"SignedPacket 专线异步批量复制"| CN_DNS
```

### 2.2 三层路径路由与成本特性矩阵

| 层级 | 路径标识 (`FourTuple` / `AddrKind`) | `BiasedRttPathSelector` 层级 | 数据面协议栈 | eBPF 快路径命中 | 首包额外握手开销 | 跨境专线成本 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **L0** | `Ip { remote, local }` | `Primary`（IPv6 享有 `3ms` 偏置） | 原生 UDP QUIC | 不经过 Relay | 无（建连后 QNT 打洞升级） | **0** |
| **L1** | `Relay { url, endpoint_id }` | `Backup` | Peer ↔ `Relay_B`（`v4` UDP / WS） | 若 A、B 均在 `Relay_B` 走单机 eBPF；否则单跳转发 | 需按需拨号 `Relay_B`（若尚未连接） | **0**（公网直连目标 Relay） |
| **L2** | `RelayTransit { ingress, egress, endpoint_id }` | `TransitBackup`（最低优先级） | Peer ↔ 本地 Relay（`v4` UDP/WS）+ Relay ↔ Relay（直连 UDP + 16B MAC） | 入口段放行后交用户态专线引擎 | **0 额外建连 RTT**（客户端与 Home Relay 常驻 + 骨干 UDP 无连接直转） | **高（严格限流 + 自动卸载）** |

### 2.3 Relay 间骨干全互联前提与防环约束

在 12–24 台 `iroh-relay` 的全局规模下，**任意两台 Relay 之间在私网 L3（CEN / VPC Peering / 跨境专线）可直接互通**，因此骨干层具备极简的拓扑结构：

1. **严格单跳直达，无 Hub 中转**：每台 Relay 持有同一份静态全量节点列表（`[[transit.peers]]`，最多 `11~23` 个远端 peer）。入口 Relay 根据客户端指定的目标 `dst_relay_id`，查表直接 `send_to(peer.backbone_addr)` 发出，逻辑与物理上均只有 **1 跳**。
2. **结构性零环路**：
   - 客户端在帧中**只允许填最终目标 `dst_relay_id`**，无任何中间路由字段；
   - 出口 Relay 收到任何骨干报文后，**严格断言 `hdr.dst_relay_id == self_relay_id`** 并仅查询本机 `Clients` 在线表；不匹配本机 ID 的报文直接丢弃并告警，**严禁任何 Relay 将骨干来包再次转发回骨干网**。
3. **极低运维复杂度**：无需维护多连接 QUIC 池状态、握手超时重连风暴或 Hub 拥塞收敛问题；全网 `N` 台节点间仅存在低频轻量的点对点 UDP `Ping/Pong` 保活探针（每节点 `23` 个目标 × `0.5 pps` ≈ `11.5 pps`）。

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
    /// 集群内全局唯一的 16-bit 节点 ID（用于 v4 显式下一跳与定长 UDP 头）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_id: Option<u16>,
    /// 区域标签，如 "us" / "eu" / "cn"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// 故障域标识（机房/可用区/运营商线路），如 "cn-bj-ct" / "cn-sh-cu" / "us-west-az1"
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
    L2_Connected --> L0_Direct: QNT 打洞成功 (L2 退为 TransitBackup 热备)
    L2_Connected --> L1_Connected: 后台周期重探 L1 单跳恢复并平滑迁移
```

**关键机制细节**：
1. **发起端亲和排序**：US Peer 收到 `[Relay_B1, Relay_B2]` 后，先对照本地 `RelayMap` 与最近 `net_report` 延迟：若其中一个位于本区（或 RTT 更低），优先将其排在第一位；否则按 `[Primary, Backup]` 原序。
2. **Happy Eyeballs 错峰**：先向排名第 1 的 Relay 发起按需拨号与 QUIC `Initial`；若在 `400ms`（`HAPPY_EYEBALLS_RELAY_DELAY`）内未建连成功或收到快速失败事件，立刻并行启动排名第 2 的 Relay，避免正常场景产生双倍连接和首包流量。
3. **非 Home 拨号独立超时与错误事件通道**：
   - 将非 Home `ActiveRelayActor` 的首次拨号超时设为 **`NON_HOME_INITIAL_CONNECT_TIMEOUT = 3s`**（Home Relay 保持 `10s`，避免刚启动弱网误判）。
   - 在 `RelayActor` 新增 `RelayDialEvent { url: RelayUrl, outcome: DialOutcome }` 广播通知给 `RemoteStateActor`：当发生 `TcpConnectRefused`、`NetworkUnreachable`、TLS/Auth 错误或超过 `3s` 超时，立即上报 `RemoteStateActor`。
4. **触发 L2 兜底与 DNS 刷新**：
   - 当 `RemoteStateActor` 观察到 L1 全部候选 `RelayUrl` 均返回 `DialError`，或从首次发送 QUIC `Initial` 起累计 `L2_FALLBACK_DELAY = 2.5s` 仍未收到对端响应且本地已有支持 L2 的 `v4` Home Relay 时：
     1. 并发触发一次后台 `AddressLookup` 刷新（防止 Peer B 刚切换 Home Relay 但本地缓存旧记录）；
     2. 立即构造 `Addr::RelayTransit { ingress: my_home_relay, egress: peer_primary_relay, endpoint_id }`，直接经本地 Home Relay 发送首包，不等待 30 秒 QUIC 超时。

---

## 4. 模块二：`iroh-relay-v4` 协议整合与扩展（兼容 `v1–v3`）

### 4.1 协议版本策略（直接合入 `v4`，不引入 `v5`）

由于当前仓库中的 `ProtocolVersion::V4`（[`iroh-relay/src/http.rs`](../iroh-relay/src/http.rs)）尚未正式发布与现网部署，本设计**将 L2 跨中继控制帧与 UDP `TransitData` 报文直接整合进 `iroh-relay-v4`**：

- 保持 `ProtocolVersion::ALL = &[Self::V4, Self::V3, Self::V2, Self::V1]` 不变，**不新增 `V5`**。
- **向下兼容矩阵（仅需兼容 `v1` / `v2` / `v3`）**：
  - **对 `v1` / `v2` / `v3` 客户端**：仅使用既有 WS 帧（`0..=13`）；服务端绝不向 `v1`–`v3` 客户端下发 `v4` UDP 会话帧（`14..=16`）或 L2 中转帧（`17..=23`）；若骨干有目标发往本机一个仅连 `v3` 及以下的接收端，出口 Relay 对其不可投递 L2 帧并计数丢弃（或仅保留单跳支持，强烈推荐全网升级至 `v4` 客户端以获得 L2 保底）。
  - **单机部署与全网部署无缝统一**：若服务端以 `v4` 运行但未启用 `[transit]` 模块，服务端仅不下发 `TransitDirectory`（或下发 `targets = []`），客户端自动视为当前 Relay 不具备跨区中转能力，其余 `v4` UDP 与 eBPF 行为完全一致。
  - **URL 绑定防重放延续**：`ProtocolVersion::binds_relay_url()` 对 `V4` 继续返回 `true`，`v4` 服务必须配置 `relay_urls`。

### 4.2 WebSocket 控制面与兜底数据面新增帧（`common.rs` / `relay.rs`）

在 [`iroh-relay/src/protos/common.rs`](../iroh-relay/src/protos/common.rs) 的 `FrameType`（当前已使用 `0..=16`，其中 `14..=16` 为 `v4` UDP 会话控制帧）中顺序追加以下 VarInt 帧类型，并在 [`iroh-relay/src/protos/relay.rs`](../iroh-relay/src/protos/relay.rs) 中实现编解码（控制帧使用 `postcard` 编码且携带 `Unknown(u32)` 前向兼容占位）：

| `FrameType` | ID | 方向 | 负载结构与用途 |
| :--- | :--- | :--- | :--- |
| `TransitDirectory` | `17` | Server → Client | 鉴权成功后由服务端下发本节点 `self_relay_id`、`max_transit_payload` 及当前可直达的远端目标 Relay 目录；支持专线探活状态变化时实时推送 |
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
    /// 当前经本地中继直达目标中继的骨干 UDP 探活是否可达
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
    /// 允许通过本节点直连转发的目标 Relay 列表
    pub targets: Vec<TransitTarget>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub enum TransitStatus {
    /// 目标 Relay 专线直连探活当前不可达（触发客户端切换另一条 L2 入口或上报错误）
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

### 4.3 `v4` UDP 数据面扩展：`TransitData`（`ver_type = 0x18`）与 L0/L1/L2 UDP 报文头部对照

为了便于核对 **L0（直连）**、**L1（单跳中继）**、**L2（跨中继保底）** 三层路径在 UDP 线缆上的报文封装差异，下面依次给出三者的完整报文头布局及横向核对表。

#### 1) L0：Peer ↔ Peer 直连 UDP 报文头（`0 字节` iroh 封装头）

在 [`iroh/src/socket/transports/ip.rs`](../iroh/src/socket/transports/ip.rs) 中，`IpSender::poll_send` 与 `IpTransport::poll_recv` 直接通过底层 `netwatch::UdpSocket`（`noq_udp`）收发原生 UDP 数据报，**零 iroh 自定义封装头（`0 B` 开销）**；ECN 直接承载于外层 IP 头（IPv4 TOS / IPv6 Traffic Class）。

稳态通信时的 **L0 QUIC Short Header (1-RTT)** 与握手期 **Long Header** 如下（全由 `noq` 按 RFC 9000 / RFC 9001 生成，QNT 打洞探测帧 `PATH_CHALLENGE` 等直接位于加密 QUIC 帧内部）：

```text
L0 稳态直连 UDP 线缆布局（IPv4/IPv6 + UDP + RFC 9000 1-RTT Short Header，无 iroh 封装头）
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|          IPv4 (20B) / IPv6 (40B) + UDP Header (8B)            |  外层 L3/L4 头
|        (ECN 位由操作系统通过 IP_TOS / IPV6_TCLASS 承载)        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|0|1|S|R|R|K|P P|   DCID (Destination Connection ID, 0..20B,     |  QUIC Short Header
+-+-+-+-+-+-+-+-+   noq 默认 8B，首字节 bit7=0 表示 Short)      |  （无 magic/session_id）
|                       Packet Number (1..4B)                   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|       Protected Payload (加密 QUIC 帧 + 16B AEAD Auth Tag)     |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

注：QUIC Initial/Handshake 等 Long Header 首字节 bit7=1：
[1|1|T T|X X X X][Version 4B][DCID Len + DCID][SCID Len + SCID][Token/Len][PN][AEAD Payload]
```

#### 2) L1：Peer ↔ Relay 单跳 `v4` UDP `Data` 报文头（`ver_type = 0x11`，`40 字节`固定头）

在 [`iroh-relay/src/protos/udp.rs`](../iroh-relay/src/protos/udp.rs) 中，既有的 `v4` 单跳中继数据报文（`UdpDataHeader`）携带固定 **40 字节** 头部（`DATA_HEADER_LEN = 40`，`DEFAULT_MAX_UDP_PAYLOAD = 1280`，线缆 UDP 载荷上限 `1320 B`）：

```text
L1 单跳中继 UDP 线缆布局（Peer <-> Home/Target Relay，`ver_type = 0x11`，40B 头）
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  magic=0x49   | ver_type=0x11 |      ecn      |   flags (0)   |  [0..4]
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        session_id (u32 BE)                    |  [4..8]
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                                                               +
|                   endpoint_id (32 bytes)                      |  [8..40]
+                  上行: dst_endpoint_id                        +
|                  下行: src_endpoint_id                        |
+                                                               +
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                内层加密 QUIC Datagram Payload                  |  [40..40+N]
|              (1 <= N <= DEFAULT_MAX_UDP_PAYLOAD=1280)         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- **上行/下行原地改写**：Peer 发送上行包时填自己的 `session_id` 与目标 `dst_endpoint_id`；Relay（或 Linux TC eBPF 快路径 `rewrite_data_header_in_place`）查到对端后，**长度保持 40B 不变，仅原地覆写 `session_id` 为目标会话 ID、`endpoint_id` 为来源 `src_endpoint_id`（并按需更新 CE `ecn`）**直接转发。

#### 3) L2：跨中继专线保底 UDP 报文头（接入段 `0x18` `44 字节` + 骨干段 `0x21` `88 字节`）

为了确保 L2 保底流量在 **Peer ↔ 本地 Home Relay** 段依然走裸 UDP、**彻底避免 TCP-over-TCP**，在 [`iroh-relay/src/protos/udp.rs`](../iroh-relay/src/protos/udp.rs)（`UDP_WIRE_VERSION = 1`）扩展 `msg_type = 0x8`（`VER_TYPE_TRANSIT_DATA = 0x18`），在 L1 的 `40B` 基础上仅增加 `[8..12]` 4 字节（`peer_relay_id` + `reserved`），形成固定 **44 字节** 头部；而 Relay 间跨区骨干段（详见 §5.2）则使用 **88 字节** 固定头的 `BackboneData(0x21)`：

```text
L2 接入段 UDP 线缆布局（Peer <-> 本地 Home Relay，`ver_type = 0x18`，44B 头）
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
|                 (1 <= N <= max_transit_payload=1240)          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

**字段与 eBPF 共存规则**：
- **上行（Peer A → `Relay_US`）**：`session_id` 为 Peer A 在 `Relay_US` 的 UDP 会话 ID，`peer_relay_id` 为目标 `Relay_CN` 的 `relay_id`，`endpoint_id` 为 `Peer_B`。
- **下行（`Relay_CN` → Peer B）**：`session_id` 为 Peer B 在 `Relay_CN` 的 UDP 会话 ID，`peer_relay_id` 为来源 `Relay_US` 的 `relay_id`，`endpoint_id` 为 `Peer_A`。
- **与现有 Linux TC eBPF 快路径无缝共存**（[`iroh-relay-ebpf/src/common.h`](../iroh-relay-ebpf/src/common.h)、[`iroh-relay-ebpf/src/relay_tc.bpf.c`](../iroh-relay-ebpf/src/relay_tc.bpf.c)、[`iroh-relay-ebpf-common/src/lib.rs`](../iroh-relay-ebpf-common/src/lib.rs)）：
  1. 在 `common.h` 与 `iroh-relay-ebpf-common` 中新增 `UDP_TYPE_TRANSIT_DATA = 0x8`，并在 `FastpathMetrics` 新增 `pass_transit: u64`（结构体大小从 112B 增至 120B，同步更新 `_Static_assert`）。
  2. 在 `relay_tc.bpf.c` 第 4 步查 `SESSION_MAP` 命中之后、且在进入 `CTRL_RATELIMIT_MAP`（控制包 50 pps 限速表）**之前**，单独处理 `msg_type == UDP_TYPE_TRANSIT_DATA`：
     - 校验 `!(session->flags & SESSION_FLAG_UNBOUND)`（未完成两步绑定的会话禁止发中转数据）；
     - 校验 `udp_payload_len >= TRANSIT_DATA_HEADER_LEN + 1`（`44 + 1 = 45B`）；
     - 递增 `m->pass_transit += 1` 并直接返回 `TC_ACT_OK` 交用户态 `UdpRelaySender` 慢路径处理（**不进 50 pps 控制包限速表**，由用户态执行完整的源地址校验、跨境令牌桶限速、MAC 签名与专线 UDP 直转）。
  3. 长度兼容：`44 + max_transit_payload(1240) = 1284 <= max_wire_udp_payload(1320)`，直接通过 eBPF 第 3 步 `RelayEbpfConfig::max_udp_payload` 线缆长度校验，不需放宽现有单机 eBPF 上限。
  4. **严格 MTU 保护**：客户端在 L2 `UdpActive` 状态下，单包内层载荷超过 `max_transit_payload`（默认 `1240`）时，同样**直接丢弃并计入 `relay_udp_packets_dropped_mtu`**，严禁静默回落 WS。

#### 4) L0 / L1 / L2 UDP 报文头部横向核对表

| 核对维度 | L0：Peer ↔ Peer 直连 | L1：Peer ↔ Relay 单跳 (`0x11`) | L2 接入段：Peer ↔ Home Relay (`0x18`) | L2 骨干段：Relay ↔ Relay (`0x21`, 见 §5.2) |
| :--- | :--- | :--- | :--- | :--- |
| **iroh 附加头部长度** | **`0 B`**（裸标准 QUIC 报文） | **`40 B`** | **`44 B`**（仅在 L1 基础上 +4B） | **`88 B`**（72B 路由头 + 16B MAC；`auth_mode="none"` 为 `72 B`） |
| **`magic` / `ver_type`** | 无（首字节为 RFC 9000 QUIC Flags） | `0x49` / `0x11` | `0x49` / `0x18` | `0x49` / `0x21` |
| **会话与路由标识字段** | 仅 QUIC `DCID`（默认 `8 B`） | `session_id(4B)` + `endpoint_id(32B)` | `session_id(4B)` + `peer_relay_id(2B)` + `reserved(2B)` + `endpoint_id(32B)` | `flags(1B)` + `key_id(1B)` + `src/dst_relay_id(4B)` + `src/dst_endpoint_id(64B)` |
| **ECN 承载方式** | 外层 IP TOS / Traffic Class | `hdr[2]` `ecn` 字节 | `hdr[2]` `ecn` 字节 | `hdr[2]` `flags` bit 1..2（并还原至下行 `hdr[2]`） |
| **外层鉴权与防伪造** | 内层 QUIC AEAD + TLS 1.3 RPK | `SESSION_MAP` 源五元组绑定 + 覆写 `src_endpoint_id` | `SESSION_MAP` 绑定 + 入口强制覆写 `src_endpoint_id` | **16B BLAKE3-Keyed MAC** + `(src_ip, src_relay_id)` 绑定 + 安全组 |
| **eBPF 快路径处理** | 不经过 Relay | **TC eBPF 内核原地改头直转** | TC eBPF 鉴权/校验后 `TC_ACT_OK` 放行用户态（跳过 50pps 限速） | 用户态私网直转（定长头保留后续 XDP/TC 加速空间） |
| **内层 QUIC 载荷上限** | 跟随路径 MTU 探测（典型 `<= 1200..1452 B`） | **`1280 B`**（`DEFAULT_MAX_UDP_PAYLOAD`） | **`1240 B`**（`max_transit_payload`） | **`1240 B`**（`max_transit_payload`） |
| **线缆 UDP 载荷总长上限** | `= 内层 QUIC 报文长度` | **`1320 B`** | **`1284 B`**（`<= 1320 B` 直接过 eBPF 长度校验） | **`1328 B`**（无 MAC 时 `1312 B`） |
| **外层 IP/UDP 总长（IPv4 / IPv6）** | QUIC 长 + `28 B` / `48 B` | `<= 1348 B` / `1368 B` | `<= 1312 B` / `1332 B` | `<= 1356 B` / `1376 B`（1420B 隧道下亦零分片） |

---

## 5. 模块三：Relay 间直连 UDP + 16B MAC 骨干转发引擎

### 5.1 骨干传输协议选型：为何选用“直连 UDP + 16B 轻量 MAC”而非 QUIC + mTLS

既然前提已明确为 **（1）内层 Peer QUIC 载荷已由端到端 TLS 1.3 RPK 强加密**，且 **（2）12–24 台 Relay 间通过 CEN/私网三层全互联直连**，骨干传输协议采用**直接 UDP 转发 + 16B BLAKE3-Keyed MAC + 私网安全组白名单**，其架构优势显著优于“QUIC + RFC 9221 Datagram + mTLS”：

| 对比维度 | QUIC + RFC 9221 Datagram + mTLS | 直接 UDP 转发 + 16B BLAKE3 MAC + 安全组（本方案） |
| :--- | :--- | :--- |
| **加解密开销** | 内外双层 TLS 1.3/AEAD 对全包做两次加密解密，浪费高频包 CPU | **载荷零二次加密**，仅对明文路由头与载荷做单次 `BLAKE3-keyed` 认证（单核数 GB/s 吞吐），亦支持底层已有 WireGuard/IPsec 时切为 `auth_mode = "none"` |
| **拥塞控制耦合** | 外层 QUIC 拥塞控制容易与内层 Peer `noq` 拥塞控制产生嵌套振荡 | 无外层拥塞控制干扰，**完全交由入口显式三级令牌桶限速治理**，端到端 QUIC 拥塞信号（丢失/ECN）原样透传 |
| **连接与状态维护** | 需维护全互联 QUIC 多连接池、TLS 握手状态与重连风暴控制 | **无连接状态**，单私有 UDP 端口配合 `SO_REUSEPORT` 多 worker 即插即用，启停毫秒级就绪 |
| **MTU 封装开销** | 72B 头 + ~30B QUIC Short Header/Frame/AEAD ≈ 102B | **88B 固定头（含 16B MAC）**，比 QUIC 节省 ~14B 且长度固定定长对齐 |
| **外层路由头防伪造** | 依赖 mTLS 双向证书 | **16B BLAKE3-Keyed MAC + `(src_ip, src_relay_id)` 源绑定 + VPC 安全组白名单**，同样彻底杜绝私网伪造注入与 `transit_sent_to` 污染 |
| **未来内核加速** | 难以在内核 eBPF 中实现 QUIC 加解密 | 报文结构定长对称，**保留未来将跨区骨干直转下沉至 Linux TC/XDP eBPF 的演进空间** |

### 5.2 骨干 UDP 线缆格式、密钥轮换与全链路 MTU 预算

骨干端口建议独立绑定在内网专线网卡上（默认 `9443/UDP`），与公网客户端端口完全物理/安全组隔离，协议版本号 `backbone_ver = 1`，共享仓库复用魔数 `magic = 0x49`。

#### 1) 骨干数据包 `BackboneData`（`ver_type = 0x21`，88 字节固定头）

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  magic=0x49   | ver_type=0x21 |     flags     |    key_id     |  [0..4]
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
|                                                               |
+                   mac (16 bytes, BLAKE3-keyed)                +  [72..88]
|      auth_mode="blake3_mac16" 时携带; "none" 时省略此 16B       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|              内层 Peer QUIC Datagram Payload                  |  [88..88+N]
|                 (1 <= N <= max_transit_payload)               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

**头部字段定义**：
- `ver_type`：高 4 位版本 `0x2`（Backbone v1），低 4 位消息类型 `0x1`（Data）。
- `flags`：
  - `bit 0` (`MAC_PRESENT = 0x01`)：`1` 表示携带 `[72..88]` 共 16B MAC；`0` 表示 `auth_mode = "none"`，载荷紧随 `[72..]` 之后（需配置允许无 MAC 才接收）。
  - `bit 1..2`：承载 ECN 值（`00`..`11`），由出口 Relay 填入下行 `TransitData(0x18)` 或 WS 帧的 `ecn` 字段，完整保留端到端 L4S/ECN 拥塞信号。
  - `bit 3` (`HIGH_PRIO = 0x08`)：标识该报为 QUIC 短包控制面/QNT 小包（<= 320B），供收发队列统计或区分。
- `key_id`（`u8`）：指定本次签名使用的 256-bit 预共享密钥槽位号（`0..=255`），用于零中断平滑密钥轮换。
- `mac`（`16 bytes`）：使用 `blake3::Hasher::new_keyed(&psk_32b)`，依次 feed 固定域分离前缀 `b"iroh-relay-backbone-v1-data"`、前置头 `hdr[0..72]`、以及内层载荷 `payload[..N]`，取摘要前 **16 字节** 并做恒定时间比对（`constant_time_eq`）。对已加密的 QUIC 载荷同时做完整报文 MAC 也可抵御私网中篡改篡写攻击。

#### 2) 骨干轻控制包（复用同一 UDP 端口，`ver_type = 0x22..=0x25`）

由于不再使用 QUIC Control Stream，跨中继的探活与状态同步复用同一 `9443/UDP` 端口，全部控制包携带 **`timestamp_ms`（`u64 BE`）与 16B BLAKE3 MAC（域前缀 `b"iroh-relay-backbone-v1-ctrl"`）**，接收端校验 `|now_ms - timestamp_ms| <= 30_000`（`30s` 防重放时间窗）：

| `ver_type` | 类型名称 | 固定总长 | 负载布局（在 8B 公共头 `[magic][ver_type][flags][key_id][src_relay_id][dst_relay_id]` 之后） | 用途与语义 |
| :--- | :--- | :--- | :--- | :--- |
| `0x22` | `BackbonePing` | `40 B` | `timestamp_ms(8B)` + `seq(8B)` + `mac(16B)` | 每 **`2s`**（`BACKBONE_PING_INTERVAL`）向全量 peer 各发 1 个；连续丢失 **3 次（`6s`）** 标记 `reachable = false` 并下发增量 `TransitDirectory`；连续成功 **2 次** 恢复 `reachable = true` |
| `0x23` | `BackbonePong` | `44 B` | `echo_timestamp_ms(8B)` + `echo_seq(8B)` + `load_pct(1B)` + `disabled(1B)` + `reserved(2B)` + `mac(16B)` | 立即回包并测量骨干专线 RTT（上报 Prometheus `backbone_rtt_ms`）与对端运维熔断开关状态 `disabled` |
| `0x24` | `BackboneEndpointGone` | `96 B` | `timestamp_ms(8B)` + `endpoint_id(32B)` + `target_endpoint_id(32B)` + `mac(16B)` | 出口 Relay 在目标离线时触发，通知入口 Relay 向源客户端下发 `TransitEndpointGone(22)`；本身属缓存加速清理（客户端亦有 15s/30s 路径超时兜底），无需可靠重传 |
| `0x25` | `BackboneEndpointNotFound` | `96 B` | `timestamp_ms(8B)` + `src_endpoint_id(32B)` + `dst_endpoint_id(32B)` + `mac(16B)` | 出口 Relay 查不到目标在线连接时回推（按三元组做 `2s` 冷却限频），通知入口向源客户端发送 `TransitStatus::TargetEndpointNotFound` |

#### 3) 零中断 `key_id` 密钥轮换流程
1. 配置 `[[transit.keys]]` 允许同时挂载多个密钥（`key_id` 不同）并指定唯一 `active = true` 发送槽位；
2. 轮换时分为三步（全程零丢包、无需同时重启全网）：
   - **Step A**：在全网 12–24 台 Relay 配置中追加新密钥 `{ key_id = 2, active = false, secret_file = "..." }`，发送 `SIGHUP` 热加载，使其可**验签** `key_id = 1` 与 `key_id = 2`；
   - **Step B**：将所有节点配置调整为 `{ key_id = 2, active = true }` 并 `SIGHUP`，全网切换使用 `key_id = 2` 签名；
   - **Step C**：等待 1 分钟后下线旧密钥 `key_id = 1`。

#### 4) 全链路 MTU 预算表（确保 1200B QUIC `Initial` 零分片）

| 传输段 | 内层载荷上限 | 封装头开销 | 外层 IP/UDP 总长（IPv4） | 外层 IP/UDP 总长（IPv6） |
| :--- | :--- | :--- | :--- | :--- |
| **Peer ↔ 本地 Relay (`v4` UDP)** | `1240 B`（完整覆盖 1200B QUIC Initial） | `44 B` (`TransitData`) | `1240 + 44 + 28 = 1312 B` | `1240 + 44 + 48 = 1332 B` |
| **Relay ↔ Relay（骨干直连 UDP + 16B MAC）** | `1240 B` | `88 B`（72B 路由头 + 16B MAC） | `1240 + 88 + 28 = 1356 B` | `1240 + 88 + 48 = 1376 B` |

> 全链路外层 IP/UDP 包长均控制在 **1376 B 以内**（IPv4 专线仅 **1356 B**），即使底层云专线使用 WireGuard（`1420 B`）或 VXLAN/GRE（`1450 B`）封装，**全链路依然 100% 零分片**。

### 5.3 服务端直连转发引擎 `TransitManager` 设计

在 `iroh-relay/src/server/` 下新增 `transit/` 子模块（核心结构体 `TransitManager` 挂载于 `Clients` / `Server`，独立于公网业务绑定 `backbone_bind_addr`，支持 `worker_threads` 个 `SO_REUSEPORT` UDP 收发协程）。由于去掉了 Hub 多跳转发，节点角色严格简化为 **Ingress（入口）** 与 **Egress（出口）**：

#### 1) 入口节点处理流程（Ingress，如 `US Relay 1`, `relay_id = 101`）
1. **强制来源鉴权**：从已通过签名认证的本机客户端会话提取 `src_endpoint_id`（`UdpSessionEntry.endpoint_id` 或 WS `Client.endpoint_id()`）与本机 `self_relay_id`，**绝对不信任客户端包内任何自报来源字段**。
2. **目标直达校验**：
   - 检查 `dst_relay_id != self_relay_id`（同节点转发拒绝走 L2）且 `dst_relay_id` 存在于静态 `[[transit.peers]]` 表中，且当前探活 `reachable == true`、对端 `disabled == false`；否则回推限频的 `TransitStatus::TargetRelayUnreachable`（或 `TransitDisabled`）。
   - 检查该客户端是否具备跨区中转权限。
3. **三级限速与双优发送（详见 §8.2）**：依次校验“单客户端跨境令牌桶”与“目标区域对出口总令牌桶”，超限直接丢包并按连接至多通知一次 `TransitStatus::TransitRateLimited`。
4. **签名并直连 `send_to`**：
   - 构造 88B `BackboneData(0x21)` 包头，使用当前 `active` `key_id` 计算 16B BLAKE3-keyed MAC，直接调用骨干 UDP socket `send_to(peer.backbone_addr)` 发出（**直连一跳到达 `dst_relay_id`**，若内核 UDP 缓冲满直接丢包并计数，绝不反压本机常规单跳客户）。

#### 2) 出口节点处理流程（Egress，如 `CN Relay 1`, `relay_id = 301`）
1. **源地址绑定与安全校验**：
   - 收到骨干 UDP 包后，首先校验报文长度与 `magic = 0x49`；
   - 按 `hdr.src_relay_id` 查询静态配置 `peers`，校验 **UDP 来源 IP 必须等于 `peer.backbone_addr.ip()`**（防止私网任意主机 IP 欺骗），随后使用对应 `hdr.key_id` 做恒定时间 **16B BLAKE3 MAC 校验**；未通过立即丢弃并计入 `relayserver_backbone_mac_invalid_total`。
2. **严格终止原则（结构性防环）**：
   - 校验 **`hdr.dst_relay_id == self_relay_id`**；若不相等说明路由配置错乱或恶意注入，**直接丢弃并告警，严禁回注骨干网**。
3. **双通道透明投递（UDP 优先 / WS 兜底）**：
   - **仅查本机 `Clients` 在线表**（[`iroh-relay/src/server/clients.rs`](../iroh-relay/src/server/clients.rs)）：
   - 若目标 `dst_endpoint_id` 在本机且已绑定活跃 `v4` UDP（`client.active.udp_target()` 存在）：
     - 校验 `payload.len() <= max_transit_payload`；
     - 构造 44B `TransitData(0x18)` 头（`session_id = target.session_id`，`peer_relay_id = hdr.src_relay_id`，`endpoint_id = hdr.src_endpoint_id`），通过 `UdpRelaySender::try_send_to` 下发；
     - 在 `Clients` 中登记跨区通知关系：`transit_sent_to[dst_endpoint_id].insert((hdr.src_relay_id, hdr.src_endpoint_id))`。
   - 若目标仅处于 WS 状态或未启用 UDP：
     - 发送 `RelayToClientMsg::TransitDatagrams { src_relay_id: hdr.src_relay_id, remote_endpoint_id: hdr.src_endpoint_id, datagrams }`（帧 `20/21`）；若目标客户端为 `v3` 及以下旧版本不支持 L2 帧，则计数并丢弃。
4. **离线与下线联动通知**：
   - **投递时目标不在线**：按 `(src_relay_id, src_endpoint_id, dst_endpoint_id)` 做 `2s` 冷却限频，经骨干 UDP 回传 `BackboneEndpointNotFound(0x25)`，入口 Relay 据此向源客户端发送 `TransitStatus::TargetEndpointNotFound`。
   - **目标后续主动断开（`Clients::unregister`）**：清理 `transit_sent_to[dst_endpoint_id]`，按 `src_relay_id` 聚合后经骨干 UDP 回推 `BackboneEndpointGone(0x24)`，由入口 Relay 转为 `RelayToClientMsg::TransitEndpointGone(22)` 下发源客户端清理路径缓存。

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
    /// L2: 跨区专线直连转发 RelayTransit 路径（严格最低优先级）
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

    Note over A,B: 前置: A 连在 Relay_US (v4)，B 双活连在 Relay_CN1/CN2 (v4)
    A->>A: 解析 CN DNS 得到 Peer B [Relay_CN1, Relay_CN2]
    A--xR_CN: 1. L1 Happy Eyeballs 试拨 Relay_CN1/CN2 (失败 / 超 2.5s)
    A->>A: RemoteStateActor 注入 Addr::RelayTransit(ingress=Relay_US, egress=Relay_CN1, B)

    Note over A,B: L2 跨区专线一跳转发建连
    A->>R_US: 2. UDP TransitData(0x18, dst_relay=301, dst=B, QUIC Initial)
    R_US->>R_US: 鉴权 src=A, 查白名单, 扣减令牌桶, 算 16B BLAKE3 MAC, 封装 88B 骨干头
    R_US->>R_CN: 3. 骨干直连 UDP BackboneData(0x21, src=101, dst=301, A->B)
    R_CN->>R_CN: 校验源IP + 16B MAC + dst==301, 查 Clients[B], 登记 transit_sent_to
    R_CN->>B: 4. UDP TransitData(0x18, src_relay=101, src=A, QUIC Initial)

    Note over B: 对称回程自动绑定 (零额外配置)
    B->>B: RelayTransport::poll_recv 映射为 RelayTransitMappedAddr(ingress=Relay_CN1, egress=Relay_US, A)
    B->>R_CN: 5. noq 向该 MappedAddr 回复 QUIC Handshake -> TransitData(dst_relay=101, dst=A)
    R_CN->>R_US: 6. 骨干直连 UDP BackboneData(0x21, src=301, dst=101, B->A)
    R_US->>A: 7. UDP TransitData(0x18, src_relay=301, src=B)
    A<<-->>B: 8. 端到端 QUIC + TLS 1.3 RPK 双向认证完成 (L2 路径稳定可用)

    Note over A,B: 后续后台升级与自愈
    A<<-->>B: 9. 经 L2 通道执行 QNT 候选交换与并发打洞
    alt 直连打洞成功 (L0)
        A->>B: 10a. 直连路径设为 Available, L2 退为 TransitBackup 热备
    else 周期重探 L1 单跳恢复
        A->>B: 10b. Multipath 打开 L1 路径，自动切回 L1 释放专线
    end
```

### 6.4 L2 → L1/L0 后台自愈与专线卸载

在 [`iroh/src/socket/remote_map/remote_state.rs`](../iroh/src/socket/remote_map/remote_state.rs) 中：
1. **QNT 优先卸载（L2 → L0）**：L2 建连瞬间与正常连接一样执行 `update_qnt_candidates` 与 `initiate_nat_traversal_round()`；一旦直连 UDP 建立，`BiasedRttPathSelector` 立即将其切为主路径，L2 降为 `TransitBackup` 热备（仅保活、零业务流量）。
2. **L1 周期性低频恢复（L2 → L1）**：当连接长时间停留在 L2（双端严格 NAT 无法打洞）时，按较低频率（如每 `120s`）对目标的 L1 单跳 Relay 发起一次探测；若跨境公网抖动恢复，客户端侧调用 `conn.open_path_ensure(...)` 验证通过后由 `BiasedRttPathSelector` 自动从 `TransitBackup` 切回 `Backup`，主动释放昂贵专线。

---

## 7. 配套设计：三地 `iroh-dns-server` 与 `dns-sync-gateway` 全量同步架构

### 7.1 现网 DNS 架构约束与必须规避的源码陷阱

结合 [`docs/iroh-system-architecture.md`](./iroh-system-architecture.md) 第 4.1 节与仓库源码审查，全球三地部署 DNS/Pkarr 服务时必须直面以下四项既有事实：

1. **单机存储与接口边界**：[`iroh-dns-server/src/store/signed_packets.rs`](../iroh-dns-server/src/store/signed_packets.rs) 采用本地嵌入式 `redb` 数据库（`<data_dir>/signed-packets-1.db`），含主表 `signed-packets-1`（`[u8; 32] -> <8B last_seen><SignedPacket bytes>`）和过期索引多值表 `update-time-1`（默认 7 天过期淘汰）；[`iroh-dns-server/src/dns.rs`](../iroh-dns-server/src/dns.rs) 明确配置 **`AxfrPolicy::Deny`**（禁止标准 DNS AXFR 区域传送）；[`iroh-dns-server/src/http/pkarr.rs`](../iroh-dns-server/src/http/pkarr.rs) 对 `PUT /pkarr/{key}`（最大载荷 `968 B`）入库后返回 `204 No Content`。
2. **天然支持无锁最终一致幂等写入**：`SignedPacket` 携带发布端 Ed25519 签名与单调微秒时间戳，`SignedPacketStore::upsert` 严格检查 **`existing.more_recent_than(&packet)`**——如果远端先收到更新的包，延迟到达的旧包会被静默丢弃（返回 `updated = false` 且仍返回 `204`），因此跨区同步无需分布式事务或 Raft 强一致锁。
3. **跨洋查不到问题**：当 `mainline.enabled = false` 时，`GET /pkarr/{key}` 与 DNS 查询仅查询本机 `redb`，若不进行三地全量复制，US Peer 将查不到只发布在 CN 的节点。
4. **关键限流陷阱（源码已证实）**：在 [`iroh-dns-server/src/http/rate_limiting.rs`](../iroh-dns-server/src/http/rate_limiting.rs) 中，`pkarr_put_rate_limit` 默认模式为 `RateLimitConfig::Simple`，使用 `governor` 为每个源 IPv4（或 IPv6 `/64`）设置极严格的令牌桶（**`burst_size(2)`、`per_second(4)`，连续第 3 次突发请求即返回 `429 Too Many Requests`**）。
   - 如果把反向代理/同步网关放在 `iroh-dns-server` 前方却未关闭其内置限流，所有来自 `127.0.0.1` 的本机写流量和来自对端区网关的批量同步请求会瞬间共享这 1 个桶并被 **429 大量拒绝**！
   - **正确做法**：`iroh-dns-server` 本身 HTTP 仅监听 **`127.0.0.1:8080`**（纯回环内网）并显式配置 **`pkarr_put_rate_limit = "disabled"`**；公网客户端限流统一上移到前置网关 `dns-sync-gateway` 的公网 `:443` 入口执行。

### 7.2 三地协同拓扑、流量分工与时序图

每台 DNS 机器同机共置一对进程：`dns-sync-gateway`（对外代理 HTTPS + 对内做跨境异步全量复制） + `iroh-dns-server`（专注本地 `redb` 存储 + 对外提供高并发 `:53` UDP/TCP 权威 DNS 解析）。若单区部署主备 2 台 DNS（如 `dns-us-1` 与 `dns-us-2`），彼此之间亦作为平等对等节点纳入全互联复制清单。

| 流量类型 | 端口与协议 | 终端处理进程 | 说明 |
| :--- | :--- | :--- | :--- |
| **公网权威 DNS 解析（`TXT`）** | 公网 `IP:53` (UDP/TCP) | `iroh-dns-server` 直接响应 | 无网关转发损耗，直接读本机 `redb` 内存映射，微秒~毫秒级返回 |
| **公网 Pkarr 发布与 DoH 查询** | 公网 `IP:443` (HTTPS) | `dns-sync-gateway` | 承接 `PUT /pkarr/{key}`、`GET /pkarr/{key}`、`/dns-query`；执行 TLS 终结、IP 限流、签名前置校验与异步扇出 |
| **区内外同步复制** | 专线私网 `IP:8443` (HTTPS+mTLS) | `dns-sync-gateway` 互通 | 走三地跨境 CEN 私网；承载批量复制 `POST /internal/v1/pkarr/batch`、增量反熵 `GET /internal/v1/snapshot` |
| **本地网关落盘回写** | 回环 `127.0.0.1:8080` (HTTP) | `dns-sync-gateway` → `iroh-dns-server` | 无 `429` 限流，复用 HTTP/1.1 Keep-Alive 本地回环长连 |

```mermaid
sequenceDiagram
    participant P as "CN Peer (PkarrPublisher)"
    participant GW_CN as "CN dns-sync-gateway (:443 / :8443)"
    participant DNS_CN as "CN iroh-dns-server (127.0.0.1:8080)"
    participant WAL as "CN 本地持久化 WAL (redb)"
    participant GW_US as "US dns-sync-gateway (:8443)"
    participant DNS_US as "US iroh-dns-server (127.0.0.1:8080)"

    P->>GW_CN: 1. HTTPS PUT /pkarr/{z32} (SignedPacket <= 968B)
    GW_CN->>GW_CN: 2. 限流校验 + SignedPacket::from_relay_payload 验签
    GW_CN->>DNS_CN: 3. 同步转发 PUT http://127.0.0.1:8080/pkarr/{z32} (超时 1s)
    DNS_CN-->>GW_CN: 204 No Content
    GW_CN->>WAL: 4. 追加写入本地 WAL 并按 z32_key 合并覆盖旧版本
    GW_CN-->>P: 5. 立即返回 204 No Content (不等待跨洋同步)

    loop 独立异步 Worker (每 50ms 或满 100 条批量刷出)
        WAL->>GW_US: 6. 专线 POST https://10.10.2.11:8443/internal/v1/pkarr/batch (X-Sync-Hop: 1)
        GW_US->>GW_US: 7. mTLS 鉴权 + 验签 + 识别 X-Sync-Hop: 1 (禁止再扇出回环)
        GW_US->>DNS_US: 8. PUT http://127.0.0.1:8080/pkarr/{z32} (more_recent_than 幂等写入)
        DNS_US-->>GW_US: 204 No Content
        GW_US-->>WAL: 9. 200 OK (推进 US 目标游标 ack_seq)
    end
```

### 7.3 网关写入路径与防回环机制（Write Path）

当 `dns-sync-gateway` 在公网 `:443` 收到客户端 `PUT /pkarr/{key}` 时，严格执行以下步骤：

1. **前置限流与边界校验**：
   - 在 `:443` 按真实源客户端 IPv4（或 IPv6 `/64`）执行令牌桶限流（例如每秒 4 次、突发 8 次，远超正常 `5 分钟` 重发布频率且防止恶意刷库）；
   - 校验 `key` 为合法 `z-base-32` 编码且 `body.len() <= 968`；直接调用 `iroh_dns::pkarr::SignedPacket::from_relay_payload(&pubkey, &body)` 完成 **Ed25519 验签**——**非法签名直接返回 `400 Bad Request`，绝不进入本地库或跨区同步队列**。
2. **同步本地落盘后快速响应客户端**：
   - 同步向 `http://127.0.0.1:8080/pkarr/{key}` 发起 `PUT`（连接池复用，超时 `1s`）；
   - 收到 `204` 后立即向内部 WAL 持久化一条 `{ seq, z32_key, timestamp_us, raw_body }`；
   - 随后立刻向客户端返回 **`204 No Content`**。客户端上线速度仅受本地单机耗时影响（`< 5ms`），绝不因跨洋专线抖动而阻塞或重试风暴。
3. **按 Key 合并去重（WAL Coalescing）**：
   - 本地 WAL 采用嵌入式 `redb` 存储两个轻量表：`entries(seq: u64 -> SyncEntry)` 与 `latest_by_key(pubkey: [u8; 32] -> seq: u64)`；
   - 当同一节点短时间内因 Home Relay 切换连续发布 3 次时，入队阶段若发现尚未被某个远端消费的旧 `seq` 属于同一 `pubkey` 且时间戳更旧，直接将新 `seq` 覆盖最新索引，发送 Worker 读取时自动跳过已失效的旧版本，大幅削减跨洋同步无效字节。
4. **防同步风暴环路（Anti-Loop）**：
   - 所有通过私网 `:8443` 收到的 `POST /internal/v1/pkarr/batch` 或带 `X-Sync-Hop: 1` 的复制请求：
   - 网关只验签并写入自己本地的 `127.0.0.1:8080`，**绝不重新写入 WAL 或向其他区二次转发**；发送源网关已将同一条消息并列扇出到全部 peer 网关（全互联星型直推）。

### 7.4 多目标独立异步 Worker、批量协议与重试策略

1. **多目标完全隔离的游标与 Worker**：
   - 每个网关配置清单中除自身以外的其余 `K-1` 个目标网关（例如 `6` 台全网 DNS 时每台对应 `5` 个目标：`cn-2`、`us-1`、`us-2`、`eu-1`、`eu-2`），每个目标各自维护持久化的 `peer_cursors(peer_id -> ack_seq: u64)` 与独立异步发送任务；
   - 哪怕到某一台（如 EU 备机）专线短暂中断，完全不会阻塞向 US 主备或同区备机的毫秒级同步。
2. **批量二进制协议（降低 HTTP RTT 开销）**：
   - 攒批窗口：`50ms` 超时或累积满 `100` 条记录（单批上限 `256 KiB`），向 `https://<peer_private_ip>:8443/internal/v1/pkarr/batch` 发送请求：
     - 携带 `X-Sync-Origin: <self_node_id>` 与 `X-Sync-Hop: 1`（mTLS 双向证书认证）；
     - 载荷紧凑二进制流：`[u32 item_count BE]` + N 个 `[32B pubkey][u16 body_len BE][body_len B payload]`；
     - 接收端并发向本地 `http://127.0.0.1:8080/pkarr/{key}` 写入（利用 `SignedPacketStore` 原生支持最大 `65536` 条合并写事务的特点极速落盘）。
3. **退避重试与磁盘保护**：
   - 若远端暂时不可达或返回 `5xx`，对应 Worker 执行带抖动的指数退避（`200ms -> 500ms -> 1s -> ... -> 30s`），游标不推进；
   - WAL 设置硬上限（如 `max_wal_size_mb = 512`，`max_wal_age_hours = 24`）：若某个废节点下线超过 24 小时，WAL 安全截断最旧记录防止打满本地磁盘，后续该节点复活由下方 anti-entropy 机制自动追平。

### 7.5 读路径优化、冷启动与全量防熵（Anti-Entropy）

1. **读路径（`GET /pkarr/{key}` 与 DNS `:53`）**：
   - **DNS `:53` 与 `/dns-query`**：由本地 `iroh-dns-server` 直接响应或由网关透明代理到 `127.0.0.1:8080`，毫秒级返回；
   - **`GET /pkarr/{key}` Miss 穿透读修复（可选开启 `read_repair_on_miss = true`）**：当本地返回 `404` 时，网关可并发向另外两个大区的 `dns-sync-gateway`（`:8443`）发起带 `400ms` 超时的只读补查；若任一区返回有效 `SignedPacket`，验签并顺便触发一次本地异步回填后立刻返回给发起方（对热点冷启动切区生效，并对 `404` 建 `10s` 负缓存防击穿）。
2. **三层防熵自愈（确保永不长期数据分叉）**：
   - **第一层（天然心跳自愈）**：客户端 [`PkarrPublisher`](../iroh/src/address_lookup/pkarr.rs) 默认每隔 **`DEFAULT_REPUBLISH_INTERVAL = 5 minutes`** 主动重发布一次最新 `SignedPacket`，全网在线节点位置天然 5 分钟内全自动收敛。
   - **第二层（周期增量快照对账）**：利用 `SignedPacketStore` 内 `UPDATE_TIME_TABLE` 原生按时间戳索引的特点，为内部同步增加只读游标接口（扩展 `iroh-dns-server` 或同步网关直接只读挂载/请求 `GET /internal/v1/snapshot?since_ts=<us>&limit=2000`）。每台网关**启动时以及每 `6 小时`**向每个远端轮询一次最近窗口增量快照并幂等 `upsert` 到本地，修复偶发磁盘损坏或超 24 小时断链丢失。
   - **第三层（新节点冷启动）**：全新扩容 DNS 节点上线前，通过内网拷贝任一健康节点的 `signed-packets-1.db` 基线快照并启动增量追平，**秒级具备全网数据**，避免上线初期冷缓存空洞。

### 7.6 同步网关可观测性指标

| 指标名 | 类型 | 告警阈值与含义 |
| :--- | :--- | :--- |
| `dns_sync_queue_depth{peer_node}` | `Gauge` | 各目标网关尚未 ACK 的 WAL 积压条数（持续增长说明跨区复制阻断或对端宕机） |
| `dns_sync_replication_lag_ms{peer_node}` | `Histogram` | 包从入库到对端确认写入完成的端到端复制延迟（专线正常下期望 `< 300ms`） |
| `dns_sync_verify_rejected_total` | `Counter` | 网关在公网侧拦截的非法签名 / 超长报文数量 |
| `dns_sync_batch_errors_total{peer_node}` | `Counter` | 跨区批量复制失败次数 |
| `dns_sync_read_repair_hits_total` | `Counter` | 本地 `404` 经邻区读修复命中的次数（正常稳态应接近 `0`） |

---

## 8. 安全模型、防滥用与跨境成本治理

### 8.1 安全威胁与缓解措施

| 威胁类型 | 攻击手法 | 防护机制 |
| :--- | :--- | :--- |
| **路由环路与报文放大** | 伪造多跳循环或利用 Relay 间互相踢包放大流量 | 1. 客户端帧中**仅指定最终出口 `dst_relay_id`**，协议层不支持中间跳数或源路由<br>2. 骨干无中间转发，出口严格断言 **`hdr.dst_relay_id == self_relay_id`**，查不到本机客户端只降级丢弃或回推限频通知，**绝不回注骨干网** |
| **骨干私网包头伪造 / 毒化** | 私网同网段被控主机伪造 `BackboneData` 包头污染 `transit_sent_to` 或注入垃圾流量 | 1. 骨干 UDP 端口仅监听 VPC 专线私网网卡并配安全组 IP 白名单<br>2. 强制核验 **来源 IP 匹配 `peer.backbone_addr.ip()`**<br>3. 全报文携带 **16B BLAKE3-Keyed MAC** 恒定时间验签；控制包外加 `±30s` 时间戳防重放 |
| **开放代理 / SSRF** | 恶意客户端传入任意外部域名/IP 作为中转目标 | 客户端的 `dst_relay_id` 必须在静态 `[[transit.peers]]` 白名单内且 `enabled = true` |
| **客户端源身份伪造** | 恶意客户端 A 在 `TransitData(0x18)` 中伪造 `src_endpoint_id = X` 投递给 B | 入口节点忽略任何客户端声明的来源，**强制从已认证连接/会话覆盖写入 `src_endpoint_id` 与 `src_relay_id`** |
| **跨区监听 / 零信任破坏** | 试图从中转报文中窃听或伪造业务数据 | 内层依然是 Peer ↔ Peer **TLS 1.3 RPK 双向认证**与业务 `EndpointHooks`；Relay 无法解密内层载荷 |
| **恶意刷爆跨境专线带宽** | 单个恶意客户端全速灌包走 L2 耗尽昂贵跨境专线 | **三级令牌桶限速 + 双优先级队列 + 区域熔断开关**（见 §8.2） |

### 8.2 三级限速、优先级调度与运营熔断

1. **Level 1 — 每客户端跨境限速（`per_client_transit_rx`）**：
   - 独立于单机 `Limits::client_rx`（本地流量可放开到 50–100+ Mbps，而单客户端走 L2 跨境保底默认可限制为 `10 Mbps`、`burst = 256 KiB`），既保障正常业务与打洞信令，又防止单节点恶意独占专线。
2. **Level 2 — 每区域对总带宽限速（`per_region_pair_tx`）**：
   - 针对高成本链路（例如 `us -> cn`、`eu -> cn`）配置总出口带宽上限（如单机分配固定专线配额 `500 Mbps`），防止全区故障切换时把物理专线打爆。
3. **Level 3 — 骨干 UDP 发送任务双优先级队列（防止拥塞死锁）**：
   - 尽管采用无状态直连 UDP 发送，**用户态发送 Worker 依然为出站报文维护高/普双通道调度**（与三级令牌桶协同工作）：
     - **高优队列**：骨干轻控制包（`0x22..=0x25`：`Ping`/`Pong`/`Gone`/`NotFound`）以及通过入口检查的小型关键握手/打洞报文（如 payload `<= 320 B` 且配额允许内的 `Initial` / `Handshake` / `QNT` 探测包）；
     - **普通队列**（有界浅队列，如 `4096` 槽位）：大块业务数据，队满直接尾丢弃并计数，**绝对不阻塞接收协程与同节点常规单跳业务**。
4. **运营一键熔断（Kill Switch）**：
   - 支持配置热加载（`SIGHUP`）临时关闭指定区域对的中转权限（如 `us -> cn: enabled = false`），`BackbonePong` 置 `disabled = 1`，入口立刻向在线客户端推送 `TransitDirectory`（`reachable = false`）并拒绝新 L2 流量。

---

## 9. 服务端配置字段规范、可观测性与参数基线

### 9.1 `iroh-relay` `[transit]` 配置结构说明

在 [`iroh-relay/src/main.rs`](../iroh-relay/src/main.rs) 中于 `Config` 顶层新增可选段 `transit: Option<TransitTomlConfig>`（省略或 `enabled = false` 时保持纯单机 `v4` 模式），核心字段语义如下（完整配置示例见 §10.3）：

- **`enabled`**：总开关；`transit_capable` 是否向接入客户端通告 L2 中转能力。
- **`self_relay_id` / `self_region`**：本机集群全局唯一 `u16` ID（`> 0`）与区域标签（`"us"` / `"eu"` / `"cn"`）。
- **`backbone_bind_addr` / `worker_threads`**：仅绑定在专线私网网卡的 UDP 端口（默认 `9443`），开启 `SO_REUSEPORT` 多协程并发收发。
- **`auth_mode` / `ping_interval_ms` / `peer_dead_timeout_ms` / `replay_window_ms`**：
  - `auth_mode` 支持 `"blake3_mac16"`（默认，校验 16B MAC + 源 IP 白名单）与 `"none"`（仅建议在底层已运行 WireGuard/IPsec 加密隔离网时开启）。
- **`max_transit_payload`**：默认 `1240`（`44B` 客户端中转头 + `1240B` = `1284B`，对齐 eBPF `1320B` 上限与专线 88B 头总长 `1356B`）。
- **`limits`**：`per_client_rx` 与按目标区域区分的 `region_tx.<region>` 双级令牌桶。
- **`[[transit.keys]]`**：`key_id (0..=255)` + `active` + `secret_hex_file`（32 字节 Hex 密钥文件路径，权限 `0400`），支持多槽位平滑轮换。
- **`[[transit.peers]]`**：静态全互联目标数组（不含本机），每项包含 `relay_id`、`region`、`url`、`backbone_addr`（私网 `IP:9443`）、`enabled`（支持针对单节点独立熔断）。

### 9.2 Prometheus 可观测性指标与告警基线

在 [`iroh-relay/src/server/metrics.rs`](../iroh-relay/src/server/metrics.rs) 与 [`iroh/src/socket/metrics.rs`](../iroh/src/socket/metrics.rs) 新增核心指标：

| 归属 | 指标名 | 类型 | 含义与告警用途 |
| :--- | :--- | :--- | :--- |
| **服务端 (`relayserver_*`)** | `relayserver_transit_rx_packets_total` / `bytes_total` | `Counter` | 本机作为入口接收的 L2 跨区包数/字节数 |
| **服务端** | `relayserver_transit_egress_packets_total` / `bytes_total` | `Counter` | 本机作为出口向本地客户端投递的 L2 包数/字节数 |
| **服务端** | `relayserver_transit_dropped_ratelimit_total` | `Counter` | 触发客户端/区域级跨区限速丢包数（突发飙升说明专线容量告警） |
| **服务端** | `relayserver_transit_dropped_unreachable_total` | `Counter` | 目标中继直连不可达丢包数 |
| **服务端** | `relayserver_backbone_mac_invalid_total` / `replay_dropped_total` | `Counter` | 骨干包源 IP 不符、16B MAC 验签失败或时间窗重放丢包（> 0 立即安全告警） |
| **服务端** | `relayserver_backbone_peer_up{peer_relay_id,region}` | `Gauge` | 骨干直连探活状态（`1=Up, 0=Down`，任一长期为 0 立即告警） |
| **服务端** | `relayserver_backbone_rtt_ms{peer_relay_id,region}` | `Gauge/Histogram` | 骨干直连 UDP Ping/Pong 往返时延（监测跨境专线劣化） |
| **服务端 (eBPF)** | `relayserver_ebpf_pass_transit_total` | `Counter` | 内核 eBPF 放行交由用户态处理的 `TransitData(0x18)` 包数 |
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
| `PING_INTERVAL` | `actor.rs` / `relay.rs` | `15s` | 保持不变，对客户端↔Relay 无线波动有足够余量 |
| `PATH_MAX_IDLE_TIMEOUT` | `socket.rs` | `15s` | 保持不变，容纳无线切网与跨洋瞬断 |
| `RELAY_PATH_MAX_IDLE_TIMEOUT` | `socket.rs` | `30s` | 保持不变，与默认连接级 `max_idle_timeout` 一致 |
| `BACKBONE_PING_INTERVAL` | `transit`（新增） | **`2s`** | 骨干 UDP 点对点探活周期 |
| `BACKBONE_PEER_DEAD_TIMEOUT` | `transit`（新增） | **`6s`** | 连续丢失 3 个 Pong 即判不可达并实时推 `TransitDirectory` |
| `BACKBONE_REPLAY_WINDOW` | `transit`（新增） | **`30s`** | 控制包 `0x22..=0x25` 防重放时间窗 |

---

## 10. 完整全球三区域部署实例（示例域名 / IP / 全量配置 / 报文追踪）

为了将架构直接落地到生产运维，下面给出一套可直接套用的完整全球部署示例。约定示例主域名为 **`iroh.example.net`**，节点解析子域为 **`peers.iroh.example.net.`**；示例 IP 使用 RFC 5737 测试公网段与 RFC 1918 区域私网段：
- **US 区**：公网段 `198.51.100.0/24`，私网 CEN 网段 `10.10.0.0/16`
- **EU 区**：公网段 `203.0.113.0/24`，私网 CEN 网段 `10.20.0.0/16`
- **CN 区**：公网段 `192.0.2.0/24`，私网 CEN 网段 `10.30.0.0/16`

### 10.1 示例拓扑规划与节点清单

每区以 **4 台 Relay + 2 台 DNS/Sync-Gateway**（共 12 台 Relay + 6 台 DNS）示范；实际扩缩容至每区 8 台 Relay 时，仅需按同规律顺延扩展 `relay_id`（`105..108`、`205..208`、`305..308`）与配置清单即可。

| 区域 | 角色 | 主机域名（示例） | `relay_id` | 故障域 `failure_domain` | 公网 IP | 私网 CEN IP |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **US** | Relay 1 | `us-1.relay.iroh.example.net` | `101` | `us-west-az1` | `198.51.100.11` | `10.10.1.11` |
| **US** | Relay 2 | `us-2.relay.iroh.example.net` | `102` | `us-west-az2` | `198.51.100.12` | `10.10.1.12` |
| **US** | Relay 3 | `us-3.relay.iroh.example.net` | `103` | `us-east-az1` | `198.51.100.13` | `10.10.1.13` |
| **US** | Relay 4 | `us-4.relay.iroh.example.net` | `104` | `us-east-az2` | `198.51.100.14` | `10.10.1.14` |
| **US** | DNS + SyncGW 1 | `dns-us-1.iroh.example.net` | `—` | `us-west-az1` | `198.51.100.51` | `10.10.2.11` |
| **US** | DNS + SyncGW 2 | `dns-us-2.iroh.example.net` | `—` | `us-east-az1` | `198.51.100.52` | `10.10.2.12` |
| **EU** | Relay 1 | `eu-1.relay.iroh.example.net` | `201` | `eu-fra-az1` | `203.0.113.21` | `10.20.1.21` |
| **EU** | Relay 2 | `eu-2.relay.iroh.example.net` | `202` | `eu-fra-az2` | `203.0.113.22` | `10.20.1.22` |
| **EU** | Relay 3 | `eu-3.relay.iroh.example.net` | `203` | `eu-ams-az1` | `203.0.113.23` | `10.20.1.23` |
| **EU** | Relay 4 | `eu-4.relay.iroh.example.net` | `204` | `eu-ams-az2` | `203.0.113.24` | `10.20.1.24` |
| **EU** | DNS + SyncGW 1 | `dns-eu-1.iroh.example.net` | `—` | `eu-fra-az1` | `203.0.113.51` | `10.20.2.11` |
| **EU** | DNS + SyncGW 2 | `dns-eu-2.iroh.example.net` | `—` | `eu-ams-az1` | `203.0.113.52` | `10.20.2.12` |
| **CN** | Relay 1 | `cn-1.relay.iroh.example.net` | `301` | `cn-bj-ct` | `192.0.2.31` | `10.30.1.31` |
| **CN** | Relay 2 | `cn-2.relay.iroh.example.net` | `302` | `cn-sh-cu` | `192.0.2.32` | `10.30.1.32` |
| **CN** | Relay 3 | `cn-3.relay.iroh.example.net` | `303` | `cn-gz-cm` | `192.0.2.33` | `10.30.1.33` |
| **CN** | Relay 4 | `cn-4.relay.iroh.example.net` | `304` | `cn-sz-bgp` | `192.0.2.34` | `10.30.1.34` |
| **CN** | DNS + SyncGW 1 | `dns-cn-1.iroh.example.net` | `—` | `cn-bj-ct` | `192.0.2.51` | `10.30.2.11` |
| **CN** | DNS + SyncGW 2 | `dns-cn-2.iroh.example.net` | `—` | `cn-sh-cu` | `192.0.2.52` | `10.30.2.12` |

### 10.2 公网权威 DNS 解析规划与防火墙端口矩阵

#### 1) 公网 DNS 记录规划（托管于外部公共 DNS，例如 Cloudflare / Route53 / DNSPod）

```text
; --- Relay 节点直连域名（每台独立 A 记录，不做任何 GeoDNS 混用）---
us-1.relay.iroh.example.net.     300 IN A 198.51.100.11
us-2.relay.iroh.example.net.     300 IN A 198.51.100.12
...
cn-1.relay.iroh.example.net.     300 IN A 192.0.2.31
cn-2.relay.iroh.example.net.     300 IN A 192.0.2.32
...

; --- DNS 与同步网关独立域名（按区直连容灾用）---
dns-us-1.iroh.example.net.       300 IN A 198.51.100.51
dns-us-2.iroh.example.net.       300 IN A 198.51.100.52
dns-eu-1.iroh.example.net.       300 IN A 203.0.113.51
dns-cn-1.iroh.example.net.       300 IN A 192.0.2.51

; --- 统一 Pkarr HTTP 接入域名（GeoDNS 按访问者源区域就近解析，同区双机轮询 + 健康检查摘除）---
dns.iroh.example.net.  (US 线路) 60 IN A 198.51.100.51
dns.iroh.example.net.  (US 线路) 60 IN A 198.51.100.52
dns.iroh.example.net.  (EU 线路) 60 IN A 203.0.113.51
dns.iroh.example.net.  (CN 线路) 60 IN A 192.0.2.51
dns.iroh.example.net.  (CN 线路) 60 IN A 192.0.2.52

; --- Peer 动态 TXT 子域权威委派给自建 iroh-dns-server 集群 ---
peers.iroh.example.net.          300 IN NS dns-us-1.iroh.example.net.
peers.iroh.example.net.          300 IN NS dns-us-2.iroh.example.net.
peers.iroh.example.net.          300 IN NS dns-eu-1.iroh.example.net.
peers.iroh.example.net.          300 IN NS dns-cn-1.iroh.example.net.
peers.iroh.example.net.          300 IN NS dns-cn-2.iroh.example.net.
```

> 也可以分区域下发专用接入域名（如 `pkarr-us.iroh.example.net`、`pkarr-eu.iroh.example.net`、`pkarr-cn.iroh.example.net`），防止国内某些公共递归 DNS EDNS Client Subnet (ECS) 缺失导致 GeoDNS 解析漂移。

#### 2) 防火墙与安全组放通矩阵

| 目标节点分组 | 允许源范围 | 端口与协议 | 对应业务 |
| :--- | :--- | :--- | :--- |
| **所有 Relay 公网口** | `0.0.0.0/0` / `::/0` | `80/TCP` | Captive Portal 探测 |
| **所有 Relay 公网口** | `0.0.0.0/0` / `::/0` | `443/TCP` | WebSocket (`WSS`) + `/ping` |
| **所有 Relay 公网口** | `0.0.0.0/0` / `::/0` | `3341/UDP` | `iroh-relay-v4` 客户端 UDP 数据面（含 `0x18` 中转与单跳 eBPF） |
| **所有 Relay 公网口** | `0.0.0.0/0` / `::/0` | `7842/UDP` | QUIC Address Discovery（QNT 地址发现） |
| **所有 Relay 私网 CEN 口** | 其余 11–23 台 Relay 私网 IP | **`9443/UDP`** | **骨干直连 UDP 转发 + 轻控制包（严禁对公网开放！）** |
| **所有 Relay 私网监控口** | 运维/Prometheus 网段 | `9090/TCP` | `/metrics` 指标采集 |
| **所有 DNS/GW 公网口** | `0.0.0.0/0` / `::/0` | `53/UDP`, `53/TCP` | `iroh-dns-server` 公网 DNS `TXT` 权威查询 |
| **所有 DNS/GW 公网口** | `0.0.0.0/0` / `::/0` | `443/TCP` | `dns-sync-gateway` 公网 `PUT/GET /pkarr/{key}` 与 DoH |
| **所有 DNS/GW 私网 CEN 口** | 其余 5 台 DNS/GW 私网 IP | **`8443/TCP`** | **三地跨区 Pkarr 批量同步与反熵快照（严禁对公网开放！）** |
| **DNS 本机回环** | 仅 `127.0.0.1` | `8080/TCP`, `9117/TCP` | 网关写回 `iroh-dns-server` 及本地监控采集 |

### 10.3 Relay 节点完整配置示例（`us-1.relay.iroh.example.net`）

配置字段严格对齐仓库 [`iroh-relay/src/main.rs`](../iroh-relay/src/main.rs) 并包含本文新增的 `[transit]` 配置段（假设私网示例 IP 段按最后一段宿主号 `11..14`/`21..24`/`31..34` 编址以符合合法 IPv4 规范）：

```toml
# /etc/iroh-relay/us-1.toml (us-1.relay.iroh.example.net, relay_id = 101)
enable_relay = true
http_bind_addr = "[::]:80"
enable_quic_addr_discovery = true
relay_urls = ["https://us-1.relay.iroh.example.net/"]
min_protocol_version = "iroh-relay-v3" # 支持 v4 的客户端自动协商 iroh-relay-v4
listen_backlog = 4096
key_cache_capacity = 1048576
metrics_bind_addr = "10.10.1.11:9090"

[tls]
https_bind_addr = "[::]:443"
quic_bind_addr = "[::]:7842"
hostname = ["us-1.relay.iroh.example.net"]
cert_mode = "Reloading"
cert_dir = "/etc/iroh-relay/certs"
manual_cert_path = "/etc/iroh-relay/certs/us-1.relay.iroh.example.net.crt"
manual_key_path = "/etc/iroh-relay/certs/us-1.relay.iroh.example.net.key"

[access]
shared_token = ["prod-global-token-2026"] # 或改为 http 外部鉴权 / everyone

[limits.client.rx]
bytes_per_second = 12500000    # 单跳正常流量放宽到 100 Mbps
max_burst_bytes = 1048576      # 1 MiB

[udp_relay]
bind_addrs = ["0.0.0.0:3341", "[::]:3341"]
advertised_same_host_port = 3341
max_udp_payload = 1280
keepalive_interval_ms = 15000
session_ttl_ms = 45000
worker_threads = 4

[udp_relay.ebpf]
elf_path = "/usr/lib/iroh-relay/relay_tc.bpf.o"
interfaces = ["eth0"]          # 公网收发网卡挂载 TC eBPF 快路径
strict = false
drop_capabilities = true

# === 新增: 跨中继 L2 直连 UDP 骨干转发配置 ===
[transit]
enabled = true
transit_capable = true
self_relay_id = 101
self_region = "us"
backbone_bind_addr = "10.10.1.11:9443" # 仅绑定专线私网网卡 eth1
worker_threads = 4
auth_mode = "blake3_mac16"
ping_interval_ms = 2000
peer_dead_timeout_ms = 6000
replay_window_ms = 30000
max_transit_payload = 1240

[transit.limits.per_client_rx]
bytes_per_second = 1250000     # 单客户端 L2 跨区保底限速 10 Mbps
max_burst_bytes = 262144       # 256 KiB

[transit.limits.region_tx.cn]
bytes_per_second = 62500000    # 本机发往 CN 区专线出口配额 500 Mbps
max_burst_bytes = 2097152

[transit.limits.region_tx.eu]
bytes_per_second = 62500000    # 本机发往 EU 区专线出口配额 500 Mbps
max_burst_bytes = 2097152

[[transit.keys]]
key_id = 1
active = true
secret_hex_file = "/etc/iroh-relay/backbone-psk-1.hex"

# 静态全互联目标（含本区其余节点及 EU/CN 全量节点，共 11 项，以下展示典型条目）
[[transit.peers]]
relay_id = 102
region = "us"
url = "https://us-2.relay.iroh.example.net/"
backbone_addr = "10.10.1.12:9443"
enabled = true

[[transit.peers]]
relay_id = 201
region = "eu"
url = "https://eu-1.relay.iroh.example.net/"
backbone_addr = "10.20.1.21:9443"
enabled = true

[[transit.peers]]
relay_id = 301
region = "cn"
url = "https://cn-1.relay.iroh.example.net/"
backbone_addr = "10.30.1.31:9443"
enabled = true

[[transit.peers]]
relay_id = 302
region = "cn"
url = "https://cn-2.relay.iroh.example.net/"
backbone_addr = "10.30.1.32:9443"
enabled = true
```

> **`cn-1.relay.iroh.example.net` 配置差异**：仅需将 `relay_urls`、`hostname`、`self_relay_id = 301`、`self_region = "cn"`、`backbone_bind_addr = "10.30.1.31:9443"`、`metrics_bind_addr = "10.30.1.31:9090"` 以及 `region_tx` 与 `[[transit.peers]]`（列出除 `301` 外的 `101..104, 201..204, 302..304`）对应替换即可，其余安全密钥 `backbone-psk-1.hex` 全网统一分发。

### 10.4 DNS 与同步网关完整配置示例（`dns-us-1.iroh.example.net`）

#### 1) `iroh-dns-server` 配置（严格对齐 [`iroh-dns-server/src/config.rs`](../iroh-dns-server/src/config.rs)）

```toml
# /etc/iroh-dns/us-1.toml (dns-us-1.iroh.example.net)
# HTTP 仅监听本地回环供 dns-sync-gateway 写入，并务必关闭内置 429 限流！
pkarr_put_rate_limit = "disabled"
data_dir = "/var/lib/iroh-dns"

[http]
port = 8080
bind_addr = "127.0.0.1"
listen_backlog = 1024

# 不在 iroh-dns-server 上配 [https]，公网 HTTPS 由前方 dns-sync-gateway 终结

[dns]
port = 53
bind_addr = "198.51.100.51"
origins = ["peers.iroh.example.net.", "."]
default_soa = "peers.iroh.example.net. hostmaster.iroh.example.net. 2026121101 10800 3600 604800 900"
default_ttl = 60
rr_ns = "dns-us-1.iroh.example.net."

[zone_store]
max_batch_size = 65536
max_batch_time = "250ms"        # 降低单机事务提交延迟到 250ms，提高同步实时性
eviction = "7d"
eviction_interval = "10s"

[mainline]
enabled = false                 # 关闭 BitTorrent Mainline DHT 回源，保障完全自主可控

[metrics]
disabled = false
bind_addr = "127.0.0.1:9117"
```

#### 2) 伴生组件 `dns-sync-gateway` 配置（示例新增服务）

```toml
# /etc/dns-sync-gateway/us-1.toml (同机部署于 dns-us-1.iroh.example.net)
node_id = "dns-us-1"
region = "us"
local_dns_http_url = "http://127.0.0.1:8080"
metrics_bind_addr = "10.10.2.11:9118"

[public_https]
bind_addr = "198.51.100.51:443"
domains = ["dns.iroh.example.net", "dns-us-1.iroh.example.net", "pkarr-us.iroh.example.net"]
cert_path = "/etc/dns-sync-gateway/public.crt"
key_path = "/etc/dns-sync-gateway/public.key"

[public_https.rate_limit]
# 在公网入口按客户端源 IP/前缀执行限流（内网复制端口不走此限流）
requests_per_second = 4
burst_size = 8

[internal_sync]
bind_addr = "10.10.2.11:8443"   # 仅内网 CEN 可达，强制 mTLS
ca_cert_path = "/etc/dns-sync-gateway/sync-ca.crt"
cert_path = "/etc/dns-sync-gateway/sync-us-1.crt"
key_path = "/etc/dns-sync-gateway/sync-us-1.key"

[wal]
path = "/var/lib/dns-sync-gateway/sync-wal.redb"
max_size_mb = 512
max_age_hours = 24
batch_window_ms = 50
batch_max_items = 100

[anti_entropy]
enable_read_repair_on_miss = true
read_repair_timeout_ms = 400
snapshot_sync_interval = "6h"

# 对端全量网关清单（1 台同区备机 + 2 台 EU + 2 台 CN = 5 个独立 Worker）
[[peers]]
node_id = "dns-us-2"
region = "us"
sync_url = "https://10.10.2.12:8443"

[[peers]]
node_id = "dns-eu-1"
region = "eu"
sync_url = "https://10.20.2.11:8443"

[[peers]]
node_id = "dns-eu-2"
region = "eu"
sync_url = "https://10.20.2.12:8443"

[[peers]]
node_id = "dns-cn-1"
region = "cn"
sync_url = "https://10.30.2.11:8443"

[[peers]]
node_id = "dns-cn-2"
region = "cn"
sync_url = "https://10.30.2.12:8443"
```

### 10.5 客户端接入代码配置示例（Rust SDK）

客户端使用 [`Endpoint::builder(presets::Minimal)`](../iroh/src/endpoint/presets.rs) 替换默认的 `N0` 基础设施指向自建全球集群（假设 US 客户端就近发布与解析至 `dns.iroh.example.net`，也可传入区域域名如 `pkarr-us.iroh.example.net` / `pkarr-cn.iroh.example.net`）：

```rust
use iroh::{
    Endpoint, RelayConfig, RelayMap, RelayMode, RelayUrl,
    address_lookup::{DnsAddressLookup, PkarrPublisher, PkarrResolver},
    endpoint::presets,
};

pub async fn build_global_endpoint(is_cn_client: bool) -> n0_error::Result<Endpoint> {
    let entries = [
        ("https://us-1.relay.iroh.example.net/", 101, "us", "us-west-az1", true),
        ("https://us-2.relay.iroh.example.net/", 102, "us", "us-west-az2", true),
        ("https://us-3.relay.iroh.example.net/", 103, "us", "us-east-az1", true),
        ("https://us-4.relay.iroh.example.net/", 104, "us", "us-east-az2", true),
        ("https://eu-1.relay.iroh.example.net/", 201, "eu", "eu-fra-az1", true),
        ("https://eu-2.relay.iroh.example.net/", 202, "eu", "eu-fra-az2", true),
        ("https://eu-3.relay.iroh.example.net/", 203, "eu", "eu-ams-az1", true),
        ("https://eu-4.relay.iroh.example.net/", 204, "eu", "eu-ams-az2", true),
        ("https://cn-1.relay.iroh.example.net/", 301, "cn", "cn-bj-ct", true),
        ("https://cn-2.relay.iroh.example.net/", 302, "cn", "cn-sh-cu", true),
        ("https://cn-3.relay.iroh.example.net/", 303, "cn", "cn-gz-cm", true),
        ("https://cn-4.relay.iroh.example.net/", 304, "cn", "cn-sz-bgp", true),
    ];

    let relay_map = RelayMap::from_iter(entries.into_iter().map(
        |(url, relay_id, region, domain, transit)| {
            let mut cfg = RelayConfig::from(url.parse::<RelayUrl>().expect("valid url"))
                .with_auth_token("prod-global-token-2026");
            cfg.relay_id = Some(relay_id);
            cfg.region = Some(region.to_string());
            cfg.failure_domain = Some(domain.to_string());
            cfg.transit_capable = transit;
            cfg
        },
    ));

    // 就近选取本区 Pkarr HTTPS 入口（避免 GeoDNS 解析漂移也可直指区域域名）
    let pkarr_url = if is_cn_client {
        "https://dns-cn-1.iroh.example.net/pkarr"
    } else {
        "https://dns.iroh.example.net/pkarr"
    };

    let endpoint = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Custom(relay_map))
        .address_lookup(PkarrPublisher::builder(pkarr_url.parse()?))
        .address_lookup(PkarrResolver::builder(pkarr_url.parse()?))
        .address_lookup(DnsAddressLookup::builder("peers.iroh.example.net".to_string()))
        .bind()
        .await?;

    Ok(endpoint)
}
```

### 10.6 端到端流量实例走查（`US Peer A` ↔ `CN Peer B`）

假设 `US Peer A` 在加州，`CN Peer B` 在北京；国际公网此时彻底阻断美国用户访问中国 `192.0.2.31` / `192.0.2.32`：

1. **上线与 DNS 同步（毫秒级发布，百毫秒级全网可见）**：
   - `CN Peer B` 的 `net_report` 测速后选出主用 `cn-1`（`cn-bj-ct`）和反亲和备用 `cn-2`（`cn-sh-cu`），分别通过 `WSS:443` + `UDP:3341` 连好两个节点并完成 `v4` UDP 两步绑定。
   - `CN Peer B` 向 `https://dns-cn-1.iroh.example.net/pkarr/<B_z32>` 提交 `SignedPacket`（含 `relay=https://cn-1.relay.iroh.example.net/` 与 `relay=https://cn-2.relay.iroh.example.net/`）。
   - `dns-cn-1` 本地立即落盘返回 `204` 并通过跨境 CEN `:8443` 在 `~150–250ms` 内完成向 `dns-us-1/2`（`10.10.2.11/12`）与 `dns-eu-1/2` 的全量覆盖同步。
2. **发起建连与 L1 快速失败**：
   - `US Peer A` 启动时已连接本区主备 `us-1`（`198.51.100.11:443/3341`, `relay_id = 101`）与 `us-2`（`relay_id = 102`），并缓存了 `TransitDirectory { self_relay_id: 101, targets: [..., 301, 302, ...] }`。
   - A 查本地 US DNS `dns-us-1` 得到 `Peer B` 的 `[cn-1, cn-2]`；尝试向 `cn-1`（`192.0.2.31`）与 `cn-2`（`192.0.2.32`）发起 Happy Eyeballs 拨号，2.5s 内收到不可达 / 超时。
3. **L2 直连 UDP 跨中继保底打通**：
   - A 立即切向自己的主 Home `us-1`（`198.51.100.11:3341`）发送 **44B `TransitData(0x18)`**（`peer_relay_id = 301`, `endpoint_id = Peer B`, 内层 QUIC `Initial` `1200 B`）。
   - `us-1` 的 `relay_tc.bpf.c` 放行交由用户态 `TransitManager`；校验通过后扣除 `per_client_rx` 与 `region_tx.cn` 令牌桶，计算 16B BLAKE3 MAC 封装成 **88B `BackboneData(0x21)`**，从私网网卡 **`10.10.1.11:9443`** 直发 **`10.30.1.31:9443`**（`cn-1`, `1356 B` 无分片直达）。
   - `cn-1` 验证来包源 IP = `10.10.1.11`、MAC 合法且 `dst_relay_id == 301`，查 `Clients[B]` 命中并用 `B` 的会话下发 **`192.0.2.31:3341 -> CN Peer B`**；同时登记 `transit_sent_to[B] <- (101, A)`。
4. **对称回程与 QNT 卸载**：
   - `CN Peer B` 收到来包自动映射至 ULA `fd15:70a:510b:2::...`（`ingress=cn-1, egress=us-1, A`），`noq` 的 Handshake 回包自动经 **`B -> 192.0.2.31:3341 -> 10.30.1.31:9443 -> 10.10.1.11:9443 -> 198.51.100.11:3341 -> A`** 原路返回。
   - 随后双方通过 L2 通道完成 QNT 打洞协商；一旦 `US Peer A <-> CN Peer B` UDP 直连打通，`BiasedRttPathSelector` 立即将主路径切至 **L0 (`Primary`)**，跨境专线流量回落至零。

---

## 11. 代码改造范围、分阶段实施路线与验证计划

### 11.1 仓库文件改造清单

| Crate / 模块 | 目标文件 | 核心改动内容 |
| :--- | :--- | :--- |
| **`iroh-relay`** | `src/relay_map.rs` | `RelayConfig` 增加 `relay_id`、`region`、`failure_domain`、`transit_capable` |
| **`iroh-relay`** | `src/http.rs` | 保持 `ProtocolVersion::ALL = [V4, V3, V2, V1]`（将跨中继能力并入 `V4` 注释/规范，仅兼容 `v1–v3`） |
| **`iroh-relay`** | `src/protos/common.rs`<br>`src/protos/relay.rs` | 新增 `FrameType` `17..=23` 及 `TransitDirectory`、WS `TransitDatagram*`、`TransitEndpointGone`、`TransitStatus` 编解码与测试 |
| **`iroh-relay`** | `src/protos/udp.rs` | 新增 `VER_TYPE_TRANSIT_DATA = 0x18`（44B 头）`UdpTransitDataHeader` |
| **`iroh-relay`** | `src/client.rs`<br>`src/client/conn.rs`<br>`src/client/udp.rs` | 支持发送/接收 `TransitData(0x18)` 与 WS 兜底帧 `18..=21`，暴露 `TransitDirectory` 缓存与严格 `max_transit_payload` MTU 边界 |
| **`iroh-relay`** | `src/server/transit/`（新增）<br>`src/server.rs`<br>`src/server/clients.rs`<br>`src/server/metrics.rs`<br>`src/main.rs` | 实现无状态直连 UDP `TransitManager`、16B BLAKE3 MAC + `key_id` 轮换、`Ping/Pong/Gone/NotFound`、三级限速与双优发送队列、`transit_sent_to` 联动、TOML `[transit]` 解析与 Prometheus 指标 |
| **`iroh-relay-ebpf*`** | `iroh-relay-ebpf-common/src/lib.rs`<br>`iroh-relay-ebpf/src/common.h`<br>`iroh-relay-ebpf/src/relay_tc.bpf.c`<br>`iroh-relay/src/server/ebpf.rs` | 新增 `UDP_TYPE_TRANSIT_DATA = 0x8` 与 `FastpathMetrics::pass_transit`；eBPF 验证会话与长度后直接 `TC_ACT_OK` 放行用户态（跳过控制包 50pps 限速） |
| **`iroh`** | `src/net_report/report.rs`<br>`src/net_report.rs` | `Report` 新增 `home_relays`；实现反亲和 Top-2 选路与 `BackupPolicy` |
| **`iroh`** | `src/socket/mapped_addrs.rs`<br>`src/socket/transports.rs` | 启用 `0x0002` ULA 子网为 `RelayTransitMappedAddr`；扩展 `Addr` / `FourTuple` / `AddrKind` |
| **`iroh`** | `src/socket/biased_rtt_path_selector.rs` | 扩展 3 级 `TransportType`（`Primary > Backup > TransitBackup`） |
| **`iroh`** | `src/socket/transports/relay.rs`<br>`src/socket/transports/relay/actor.rs` | 双 Home Relay 并行保活、`NON_HOME_INITIAL_CONNECT_TIMEOUT = 3s`、`RelayDialEvent` 上报、处理 `RelayTransit` 收发映射与对称回程 |
| **`iroh`** | `src/socket/remote_map.rs`<br>`src/socket/remote_map/remote_state.rs`<br>`src/socket/metrics.rs` | 实施 L1 亲和排序与 Happy Eyeballs、2.5s/全失败触发 L2 保底与 DNS 刷新、L2→L1 周期恢复探针及客户端指标 |
| **`iroh-dns-server` & Sync** | `iroh-dns-server/src/...`<br>`dns-sync-gateway`（新增 crate/二进制） | `iroh-dns-server` 补充 `/internal/v1/snapshot` 增量导出端点；新增 `dns-sync-gateway` 实现公网验签限流、WAL 合并、分目标批量同步与缺失读修复 |

### 11.2 分阶段实施路线

1. **Milestone 1（Dual-Home 与非 Home 快速失败，无服务端改动）**：
   - 完成 `RelayConfig` 元数据、`net_report` 反亲和 Top-2 选路、`RelayActor` 双活保活、`NON_HOME_INITIAL_CONNECT_TIMEOUT = 3s` 与 `RelayDialEvent` 上报、以及发起端 Happy Eyeballs。
   - **可独立上线验证**：显著降低单台 Relay 故障及跨区单线抖动导致的 30s 超时问题。
2. **Milestone 2（`iroh-relay-v4` 跨中继直连 UDP 转发与对称回程）**：
   - 将 `FrameType 17..=23`、`TransitData(0x18)` UDP、eBPF `pass_transit` 放行、直连 UDP + 16B BLAKE3 MAC `TransitManager`、客户端 `0x0002` 子网对称回程与三级 `BiasedRttPathSelector` 一并合入 `v4` 完成实施。
   - **可独立灰度验证**：打通“美↔中 L1 全阻断”时的 L2 专线无缝保底与 QNT 卸载，同时验证对线上 `v1–v3` 客户端完全零影响。
3. **Milestone 3（三地 DNS + `dns-sync-gateway` 全量同步与全球灰度运营）**：
   - 上线 US / EU / CN 三地 `iroh-dns-server`（回环 + 关闭内置 PUT 限流）与 `dns-sync-gateway`；
   - 基于 `tc netem` / `iptables` 完成全套故障注入测试与示例集群配置落地，按灰度开关放量。

### 11.3 验收与故障注入测试矩阵

| 用例编号 | 故障注入 / 测试场景 | 预期行为与关键验收标准 |
| :--- | :--- | :--- |
| **T1** | **单台 `cn-1` 进程被强杀或端口阻断** | CN Peer 仍在 `cn-2` 在线；US Peer L1 Happy Eyeballs 400ms~1s 内自动切至 `cn-2` 完成 1 跳建连，**不触发 L2** |
| **T2** | **US Peer 防火墙拦截对所有 CN Relay (`cn-1`+`cn-2`) 的 TCP/UDP，但 `10.10.1.11:9443 <-> 10.30.1.31:9443` 专线正常** | US Peer 2.5s~3s 内感知 L1 不可达并触发 L2；经 `us-1 ══直连UDP══ cn-1` 建连成功；CN Peer 自动沿对称回程回复，业务 Stream/Datagram 正常 |
| **T3** | **双向严格隔离（US Peer 仅连 `us-1`，CN Peer 仅连 `cn-1`，双端互相屏蔽对方公网 Relay）** | 双方均仅通过各自本地 Home Relay 收发 `TransitData(0x18)`，端到端 QUIC + TLS 1.3 RPK 握手成功且持续稳定传输 |
| **T4** | **L2 建连后放开双端 UDP 直连（QNT 打洞测试）** | QNT 成功后 `BiasedRttPathSelector` 立即将流迁至 L0 直连 `Primary`，L2 退为 `TransitBackup` 热备，专线带宽归零 |
| **T5** | **移除 L1 防火墙阻断后观察自愈** | 周期重探（120s）后自动打开 L1 `Backup` 路径并从 `TransitBackup` 平滑切回 L1，业务连接零断流 |
| **T6** | **跨境专线注入 220ms RTT + 3% 丢包 + 高水位限速** | 高优队列内的骨干控制包与 `QUIC Initial` / `Handshake` / `QNT` 优先发出不被饿死；单客户端突发灌包触发 `per_client_transit_rx` 与 `TransitRateLimited`，不拖垮同节点单跳客户与单机 eBPF 快路径 |
| **T7** | **eBPF 与用户态混合验证（Linux ≥ 6.6）** | 同机房单跳 UDP 流量继续命中 `ebpf_fastpath_tx_packets_total`；`TransitData(0x18)` 递增 `ebpf_pass_transit_total` 并由用户态正确投递至骨干直连 UDP，无错误计入 `ebpf_drop_malformed` 或 `CTRL_RATELIMIT_MAP` 误限速 |
| **T8** | **骨干伪造、重放攻击与密钥热轮换** | 伪造源 IP、篡改 16B MAC、重放超 `30s` 的 `BackboneEndpointGone` 以及错误 `dst_relay_id` 报文均被严格丢弃并计数；按 Step A/B/C 执行 `key_id 1 -> 2` 热轮换全程零断流、零丢包 |
| **T9** | **三地 DNS 异步复制、高并发防 429 与断网恢复** | CN 节点发布 `SignedPacket` 后本机 `<5ms` 返回 `204` 且 `us/eu` 副本在 `<300ms` 内收敛；连续高频更新不触发 `iroh-dns-server` 内部 `429`；断开 `dns-eu-1` 网络 10 分钟并重连后，WAL 自动回放补齐且错峰反熵快照核对一致 |
| **T10** | **`v1–v3` 旧客户端兼容与非中继 `v4` 节点验证** | `v3` 客户端继续正常使用单跳连接不受影响；当接入关闭 `[transit]` 的 `v4` Relay 时，客户端不下发/不走 L2 且不阻塞正常 L1/L0 建连 |
