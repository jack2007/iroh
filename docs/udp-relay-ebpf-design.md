# Iroh Relay UDP 优先传输与内核 eBPF 快路径架构及协议设计

> **状态**：已实施并完成实机验证（Phase 1 + Phase 2 TC BPF，2026-12-08）  
> **适用范围**：`iroh-relay`（服务端 / 客户端）、`iroh` 传输层（`RelayTransport`）、Linux 内核 eBPF 快路径组件  
> **目标协议版本**：`iroh-relay-v4`（向下兼容 `v1` / `v2` / `v3`）

---

## 1. 背景、目标与非目标

### 1.1 现状与痛点

当前 `iroh` 在两个 Peer 无法通过直连 UDP（例如双端对称 NAT 或受限防火墙）通信时，会通过 `iroh-relay` 进行中转，协议栈本质为：

`QUIC (noq, 端到端 TLS 1.3 加密) -> iroh-relay 二进制帧 (FrameType) -> WebSocket (RFC 6455 Binary Frame) -> HTTP(S)/TCP`

核心实现分布于：
- 协议版本与常量：`iroh-relay/src/http.rs`（`ProtocolVersion::V1` / `V2` / `V3`）
- 握手认证：`iroh-relay/src/protos/handshake.rs`
- 帧格式定义：`iroh-relay/src/protos/common.rs`（`FrameType`）、`iroh-relay/src/protos/relay.rs`（`ClientToRelayMsg` / `RelayToClientMsg` / `Datagrams`）
- 客户端与服务端通道：`iroh-relay/src/client.rs`、`iroh-relay/src/client/conn.rs`、`iroh-relay/src/server/clients.rs`、`iroh-relay/src/server/client.rs`、`iroh-relay/src/server/streams.rs`
- `iroh` 核心层传输适配：`iroh/src/socket/transports/relay.rs`（`RelayTransport`）与 `iroh/src/socket/transports/relay/actor.rs`（`RelayActor` / `ActiveRelayActor`）

在长期依赖中转的高吞吐、低延迟场景下，现有方案存在两类瓶颈：
1. **QUIC-over-TCP 性能退化**：
   - **队头阻塞（HOL Blocking）**：单个 TCP 连接上任意报文丢失会阻塞同一连接中发往所有 Peer 的后续 QUIC 数据报。
   - **双重拥塞控制与重传冲突**：内层 QUIC（`noq`）的丢包探测与拥塞窗口会受到外层 TCP 重传和缓冲膨胀（Bufferbloat）干扰。
2. **大规模并发转发时的用户态开销**：
   - 所有中转流量都需要经过内核协议栈进入用户态进程（`recv` / WebSocket 解帧 / 查表 / 重编码 / `send`），带来频繁的系统调用与内存拷贝开销。

### 1.2 设计目标

- **Phase 1（用户态裸 UDP 数据面 + WebSocket 控制面与热回落）**：
  1. 保留现有 WebSocket 连接作为**控制面、身份认证通道与兜底数据面**，保证浏览器（`wasm_browser`）、严格代理与封锁 UDP 的网络环境下开箱即用。
  2. 新增**裸 UDP 数据面**（`iroh-relay` 不运行外层 QUIC 协议栈），客户端完成双向可达性验证后切换为 UDP 优先；UDP 异常时以连接级迟滞策略热回落至 WebSocket。
  3. 支持 **UDP 与 WebSocket 混合互通**：Peer A（UDP）与 Peer B（WebSocket）之间可通过同一套 `Clients` 路由表无感互通，且完整保留 `Limits::client_rx` 限速与 `EndpointGone` 通知语义。
  4. 支持 **NAT 端口漂移自愈**（两步挑战确认）与 **单包 MTU 约束**，避免 IP 分片与黑洞。
- **Phase 2（Linux 内核 eBPF 快路径直转）**：
  1. 当通信双端均已绑定有效 UDP 会话且属于同一 IP 协议族时，由 **Linux 内核态 eBPF** 直接完成源地址校验、每会话令牌桶限速、中转头原地改写、L3/L4 地址端口替换与校验和增量更新，并直接在内核态发包，**完全绕过用户态中转**。
  2. 用户态与内核态共享同一套 UDP 线缆格式，控制包、首次连接对（记录 `sent_to`）、未注册对端（需走 WebSocket）、NAT 漂移、GSO 聚合包与跨协议族转发统一 `PASS` 给用户态慢路径处理，实现**零协议分叉与平滑降级**。

### 1.3 非目标与已接受权衡

- **不改变端到端安全模型**：内层依然是 Peer ↔ Peer 的 `noq` QUIC + TLS 1.3 端到端加密，Relay 节点永远无法解密业务载荷。
- **不在 Relay 数据面引入外层 QUIC 协议栈**：Relay 仅负责无状态/轻状态的数据报转发，不做外层可靠性重传与拥塞控制（现有 `iroh-relay/src/quic.rs` 仍专用于 QAD 地址发现）。
- **不破坏旧版本兼容与外部地址格式**：`RelayUrl`、Ticket、`v1/v2/v3` 客户端以及 `wasm_browser` 目标必须继续正常工作。
- **Phase 2 不强求非 Linux 平台及复杂容器 NAT 拓扑**：eBPF 仅在 Linux 服务端通过可选 feature 启用；macOS/Windows、无特权容器以及 Docker bridge NAT 等场景自动回退到 Phase 1 用户态 UDP 路径。
- **已接受的隐私权衡（UDP 数据面元数据可见性）**：与纯 WSS（所有元数据都在 TLS 1.3 内加密）相比，裸 UDP 数据面在网络路径上明文携带 `session_id`（4B）和 `endpoint_id`（32B），网络窃听者可观察通信双方公钥与会话关联。为兼顾隐私需求：
  1. 客户端提供显式开关（如 `RelayUdpMode::Auto | Disabled`），隐私敏感场景可禁用 UDP 仅走 WSS；
  2. 当客户端配置了 HTTP 代理（`proxy_url`）时，默认禁用 UDP 数据面以防泄露客户端真实出口 IP。

---

## 2. 总体系统架构

### 2.1 分层与组件关系

```mermaid
flowchart TD
    subgraph ClientSide["Peer 客户端"]
        NOQ["noq QUIC 协议栈"] --> RT["RelayTransport 与 ActiveRelayActor"]
        RT -->|"路径选择"| RC["iroh-relay Client 与 Conn"]
        RC -->|"控制面与兜底"| WS_C["WebSocket 流 wss/ws"]
        RC -->|"数据面优先"| UDP_C["本地 UdpSocket"]
    end

    subgraph RelayServer["iroh-relay 服务端"]
        WS_C -->|"HTTPS / TCP 443"| HTTP_S["Hyper WebSocket 服务端"]
        HTTP_S -->|"认证与 Session 签发"| CLIENTS["Clients 路由表与状态管理"]

        UDP_C -->|"UDP 端口"| NIC["网卡驱动与内核网络栈"]
        NIC -->|"Ingress Hook"| EBPF["Phase 2: eBPF 快路径 TC/XDP"]

        EBPF -->|"命中双端 UDP 同协议族"| TX_OUT["内核态直接改写并转发"]
        EBPF -->|"控制包 / 首包记录 / NAT漂移 / 对端仅WS / 跨族"| UDP_S["Phase 1: 用户态 UdpSocket 慢路径"]

        EBPF ---|"只读查表 / 令牌桶 / 懒更新时间戳"| BPF_MAPS["BPF Maps: CONFIG / SESSION / PEER / PAIR_SEEN / METRICS"]
        CLIENTS -->|"单线程 Map Sync Actor 串行更新"| BPF_MAPS
        UDP_S <-->|"两步挑战绑定与跨通道桥接"| CLIENTS
        HTTP_S <-->|"WS 收发队列与控制帧"| CLIENTS
    end

    TX_OUT -->|"UDP 直转"| PEER_B_UDP["Peer B UDP 路径"]
    HTTP_S -->|"WS 兜底"| PEER_B_WS["Peer B WebSocket 路径"]
```

### 2.2 四种通信场景路由矩阵

| 发送端通道 | 接收端通道 | 协议族情况 | Phase 1 处理路径 | Phase 2 处理路径 |
| --- | --- | --- | --- | --- |
| UDP | UDP | IPv4 ↔ IPv4 / IPv6 ↔ IPv6 | 用户态 `UdpSocket` 收包 → 限速/记录 `sent_to` → `UdpSocket` 发包 | **eBPF 内核直转**（首包 miss `PAIR_SEEN_MAP` 时 `PASS` 用户态记录 `sent_to` 后回填；后续包内核直接改写并通过 `bpf_redirect_neigh` / `XDP_TX` 发包） |
| UDP | UDP | IPv4 ↔ IPv6（跨族） | 用户态 `UdpSocket` 收发 | eBPF `PASS` 至用户态 `UdpSocket`（避免初期跨族 `adjust_head` 复杂度，后续可选扩展） |
| UDP | WebSocket | 任意 | 用户态 `UdpSocket` 收包 → 写入目标 `Client` WS 发送队列 | eBPF 查 `PEER_MAP` 未命中 → `PASS` 至用户态走 WS |
| WebSocket | UDP / WebSocket | 任意 | 用户态 WS 收包 → 优先目标已验证的 `bound_addr`（若就绪），否则走 WS | 同 Phase 1（由用户态通过 `UdpSocket` 或 WS 下发） |

---

## 3. 协议规范（`iroh-relay-v4`）

### 3.1 版本协商与前置条件

在 `iroh-relay/src/http.rs` 中扩展 `ProtocolVersion` 枚举：

- 新增变体：`ProtocolVersion::V4`，对应 `Sec-WebSocket-Protocol` 字符串为 `"iroh-relay-v4"`。
- `ProtocolVersion::ALL` 调整为 `&[Self::V4, Self::V3, Self::V2, Self::V1]`；`ProtocolVersion::LEGACY` 保持仅含 `[Self::V2, Self::V1]`；同步更新 `all_is_exhaustive` 单元测试。
- **继承 V3 的 URL 绑定前置条件**：`ProtocolVersion::binds_relay_url()` 对 `V4` 返回 `true`（在 `handshake::serverside_url_bound` 中生效）。与 `V3` 相同，**未配置 `relay_urls` 的服务端在 `Inner::offered` 中不得提供 `V4`**，即只有配置了 `relay_urls` 的节点才能协商 `V4` 并启用 UDP 数据面。
- 若服务端配置了 `relay_urls` 但未启用 `udp_relay`，仍可协商 `V4`，仅在下发控制帧时设置 `udp_endpoint: None`（或不下发 `UdpSessionConfig`），客户端维持 `WsOnly` 运行。

### 3.2 WebSocket 控制面新增帧

在 `iroh-relay/src/protos/common.rs` 的 `FrameType` 中追加以下 VarInt 帧类型，并在 `iroh-relay/src/protos/relay.rs` 的 `RelayToClientMsg` / `ClientToRelayMsg` 中编解码（帧载荷使用 `postcard` 编码，仅允许在 `ProtocolVersion >= V4` 时收发；为保障 `V4` 内前向兼容，解码先读取前导 `postcard` `u32` varint tag，遇到未知子变体归入 `Unknown(u32)` 忽略而不应断开连接）：

| `FrameType` | ID | 方向 | 说明 |
| --- | --- | --- | --- |
| `UdpSessionConfig` | `14` | Server → Client | 握手成功后由服务端下发 UDP 会话凭据与可达端点提示 |
| `UdpSessionControl` | `15` | Server → Client | 服务端主动控制 UDP 状态（凭据轮换、要求重绑、维护暂停、恢复探测） |
| `UdpStateReport` | `16` | Client → Server | 客户端主动通告暂停/关闭 UDP 数据面，避免服务端或内核继续向失效地址转发 |

#### 1) `UdpSessionConfig`（FrameType = 14）
服务端在 `handshake` 完成并注册进 `Clients` 后立即发送（仅当启用了 UDP 转发时）：

```rust
pub enum UdpEndpointHint {
    /// 服务端显式通告的 UDP 目标地址列表（推荐；适用于独立 UDP 入口或负载均衡分离场景）
    Explicit(Vec<SocketAddr>),
    /// 服务端显式声明 WS 与 UDP 终结在同一主机 IP 上（无 L7 代理分离），客户端可复用 WS 对端 IP + port
    SameHostPort(u16),
}

pub struct UdpSessionConfig {
    /// 可选 UDP 端点提示；为 None 时表示当前节点未启用 UDP 数据面
    pub udp_endpoint: Option<UdpEndpointHint>,
    /// 本次连接唯一分配的 32-bit 非零会话 ID（0 为保留无效值）
    pub session_id: u32,
    /// 服务端 CSPRNG 生成的 256-bit 会话认证密钥，用于 UDP 控制包 BLAKE3 MAC
    pub session_key: [u8; 32],
    /// 单包内层 QUIC payload 最大允许字节数（不含 40B UDP 中转头，建议默认 1280）
    pub max_udp_payload: u16,
    /// 客户端 UDP NAT 保活间隔（毫秒，默认 15_000）
    pub keepalive_interval_ms: u32,
    /// 服务端认定 UDP 绑定失活的 TTL（毫秒，默认 45_000）
    pub session_ttl_ms: u32,
}
```

> **移除隐式复用规则**：取消“地址列表为空时默认复用 WS IP”的隐式行为。若服务端部署在 CDN / L7 反向代理之后，必须下发 `Explicit(Vec<SocketAddr>)`，避免客户端把 UDP 包打向 L7 代理 IP。

#### 2) `UdpSessionControl`（FrameType = 15）
```rust
pub enum UdpSessionControl {
    /// 轮换会话 ID 或密钥（用于长连接安全刷新，见 §4.2-3 零断流过渡协议）
    RotateCredentials {
        session_id: u32,
        session_key: [u8; 32],
    },
    /// 服务端检测到有效会话但 UDP 源地址不匹配（如 CGNAT 静默变更端口），要求客户端发起重绑
    RebindRequired,
    /// 服务端通知客户端暂停使用 UDP（例如热升级或内核维护），立即切回 WS
    SuspendUdp { retry_after_ms: u32 },
    /// 允许客户端恢复 UDP 探测
    ResumeUdp,
    /// 前向兼容占位：未知未来控制变体（不触发断连）
    Unknown(u32),
}
```

#### 3) `UdpStateReport`（FrameType = 16）
```rust
pub enum UdpStateReport {
    /// 客户端决定主动停用 UDP（例如连续探测失败或切网降级回 WS）
    /// 服务端收到后应立即摘除该客户端的 PEER_MAP / bound_addr，避免后续下行黑洞
    DegradedToWs,
    /// 前向兼容占位：未知未来状态上报变体（不触发断连）
    Unknown(u32),
}
```

### 3.3 UDP 线缆报文格式（定长、版本解耦、零扩容）

所有 UDP 报文均采用**大端序（Network Byte Order）**与**固定偏移布局**，使内核 eBPF 无需变长解析与内存重排即可直接校验和原地改写。

#### 公共 2 字节前缀（魔数与版本解耦）
- `Byte 0`: `magic: u8` = `0x49`（ASCII `'I'`，仅作魔数用于快速过滤无关扫描器噪声）
- `Byte 1`: `ver_type: u8` = `(udp_ver << 4) | (msg_type & 0x0F)`
  - 当前线缆版本 `udp_ver = 1`（高 4 位固定为 `0x1`）
  - 低 4 位 `msg_type` 定义：
    - `0x1`（`ver_type = 0x11`）：`Data`（数据转发包）
    - `0x2`（`ver_type = 0x12`）：`BindReq`（客户端发起绑定/重绑请求）
    - `0x3`（`ver_type = 0x13`）：`BindChallenge`（服务端向待验证地址下发回程挑战）
    - `0x4`（`ver_type = 0x14`）：`BindConfirm`（客户端从同一地址回传挑战响应）
    - `0x5`（`ver_type = 0x15`）：`BindAck`（服务端最终确认绑定生效）
    - `0x6`（`ver_type = 0x16`）：`Ping`（客户端 → 服务端 UDP 探活）
    - `0x7`（`ver_type = 0x17`）：`Pong`（服务端 → 客户端 UDP 探活响应）

#### 控制包统一 MAC 规范
所有控制包（`BindReq` / `BindChallenge` / `BindConfirm` / `BindAck` / `Ping` / `Pong`）统一使用仓库已有依赖 `blake3` 计算 keyed MAC：

```text
mac = blake3::Hasher::new_keyed(&session_key)
    .update(domain_sep)       // 各报文类型独立域分离串
    .update(&[direction])     // 0x01 = Client->Server, 0x02 = Server->Client（防反射互换）
    .update(&pkt[0..mac_off]) // 完整覆盖 magic、ver_type、flags、session_id 及 nonce/token/ping_id
    .finalize()
```

#### 1) `Data` 报文（`ver_type = 0x11`，固定 **40 字节** 头部）

```text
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
|                   (1 <= N <= max_udp_payload)                 |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

**字段语义、ECN/DF 与原地转发特性**：
- **客户端 → Relay（上行）**：`session_id` 填本端 `session_id`，`endpoint_id` 填目标 `dst_endpoint_id`，`ecn` 填 `noq_proto::EcnCodepoint` 映射值（`0=None, 1=Ect1, 2=Ect0, 3=Ce`）。
- **Relay → 目标客户端（下行）**：**包总长度完全不变**。仅原地覆写偏移 `[4..40]` 共 36 字节（`[4..8]` 覆写为 `dst_session_id`，`[8..40]` 覆写为 `src_endpoint_id`）。
- **ECN 与 DF 统一语义**：
  - **入站 CE 合并**：读取入站 IP 头（IPv4 TOS / IPv6 Traffic Class 低 2 位）的 ECN 位；若入站 IP 头标记为 `CE (0b11)` 且中转头 `ecn` 为 ECT（`1=Ect1` 或 `2=Ect0`），则将中转头 `ecn` 升级为 `Ce (3)`（Phase 1 通过 `IP_RECVTOS` / `IPV6_RECVTCLASS` 控制消息读取；Phase 2 在内核直接读取入站 IP 头并更新中转头 `[2]`，同时将该字节纳入 40B 校验和差分）。
  - **出站写入**：出站 UDP IP 头统一设置 **DF = 1**（Don't Fragment），并将中转头 `ecn` 低 2 位写入出站 IP 头 ECN 位，配合 MTU 上限保证不发生路径分片。

#### 2) 两步可达性验证绑定报文：`BindReq` → `BindChallenge` → `BindConfirm` → `BindAck`

为彻底阻断路径截获重放与伪造源 IP 反射放大攻击，绑定协议参照 RFC 9000 §8.2 的 `PATH_CHALLENGE/PATH_RESPONSE` 设计为两步往返：

1. **`BindReq`（`ver_type = 0x12`，固定 48 字节，Client → Server）**
   ```text
   Offset  Size  Field
   0       1     magic = 0x49
   1       1     ver_type = 0x12
   2       2     flags (u16 BE; bit0=rebind)
   4       4     session_id (u32 BE)
   8       8     client_nonce (u64 BE; 同一 session_id 内严格单调递增)
   16      32    mac ([u8; 32]; domain="iroh-relay-v4 udp bind req", dir=0x01, pkt[0..16])
   ```
   - 服务端校验：`session_id` 存在、`client_nonce > last_bind_nonce`、MAC 合法。
   - **关键安全约束**：验签通过后**绝不修改当前已生效的 `bound_addr` / `SESSION_MAP` / `PEER_MAP`**，仅在服务端记录临时挂起状态 `pending_bind = Some((src_addr, server_token, expires_at))`（使用 CSPRNG 生成 64-bit `server_token`）。

2. **`BindChallenge`（`ver_type = 0x13`，固定 56 字节，Server → Client）**
   ```text
   Offset  Size  Field
   0       1     magic = 0x49
   1       1     ver_type = 0x13
   2       2     flags (u16 BE; 置 0)
   4       4     session_id (u32 BE)
   8       8     echo_client_nonce (u64 BE)
   16      8     server_token (u64 BE; 服务端 CSPRNG 生成)
   24      32    mac ([u8; 32]; domain="iroh-relay-v4 udp bind chal", dir=0x02, pkt[0..24])
   ```
   - 服务端仅向发起 `BindReq` 的 `src_addr` 发送 56B `BindChallenge`（几乎无放大：48B → 56B ≈ 1.16x，且必须持有有效 `session_key` 才能触发）。

3. **`BindConfirm`（`ver_type = 0x14`，固定 48 字节，Client → Server）**
   ```text
   Offset  Size  Field
   0       1     magic = 0x49
   1       1     ver_type = 0x14
   2       2     flags (u16 BE; 置 0)
   4       4     session_id (u32 BE)
   8       8     server_token (u64 BE; 回显 BindChallenge.server_token)
   16      32    mac ([u8; 32]; domain="iroh-relay-v4 udp bind conf", dir=0x01, pkt[0..16])
   ```
   - 客户端验证 `BindChallenge` 的 MAC 与 `echo_client_nonce` 后，从同一个本地 UDP socket 回复 `BindConfirm`。
   - 服务端核对：`src_addr == pending_bind.addr`、`server_token == pending_bind.token`、未过期且 MAC 合法。**校验通过后才正式提交** `bound_addr = src_addr` 并更新 `SESSION_MAP` / `PEER_MAP`。

4. **`BindAck`（`ver_type = 0x15`，固定 48 字节，Server → Client）**
   ```text
   Offset  Size  Field
   0       1     magic = 0x49
   1       1     ver_type = 0x15
   2       2     flags (u16 BE; bit0=fastpath_enabled)
   4       4     session_id (u32 BE)
   8       8     echo_token (u64 BE; 回显 server_token)
   16      32    mac ([u8; 32]; domain="iroh-relay-v4 udp bind ack", dir=0x02, pkt[0..16])
   ```
   - 客户端验证 `BindAck` 的 `echo_token` 与 `mac` 后，切换发送状态为 `UdpActive`。

#### 3) `Ping` / `Pong` 报文（`ver_type = 0x16` / `0x17`，固定 **32 字节**）

```text
Offset  Size  Field
0       1     magic = 0x49
1       1     ver_type = 0x16 (Ping) 或 0x17 (Pong)
2       2     flags (u16 BE; Ping 置 0; Pong bit0=addr_mismatch 指示观察到的源地址与 bound_addr 不符)
4       4     session_id (u32 BE)
8       8     ping_id (u64 BE)
16      16    mac_trunc ([u8; 16]; domain="iroh-relay-v4 udp ping", dir=0x01/0x02, pkt[0..16] 的 BLAKE3 keyed_hash 前 16 字节)
```

> **关键不变量**：收到 `Ping` 时若 `src_addr != bound_addr`，服务端**不得续租 `session_ttl`**，且必须在回复的 `Pong` 中置 `flags.addr_mismatch = 1`（该位在 `pkt[0..16]` 内受 `mac_trunc` 保护），强制客户端立即重新触发 `BindReq` 挑战流程。

### 3.4 完整交互时序

```mermaid
sequenceDiagram
    participant A as Peer A
    participant RS_WS as Relay 用户态 WS 与控制面
    participant RS_BPF as Relay 内核 eBPF 快路径
    participant RS_UDP as Relay 用户态 UDP 慢路径
    participant B as Peer B

    A->>RS_WS: 1. WSS Upgrade + Sec-WebSocket-Protocol: iroh-relay-v4
    A->>RS_WS: 2. 身份握手 (URL 绑定签名)
    RS_WS->>RS_BPF: 预写 SESSION_MAP[id_A] (FLAG_UNBOUND)
    RS_WS-->>A: 3. ServerConfirmsAuth + UdpSessionConfig(id_A, key_A, udp_endpoint)
    Note over A,RS_WS: 此时 A 已可立即通过 WS 收发数据

    A->>RS_BPF: 4. UDP BindReq(id_A, client_nonce, mac)
    RS_BPF-->>RS_UDP: 控制包 -> PASS 到用户态
    RS_UDP->>RS_UDP: 验签成功，记 pending_addr，生成 server_token
    RS_UDP-->>A: 5. UDP BindChallenge(echo_nonce, server_token, mac)
    A->>RS_BPF: 6. UDP BindConfirm(id_A, server_token, mac)
    RS_BPF-->>RS_UDP: 控制包 -> PASS 到用户态
    RS_UDP->>RS_WS: 验证回程可达成功，提交 bound_addr_A
    RS_WS->>RS_BPF: 串行更新 SESSION_MAP[id_A](ACTIVE) 与 PEER_MAP[pubkey_A]
    RS_UDP-->>A: 7. UDP BindAck(echo_token, mac)
    Note over A: A 切换为 UdpActive

    Note over B: 假设 B 已绑定同协议族 UDP；首包 miss PAIR_SEEN_MAP 会 PASS 记录 sent_to
    A->>RS_BPF: 8. UDP Data(id_A, dst=pubkey_B, QUIC_pkt)
    RS_BPF->>RS_BPF: 校验源地址、令牌桶限速、查 PEER_MAP 与 PAIR_SEEN_MAP
    RS_BPF->>RS_BPF: 原地覆写 id_B + src=pubkey_A，更新 L3/L4 地址与校验和
    RS_BPF-->>B: 9. 内核态直接转发 UDP Data(id_B, src=pubkey_A, QUIC_pkt)

    Note over A: 场景 1: CGNAT 静默变更端口 (port_A -> port_A')
    A->>RS_BPF: 10. UDP Ping 或 Data (来自 port_A')
    RS_BPF-->>RS_UDP: SESSION_MAP 源端口不匹配 -> PASS 到用户态
    RS_UDP-->>A: 11. 若为 Ping: 不续租且回 Pong(addr_mismatch=1)；若为 Data: 限频 WS 发 RebindRequired
    A->>RS_UDP: 12. 发起新 BindReq -> BindChallenge -> BindConfirm -> BindAck (旧绑定期间不中断)

    Note over A: 场景 2: UDP 路径阻断
    A->>A: 13. 流量驱动快速探测超时 -> 切回 UdpDegraded (WS 发送，进入迟滞冷却)
    A->>RS_WS: 14. WS 发送 UdpStateReport::DegradedToWs
    RS_WS->>RS_BPF: 先删 PEER_MAP[pubkey_A]，再更新 SESSION_MAP[id_A] 为 UNBOUND
    B->>RS_BPF: 15. 后续发往 A 的 UDP Data
    RS_BPF-->>RS_UDP: PEER_MAP[pubkey_A] 未命中 -> PASS 到用户态
    RS_UDP->>RS_WS: 16. 经 WS 下发给 A（UDP↔WS 无缝互通）
```

---

## 4. Phase 1 架构设计：用户态 UDP 数据面 + WebSocket 热回落

Phase 1 不依赖任何内核特权或 eBPF，跨平台（Linux/macOS/Windows）在用户态完成完整的多路径中转协议与自动回落能力。

### 4.1 客户端架构与状态机

客户端改动位于 `iroh-relay/src/client.rs`、`iroh-relay/src/client/conn.rs` 及 `iroh/src/socket/transports/relay/actor.rs`，对外仍维持 `Client`（`Sink<ClientToRelayMsg> + Stream<RelayToClientMsg>`）抽象。

#### 客户端连接状态机

```mermaid
stateDiagram-v2
    [*] --> WsOnly: WS 握手成功 (无可用 UDP 或 proxy_url 启用或禁用 UDP)
    WsOnly --> UdpProbing: 收到有效 UdpSessionConfig 且允许 UDP
    UdpProbing --> UdpActive: 完成两步绑定收到合法 BindAck
    UdpProbing --> UdpDegraded: 探测超时 (重试失败) 或收到 SuspendUdp
    UdpActive --> UdpDegraded: 快速 Ping 失败 / 收到 ICMP 错误 / 收到 SuspendUdp
    UdpActive --> UdpProbing: 收到 RebindRequired / Pong(addr_mismatch) / NetworkChange
    UdpDegraded --> UdpProbing: 迟滞冷却与退避到期 / NetworkChange / ResumeUdp
    UdpProbing --> WsOnly: WS 断开或收到 udp_endpoint=None
    UdpActive --> WsOnly: WS 断开或收到 udp_endpoint=None
    UdpDegraded --> WsOnly: WS 断开或收到 udp_endpoint=None
```

**关键状态转换规则**：
- **`UdpProbing` 期间的数据面**：此时尚未拿到 `BindAck`，所有出站数据继续走 **WS 发送**，保证建连和首次切换期间零额外丢包。
- **`RotateCredentials` 处理**：任意状态收到 `UdpSessionControl::RotateCredentials` 时，保存新凭据并发起一次 `UdpProbing`；若当前处于 `UdpActive`，在收到新会话的 `BindAck` 前继续使用旧凭据发包，收到后再切换。
- **WS 生命周期绑定**：一旦底层 WebSocket 连接关闭或报错，客户端必须立即关闭并清理本地 `UdpSocket` 与会话状态。

#### 核心机制说明

1. **非阻塞建连、代理安全与 SSRF 校验**：
   - `ClientBuilder::connect()` 在 WS 握手成功后**立即返回 `Client`**，不阻塞等待 UDP 探测。
   - 若客户端配置了 `proxy_url` 或 `RelayUdpMode::Disabled`（`#[cfg(wasm_browser)]` 编译期同样视为禁用），直接忽略 `UdpSessionConfig` 维持 `WsOnly`，防止绕过代理泄露真实出口 IP。
   - 解析 `UdpEndpointHint`：
     - `SameHostPort(port)`：使用当前已连接 WS TCP socket 的远端 IP 与该 `port`；
     - `Explicit(addrs)`：实施目标地址校验（若 WS 服务器为公网地址，则过滤掉环回 `127.0.0.0/8`/`::1`、链路本地、私网/ULA 地址；最多选取前 2 个地址并行或按地址族优先探测，防止恶意 Relay 诱导客户端扫描内网）。
2. **两步绑定重试规则**：
   - `BindReq` 重传（间隔 `200ms`、`500ms`、`1000ms`）每次**递增 `client_nonce`**；
   - 收到 `BindChallenge` 后回复 `BindConfirm`，若 `BindAck` 丢失则重传同 `server_token` 的 `BindConfirm`（服务端幂等响应 `BindAck`）。
   - 探测失败进入 `UdpDegraded`，按指数退避（`10s -> 30s -> 60s`）重新探测。
3. **发送路由、MTU 严格边界与迟滞防抖（Hysteresis）**：
   - **禁止跨通道按包混用（防止乱序误判丢包）**：`UdpActive` 状态下，所有数据包统一路由至 UDP；`WsOnly` / `UdpProbing` / `UdpDegraded` 状态下，所有数据包统一路由至 WS。从 `UdpActive` 降级到 `UdpDegraded` 后，强制施加**至少 `10s` 的迟滞冷却窗口**才允许再次探测升级（除非期间收到明确 `NetworkChange`），避免在弱网边界频繁震荡切换导致 QUIC 乱序（RFC 9002 3 包阈值）与 RTT 估计崩溃。
   - **GSO 批次拆分**：发送循环通过 `Datagrams::take_segments(1)` 将 `DatagramBatch` 拆分为单个 QUIC 数据报逐个发送。
   - **严格 MTU 保护（禁止超长包回落 WS）**：
     - `max_udp_payload`（默认 `1280`）**不含** 40 字节 UDP 中转头；对于 `1200B` 的 QUIC Initial 包，加上 40B 中转头后 UDP 载荷为 `1240B`，算上外层 IPv4(20B)+UDP(8B) 为 `1268B`，算上 IPv6(40B)+UDP(8B) 为 `1288B`（若路径存在极罕见的严格 1280B IPv6 瓶颈，会因大包黑洞触发下述快速探测并降级回 WS）。
     - 在 `UdpActive` 状态下，若出现超过 `max_udp_payload` 的单包（例如 `noq` DPLPMTUD 发送的 1400B 探测包），**直接丢弃并递增丢包指标，严禁静默改走 WS**，否则 PMTUD 会误判路径 MTU 为 1400+，导致后续全部业务大包被迫走 WS 或被丢弃。（注：当前 `noq::AsyncUdpSocket` 无按路径动态报告 MTU 的接口，通过严格在 UDP 路径丢弃超限探测包即可让 `noq` DPLPMTUD 自然收敛至 `<= max_udp_payload`。）
4. **双通道并发接收**：
   - `Conn` 的 `Stream::poll_next` 公平轮询 WS 接收流与 UDP `UdpSocket` 收包缓冲，解包后通过同一接口向上递交至 `RelayTransport::poll_recv`（`iroh/src/socket/transports/relay.rs`）。
5. **流量驱动的快速黑洞检测（压低至 3~4s 内）**：
   - 仅靠 15s 保活在最坏情况下需 ~21s 才能发现断流，距离 `noq` 默认 30s `max_idle_timeout` 余量过小。
   - **改良机制**：
     1. 周期性保活（每 `keepalive_interval_ms = 15s`）仅用于维持 NAT 映射；
     2. **流量驱动快速探测**：当存在出站 UDP `Data` 发包且连续超过 `max(3 * rtt, 1000ms)` 未收到任何入站 UDP 包（`Data` 或 `Pong`）时，立即主动发一次 `Ping`；若 `1500ms` 内无 `Pong` 立即重试 1 次（再等 `1500ms`），累计 ~3~4s 未响应即判定 UDP 黑洞，立刻切换至 `UdpDegraded` 并通过 WS 上报 `UdpStateReport::DegradedToWs`。
   - 收到 `RelayActorMessage::NetworkChange` / `CheckConnectionAfterNetworkChange` 时，立即递增 `client_nonce` 发起一轮 `BindReq` 探测。

### 4.2 服务端架构（用户态控制面 + 慢路径）

服务端改造涉及 `iroh-relay/src/server.rs`、`iroh-relay/src/server/clients.rs`、`iroh-relay/src/server/client.rs` 及 `iroh-relay/src/main.rs`。

#### 1) 配置扩展（`iroh-relay/src/server.rs`）
保持公开结构体字段跨平台一致，不支持 eBPF 的平台/feature 在启动时按配置警告降级或返回配置错误：

```rust
pub struct UdpRelayConfig {
    /// 绑定的 UDP 监听地址列表（如 0.0.0.0:3341 和/或 [::]:3341；避开 3478 STUN 端口）
    pub bind_addrs: Vec<SocketAddr>,
    /// 通告给客户端的端点模式（Explicit 地址列表，或 SameHostPort）
    pub advertised_endpoint: UdpEndpointHint,
    /// 单包内层最大载荷（默认 1280，不含 40B 中转头）
    pub max_udp_payload: u16,
    /// 客户端保活间隔与会话 TTL
    pub keepalive_interval: Duration,
    pub session_ttl: Duration,
    /// User-space UDP 收发 worker 数量（Linux 上配合 SO_REUSEPORT）
    pub worker_threads: usize,
    /// Linux eBPF 快路径配置（非 Linux 或未开启 ebpf-fastpath feature 时仅保留配置字段）
    pub ebpf: Option<EbpfFastpathConfig>,
}
```

#### 2) 会话、限速与路由表结构（`iroh-relay/src/server/clients.rs`）

在 `Clients` 中新增：
- **全局 UDP 会话索引**：`udp_sessions: DashMap<u32, UdpSessionEntry>`
  - 生成 `session_id` 时，使用 CSPRNG 生成非 0 `u32` 并通过 `udp_sessions.entry(id)` 判重重试，防止极低概率冲突。
  - `UdpSessionEntry` 包含：`endpoint_id`、`connection_id`、`session_key`、`last_bind_nonce`、`pending_bind: Option<PendingBind>`、`bound_addr: Option<(SocketAddr, IpAddr /* local_ip */)>`、`last_seen: Instant`、`is_active: bool`、**`rx_limiter: Option<ByteTokenBucket>`**（参数沿用 `Limits::client_rx`）、`ratelimit_notified: bool`。
- **快速发包句柄**：在 `Client`（`iroh-relay/src/server/client.rs`）上保存当前活跃 UDP 目标 `{ session_id, remote_addr, local_ip }`，供 WS→UDP 跨通道投递直接发包。

#### 3) 多连接接管、凭据轮换与断连同步规则
- **新建连接 / `UdpSessionConfig` 下发**：
  - 分配 `session_id` 并插入 `udp_sessions`（初始未绑定），通知 **Map Sync Actor** 预写入 `SESSION_MAP`（置 `FLAG_UNBOUND`）。
  - 若同 `EndpointId` 已有旧连接被降级为 `inactive`，同步置旧会话 `is_active = false` 并通知 Map Sync Actor 从 `PEER_MAP` 摘除旧绑定。
- **凭据轮换（`RotateCredentials` / `Clients::rotate_udp_credentials`）零断流过渡**：
  - 服务端通过 `Clients::rotate_udp_credentials(endpoint_id, connection_id)` 为同一连接分配新 `new_session_id` + `new_session_key` 预写入 `SESSION_MAP`（`FLAG_UNBOUND`），通过 WS 发送 `RotateCredentials`；
  - 过渡窗口内（15s）保留旧 `old_session_id` 的接收与 `PEER_MAP` 有效；
  - 客户端用新凭据完成两步绑定后，服务端更新 `PEER_MAP[endpoint_id]` 指向 `new_session_id` 并下发 `BindAck`；
  - 旧 `old_session_id` 在短暂宽限期（5s，待在途包排空）后由 reaper 从 `udp_sessions` 与 `SESSION_MAP` 清理。
- **连接停止与注销（`Client::start_shutdown` / `Clients::unregister`）**：
  - 一旦调用 `Client::start_shutdown`（含管理员调用 `Clients::disconnect`）或收到 `DegradedToWs`，立即通过 Map Sync Actor 删除该连接的 `PEER_MAP` 与 `SESSION_MAP`（**不等待异步 actor 完全退出**），避免关闭窗口期内继续转发。
  - `Clients::unregister` 时，若有 `inactive` 连接重新升格为 `active` 且持有未过期 `bound_addr`，由 Map Sync Actor 恢复其 `PEER_MAP`；否则按现有逻辑读取 `sent_to` 向对端发送 `EndpointGone`。

#### 4) 慢路径收发、多 worker 与跨通道语义
- **多 worker + `SO_REUSEPORT` + `PKTINFO`**：
  - 每个 `bind_addr` 可按 `worker_threads` 绑定多个 `SO_REUSEPORT` UDP socket，并开启 `IP_PKTINFO` / `IPV6_RECVPKTINFO`（在 Unix 上利用 `socket2` / `libc` `recvmsg`+`sendmsg`），确保服务端**严格使用收到 `BindReq` 时的本机接收 IP 作为回包源地址和 `PeerVal.relay_ip`**（解决多宿主主机回包源 IP 错乱被客户端 NAT 丢弃的问题）。
- **每会话限速（对齐 `Limits::client_rx`）**：
  - Phase 1 在收到 `Data` 包时，按报文载荷字节数扣减 `UdpSessionEntry.rx_limiter` 令牌桶；超限直接丢包，并在第一次超限时通过该会话的 WS 控制面发送一次 `Status::RateLimited`（完全对齐 `server/streams.rs::RateLimited` + `protos/relay.rs` 中的语义）。
- **统一记录 `sent_to`**：
  - 提取公共方法 `Clients::record_sent_to(src, dst)`，无论是 `WS→WS`、`WS→UDP`、`UDP→WS` 还是用户态 `UDP→UDP`，只要投递成功均写入 `sent_to[src].insert(dst)`，保证 `EndpointGone` 语义无回归。
- **异常源地址处理**：
  - `Data` 包若 `session_id` 有效但 `(src_addr != bound_addr)`，用户态按每会话限频（如每 2s 最多 1 次）通过 WS 下发 `UdpSessionControl::RebindRequired`，同时丢弃该包。
- **背压策略**：UDP 转发链路永不阻塞发送方，队列或缓冲区满时直接丢包并递增 `Metrics::send_packets_dropped`。

---

## 5. Phase 2 架构设计：Linux 内核 eBPF 快路径转发

### 5.1 Hook 点选型、内核版本矩阵与运行机制

| 对比维度 | **TC BPF（`tcx` / `clsact` ingress）— 首选** | **XDP（Native / Generic）— 进阶可选** |
| --- | --- | --- |
| **最低内核版本** | `tcx` BPF Link：Linux ≥ **6.6**<br>`clsact` filter 回退：Linux ≥ **5.10**（含 `bpf_redirect_neigh` 无参） / **5.11**（带 `params`） | Native XDP + `bpf_fib_lookup`：Linux ≥ **5.10** |
| **兼容环境** | 极佳：支持 virtio-net / ena / gvnic、bond、VLAN 子接口、hostNetwork Pod | 依赖网卡驱动支持 Native XDP |
| **路由与二层封装** | 内核 `bpf_redirect_neigh(ifindex, NULL, 0, 0)` 自动查路由并解析 ARP/NDP | 需手写 `bpf_fib_lookup` + 邻接表未命中 (`BPF_FIB_LKUP_RET_NO_NEIGH`) 回落 `XDP_PASS` |
| **排障友好度** | `tcpdump` 在网卡可见进出双向流量 | `XDP_TX` 直接从驱动发出，`tcpdump` 看不到出向帧 |

**运行时挂载策略**：
- 默认优先探测并使用 Linux ≥ 6.6 的 **`tcx` BPF Link**（进程退出自动卸载）。
- 若宿主机内核在 `5.10 ~ 6.5` 之间，可按配置显式允许回退至传统 **`clsact` TC filter**（注意：传统 `clsact` filter 不具备 FD 自动销毁语义，进程被 `SIGKILL` 时需依赖外部守护清理或启动时覆盖同优先级 handle；文档在 §5.4-4 明确说明）。低于 `5.10` 则自动禁用快路径降级为 Phase 1。

### 5.2 BPF Maps 精确内存布局

所有共享结构体置于独立 `no_std` crate `iroh-relay-ebpf-common`，全部使用 `#[repr(C)]`，且**定长、显式填充、无指针**。IP 地址字段统一规定：**IPv4 地址固定存入 `ip[0..4]`（网络字节序）且 `ip[4..16]` 严格置 0**；IPv6 存入完整 16 字节。

#### 1) `CONFIG_MAP`（`BPF_MAP_TYPE_ARRAY`，`max_entries = 1`）
```rust
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RelayEbpfConfig {
    /// bit0=enabled (0=全量旁路直接 TC_ACT_OK), bit1=allow_ipv6
    pub flags: u32,
    /// Relay 监听的 UDP 端口（网络字节序）
    pub listen_port_be: u16,
    /// 允许的最大线缆 UDP 载荷字节数（max_udp_payload + DATA_HEADER_LEN；0 表示不检查上限）
    pub max_udp_payload: u16,
    /// 内核更新 last_seen_ns 的最小间隔（纳秒，默认 1_000_000_000 = 1s）
    pub touch_interval_ns: u64,
}
```

#### 2) `SESSION_MAP`（`BPF_MAP_TYPE_HASH`，**`BPF_F_NO_PREALLOC`**，Key = `session_id_be: u32`）与 `SESSION_STATE_MAP`（`BPF_MAP_TYPE_HASH`，**`BPF_F_NO_PREALLOC`**，Key = `session_id_be: u32`）

为避免用户态更新 `SessionVal` 元数据时覆写内核态正在自旋修改的令牌桶与时间戳（反之亦然），将不可变/RCU 替换的元数据与可变的限速/活跃状态拆分为两张独立 Map：

```rust
/// 免锁 RCU 替换的源会话元数据（72 字节）—— 存储在 SESSION_MAP
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SessionVal {
    /// 发送方客户端公钥（32 字节），转发时覆写下行报文 [8..40]
    pub endpoint_id: [u8; 32],
    /// 已认证源 IP（IPv4 放 [0..4] 且 [4..16]=0）
    pub ip: [u8; 16],
    /// 已认证源端口（网络字节序）
    pub port_be: u16,
    /// 4 = AF_INET, 6 = AF_INET6
    pub addr_family: u8,
    /// bit0=SESSION_FLAG_UNBOUND (仅允许 BindReq/BindConfirm), bit1=SESSION_FLAG_ACTIVE
    pub flags: u8,
    /// 显式 8 字节对齐填充
    pub _pad_u32: u32,
    /// 令牌桶参数（对齐 Limits::client_rx，rate_bps == 0 表示不限速）
    pub rate_bps: u64,
    pub burst_bytes: u64,
}

/// 锁保护的可变限速与活跃状态（40 字节）—— 存储在 SESSION_STATE_MAP
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SessionStateVal {
    /// 内核自旋锁（仅 rate_bps > 0 时加锁）
    pub lock: BpfSpinLock,
    /// bit0=SESSION_STATE_RATELIMITED_HIT
    pub state_flags: u32,
    /// 当前令牌数、上次补充时间戳（ns）、累计接收内层字节数、节流活跃时间戳（ns）
    pub tokens: u64,
    pub last_refill_ns: u64,
    pub rx_bytes: u64,
    pub last_seen_ns: u64,
}
```

> **内核并发安全与 BTF / `BPF_F_LOCK` 约束**：
> - 两张表均启用 `BPF_F_NO_PREALLOC` 由内核通过 RCU 延迟释放元素，消除预分配 freelist 复用导致并发读串 key 的隐患。
> - `SESSION_MAP`（`SessionVal`，72B）不含 `bpf_spin_lock`，可安全执行无锁 RCU 读取与覆盖更新，且内核先将 `*session` 拷贝到 `SCRATCH_MAP` 再执行鉴权校验，避免半更新撕裂。
> - `SESSION_STATE_MAP`（`SessionStateVal`，40B）包含 `bpf_spin_lock`，使用 BTF Map 定义，用户态通过 `SYS_bpf` + `BPF_F_LOCK` 读取/重置状态；仅在 `rate_bps > 0` 时内核加锁扣减内层载荷长度，默认 `rate_bps == 0` 时免锁节流更新 `last_seen_ns`。

#### 3) `PEER_MAP`（`BPF_MAP_TYPE_HASH`，**`BPF_F_NO_PREALLOC`**，Key = `endpoint_id: [u8; 32]`）
```rust
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PeerVal {
    /// 目标客户端的 session_id（网络字节序）
    pub session_id_be: u32,
    /// 目标客户端公网 UDP 端口（网络字节序）
    pub port_be: u16,
    /// 4 = IPv4, 6 = IPv6
    pub addr_family: u8,
    /// bit0=ACTIVE
    pub flags: u8,
    /// 目标客户端公网 IP（IPv4 放 [0..4] 且 [4..16]=0）
    pub ip: [u8; 16],
    /// Relay 本机侧收到该客户端 BindReq 时的接口 IP（来自 IP_PKTINFO/IPV6_RECVPKTINFO）
    pub relay_ip: [u8; 16],
    /// 目标网卡索引（用于 bpf_redirect_neigh；0 表示使用当前 skb->ifindex）
    pub tx_ifindex: u32,
    pub _pad: u32,
}
```

#### 4) `PAIR_SEEN_MAP`（`BPF_MAP_TYPE_LRU_HASH`，Key = `PairKey`）
用于保障 Phase 2 下的 `EndpointGone` 通知语义：

```rust
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PairKey {
    /// 本次连接唯一的源 session_id（BE）；断连后旧 id 不再复用，无需 O(N) 手动遍历清理
    pub src_session_id_be: u32,
    pub dst_endpoint_id: [u8; 32],
}
// Value = u8 (1 = 已向用户态登记 sent_to)
```

#### 5) `CTRL_RATELIMIT_MAP`（`BPF_MAP_TYPE_LRU_PERCPU_HASH`，Key = `src_ip: [u8; 16]`）
对通过 `SESSION_MAP`（含 `FLAG_UNBOUND`）进入用户态慢路径的控制包（`BindReq` / `BindConfirm` / `Ping`）按源 IP 使用每 CPU LRU 哈希表做无锁轻量令牌桶限速（每核 50 pps、突发 100），避免多核同时读写同一源 IP 表项的数据竞争并防止伪造控制包泛洪打满用户态慢路径。

#### 6) `METRICS_MAP`（`BPF_MAP_TYPE_PERCPU_ARRAY`，`max_entries = 1`）
```rust
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FastpathMetrics {
    pub rx_udp_total: u64,
    pub fastpath_tx_ok: u64,
    pub fastpath_tx_bytes: u64,
    pub pass_control: u64,          // BindReq / BindConfirm / Ping PASS 到用户态
    pub pass_pair_miss: u64,        // 首次通信 pair 未命中 PAIR_SEEN_MAP，PASS 记录 sent_to
    pub pass_addr_mismatch: u64,    // 源 IP/Port 变更（NAT 漂移）
    pub pass_peer_not_udp: u64,     // 目标不在 PEER_MAP（对端仅 WS 或离线）
    pub pass_inactive: u64,         // 会话处于 inactive 状态
    pub pass_cross_af: u64,         // IPv4 <-> IPv6 跨族转发
    pub pass_gso: u64,              // 遇到 GRO/GSO 聚合 skb，PASS 交协议栈/用户态
    pub drop_unknown_session: u64,  // session_id 不在 SESSION_MAP，直接 TC_ACT_SHOT
    pub drop_ratelimited: u64,      // 触发每会话令牌桶或控制包限速，直接 TC_ACT_SHOT
    pub drop_malformed: u64,        // magic/版本/长度异常
    pub drop_redirect_err: u64,     // bpf_redirect_neigh 失败
}
```

### 5.3 内核快路径包处理流水线

以下流程按数据包进入 TC BPF（`ingress`）的执行顺序逐一步骤定义：

1. **全局旁路与 GRO 标记捕获**：
   - 读取 `CONFIG_MAP[0]`，若 `flags & 1 == 0` 返回 `TC_ACT_OK`。
   - **GRO 标记记录**：检查 `int is_gso = (skb->gso_segs > 1 || skb->gso_size != 0)`，但**暂不递增 `pass_gso`**（延后至第 3 步 `udp.dest == config.listen_port_be` 匹配后再计数与放行，避免同网卡 TCP/SSH/WS 或其他 UDP 端口的 GRO/GSO 报文污染 `ebpf_pass_gso_total`）。
2. **L2 / L3 解析与长度过滤**：
   - 解析 Ethernet 头；检查硬件卸载 VLAN 标签（`skb->vlan_present`）或内联 VLAN `0x8100`/`0x88A8`（最多两层）偏移后提取 `eth_proto`：
     - `ETH_P_IP (0x0800)`：**严格校验 `ihl == 5`**（含 IP 选项 `ihl != 5` 的报文直接 `TC_ACT_OK` 交内核栈/用户态处理）；若为分片包（`(frag_off & bpf_htons(0x3FFF)) != 0`）或 `protocol != IPPROTO_UDP` 直接 `TC_ACT_OK`；非 GSO 报文校验 `tot_len >= 20 + 8` 与 `skb->len >= l3_off + tot_len` 并提取 `ip_payload_len = tot_len - 20`（`is_gso` 时跳过 `tot_len` 上下界截断以便超过 64 KiB 的 GSO skb 仍可到达第 3 步端口匹配）。
     - `ETH_P_IPV6 (0x86DD)`：检查 `nexthdr == IPPROTO_UDP`；非 GSO 报文校验 `payload_len >= 8` 与 `skb->len >= l3_off + 40 + payload_len` 并提取 `ip_payload_len = payload_len`（`is_gso` 时跳过长度截断以兼容 >64 KiB GSO jumbogram）。
     - 其他协议一律 `TC_ACT_OK`。
3. **L4 UDP 与目标端口 / GSO 过滤 / 长度 / MTU 交叉校验**：
   - 解析 UDP 头，检查 `udp.dest == config.listen_port_be`，不匹配则 `TC_ACT_OK`。
   - **中继端口 GRO/GSO 保护**：仅当目标端口匹配 `listen_port_be` 且 `is_gso != 0` 时，递增 `pass_gso` 并返回 `TC_ACT_OK` 交协议栈/用户态处理，防止仅改写首段头而损坏后续分段，同时确保非中继端口流量零污染。
   - **长度交叉校验**：`udp_len = u16::from_be(udp.len)`，必须满足 `udp_len >= 8` 且 `udp_len <= ip_payload_len`（严禁使用可能包含 Ethernet padding 的 `skb->len` 作为业务载荷长度）。
   - **线缆 MTU 校验**：若 `cfg->max_udp_payload != 0 && (udp_len - 8) > cfg->max_udp_payload`，递增 `drop_malformed` 返回 `TC_ACT_SHOT`。
   - 递增 `rx_udp_total`。
4. **Relay 前缀校验与控制包识别**：
   - 检查 `udp_len >= 8 + 8`；读取 `magic` 与 `ver_type`。
   - 若 `magic != 0x49` 或 `(ver_type >> 4) != 1`：递增 `drop_malformed` 返回 `TC_ACT_SHOT`。
   - 从固定偏移 `[4..8]` 读取 `src_session_id_be`，先查 `SESSION_MAP`：
     - **未命中**：无论是 `Data` 还是伪造控制包，一律递增 `drop_unknown_session` 并直接 **`TC_ACT_SHOT`**，彻底阻断随机 `session_id` 泛洪打满用户态慢路径。
   - 若 `msg_type != 0x1`：
     - **严格白名单**：仅允许客户端上行控制包 `BindReq (0x2)` / `BindConfirm (0x4)` / `Ping (0x6)`（`BindChallenge` / `BindAck` / `Pong` 等下行或保留类型一律 `drop_malformed` + `TC_ACT_SHOT`）；
     - 若处于 `SESSION_FLAG_UNBOUND`，禁止 `Ping (0x6)`（`drop_malformed` + `TC_ACT_SHOT`）；
     - 经每 CPU `CTRL_RATELIMIT_MAP` 检查通过后递增 `pass_control` 返回 `TC_ACT_OK` 交用户态，否则 `drop_ratelimited` + `TC_ACT_SHOT`。
   - 对 `Data (0x1)`：必须满足 `udp_payload_len >= 40 + 1`（完整 40B 头 + 至少 1B 载荷），否则 `drop_malformed` + `TC_ACT_SHOT`。
5. **源会话鉴权、每会话限速与状态检查**：
   - 先将 RCU 快照 `*session` 拷贝到 `SCRATCH_MAP`，再读取 `flags`、`endpoint_id`、`ip`、`port_be`、`addr_family`、`rate_bps`、`burst_bytes`：
     - 若 `flags & SESSION_FLAG_UNBOUND != 0`：递增 `drop_malformed` 并 **`TC_ACT_SHOT`**（未完成绑定的会话禁止发 `Data`）。
     - 若 `flags & SESSION_FLAG_ACTIVE == 0`：递增 `pass_inactive` 返回 `TC_ACT_OK`。
     - **五元组源地址一致性检查**（仅匹配后才查找并扣减 `SESSION_STATE_MAP` 令牌桶）：若 `src_ip != sess.ip || udp.source != sess.port_be || pkt_af != sess.addr_family`，递增 `pass_addr_mismatch` 并 `TC_ACT_OK`（交用户态按频率发 `RebindRequired`）。
   - 查找 `SESSION_STATE_MAP[src_session_id_be]`：
     - **内核令牌桶限速**（`rate_bps > 0` 路径，仅对内层 QUIC 载荷 `udp_payload_len - 40` 计费以对齐用户态 `Limits::client_rx`）：持 `state->lock`（`bpf_spin_lock`）按 `(now_ns - last_refill_ns)` 补充令牌并保留余数，若满桶则截断到 `burst_bytes` 并重置 `last_refill_ns = now_ns`；若 `tokens < inner_cost`，置 `state_flags |= SESSION_STATE_RATELIMITED_HIT`，释放锁，递增 `drop_ratelimited` 并 **`TC_ACT_SHOT`**；否则扣减 `tokens -= inner_cost`、`rx_bytes += inner_cost` 并更新 `last_seen_ns = now_ns` 后释放锁。
     - 若 `rate_bps == 0`：免锁并按 `cfg->touch_interval_ns` 节流更新 `state->last_seen_ns`。
6. **目标 Peer 查表、跨族/跨接口 VLAN 检查与 `PAIR_SEEN_MAP`**：
   - 凭 `[8..40]` 的 `dst_endpoint_id` 查 `PEER_MAP` 并拷贝至 `SCRATCH_MAP` `peer`：
     - 未命中或 `peer.flags & PEER_FLAG_ACTIVE == 0`：递增 `pass_peer_not_udp`，返回 `TC_ACT_OK`。
     - `peer.addr_family != src_af`：递增 `pass_cross_af`，返回 `TC_ACT_OK`。
     - **跨接口 VLAN 防护**：若入站报文带 VLAN 标签（`l3_off != sizeof(struct ethhdr) || skb->vlan_present`）且 `target_ifindex != skb->ifindex`，回退 `TC_ACT_OK` 交内核路由剥离/重打对应接口 VLAN 标签。
   - **首对通信登记检查**：以 `(src_session_id_be, dst_endpoint_id)` 查 `PAIR_SEEN_MAP`：
     - 若未命中，递增 `pass_pair_miss` 返回 `TC_ACT_OK`，由用户态完成该包转发、`sent_to` 登记并回填 `PAIR_SEEN_MAP`（仅影响每对连接的极早期报文）。
7. **L3 / L4 / Relay 头原地改写与 `CHECKSUM_COMPLETE` 精确增量更新**：
   - **步骤 A — 准备 `SCRATCH_MAP` 中 4 字节对齐的端口与中转头缓冲**：
     - 拼接 `[old_sport(2B), old_dport(2B), old_relay(40B)]` 与新构造的 `[listen_port_be, peer.port_be, new_relay(40B)]`（合并入站 ECN CE 到 `new_relay[2]`、`[4..8]` 填 `peer.session_id_be`、`[8..40]` 填 `src_endpoint_id`），用 `bpf_csum_diff` 计算 44 字节差分 `port_relay_diff`。
   - **步骤 B & C — 覆写 L3/L4/Relay 并按 `CHECKSUM_COMPLETE` 语义精确设置 `BPF_F_RECOMPUTE_CSUM`**：
     - **IPv4 情况**：
       1. `bpf_skb_store_bytes(skb, l3_off, &ip_out_v4, 20, 0)` **传 `flags = 0`** + `bpf_l3_csum_replace(skb, ip_check_off, 0, ip4_hdr_diff, 0)`：因 `ip.check` 同步反相抵消，IPv4 头部总和不变，`skb->csum` 无需再被 `BPF_F_RECOMPUTE_CSUM` 累加一次。
       2. 对 UDP 头和 40B 中转头写回：仅当原包 `udp.check == 0` 时传 `l4_store_flags = BPF_F_RECOMPUTE_CSUM`（此时不改 `udp.check`，需由 `BPF_F_RECOMPUTE_CSUM` 直接修正硬件 `skb->csum`）；当 `udp.check != 0` 时传 `l4_store_flags = 0`，由随后两次 `bpf_l4_csum_replace(..., BPF_F_MARK_MANGLED_0)`（第一次加 `BPF_F_PSEUDO_HDR` 更新 `ip4_addr_diff`，第二次不加 `BPF_F_PSEUDO_HDR` 更新 `port_relay_diff`）同步更新 `udp.check` 与 `skb->csum`。
     - **IPv6 情况**（RFC 8200 禁止 `udp.check == 0`）：
       1. `bpf_skb_store_bytes(skb, l3_off, &ip_out_v6, 40, BPF_F_RECOMPUTE_CSUM)`：IPv6 无 L3 checksum，需用 `BPF_F_RECOMPUTE_CSUM` 让 `skb->csum` 吸收 `hop_limit`/`ECN` 与地址变化（源/目地址贡献随后与 `bpf_l4_csum_replace(..., BPF_F_PSEUDO_HDR)` 正确配合）。
       2. L4 UDP 头与 40B 中转头 `bpf_skb_store_bytes` **传 `flags = 0`**，随后调用两次 `bpf_l4_csum_replace(..., BPF_F_MARK_MANGLED_0)` 更新 `udp.check`（`ip6_addr_diff` 带 `BPF_F_PSEUDO_HDR`，`port_relay_diff` 不带）。
8. **内核转发输出**：
   - 更新 `fastpath_tx_ok += 1`、`fastpath_tx_bytes += udp_len`。
   - 调用 `bpf_redirect_neigh(ifindex, NULL, 0, 0)`（`ifindex = peer.tx_ifindex != 0 ? peer.tx_ifindex : skb.ifindex`）：返回 `TC_ACT_REDIRECT`；失败则递增 `drop_redirect_err` 并返回 `TC_ACT_SHOT`。

### 5.4 用户态 ↔ 内核态一致性、权限与运维安全

1. **单一写入真源与单线程 Map Sync Actor**：
   - 严禁在异步业务协程或 `DashMap::remove_if_mut` 等分片锁闭包内直接调用 `bpf()` 系统调用。
   - 所有对 `SESSION_MAP`、`PEER_MAP`、`PAIR_SEEN_MAP` 的写删操作统一投递给**单个专职 Map Sync Actor**（bounded/unbounded mpsc 命令队列）串行执行，避免多协程并发操作同一 `EndpointId` 产生写乱序。
2. **精确的操作时序**：
   - 预注册：下发 `UdpSessionConfig` 时，**先初始化 `SESSION_STATE_MAP[id]`，再写 `SESSION_MAP[id]`**（`SESSION_FLAG_UNBOUND`）。
   - 绑定生效：两步挑战确认完成后，确保 `SESSION_STATE_MAP[id]` 已存在后更新 `SESSION_MAP[id]`（`SESSION_FLAG_ACTIVE` + 绑定地址 + `rate_bps`），再写 `PEER_MAP[endpoint_id]`。
   - 注销/降级/抢占：收到 `DegradedToWs`、`start_shutdown` 或被新连接接管时，**先删 `PEER_MAP[endpoint_id]`（立即阻断新下行流量），再删除 `SESSION_MAP[id]`，最后清理 `SESSION_STATE_MAP[id]`（阻断上行流量且避免撕裂/孤儿状态）**；`UpdateRateLimit` 仅当 `SESSION_MAP[id]` 仍存在时才更新配置，防止与 `RemoveSession` 竞态写入孤儿表项。
3. **TTL、动态限速与两阶段无锁同步**：
   - 当调用 `RelayService::set_client_rate_limit` 动态变更 `Limits::client_rx` 时，服务端立即刷新用户态 `UdpSessionEntry` 并通过 Map Sync Actor（`UpdateRateLimit`）实时更新 `SESSION_MAP` 中已绑定会话的 `rate_bps`/`burst_bytes`（仅在从无限速切入限速时初始化 `SESSION_STATE_MAP` 令牌桶，或在解除限速时清除 `SESSION_STATE_RATELIMITED_HIT`，常规调限不破坏 `SESSION_STATE_MAP` 中的现有令牌与时钟）；
   - 用户态后台任务每 `2s` 采用两阶段方式扫描活跃会话对应的 `SESSION_STATE_MAP`（先在不持外层调用链锁的前提下抓取待同步 `session_id` 快照，再读 BPF Map 后统一回写）：
     - 读取 `last_seen_ns` 更新用户态 `last_seen`（基于进程启动期校准的 `ktime_to_instant`），防止活跃快路径会话被 `session_ttl` 误回收；
     - 若检测到 `SESSION_STATE_RATELIMITED_HIT` 置位且 `ratelimit_notified == false`，置 `ratelimit_notified = true` 并经 WS 下发一次 `Status::RateLimited`。
     - > **全局快路径流量统计说明**：全局快路径收发字节与包数统一由 per-CPU 无锁的 `METRICS_MAP.fastpath_tx_bytes` / `METRICS_MAP.rx_udp_total`（导出为 `ebpf_fastpath_tx_bytes_total` / `ebpf_rx_udp_packets_total`）聚合导出；`SessionStateVal.rx_bytes` 仅作为限速态（`rate_bps > 0`）下的每会话内层审计字节统计，不在 `rate_bps == 0` 路径执行每包跨核原子写，避免破坏 `1s` 节流写入带来的缓存行免锁优势。
4. **单线程绑定+丢权与进程生命周期安全**：
   - **单线程预绑定与启动后丢权**：`iroh-relay` 二进制与 `Server::spawn_prebound` 在构造多线程 Tokio 运行时**之前**（内核进程仍为单线程 `Threads == 1`）依次完成 HTTP/HTTPS/QUIC/UDP 端口绑定、eBPF ELF 加载/Map 创建与 `tcx` BPF Link（或可选 `allow_legacy_tc` 下的 `clsact` 钩子）挂载；随后在单线程上下文中调用 `SYS_capset` + `prctl(PR_SET_NO_NEW_PRIVS)` **永久清除所有有效、允许与可继承能力（Drop Capabilities）**，并显式校验 `/proc/self/status` 中 `Threads == 1`、`NoNewPrivs == 1`、`CapInh == 0`、`CapPrm == 0`、`CapEff == 0`，之后才启动 Tokio 多线程运行公网网络循环（库调用 `Server::spawn` 亦在进入 `spawn_prebound` 前完成全量端口预绑定）。
   - 丢权后，进程仅通过已打开的 BPF Map FD 更新表项，同时保留 `TcLink` FD——一旦 `iroh-relay` 正常退出或 `SIGKILL` 崩溃，内核仍自动关闭 FD 并卸载 `tcx` 钩子，**绝不因进程崩溃残留钩子导致宿主机断网**。
   - *(可选高级模式)*：对于完全禁止主进程接触 `CAP_BPF` 的极端安全合规场景，支持独立特权启动器挂载后通过 Unix domain socket (`SCM_RIGHTS`) 将 Map FD 与 Link FD 移交给零特权 `iroh-relay` 进程。
   - **紧急热旁路**：通过 `Server::set_ebpf_fastpath_enabled(bool)` 或 Unix `SIGUSR1` 信号切换 `CONFIG_MAP[0].flags` 与 `ebpf_fastpath_enabled` 指标，一键关闭/恢复快路径，零丢包切回 Phase 1 用户态转发。

### 5.5 部署拓扑与网卡支持矩阵

- **支持开启 eBPF 快路径的拓扑**：
  1. 裸金属主机 / 云虚拟机（直接绑定公网 IP 或云厂商 1:1 EIP 映射私网网卡，且 `relay_ip` 取自 `IP_PKTINFO` 真实网卡私网 IP）；
  2. Kubernetes `hostNetwork: true` Pod（直接操作宿主机目标网卡）。
- **默认禁用快路径（自动降级 Phase 1 用户态 UDP）的拓扑**：
  - Docker bridge NAT（宿主机端口映射到容器内 IP，宿主机 TC 看到的是 DNAT 前地址）；
  - 基于 CNI Overlay（VXLAN/Geneve）且未直连物理网卡的普通 Pod；
  - 开启了外部 eBPF 防火墙冲突（如 Cilium host-firewall 接管了同一 `tcx` 优先级）且未做链路编排的环境。
- **运维前置条件、Socket `UDP_GRO` 自动抑制与显式接口配置**：
  - `EbpfFastpathConfig` 必须显式指定 `interfaces: Vec<String>`（如 `["eth0"]` 或 bond/VLAN 子接口），不盲目挂载全部接口。
  - **自动关闭中继 UDP Socket `UDP_GRO`**：`noq-udp` 在 Linux 上默认对绑定 UDP socket 开启 `UDP_GRO`，当宿主机网卡保留 `generic-receive-offload: on` 时会导致 NAPI 在 TC ingress 之前触发 `udp4_gro_receive()` 合并包并击中 `pass_gso`。开启 `ebpf-fastpath` 时，`PreboundUdpRelay::attach_ebpf()` 在 TC 挂载成功后自动对所有绑定中继 UDP socket 调用 `setsockopt(fd, IPPROTO_UDP, UDP_GRO=104, 0)` 抑制中继端口 UDP GRO（无需关闭网卡通用 TCP/HTTPS `generic-receive-offload`，而 Phase 1 / 降级路径仍保留 socket `UDP_GRO`）。
  - **必须关闭目标网卡的 UDP GRO forwarding**（`ethtool -K <iface> rx-udp-gro-forwarding off`），虽然快路径代码已具备按端口过滤后的 `is_gso` `PASS` 保护，关闭后可避免内核转发路径触发 UDP GRO 并最大化快路径命中率。
  - **重要防火墙提示**：`bpf_redirect_neigh` 会绕过 Linux 主机 `netfilter`/`conntrack`（`iptables`/`nftables`）规则。若主机侧依赖针对入站 UDP 端口的 `iptables` 规则过滤特定源 IP，应改用云安全组或前置 XDP/TC ACL，不能依赖被快路径绕过的主机 `INPUT` 链。

### 5.6 Rust Workspace 与构建集成方案

为保障仓库现有 stable / MSRV 工具链及默认 `cargo build --workspace` / `cargo test --workspace` 完全零侵入，内核 eBPF 程序直接采用标准 C（`clang -target bpf`）+ `libbpf` BTF Map 编写（免除 nightly Rust / `bpf-linker` 依赖并原生兼容 BTF `struct bpf_spin_lock`），用户态通过 `aya`（0.13）加载同一标准 ELF：

- **`iroh-relay-ebpf-common`**（`no_std` crate）：存放 `#[repr(C)]` Map 结构体、Offset/Size 布局静态断言单测与常量，纳入 workspace。
- **`iroh-relay-ebpf/`**（独立 C eBPF 目录，非 Cargo workspace 默认成员）：包含 `src/common.h`、TC 入口源码 `src/relay_tc.bpf.c`（`SEC("classifier") iroh_relay_tc_ingress`）、构建脚本 `build.sh`（生成可复现 ELF `target/iroh-relay-ebpf.o` 并校验 BTF）与 `BPF_PROG_TEST_RUN` 表驱动测试套件 `tests/test_runner.c`。二进制产物理由同 §5.6 原原则不入 Git 仓库。
- **`iroh-relay`**：
  - 新增 `[target.'cfg(target_os = "linux")'.dependencies]` 下的可选依赖与 feature：`ebpf-fastpath = ["server", "dep:aya", "dep:iroh-relay-ebpf-common", "dep:libc"]`。
  - `EbpfFastpathConfig` 对外保持一致字段（`elf_path: PathBuf`、`interfaces: Vec<String>`、`strict: bool`、`allow_legacy_tc: bool`、`drop_capabilities: bool`）；加载失败时依据 `strict` 决定报错退出还是警告降级为 Phase 1 用户态 UDP。

---

## 6. 安全威胁模型与防护矩阵

| 威胁类型 | 攻击手段 | 协议与架构防御措施 |
| --- | --- | --- |
| **UDP 反射 / 放大攻击** | 攻击者伪造受害者 IP 向 Relay 发送数据包，诱使 Relay 向受害者持续发包放大流量 | 1. 绑定改为 **两步回程可达性挑战**（`BindReq` → `BindChallenge` → `BindConfirm`）：攻击者伪造受害者 IP 发 `BindReq` 时，仅有 `BindChallenge`（56B，~1.16x）发往受害者，因无法收到 token 发回 `BindConfirm`，**绝不会提交 `bound_addr` 或向受害者反射业务下行流量**。<br>2. 未知 `session_id` 在内核直接 `TC_ACT_SHOT` 静默丢弃不回包。 |
| **NAT 重绑定抢占 / 重放** | 在线路径窃听者截获重绑 `BindReq` 抢先发送，劫持客户端下行流 | 1. `BindReq` 的 `client_nonce` 严格递增且受 32B MAC 保护；<br>2. 即使截获重放 `BindReq`，由于攻击者与受害者地址不同，必须完成带随机 `server_token` 的 `BindConfirm` 才能提交新地址；旧地址在确认完成前保持有效不受中断。 |
| **IP 欺骗与 `Data` 包伪造** | 攻击者猜测或嗅探明文 `session_id`（32-bit）并伪造源 IP 发送 `Data` 包 | `session_id` 为公开传输标识，安全性**不依赖其保密性**，而是依靠：<br>1. `SESSION_MAP` 强制核对 `(src_ip, src_port) == bound_addr`；<br>2. `session_key` 仅通过 TLS 加密的 WS 下发，任何控制操作必须通过 `session_key` 的 BLAKE3 MAC 校验。 |
| **控制面慢路径泛洪** | 攻击者向服务端发送海量随机 `session_id` 或合法 `session_id` 的 `BindReq`/`Ping` 打满用户态 CPU | 1. 未知 `session_id` 直接在 eBPF 层 `TC_ACT_SHOT` 丢弃；<br>2. 合法 `session_id` 的控制包受 `CTRL_RATELIMIT_MAP` 按源 IP 令牌桶限速。 |
| **恶意 Relay 诱导 SSRF** | 恶意 Relay 在 `UdpSessionConfig.Explicit` 中下发内网/回环 IP 诱使客户端探测 | 客户端在 WS 连向公网 Relay 时拒绝探测私网/回环/链路本地地址，且每次连接最多探测 2 个地址。 |
| **下行 UDP 包盲注入** | 攻击者向客户端随机 UDP 端口发伪造 `Data` 包 | 客户端过滤源地址与 `session_id`，且内层载荷受端到端 QUIC（`noq`）AEAD 认证加密保护，伪造包在解密前即丢弃。 |
| **恶意 Relay 跨站重放** | 恶意 Relay A 将客户端握手签名重放到 Relay B | `iroh-relay-v4` 强制继承 `v3` 的 `binds_relay_url()`，签名绑定规范化 Relay URL。 |
| **带宽滥用与 Map 耗尽** | 单个 Peer 刷爆内核转发带宽或大量假连接占满 Map | 1. `SESSION_MAP` / `SESSION_STATE_MAP` / `PEER_MAP` 受 `AccessControl` 与最大连接数约束；<br>2. 内核 `SESSION_STATE_MAP`（`SessionStateVal`）内置 `bpf_spin_lock` 字节令牌桶对齐 `Limits::client_rx`，超限直接 `TC_ACT_SHOT` 止损并通过 WS 下发 `Status::RateLimited`。 |
| **链路元数据暴露** | UDP `Data` 头明文携带 32B `EndpointId` 与 `session_id` | 属于为维持 `O(N)` Map 规模、消除 `route_id` 状态竞态所做的**已接受权衡**；高隐私要求用户或配置了 `proxy_url` 的客户端默认/可配置关闭 UDP 仅走 WSS。 |

---

## 7. 可观测性、测试与压测验证计划

### 7.1 指标体系（对接 `iroh-metrics`）

在 `iroh-relay/src/server/metrics.rs` 的 `Metrics` 与 `iroh/src/socket/metrics.rs` 的 `Metrics` 中新增分组指标（Phase 2 定期从 `METRICS_MAP` 聚合同步）：

- **Phase 1 用户态 UDP 指标**：
  - `udp_sessions_active`（当前已完成两步绑定、活跃的 UDP 会话数）
  - `udp_bind_challenges_total` / `udp_bind_confirms_total` / `udp_bind_failures_total`（汇总及分项：`udp_bind_failures_invalid_mac_total` / `udp_bind_failures_replay_total` / `udp_bind_failures_token_mismatch_total` / `udp_bind_failures_unknown_session_total`）
  - `udp_packets_recv_total` / `udp_packets_sent_total` / `udp_bytes_recv_total` / `udp_bytes_sent_total`
  - 客户端 `socket.relay_udp_packets_dropped_mtu`（超出 `max_udp_payload` 被丢弃的包数，同步自 `Client::udp_packets_dropped_mtu()` / `ClientStream` / `ClientSink`）
  - `udp_packets_ratelimited_total` / `udp_packets_dropped_unknown_session_total` / `udp_packets_dropped_oversized_total`（触发 `Limits::client_rx`、未知/未绑定/地址不匹配/异常 `Data` 丢包，以及超出 `max_udp_payload` 丢包）
  - `udp_to_ws_fallback_packets_total` / `ws_to_udp_packets_total`
- **Phase 2 内核 eBPF 快路径指标**：
  - `ebpf_fastpath_enabled`（0/1 状态）
  - `ebpf_rx_udp_packets_total` / `ebpf_fastpath_tx_packets_total` / `ebpf_fastpath_tx_bytes_total`
  - PASS 分项：`ebpf_pass_control_total` / `ebpf_pass_pair_miss_total` / `ebpf_pass_addr_mismatch_total` / `ebpf_pass_peer_not_udp_total` / `ebpf_pass_inactive_total` / `ebpf_pass_cross_af_total` / `ebpf_pass_gso_total`
  - DROP 分项：`ebpf_drop_unknown_session_total` / `ebpf_drop_ratelimited_total` / `ebpf_drop_malformed_total` / `ebpf_drop_redirect_err_total`

### 7.2 测试与验证矩阵

#### Phase 1 验证
1. **单元测试、属性测试与模糊测试**：
   - `FrameType` 与新控制帧编解码及版本门控测试（未配置 `relay_urls` 不 offer `V4`、`v1~v3` 拒绝新帧）。
   - 40B `Data`、`BindReq`、`BindChallenge`、`BindConfirm`、`BindAck`、`Ping`/`Pong` 编码快照、MAC 篡改、方向标签反射攻击测试与 `nonce` 重放测试。
   - **Fuzz 测试（`cargo fuzz`）**：针对 UDP 线缆解析器进行长时间随机畸形输入模糊测试，保证零 panic。
   - `Datagrams::take_segments(1)` 在 GSO 批次拆分下严格丢弃超 `max_udp_payload` 单包（不回落 WS）的单元测试。
2. **集成与混沌测试（`iroh-relay` + `iroh`）**：
   - **纯 UDP 与两步绑定互通**：双端连接支持 `v4` 的本地 Relay，验证从 WS 升级为 UDP 后，上层 `iroh::Endpoint` QUIC 流及 `EndpointGone` 通知正常。
   - **混合互通与限速验证**：Peer A（UDP）↔ Peer B（WS）双向正常；验证配置 `Limits::client_rx` 后 UDP 发送超限会触发丢包及一次 `Status::RateLimited`。
   - **UDP 阻断、快速黑洞检测与混沌抖动测试**：模拟传输中突然丢包验证 3~4s 内切回 WS；注入周期性 UDP 丢包/恢复模拟频繁抖动，验证 10s 迟滞冷却防止震荡并观测 `noq` 拥塞窗口稳定性。
   - **CGNAT 静默端口变更自愈**：中途切换客户端 UDP 端口，验证 `Pong(addr_mismatch)` / `RebindRequired` 触发两步重绑并无感恢复。
   - **WASM 与代理构建验证**：`cargo check --target wasm32-unknown-unknown -p iroh-relay` 与 `proxy_url` 默认禁用 UDP 测试。
3. **弱网基准对比测试**：
   - Linux `tc netem` 注入 `1%~5%` 随机丢包与 `50ms` 抖动，对比纯 WS 模式与 UDP 模式下的 QUIC 吞吐量与 P99 延迟。

#### Phase 2 验证
1. **内核程序表驱动单测（`BPF_PROG_TEST_RUN`）**：
   - 无需完整网络拓扑，直接在 CI 使用 `BPF_PROG_TEST_RUN` 构造测试帧矩阵（IPv4/IPv6、VLAN、`CHECKSUM_COMPLETE`、IPv4 `udp.check == 0`、短帧 Ethernet padding、GRO `gso_segs > 1`、未知 `session_id`、超限速、跨族），精确校验返回动作（`TC_ACT_REDIRECT`/`TC_ACT_OK`/`TC_ACT_SHOT`）与输出报文字节/校验和。
2. **Linux `netns` + `veth` 端到端快路径测试**：
   - 构建 `ns_client_a <-> ns_relay <-> ns_client_b` 隔离网络命名空间（含 `rx-udp-gro-forwarding` 开启与关闭对比测试）。
   - 验证 `PAIR_SEEN_MAP` 首包登记后，双端后续流量 100% 走快路径，且一端断开时另一端仍能收到 `EndpointGone`。
   - 用 `tcpdump` / `tshark` 抓包校验 IPv4 与 IPv6（非 0）的 L3/L4 checksum 100% 合法，并在 virtio-net / mlx5 / ena 环境完成验证。
3. **Verifier 与内核兼容性验证**：
   - 在目标内核（5.10 LTS / 5.15 LTS / 6.1 LTS / 6.6+ LTS）验证 eBPF verifier 零报错、丢权后正常工作及进程 `SIGKILL` 后 `tcx` Link 自动清理无残留。
4. **极限性能压测**：
   - 对比现有 WebSocket、Phase 1 用户态 UDP、Phase 2 TC BPF 与 Phase 2 XDP 的单核 PPS、CPU 占用与 P99 转发延迟。

---

## 8. 分阶段实施路线图与代码改动清单

### 8.1 实施里程碑与可量化验收指标

| 阶段 | 里程碑 | 核心交付物 | 可量化验收标准 |
| --- | --- | --- | --- |
| **Phase 1.1** | 协议与基础编解码 | `ProtocolVersion::V4`、WS 控制帧、UDP 线缆编解码、`cargo fuzz` | 单测、`proptest` 与 1000 万次 fuzz 无 panic，兼容 `v1~v3` 与 WASM |
| **Phase 1.2** | 服务端用户态 UDP 与完整语义 | `UdpRelayConfig`、`SO_REUSEPORT` + `PKTINFO` 多 worker、令牌桶、`Clients` 扩展 | 完整保留 `Limits::client_rx` 与 `EndpointGone`，支持 UDP/WS 混合互通 |
| **Phase 1.3** | 客户端状态机与 `iroh` 集成 | `Conn` 双通道、两步绑定、快速黑洞检测、迟滞防抖、`Actor` 联动 | `3%` 随机丢包下 UDP 吞吐 ≥ WS 的 3 倍、P99 延迟 ≤ WS 的 30%，切换不断流 |
| **Phase 2.1** | eBPF 共享结构与内核程序 | `iroh-relay-ebpf-common`、`iroh-relay-ebpf`、`BPF_PROG_TEST_RUN` 单测 | Linux 5.10/6.1/6.6 通过 verifier；单测全覆盖 IPv4/IPv6/csum=0/GRO/padding |
| **Phase 2.2** | 服务端控制面与安全落地 | `ebpf-fastpath`、Map Sync Actor、`PAIR_SEEN_MAP`、启动后丢权、指标 | 双端 UDP 快路径命中率 ≥ 99.9%，`SIGKILL` 后无残留，单核转发 ≥ 100 万 PPS |
| **Phase 2.3** | 可选 XDP 与生产加固 | 可选 XDP 驱动、TOML 配置、运维与拓扑指南 | 形成完整基准压测报告与生产部署手册 |

### 8.2 涉及代码模块与文件清单

#### Phase 1 改动清单
- `iroh-relay/src/http.rs`：新增 `ProtocolVersion::V4`（`iroh-relay-v4`），更新 `ALL`、`all_is_exhaustive` 与 `binds_relay_url()`。
- `iroh-relay/src/server/http_server.rs`：检查 `Inner::offered` 对 `V4` 的 `relay_urls` 前置约束与升级协商。
- `iroh-relay/src/protos/common.rs`：在 `FrameType` 新增 `UdpSessionConfig = 14`、`UdpSessionControl = 15`、`UdpStateReport = 16`。
- `iroh-relay/src/protos/relay.rs`：扩展 `RelayToClientMsg` / `ClientToRelayMsg` 支持新控制帧、前向兼容与版本校验。
- `iroh-relay/src/protos/udp.rs`（新增）& `iroh-relay/fuzz/`（新增 `cargo fuzz` crate，含 `udp_wire_decode` 与 `relay_v4_frames` 目标）：实现 UDP 线缆报文（`Data` / `BindReq` / `BindChallenge` / `BindConfirm` / `BindAck` / `Ping` / `Pong`）零拷贝编解码、统一方向域分离 BLAKE3 MAC 校验与 `libFuzzer + ASan` 覆盖引导模糊测试。
- `iroh-relay/src/client.rs` & `iroh-relay/src/client/conn.rs`：在 `Conn` 内集成 `RelayUdpMode`（含 `proxy_url` 默认禁用）、SSRF 过滤、两步绑定、流量驱动快速探活、MTU 严格丢弃、迟滞防抖与状态机。
- `iroh-relay/src/server.rs` & `iroh-relay/src/main.rs`：在 `ServerConfig` 新增 `udp_relay: Option<UdpRelayConfig>` 及 TOML 配置解析与启停管理。
- `iroh-relay/src/server/udp.rs`（新增）：`SO_REUSEPORT` 多 worker UDP 收发任务、`IP_PKTINFO`/`IPV6_RECVPKTINFO` 解析与慢路径分发器。
- `iroh-relay/src/server/clients.rs` & `iroh-relay/src/server/client.rs`：维护 `udp_sessions`（含 `ByteTokenBucket`）、`RotateCredentials` 过渡、统一 `record_sent_to`、`start_shutdown` 立即清理。
- `iroh-relay/src/server/metrics.rs`：新增 UDP 与 eBPF 相关 Prometheus 指标。
- `iroh/src/socket/transports/relay/actor.rs`：在网络变化事件（`NetworkChange`）时触发 `Conn` UDP 映射重探信号。

#### Phase 2 改动清单
- `Cargo.toml`（根目录）：将 `iroh-relay-ebpf-common` 纳入 workspace `members`（`iroh-relay-ebpf/` 为纯 C 目录且不含 `Cargo.toml`，天然独立于 Cargo workspace，无需写入 `exclude` 列表）。
- `iroh-relay-ebpf-common/`（新增 crate）：`#[repr(C)]` Map Key/Value（`RelayEbpfConfig`、`SessionVal`、`SessionStateVal`、`PeerVal`、`PairKey`、`CtrlRateVal`、`FastpathMetrics`）与偏移/大小静态校验单测。
- `iroh-relay-ebpf/`（新增 C eBPF 目录）：`src/relay_tc.bpf.c`、`src/common.h`、`build.sh`、`tests/test_runner.c`（26 项 `BPF_PROG_TEST_RUN` 内核测试）与 `tests/netns_e2e.sh`（Linux `netns`+`veth` 端到端回归测试），实现 TC BPF 内核快路径转发、令牌桶限速与校验和增量更新。
- `iroh-relay/Cargo.toml`、`iroh-relay/src/server/ebpf.rs`、`iroh-relay/src/server/udp.rs` & `iroh-relay/examples/udp_relay_echo.rs`：基于 `aya` 的外部 ELF 加载、单线程 Map Sync Actor、`tcx`/`clsact` BPF Link 挂载、成功后自动关闭 socket `UDP_GRO`、启动后 `SYS_capset` 丢权、`SIGUSR1` 热旁路与动态限速实时同步、Per-CPU 指标聚合、TTL 同步以及 `netns` E2E 示例客户端。
- `.github/workflows/ebpf.yml`：Linux eBPF 专项 CI workflow（`clang -target bpf` 构建、`test_runner.c`、`iroh-relay-ebpf-common` 与 `iroh-relay --features ebpf-fastpath` 单测、Clippy 及 `netns_e2e.sh` 端到端测试）。
- `docs/`（运维文档）：[`docs/udp-relay-ebpf-ops.md`](./udp-relay-ebpf-ops.md) 与 [`docs/udp-relay-ebpf-test-plan.md`](./udp-relay-ebpf-test-plan.md)，记录部署拓扑矩阵、网卡 `rx-udp-gro-forwarding off` 配置、防火墙注意事项与真机测试结果。

---

## 附录 A：设计评审意见

> **评审日期**：2026-12-04  
> **评审范围**：本文档全文（Phase 1 + Phase 2），并对照当前仓库代码核实了文中引用的类型与行为（`http.rs`、`protos/common.rs`、`protos/relay.rs`、`server/clients.rs`、`server/client.rs`、`socket/transports/relay.rs`、`client.rs`）。  
> **总体结论**：**有条件通过（需修订后再进入实现）**。方向正确：保留 WS 作控制面/兜底、UDP 线缆格式定长可原地改写、内核态只读 + 用户态单写真源、BPF Link 随进程生命周期，都是合理选择。但下面列出的 P0 问题涉及**安全（绑定劫持/反射）**、**可用性（静默黑洞）**、**既有语义回归（限速、`EndpointGone`、元数据隐私）**以及**与 QUIC PMTUD 和拥塞控制的相互作用**，需要在协议层先改好，否则 Phase 2 会把这些缺陷固化进内核程序。

### 严重度说明

- **P0**：阻塞项。不修改会带来安全漏洞、功能错误或既有保证的回归。
- **P1**：重要。实现前需要明确，否则大概率返工或在生产中出问题。
- **P2**：建议。改进清晰度、可维护性或性能。

---

### P0-1 `BindReq` 没有回程可达性验证，可被重放来劫持下行或做流量反射

**位置**：§3.3-2 `BindReq`、§6「UDP 反射 / 放大攻击」「NAT 重绑定重放攻击」两行

**问题**：
- MAC 只覆盖 `pkt[0..16]`，不覆盖源地址（NAT 场景下也没法覆盖）。服务端校验 `nonce > last_bind_nonce` 后**立刻**更新 `bound_addr` 并写 `PEER_MAP`（§3.4 第 4~5 步、§4.2-4），然后才发 `BindAck`。
- 能看到路径流量的攻击者（同一 Wi-Fi、运营商链路上），截获一个**还没到达服务端**的 `BindReq`（例如 NAT 漂移重绑时的那个包）后，可以：
  1. 用自己的地址抢先发出去，把该客户端的整条下行流量劫持到自己这里（payload 虽然加密，但构成 DoS）；
  2. 如果攻击者能伪造源 IP（没有部署 BCP38 的网络），可以把源地址伪造成**第三方受害者**，让 Relay 把该客户端的**全部下行流量**持续打向受害者。这是放大倍数远大于 1x 的反射攻击，与 §6 中「放大倍数 = 1x」的结论矛盾。
- §6 写的是「`BindReq` 双向可达性验证」，但协议里只有 `BindReq → BindAck` 一个往返，**提交绑定之前**并没有验证新地址可达。

**建议**：参照 QUIC 的 PATH_CHALLENGE/PATH_RESPONSE（RFC 9000 §8.2），把绑定改成两步：
1. `BindReq` 验签通过后，只把新地址记为 `pending_addr`，然后向该地址发 `BindChallenge`（内含服务端随机 token，用 MAC 保护）；
2. 客户端从同一地址回 `BindConfirm(token, mac)`，服务端收到后才写 `bound_addr` / `SESSION_MAP` / `PEER_MAP`。
3. 已绑定地址在确认之前保持有效，不中断现有下行。

这样对首次绑定会多 1 RTT，但只发生在控制面。同时修改 §6 中对应的结论。

### P0-2 NAT 静默重绑定后 Ping/Pong 仍然成功，下行会一直黑洞

**位置**：§4.1-4 保活、§4.2-4 `Ping` 处理、§3.4 场景 1

**问题**：运营商级 NAT（CGNAT）可能在本地网络没有任何变化时更换外部端口，客户端收不到 `NetworkChange`。此时：
- 客户端的 `Data` 从新端口发出，内核报 `pass_addr_mismatch`，用户态直接丢弃；
- 客户端的 `Ping` 从新端口发出，服务端验 MAC 通过，**按源地址回 `Pong`**，但按设计**不改绑定**；
- 客户端收到 `Pong`，认为 UDP 一切正常，不会发 `BindReq`；服务端继续把下行发往旧端口。结果是**上行和下行全部失效，但保活一直成功**，直到 `session_ttl` 也救不回来，因为 Ping 一直在续租。

§3.4 中「丢弃或触发重绑」没有说明服务端怎样触发重绑（服务端没有能触发的手段）。

**建议**：
- `Pong` 增加 MAC 覆盖的 `flags.addr_mismatch` 位（或回显服务端观察到的 `ip:port`）。客户端看到不一致时立即走 `BindReq`（配合 P0-1 的挑战流程）。
- 源地址不一致的 `Ping` **不应续租** TTL。
- 服务端对 `pass_addr_mismatch` 且 `session_id` 有效的 `Data` 包做限速，并通过 WS 发一个 `UdpSessionControl::RebindRequired` 提示客户端重绑。WS 是已认证通道，不会被伪造。

### P0-3 UDP 路径绕过了现有的 `Limits::client_rx` 限速；文中「复用现有 RateLimited 机制」与代码不符

**位置**：§4.2-4 背压策略、§5.2 `FLAG_RATELIMITED`、§6「BPF Map 耗尽与带宽滥用」

**问题**：
- 现有限速是在 TCP 读流上套一层令牌桶（`server/streams.rs::RateLimited`，测试见 `server/client.rs::test_rate_limit`），靠**背压**放慢读取；`Status::RateLimited` 每个连接只在第一次被限速时发送一次（见 `protos/relay.rs` 中 `Status::RateLimited` 的注释）。这里不存在「用户态统计/采样后丢包」的机制。
- Phase 1 的 UDP 收包循环没有设计任何每会话限速，所以**启用 UDP 后，客户端可以完全绕过 `client_rx` 配额**。
- Phase 2 里 `SESSION_MAP` 只有 `last_seen_ns`，没有每会话的字节/包计数，`METRICS_MAP` 也是全局的。用户态**无从知道**是哪个会话超限，`FLAG_RATELIMITED` 的置位条件实际上无法实现。
- 即使置了位，把超限会话 `PASS` 给用户态，等于把滥用流量引到最贵的慢路径上，方向是反的。

**建议**：
- Phase 1：在 `UdpSessionEntry` 中加按字节计算的令牌桶（参数沿用 `Limits::client_rx`），超限直接丢包；第一次超限时通过 WS 发 `Status::RateLimited`，与 WS 路径的语义一致。
- Phase 2：在内核里做限速。可选方案：(a) 在 `SessionVal` 中放令牌桶状态，用 `bpf_spin_lock` 或 per-CPU 配额（每个 CPU 分到 `rate/ncpu`）做近似；(b) 用 EDT 方式（`bpf_skb_set_tstamp` 配合 `fq` qdisc）。超限包在内核直接 `TC_ACT_SHOT`，计入 `drop_ratelimited`。同时增加每会话计数（per-CPU hash 或 `__sync_fetch_and_add`），供用户态做计费、指标和 `Status::RateLimited` 通知。
- 修改 §6 中的相应描述。

### P0-4 UDP↔UDP 转发不记录 `sent_to`，`EndpointGone` 语义回归

**位置**：§4.2-3、§4.2-4、§5.3

**问题**：`Clients::send_packet` 在投递成功时会写 `sent_to[src].insert(dst)`（`server/clients.rs`），`unregister` 依靠这张表给对端发 `EndpointGone`。按本文设计：
- Phase 1：只有「对端未绑定 UDP，走 WS」这一分支明确保留了 `sent_to`；UDP→UDP 的用户态直转没有提到；
- Phase 2：快路径完全不经过用户态，`sent_to` **永远不会被记录**。

后果是双端都走 UDP 时，一端断开后另一端收不到 `EndpointGone`，只能等 QUIC 空闲超时才发现。

**建议**：
- Phase 1：所有转发分支统一调用同一个 `record_sent_to(src, dst)`。
- Phase 2：增加一个 `PAIR_SEEN`（`BPF_MAP_TYPE_LRU_HASH`，key = `(src_session_id, dst_endpoint_id)`）。快路径查不到这一对时，把该包 `PASS` 给用户态（只影响每对的第一个包）；用户态记录 `sent_to` 后写入 `PAIR_SEEN`。也可以改为内核通过 ringbuf 上报「首次出现的 pair」。断连清理时同步删除相关条目。

### P0-5 超长包回落到 WS、同一 QUIC 路径混用两种通道，会干扰 PMTUD 和拥塞控制

**位置**：§4.1-2 MTU 保护、§4.1-3「为什么切换不断流」

**问题**：
- 在 iroh 中，Relay 是 noq 多路径里的**一条路径**，noq 在这条路径上也做 PMTUD（`socket/transports/relay.rs` 中的注释写明 "let MTU discovery take over"）。按本文设计，超过 `max_udp_payload` 的单包改走 WS：PMTUD 探测包经 WS 送达并被确认后，noq 会把该路径的 MTU 抬到 1400+，之后**大部分满尺寸数据包都会走 WS**，UDP 通道只剩 ACK 和小包。这会让 UDP 优先的收益基本消失。
- 同一条 QUIC 路径上的包分别经过 RTT 差别很大的 UDP 和 WS（TCP 有队头阻塞），会出现持续乱序。QUIC 默认按 3 个包的乱序阈值判定丢包（RFC 9002 §6.1.1），会**误判丢包、收缩拥塞窗口**，RTT 估计也会抖动。§4.1-3 中「QUIC 天然支持乱序，可平滑处理」只适用于**一次性切换**，不适用于持续按包混用。

**建议**：
- UDP 激活后，超过 `max_udp_payload` 的包**直接丢弃**（并计数），让 PMTUD 正常收敛；不要静默改走 WS。更好的做法是让 `RelayTransport` 向 noq 报告该路径当前的最大 datagram 尺寸（UDP 激活时等于 `max_udp_payload`，仅 WS 时取 WS 上限）。
- 通道切换要有迟滞（hysteresis），以「连接级状态切换」为单位，避免按包混用。
- 文中 MTU 的算术需要统一：`max_udp_payload` 按定义**不含** 40B 中转头，所以应写「QUIC Initial 1200B ≤ 1280B」，而不是「1200 + 40 = 1240 < 1280」。

### P0-6 明文 `endpoint_id` / `session_id` 带来元数据隐私回归

**位置**：§3.3-1 `Data` 头、§1.3 非目标、§6

**问题**：现在 `dst/src endpoint_id` 在 TLS 1.3 内传输，链路上的观察者看不到「谁在和谁通信」。新的 UDP 头**每个包**都明文携带 32B Ed25519 公钥和 `session_id`，观察者可以直接建立通信关系图，并跨网络切换追踪同一个客户端。这削弱了现有的安全/隐私属性，但 §1.3 和 §6 都没有提到。

**建议**（同时减少每包开销）：参照 TURN ChannelData（RFC 8656 §12）的思路，由服务端经 WS 下发**不透明的短路由 ID**：
- 客户端第一次向某个 `dst` 发送前，通过 WS 请求（或由服务端在 WS 路径第一次转发时主动下发）`route_id: u32`，映射到 `(session, dst_endpoint_id)`；
- UDP `Data` 头改为 `magic | type | ecn | flags | session_id | route_id`，共 12B。内核用 `ROUTE_MAP[(session_id, route_id)] → PeerVal + src_route_id_at_peer` 改写，下行 `route_id` 同样是接收方视角的不透明 ID；
- 收益：线上不再出现公钥；每包开销从 40B 降到 12B（1280B 包约省 2.2%）；`bpf_csum_diff` 只需处理 8B。

如果暂时不采纳，至少要在 §6 中把元数据泄露列为「已接受风险」，并允许运维或用户关闭 UDP 数据面。

---

### P1-1 TC ingress 可能拿到 GRO 合并后的超大 skb

**位置**：§5.3 第 2~4 步

开启 `rx-udp-gro-forwarding`（5.6+），或驱动/虚拟网卡做 UDP GRO 时，TC ingress 看到的是 `SKB_GSO_UDP_L4` 聚合包。此时只改第一个段的 Relay 头，会损坏其余段。**建议**：在程序入口检查 `skb->gso_segs > 1`（或 `gso_size != 0`），遇到就 `PASS`；部署文档要求关闭该接口的 `rx-udp-gro-forwarding`；在 netns 测试中覆盖这种情况。

### P1-2 BPF Map 并发语义：「先写 SESSION 后写 PEER」不能保证文中声称的性质；预分配 hash 存在元素被复用的风险

**位置**：§5.4-2

- 快路径只读**发送方**的 `SESSION_MAP` 和**接收方**的 `PEER_MAP`，接收方的 `session_id` 直接取自 `PeerVal`，内核**不读**接收方的 `SESSION_MAP`。因此「先写 SESSION 后写 PEER」的顺序对快路径的正确性没有作用；真正需要保证的是 `PeerVal` 自身前后一致（`session_id_be` 与 `ip/port` 来自同一次绑定）。
- `BPF_MAP_TYPE_HASH` 默认预分配。更新已有 key 时，旧元素会立刻回到 freelist，可能被复用；持有旧指针的并发读者可能读到**另一个 key 的值**（这是内核文档中已知的行为）。另外，内核原地写 `last_seen_ns` 与用户态整体 `update` 并发时，内核的写入会丢失（这一点无害）。
- **建议**：(a) 内核把 value 拷到栈上后再使用，并在 value 中加 `generation` 字段做读前/读后校验；或 (b) 对 `PEER_MAP` 使用 `BPF_F_NO_PREALLOC`（RCU 释放）；(c) 用户态 Map 写入集中到**单个 Map 同步 actor**（有序命令队列），避免多个 `BindReq` 处理任务并发写同一个 `endpoint_id`，也避免在 `DashMap` 分片锁内（例如 `Clients::unregister` 的 `remove_if_mut` 闭包里）执行 bpf syscall。

### P1-3 未知 `session_id` 的泛洪会全部 `PASS` 到用户态

**位置**：§5.3 第 5 步

默认 `PASS` 时，攻击者用随机 `session_id` 就能把慢路径打满。**建议**：在下发 `UdpSessionConfig` 时就把 `session_id` 预先写入 `SESSION_MAP`（标记为 `unbound`）。内核对不存在的 `session_id`（包括 `BindReq` / `Ping`）直接 `TC_ACT_SHOT`；对 `unbound` 会话只放行控制包。再配合每源 IP 的控制包限速（LRU map 令牌桶）。

### P1-4 源地址选择、多宿主、云 1:1 NAT、容器/K8s 与 netfilter 被绕过

**位置**：§4.2-1、§5.2 `PeerVal.relay_ip`、§5.3 第 7~8 步

- 用户态 socket 绑定 `0.0.0.0` 时，必须启用 `IP_PKTINFO` / `IPV6_RECVPKTINFO`，**从收到 `BindReq` 的本地地址回包**，否则多 IP 主机上客户端 NAT 会丢弃回包。`relay_ip` 也应取自这个本地地址，而不是对外通告的地址。在 AWS EIP / GCP 外部 IP 环境中，主机上只能看到私网地址。
- TC 重定向会**绕过 netfilter/conntrack**：主机防火墙规则对快路径不生效，与慢路径的行为不一致。
- iroh-relay 常部署在 Docker/K8s 中（存在 DNAT/SNAT）。eBPF 挂在宿主机网卡上看到的是 DNAT 之前的端口，挂在 Pod 内又涉及 veth/CNI 自身的 eBPF（例如 Cilium）。**建议**新增「部署拓扑」小节，明确支持矩阵：裸机/VM 直通公网、hostNetwork Pod 等；Docker bridge + NAT 先不支持快路径，自动降级。
- 需要列出挂载的网卡（可能有多个：bond/VLAN 子接口），说明 VLAN 硬件卸载（`skb->vlan_tci`）下的解析方式。

### P1-5 客户端使用代理或 Relay 位于 L7 代理/LB 之后时，「复用 WS 远端 IP」是错误的

**位置**：§3.2-1 `udp_addrs` 注释、§4.1-1

- `ClientBuilder::proxy_url`（以及 `Endpoint::Builder::proxy_url`）存在时，WS 的远端地址是**代理**，向它发 UDP 没有意义。而且用户配置代理往往是为了隐藏真实 IP，直接向 Relay 发 UDP 会**泄露真实出口 IP**。**建议**：配置了代理时默认禁用 UDP 数据面（提供显式开关）。
- Relay 经常位于 CDN、L7 反向代理或多实例 DNS 轮询之后，WS 终结点的 IP 不一定是持有该 `session_id` 的实例。**建议**：UDP 地址**只使用**服务端显式通告的 `udp_addrs`（去掉「为空时复用 WS IP」的隐式规则，或只在服务端声明「WS 直连」时才允许）。`udp_port` 和 `udp_addrs` 同时存在属于冗余，建议只保留 `udp_addrs`。
- 恶意或配置错误的 Relay 可以通过 `udp_addrs` 让客户端向任意地址发探测包。影响有限，但应约束为 Relay 主机名解析结果中的 IP，或至少在文中说明。

### P1-6 `BindReq` 重传、凭据轮换、`session_id` 分配等细节没有定义

- §4.1-1 的重试序列（200/500/1000ms）是否**复用同一个 nonce**？如果复用，第一个包已到达但 `BindAck` 丢失时，重传会因 `nonce > last` 校验失败而被丢弃，客户端误判探测失败。**建议**：每次重传使用新 nonce，或服务端对「同一 nonce 且同一源地址」幂等地重发 `BindAck`。
- `RotateCredentials` 同时更换 `session_id` 和 key，但没有定义过渡流程：新旧 ID 并存的窗口、`nonce` 是否重置、客户端是否必须用新凭据重新 Bind、内核 Map 的切换顺序。
- 32-bit 随机 `session_id` 需要说明冲突处理（插入时检测冲突并重新生成）。另外，`session_id` 是明文，§6 中「被猜测」的防御描述意义不大，应改为依靠源地址绑定（并说明对能伪造源地址、且在路径上的攻击者无效，见 P0-1）。

### P1-7 协议版本协商与 V3 的前置条件

`ProtocolVersion::V3` 的文档注释写明：「Relay servers only offer this version when configured with their relay URLs」。V4 因 `binds_relay_url()` 也会继承这个前提。文中需要明确：**没有配置 relay URLs 的服务端无法提供 V4，也就无法启用 UDP**。另外需要同步更新 `all_is_exhaustive` 测试和 `LEGACY` 的语义（V4 不属于 legacy），以及服务端 `handshake::serverside_url_bound` 的版本选择逻辑。

### P1-8 校验和细节

- IPv4 中 `udp.check == 0` 的情况：增量更新会得到错误的非零值，应在 `bpf_l4_csum_replace` 中使用 `BPF_F_MARK_MANGLED_0`，并保持为 0。文中「推荐仍然维护正确 checksum」在 eBPF 中做不到（需要对整个 payload 求和），应删除。
- skb 为 `CHECKSUM_COMPLETE` 时，改写 36B payload 后还要同步更新 `skb->csum`（例如 `bpf_skb_store_bytes(..., BPF_F_RECOMPUTE_CSUM)` 或 `bpf_csum_update`）。建议在 virtio-net、mlx5、ena 上分别验证。
- 「`[4..40]` 是 4 字节对齐的 36 字节块」这个说法不准确：Ethernet(14) + IPv4(20) + UDP(8) + 4 = 46，地址并不对齐。`bpf_csum_diff` 只要求**长度**是 4 的倍数，建议改正措辞。
- 长度校验应使用 `udp.len`（并与 IP 总长度交叉校验），不能用 skb 长度：短帧会有 Ethernet padding，导致 skb 长度大于 IP 长度。

### P1-9 故障检测时间与 QUIC 空闲超时

保活间隔 15s，加上「连续 2 次 Ping 超时、每次约 3s」，最坏情况下要约 21s 才能发现 UDP 失效，期间下行全部丢失；而 QUIC 默认 `max_idle_timeout` 是 30s（见 `protos/relay.rs` 中 `PING_INTERVAL` 的注释），余量很小。**建议**：当有出站数据、但 UDP 上超过 `N×RTT`（例如 1s）没有收到任何包时，立即补发一次 Ping；平时的 15s 保活只用于维持 NAT 映射。

### P1-10 权限：在面向公网的 TLS 进程中持有 `CAP_BPF` + `CAP_NET_ADMIN`

这两项能力加起来几乎等同于能控制宿主机网络。iroh-relay 是直接面向公网、解析不可信输入的进程，一旦被攻破影响很大。**建议**：权限分离。可以由一个小的 loader（或 systemd `ExecStartPre`）加载程序、pin Map 并限制 Map 文件权限，relay 进程只拿 Map FD；或者至少「加载完成后立即丢弃能力」。同时说明 BPF Link 随进程退出卸载的设计在这种模型下如何保持。

### P1-11 构建与发布

- `aya-ebpf` 需要 nightly 工具链和 `bpf-linker`，与仓库当前的 stable/MSRV CI 不兼容。`iroh-relay-ebpf` **必须从 workspace 默认成员中排除**（`default-members` 或 `exclude`），否则 `cargo build --workspace` / `cargo test --workspace` 会失败。
- `include_bytes_aligned!` 要求发布到 crates.io 时 ELF 已经存在。需要说明：是提交预编译 ELF（加上可复现构建校验），还是在 `build.rs` 中按需编译（下游用户也会需要 nightly，不建议）。
- 写明最低内核版本：`bpf_redirect_neigh` 需要 5.10，带 `plen/params` 参数需要 5.11，`tcx` 需要 6.6。§7.2 中 5.15 是测试基线，与运行时的回退逻辑需要对应。

---

### P2 建议

1. **魔数与版本混在一起**：`0x49` 既是 ASCII `'I'`，又被称为「高 4 位版本 0x4」。版本升到 5 后魔数就变成 `0x59`，过滤逻辑和版本号互相牵连。建议魔数和版本分开（例如 `magic=0x49`，`msg_type` 高 2 位作为版本），或者明确只用 `msg_type` 表达演进。
2. **MAC 输入要写全**：`Ping/Pong` 的 `mac_trunc` 没有说明覆盖哪些字节。建议所有控制包统一为 `keyed_hash(key, domain || direction || pkt[0..16])`，`msg_type` 一定要在 MAC 范围内；`Ping` 和 `Pong` 使用不同的方向标签，防止反射互换。
3. **控制帧编码风格不一致**：现有帧都是手写的定长二进制（见 `protos/relay.rs`），新帧使用 `postcard`。建议保持手写编码，或者明确 postcard 枚举的前向兼容策略：V4 内新增子变体时，老客户端应**忽略**而不是报错断开。
4. **ECN、DSCP、DF 的语义需要统一**：快路径保留入站 IP 头中的 ECN 位，同时原样转发中转头的 `ecn` 字段；用户态路径则用中转头的 `ecn` 重新设置。建议定义：第一跳 IP 头上的 CE 标记要 OR 进中转头 `ecn`（否则第一跳的拥塞信号会丢失）；出站 IP 头统一设置 DF。
5. **Phase 1 服务端扩展性**：单个 `recv_from` 循环会成为瓶颈。建议使用 `SO_REUSEPORT` 多 socket、多任务，加上 UDP GRO/GSO。客户端同一批次（同一 `dst`）的 40B 头完全相同，可以把 `[hdr|seg]` 拼接后用 `UDP_SEGMENT` 一次发送，不必按包逐个 syscall。
6. **状态机缺少的转换**：`UdpProbing` 期间数据走哪个通道；`UdpProbing` 收到 `SuspendUdp`；任何状态下收到 `RotateCredentials`；WS 断线时 UDP 必须一起拆除（会话与 WS 连接绑定）。
7. **指标命名**：`flags & FLAG_ACTIVE == 0`（inactive 连接）被计入 `pass_ratelimited`，两种原因混在一起，建议拆出 `pass_inactive`。`SessionVal.ip` 中「v4-mapped 或前 4 字节」只能二选一，需要写死。
8. **管理端断开**：`Clients::disconnect` 异步关闭，到 `unregister` 之间快路径还会继续转发。建议在 `start_shutdown` 时立即删除该连接的 `PEER_MAP` / `SESSION_MAP` 条目。
9. **改动清单遗漏**：`iroh-relay/src/main.rs` 的 TOML 配置解析（`UdpRelayConfig` 和 eBPF 开关）、运维文档、`iroh` 的 `net_report`（QAD 已经验证过到 Relay 的 UDP 可达性，可以用来跳过或加速首次探测）。
10. **公开 API**：`UdpRelayConfig.ebpf` 字段按 `cfg` 条件存在，会让公开结构体在不同平台/feature 下不一致。建议字段始终存在，在不支持的平台上运行时报错或给出警告。
11. **端口示例**：`3478` 是 STUN/TURN 的默认端口，部分中间设备会对它做特殊处理，与现有 STUN 部署也可能冲突，建议换一个示例端口。
12. **测试补充**：用 `BPF_PROG_TEST_RUN` 在 CI 中对内核程序做表驱动单测（构造 IPv4/IPv6、VLAN、分片、GRO、`csum=0` 等报文，比对输出字节和校验和），这个不需要 netns；对 UDP 线缆解析器做 fuzz（`cargo fuzz`）；补充「UDP/WS 频繁抖动切换」的混沌测试，验证 P0-5 中的拥塞窗口行为。
13. **性能目标**：「单核数百万 PPS」目前是预期而非测量结果，建议在 §8 的验收标准中写成具体可测的目标（例如 Phase 1 相对 WS 的 P99 延迟与吞吐比例、Phase 2 每核 PPS 下限）。

---

### 建议的修订顺序

1. 先修协议层的 P0（P0-1、P0-2、P0-5、P0-6），它们会改变线缆格式和交互流程。如果采纳 `route_id`，§3.3、§5.2、§5.3 都要重写。
2. 再补齐语义一致性（P0-3 限速、P0-4 `EndpointGone`）和部署约束（P1-4、P1-5、P1-7）。
3. Phase 2 开工前确认 P1-1、P1-2、P1-8、P1-10、P1-11。

---

## 附录 B：评审意见最终决议

| 编号 | 处置结论 | 修订位置 / 技术依据 |
| --- | --- | --- |
| **P0-1** | **采纳** | §3.3-2、§3.4、§6：绑定流程升级为 `BindReq (48B)` → `BindChallenge (56B)` → `BindConfirm (48B)` → `BindAck (48B)` 两步回程可达性验证；验证确认前不改写既有 `bound_addr` 与 Map。 |
| **P0-2** | **采纳** | §3.2-2、§3.3-3、§3.4、§4.2-4：源地址不匹配的 `Ping` 禁止续租 TTL 且 `Pong` 置 `flags.addr_mismatch = 1`；用户态对有效会话的异常源地址 `Data` 包限频通过 WS 下发 `RebindRequired`。 |
| **P0-3** | **采纳主体；拒绝 EDT/`fq` 方案** | §4.2-4、§5.2-2、§5.3-5、§5.4-3：Phase 1 在 `UdpSessionEntry` 加 `ByteTokenBucket`；Phase 2 由 `SESSION_STATE_MAP`（`SessionStateVal`）内置 `bpf_spin_lock` 字节令牌桶直接 `TC_ACT_SHOT` 丢弃并置 `SESSION_STATE_RATELIMITED_HIT` 供用户态补发一次 `Status::RateLimited`（元数据 `SessionVal` 存于无锁 RCU `SESSION_MAP`）。<br>**拒绝 EDT/`fq` 原因**：EDT + `fq` 强耦合网卡 egress qdisc 队列配置，在 `bpf_redirect_neigh` 跨接口及公有云默认 qdisc 下部署极其脆弱；单会话 `bpf_spin_lock` 令牌桶零外部 qdisc 依赖且逻辑直接。 |
| **P0-4** | **采纳并改良清理机制** | §4.2-4、§5.2-4、§5.3-6：Phase 1 统一调用 `record_sent_to`；Phase 2 新增 `PAIR_SEEN_MAP`（`LRU_HASH`，Key 含当次唯一 `src_session_id_be`），miss 时首包 `PASS` 用户态登记并回填；因 Key 绑定 `session_id`，断连无需 O(N) 手动遍历清理。 |
| **P0-5** | **采纳主体；按 `noq` 现状微调** | §4.1-3：`UdpActive` 期间超 `max_udp_payload` 单包**直接丢弃不回落 WS**，并以 10s 迟滞冷却防止连接级切换震荡；修正 MTU 算术说明（`max_udp_payload = 1280` 不含 40B 头，QUIC Initial 1200B + 40B = 1240B）。<br>**微调说明**：`noq::AsyncUdpSocket` 当前无按路径动态上报 MTU 的回调，通过严格丢弃超限探测包使 DPLPMTUD 自然收敛即可。 |
| **P0-6** | **拒绝 `route_id`；采纳隐私权衡说明与开关** | §1.3、§4.1-1、§6：**拒绝 `route_id`**，原因：(1) 会使内核 `PEER_MAP` 从 `O(N)`（在线节点数）膨胀为 `O(E)`（有向通信对数），显著抬高内存与控制面分配开销；(2) 引入 WS 分配 `route_id` 与 UDP 首包的竞态乱序；(3) 明文 `session_id` 依然保留在包头中，无法真正消除单连接追踪。<br>**采纳部分**：明确将该元数据可见性列为已接受权衡，并为客户端提供 `RelayUdpMode::Disabled` 开关（配置 `proxy_url` 时默认关闭）。 |
| **P1-1** | **采纳** | §5.3-1、§5.5、§7.2：入口检查 `skb->gso_segs > 1 || gso_size != 0` 直接 `TC_ACT_OK`（`pass_gso`），运维要求关闭 `rx-udp-gro-forwarding`，测试覆盖 GRO 场景。 |
| **P1-2** | **采纳** | §5.2-2/3、§5.4-1/2：`SESSION_MAP` 与 `PEER_MAP` 启用 `BPF_F_NO_PREALLOC`，内核拷入栈变量后再使用；用户态所有 BPF Map 更新统一经单线程 **Map Sync Actor** 串行执行，严禁在 `DashMap` 锁内调 `bpf()`；修正先写后删的准确并发语义解释。 |
| **P1-3** | **采纳** | §5.2-5、§5.3-4/5、§5.4-2：下发 `UdpSessionConfig` 时预写 `SESSION_MAP`（`FLAG_UNBOUND`）；未知 `session_id` 直接内核 `TC_ACT_SHOT`（`drop_unknown_session`）；`CTRL_RATELIMIT_MAP` 按源 IP 对控制包限速。 |
| **P1-4** | **采纳** | §4.2-4、§5.5：启用 `IP_PKTINFO` / `IPV6_RECVPKTINFO` 保证多宿主源 IP 一致性与 EIP 私网 `relay_ip`；新增部署拓扑与网卡支持矩阵（Docker bridge NAT/Overlay 默认降级），注明绕过 `netfilter/conntrack` 及 VLAN `vlan_tci` 处理。 |
| **P1-5** | **采纳** | §1.3、§3.2-1、§4.1-1、§6：有 `proxy_url` 默认禁用 UDP；移除隐式复用 WS IP 与冗余 `udp_port`，改用显式 `UdpEndpointHint`（`Explicit` / `SameHostPort`）并增加客户端 SSRF 地址过滤。 |
| **P1-6** | **采纳** | §3.3-2、§4.1-2、§4.2-2/3、§6：`BindReq` 重传递增 `client_nonce`、`BindConfirm` 幂等回复 `BindAck`；补全 `RotateCredentials` 双会话重叠窗口；明确 CSPRNG 非 0 `session_id` 插入判重与安全阐述修正。 |
| **P1-7** | **采纳** | §3.1、§8.2：明确未配置 `relay_urls` 的服务端在 `Inner::offered` 不提供 `V4`，同步更新 `LEGACY` 与 `all_is_exhaustive` 测试。 |
| **P1-8** | **采纳** | §5.3-3/7：IPv4 `udp.check == 0` 保持为 `0`；非零使用 `BPF_F_MARK_MANGLED_0`；`bpf_skb_store_bytes` 传 `BPF_F_RECOMPUTE_CSUM`；以 `udp.len` 交叉校验防止 Ethernet padding 干扰；拆分为 IP 伪首部（带 `BPF_F_PSEUDO_HDR`）与端口/40B 中转头（不带 `BPF_F_PSEUDO_HDR`）两次增量更新并对齐栈缓冲。 |
| **P1-9** | **采纳** | §4.1-5：新增流量驱动快速探测（出站有流量且超 `max(3*rtt, 1s)` 无入站 UDP 即主动发 `Ping`，1.5s 超时重试 1 次），将黑洞发现压至 3~4s。 |
| **P1-10** | **改良采纳** | §5.4-4：**默认采用启动加载并挂载 `TcLink` 后立即丢弃 `CAP_BPF`/`CAP_NET_ADMIN`**，兼顾公网进程最小权限与崩溃自动卸载不残留；不将 bpffs 持久化 pin 作为默认方案（防崩溃残留钩子），仅提供 `SCM_RIGHTS` FD 传递作为可选高安全模式。 |
| **P1-11** | **采纳** | §5.1、§5.6：`iroh-relay-ebpf` 加入根目录 `Cargo.toml` `exclude`；通过外部可复现构建 ELF（`ebpf_object_path`）加载；明确 5.10 / 5.11 / 6.6 内核矩阵及 `clsact` 回退语义。 |
| **P2-1 ~ P2-13** | **大部分采纳；3 项部分采纳/拒绝** | - **采纳**：P2-1（魔数与版本位解耦）、P2-2（全字段+方向标签 MAC）、P2-4（ECN CE 合并与 DF=1）、P2-6（补全状态机转换）、P2-7（拆出 `pass_inactive` 并写死 IPv4 `[0..4]`）、P2-8（`start_shutdown` 立即删 Map）、P2-10（跨平台统一 `UdpRelayConfig.ebpf` 字段）、P2-11（示例端口改为 `3341`）、P2-12（`BPF_PROG_TEST_RUN` / `cargo fuzz` / 抖动混沌测试）、P2-13（§8.1 量化指标）。<br>- **部分采纳 / 拒绝**：<br>  1. **P2-3**：保留 `postcard` 编码（与 `handshake.rs` 一致），采纳前向兼容处理；<br>  2. **P2-5**：采纳服务端 `SO_REUSEPORT` 多 worker；**拒绝客户端侧使用 `UDP_SEGMENT` 拼接转发头与分段**（单客户端并非发送瓶颈，且跨平台兼容与额外内存拷贝复杂度得不偿失）；<br>  3. **P2-9**：采纳补充 `main.rs` TOML 配置与运维文档；**拒绝将 QAD（`net_report`）强耦合至首次 UDP 探测**（QAD 端口独立且非必开，异步探测本身已不阻塞 WS）。 |
