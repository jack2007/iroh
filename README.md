<h1 align="center"><a href="https://iroh.computer"><img alt="iroh" src="./.img/iroh_wordmark.svg" width="100" /></a></h1>

<h3 align="center">
less net work for networks
</h3>

[![Documentation](https://img.shields.io/badge/docs-latest-blue.svg?style=flat-square)](https://docs.rs/iroh/)
[![Crates.io](https://img.shields.io/crates/v/iroh.svg?style=flat-square)](https://crates.io/crates/iroh)
[![downloads](https://img.shields.io/crates/d/iroh.svg?style=flat-square)](https://crates.io/crates/iroh)
[![Chat](https://img.shields.io/discord/1161119546170687619?logo=discord&style=flat-square)](https://discord.com/invite/DpmJgtU7cW)
[![Youtube](https://img.shields.io/badge/YouTube-red?logo=youtube&logoColor=white&style=flat-square)](https://www.youtube.com/@n0computer)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](LICENSE-MIT)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg?style=flat-square)](LICENSE-APACHE)
[![CI](https://img.shields.io/github/actions/workflow/status/n0-computer/iroh/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/n0-computer/iroh/actions/workflows/ci.yml)

<div align="center">
  <h3>
    <a href="https://iroh.computer/docs">
      Docs Site
    </a>
    <span> | </span>
    <a href="https://docs.rs/iroh">
      Rust Docs
    </a>
  </h3>
</div>
<br/>

## What is iroh?

Iroh gives you an API for dialing by public key.
You say “connect to that phone”, iroh will find & maintain the fastest connection for you, regardless of where it is.

### Hole-punching

The fastest route is a direct connection, so if necessary, iroh tries to hole-punch.
Should this fail, it can fall back to an open ecosystem of public relay servers.
To ensure these connections are as fast as possible, we [continuously measure iroh][iroh-perf].

### Built on [QUIC]

Iroh uses [noq] to establish [QUIC] connections between endpoints.
This way you get authenticated encryption, concurrent streams with stream priorities, a datagram transport and avoid head-of-line-blocking out of the box.

## Compose Protocols

Use pre-existing protocols built on iroh instead of writing your own:
- [iroh-blobs] for [BLAKE3]-based content-addressed blob transfer scaling from kilobytes to terabytes
- [iroh-gossip] for establishing publish-subscribe overlay networks that scale, requiring only resources that your average phone can handle
- [iroh-docs] for an eventually-consistent key-value store of [iroh-blobs] blobs

## Getting Started

### Rust Library

It's easiest to use iroh from rust.
Install it using `cargo add iroh`, then on the connecting side:

```rs
const ALPN: &[u8] = b"iroh-example/echo/0";

let endpoint = Endpoint::bind().await?;

// Open a connection to the accepting endpoint
let conn = endpoint.connect(addr, ALPN).await?;

// Open a bidirectional QUIC stream
let (mut send, mut recv) = conn.open_bi().await?;

// Send some data to be echoed
send.write_all(b"Hello, world!").await?;
send.finish()?;

// Receive the echo
let response = recv.read_to_end(1000).await?;
assert_eq!(&response, b"Hello, world!");

// As the side receiving the last application data - say goodbye
conn.close(0u32.into(), b"bye!");

// Close the endpoint and all its connections
endpoint.close().await;
```

And on the accepting side:
```rs
let endpoint = Endpoint::bind().await?;

let router = Router::builder(endpoint)
    .accept(ALPN.to_vec(), Arc::new(Echo))
    .spawn()
    .await?;

// The protocol definition:
#[derive(Debug, Clone)]
struct Echo;

impl ProtocolHandler for Echo {
    async fn accept(&self, connection: Connection) -> Result<()> {
        let (mut send, mut recv) = connection.accept_bi().await?;

        // Echo any bytes received back directly.
        let bytes_sent = tokio::io::copy(&mut recv, &mut send).await?;

        send.finish()?;
        connection.closed().await;

        Ok(())
    }
}
```

The full example code with more comments can be found at [`echo.rs`][echo-rs].

Or use one of the pre-existing protocols, e.g. [iroh-blobs] or [iroh-gossip].

### Other Languages

If you want to use iroh from other languages, make sure to check out [iroh-ffi], the repository for FFI bindings.

### Links

- [Introducing Iroh (video)][iroh-yt-video]
- [Iroh Documentation][docs]
- [Iroh Examples]
- [Iroh Experiments]

## UDP 优先中继转发与 Linux eBPF 快路径（`iroh-relay-v4`）

### 1. 背景与两阶段架构概述

当两个 Peer 因对称 NAT 或受限防火墙无法直连打洞时，流量需要经过 `iroh-relay` 节点中转。传统中继协议（`iroh-relay-v1` ~ `v3`）基于 `QUIC -> iroh-relay 二进制帧 -> WebSocket -> HTTP(S)/TCP`，在长连接高吞吐、低延迟中转场景下面临三类瓶颈：
1. **TCP 队头阻塞（HOL Blocking）**：单个 TCP 连接上任意丢包都会阻塞同一通道上发往所有 Peer 的后续 QUIC 数据报。
2. **双重拥塞控制冲突**：内层 `noq` QUIC 的丢包探测与拥塞窗口容易受外层 TCP 重传及缓冲膨胀（Bufferbloat）干扰。
3. **大规模并发的用户态拷贝开销**：所有中转报文都要经过内核协议栈进入用户态 `iroh-relay` 完成收包、WebSocket 解帧、路由查表、重编码与发包。

为此，项目新增了 **`iroh-relay-v4`** 协议（继承 `v3` 的 Relay URL 绑定握手签名，需服务端配置 `relay_urls`；向下完全兼容 `v1`/`v2`/`v3` 及 `wasm_browser` 目标），采用**「WebSocket 控制面/兜底 + 两阶段裸 UDP 数据面」**架构：

- **WebSocket 控制面与兜底数据面**：保留现有 WSS 连接用于身份认证、UDP 会话凭据下发（`UdpSessionConfig`）、控制指令（`UdpSessionControl` / `UdpStateReport`），以及在浏览端、代理环境或 UDP 阻断时无损承接数据流。
- **Phase 1（跨平台用户态裸 UDP 数据面）**：无需任何内核特权，支持 Linux/macOS/Windows；通过 `SO_REUSEPORT` 多 worker、`noq-udp`（`IP_PKTINFO`/`IPV6_RECVPKTINFO`、`DF=1` 与双向 ECN）、两步回程可达性挑战绑定、每会话字节令牌桶限速（`Limits::client_rx`）实现高并发 UDP 转发与 UDP↔WS 混合互通。
- **Phase 2（Linux 内核 TC eBPF 快路径）**：当通信双端均绑定同一 IP 协议族的有效 UDP 会话时，通过 Linux TC ingress eBPF（优先使用 Linux ≥ 6.6 `tcx` BPF Link，支持进程退出自动卸载；5.10..6.5 可选 `clsact` 回退）直接在内核态完成源五元组鉴权、限速、40B 中转头原地改写、L3/L4 校验和增量更新并调用 `bpf_redirect_neigh` 转发，**完全绕过用户态**。

```mermaid
flowchart TD
    subgraph Client["Peer 客户端"]
        NOQ["noq QUIC 协议栈"] --> RT["RelayTransport 与 ActiveRelayActor"]
        RT -->|"Conn 双通道路由"| RC["iroh-relay Client"]
        RC -->|"控制面与热回落兜底"| WS_C["WebSocket 流 (wss/ws)"]
        RC -->|"数据面优先 (DF=1 + ECN)"| UDP_C["ClientUdpSocket (noq-udp)"]
    end

    subgraph Relay["iroh-relay 服务端"]
        WS_C -->|"HTTPS / TCP"| HTTP_S["Hyper WebSocket 服务端"]
        HTTP_S -->|"认证与 Session 签发"| CLIENTS["Clients 路由表与会话管理"]

        UDP_C -->|"UDP 端口 (如 3341)"| NIC["网卡 Ingress"]
        NIC -->|"TC Ingress Hook"| EBPF["Phase 2: eBPF 快路径 (iroh_relay_tc_ingress)"]

        EBPF -->|"双端同族 UDP 且命中 PAIR_SEEN_MAP"| TX_OUT["内核态原地改写并 bpf_redirect_neigh 转发"]
        EBPF -->|"控制包 / 首包登记 / NAT 漂移 / 仅 WS / 跨族 / GSO"| UDP_S["Phase 1: 用户态 SO_REUSEPORT UDP Worker"]

        EBPF ---|"RCU 元数据 + 自旋锁限速 + Per-CPU 指标"| MAPS["BPF Maps: CONFIG / SESSION / SESSION_STATE / PEER / PAIR_SEEN / CTRL_RATELIMIT / METRICS"]
        CLIENTS -->|"单线程 Map Sync Actor 串行同步"| MAPS
        UDP_S <-->|"两步挑战绑定与跨通道桥接"| CLIENTS
        HTTP_S <-->|"WS 收发队列与控制帧"| CLIENTS
    end

    TX_OUT -->|"内核直转 UDP Data"| PEER_UDP["Peer B UDP 路径"]
    HTTP_S -->|"WS 兜底 / 混合互通"| PEER_WS["Peer B WebSocket 路径"]
```

#### 四种通信场景路由矩阵

| 发送端通道 | 接收端通道 | 协议族情况 | Phase 1 处理路径 | Phase 2 处理路径 |
| --- | --- | --- | --- | --- |
| UDP | UDP | IPv4 ↔ IPv4 / IPv6 ↔ IPv6 | 用户态 `UdpSocket` 收包 → 限速/记录 `sent_to` → `UdpSocket` 原地改写发包 | **eBPF 内核直转**（首包 miss `PAIR_SEEN_MAP` 时 `TC_ACT_OK` 交用户态记录 `sent_to` 后回填；后续包内核原地改写并 `bpf_redirect_neigh` 转发） |
| UDP | UDP | IPv4 ↔ IPv6（跨族） | 用户态 `UdpSocket` 收包转换后发往目标地址族 | eBPF 检测 `peer.addr_family != pkt_af` 后 `TC_ACT_OK` 回退用户态慢路径处理 |
| UDP | WebSocket | 任意 | 用户态 `UdpSocket` 收包 → 写入目标 `Client` WS 发送队列 | eBPF 查 `PEER_MAP` 未命中 → `TC_ACT_OK` 回退用户态经 WS 下发 |
| WebSocket | UDP / WebSocket | 任意 | 用户态 WS 收包 → 目标已绑定 UDP 时直接发往 `UdpTarget`，否则走 WS | 同 Phase 1（由用户态根据目标会话状态通过 UDP 或 WS 下发） |

---

### 2. 完整处理流程详解

#### 阶段一：WebSocket 握手协商与会话凭据预注册

1. **版本协商与前置约束**：客户端在 `ClientBuilder` 升级 WebSocket 时携带 `Sec-WebSocket-Protocol: iroh-relay-v4`；仅当服务端配置了 `relay_urls` 且 `Inner::offered` 包含 `V4` 时完成握手（未配置 `relay_urls` 的服务端不提供 `V4`）。
2. **非阻塞建连与隐私/代理保护**：`ClientBuilder::connect()` 在 WS 握手完成后**立即返回 `Client`**，不等待 UDP 探测，此时业务包可立刻通过 WS 收发。若客户端设置了 `proxy_url`、显式指定 `RelayUdpMode::Disabled` 或运行于 `wasm_browser`，客户端自动保持 `WsOnly`，防止绕过代理泄露真实出口 IP。
3. **凭据分配与预写入**：服务端注册连接时，通过 `DashMap::entry` 原子分配唯一非零 32-bit `session_id` 与 CSPRNG 256-bit `session_key`：
   - 若开启 eBPF，Map Sync Actor 先在 `SESSION_STATE_MAP` 初始化令牌桶与时间戳，再在 `SESSION_MAP` 预写入 `SESSION_FLAG_UNBOUND` 表项；
   - 服务端通过 WS 控制帧 `UdpSessionConfig`（`FrameType = 14`）下发 `session_id`、`session_key`、`max_udp_payload`、`keepalive_interval_ms`、`session_ttl_ms` 与 `UdpEndpointHint`（支持 `Explicit(Vec<SocketAddr>)` 或 `SameHostPort(u16)`；移除了“空列表隐式复用 WS IP”的规则，避免部署在 CDN / L7 反向代理后时客户端误向代理 IP 发 UDP）。
4. **SSRF 地址过滤**：客户端在解析 `Explicit` 地址时，若已连向公网 Relay 则强制过滤环回、私网、链路本地、CGNAT、ULA 及 RFC 6890 保留地址（并在无法确认 WS 对端地址时采取 fail-closed 策略），每次连接最多选取 2 个候选地址探测。

#### 阶段二：两步回程可达性挑战绑定（防反射放大与劫持）

为彻底阻断伪造源 IP 反射放大攻击及路径劫持重放，客户端收到 `UdpSessionConfig` 后不直接发送 `Data`，而是执行基于 BLAKE3 keyed MAC（包含各阶段独立 domain 串与 `DIR_C2S=0x01` / `DIR_S2C=0x02` 方向标签）的**两步四次交互**：

```mermaid
sequenceDiagram
    participant C as "Peer 客户端 (UdpClientState)"
    participant BPF as "服务端 eBPF (TC Ingress)"
    participant SRV as "服务端慢路径 (Clients + Map Sync Actor)"

    C->>SRV: "1. WSS 握手 (iroh-relay-v4)"
    SRV->>BPF: "预写 SESSION_STATE_MAP + SESSION_MAP[id] (UNBOUND)"
    SRV-->>C: "2. UdpSessionConfig(session_id, session_key, endpoint_hint)"
    Note over C,SRV: "UdpProbing 期间所有数据面继续走 WS 零阻塞发送"

    C->>BPF: "3. UDP BindReq(48B: session_id, client_nonce, mac)"
    BPF-->>SRV: "校验 SESSION_MAP 存在 + CTRL_RATELIMIT_MAP 限速 -> TC_ACT_OK"
    SRV->>SRV: "验 MAC 及 nonce 单调递增，记录 pending_bind (不改动当前 bound_addr)"
    SRV-->>C: "4. UDP BindChallenge(56B: echo_nonce, server_token, mac) [经 PKTINFO 原接口 IP 回复]"

    C->>C: "校验 MAC 与已发 nonce 窗口，记录 BindConfirm RTT 起点"
    C->>BPF: "5. UDP BindConfirm(48B: session_id, server_token, mac)"
    BPF-->>SRV: "控制包白名单放行 -> TC_ACT_OK"
    SRV->>SRV: "核对 src_addr == pending_bind.addr && server_token 匹配"
    SRV->>BPF: "Map Sync Actor 串行更新: SESSION_STATE_MAP -> SESSION_MAP(ACTIVE) -> PEER_MAP"
    SRV-->>C: "6. UDP BindAck(48B: echo_token, fastpath_flag, mac)"
    Note over C: "客户端切换为 UdpActive，启用 UDP 数据面"
```

- **高 RTT 重传与幂等性**：`BindReq` 重传序列（`200ms` / `500ms` / `1000ms`）每次递增 `client_nonce` 并维护已发 nonce 容忍窗口，避免高 RTT（>200ms）下回包晚到被误丢弃；`BindConfirm` 丢失重传时，服务端基于 `last_confirmed_token` 幂等回复 `BindAck`。
- **多宿主本机 IP 一致性**：服务端通过 `noq-udp` 读取 `IP_PKTINFO` / `IPV6_RECVPKTINFO`，严格使用收到 `BindReq` 的本机接口 IP 回复 `BindChallenge`/`BindAck` 并作为 `PeerVal.relay_ip`（仅当其非未指定地址且与目标同族时才写入 `PEER_MAP`）。

#### 阶段三：数据面转发流水线

##### 1) 定长 40 字节 UDP `Data` 线缆格式
```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  magic=0x49   | ver_type=0x11 |      ecn      |   flags (0)   |  [0..4]
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        session_id (u32 BE)                    |  [4..8]
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   endpoint_id (32 bytes)                      |  [8..40]
|         上行: dst_endpoint_id / 下行: src_endpoint_id         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                内层加密 QUIC Datagram Payload                  |  [40..40+N]
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```
Relay 转发时**总包长不变**：仅原地覆写 `[4..8]` 为接收方 `dst_session_id`、`[8..40]` 为发送方 `src_endpoint_id`，并将入站 IP 头上的 `CE` 拥塞标记合并进 `[2]`（仅当原字段为 `Ect0`/`Ect1` 时升级为 `Ce`）。

##### 2) 客户端发送/接收与严格 MTU 保护
- **禁止跨通道混发**：`UdpActive` 期间所有出站 `Datagrams` 经 `Datagrams::take_segments(1)` 逐包通过 `ClientUdpSocket`（`noq_udp::UdpSocketState`）发送，出站 IP 头统一设置 **`DF = 1`** 与 ECN 位；其余状态（`WsOnly`/`UdpProbing`/`UdpDegraded`）统一走 WS 发送，防止单条 QUIC 路径因跨通道 RTT 差异出现持续乱序而触发误丢包判断。
- **严格 MTU 边界（不回落 WS）**：单段内层载荷超过 `max_udp_payload`（默认 `1280B`）时，在客户端与服务端 WS→UDP 路径均**直接丢弃并计数**（`relay_udp_packets_dropped_mtu` / `udp_packets_dropped_oversized_total`），严禁静默改走 WS，确保 `noq` DPLPMTUD 自然收敛。
- **WS 写背压隔离**：`UdpActive` 期间 `Conn` 的 `Sink` 不会因底层 WS TCP 写缓冲区拥塞而阻塞 UDP 发包；控制帧通过 `WsBytesFramed` 的双 waker 协调与内部队列安全异步刷写。

##### 3) 服务端 Phase 2 eBPF TC Ingress 8 步内核流水线（[relay_tc.bpf.c](file:///home/jack/src/iroh/iroh-relay-ebpf/src/relay_tc.bpf.c)）
1. **全局旁路与 GRO 防护**：读取 `CONFIG_MAP[0]`，未启用直接 `TC_ACT_OK`；检测 `skb->gso_segs > 1 || skb->gso_size != 0` 时递增 `pass_gso` 并 `TC_ACT_OK` 交协议栈处理。
2. **L2 / L3 解析**：解析 Ethernet 及最多 2 层 802.1Q / 802.1ad VLAN 标签；IPv4 要求 `version == 4 && ihl == 5`、非分片、UDP 协议；IPv6 检查 `allow_ipv6` 标志与 `nexthdr == IPPROTO_UDP`。
3. **L4 端口与长度交叉校验**：匹配 `udp.dest == listen_port_be`，校验 `udp.len <= ip_payload_len`（消除短帧 Ethernet padding 干扰）且 `udp_payload_len <= cfg->max_udp_payload`（含 40B 头上限）。
4. **前缀与未知会话拦截**：校验 `magic == 0x49`、`version == 1`，查 `SESSION_MAP`——**未知 `session_id` 直接 `TC_ACT_SHOT` 静默丢弃**。控制包仅允许白名单 `BindReq`/`BindConfirm`/`Ping`（`UNBOUND` 态禁 `Ping`），经 per-CPU `CTRL_RATELIMIT_MAP`（50 pps / 100 burst）限速后 `TC_ACT_OK` 上送用户态。
5. **免锁 RCU 快照鉴权与状态令牌桶**：将 `SESSION_MAP` 表项拷贝至 `SCRATCH_MAP` 后核验状态（`UNBOUND` 直接 `TC_ACT_SHOT`，`inactive` 或源五元组漂移返回 `TC_ACT_OK`）；随后读取 `SESSION_STATE_MAP`，若配置了 `rate_bps > 0` 则持 `bpf_spin_lock` 按内层载荷（`udp_payload_len - 40`）扣减字节令牌桶，超限置 `SESSION_STATE_RATELIMITED_HIT` 并 `TC_ACT_SHOT`；无限速时免锁按 `touch_interval_ns` 节流更新 `last_seen_ns`。
6. **对端路由、跨族/跨口 VLAN 与首对登记检查**：查 `PEER_MAP`，未命中/非活跃、`peer.addr_family != pkt_af`、或跨接口转发带 VLAN 标签时均 `TC_ACT_OK` 回退用户态；查 `PAIR_SEEN_MAP`，每对 `(src_session_id_be, dst_endpoint_id)` 首包 miss 时 `TC_ACT_OK` 交用户态登记 `sent_to` 并回填，保障 `EndpointGone` 通知语义完整。
7. **原地改写与 `CHECKSUM_COMPLETE` 适配**：合并入站 IP `CE` 至中转头 `ecn`，写回新 40B 头及出站 L3/L4（`ttl/hop_limit = 64`、`DF = 1`、写出站 ECN）。IPv4 保持 `udp.check == 0` 语义；校验和分两次增量更新（`BPF_F_PSEUDO_HDR` 处理 IP 地址伪首部，非伪首部差分处理端口与 40B 头），且精准控制 `BPF_F_RECOMPUTE_CSUM` 避免破坏开启 `CHECKSUM_COMPLETE` 网卡的 `skb->csum`。
8. **内核直发**：递增 per-CPU `METRICS_MAP` 后调用 `bpf_redirect_neigh(target_ifindex, NULL, 0, 0)` 直接注入目标网卡发包队列（`TC_ACT_REDIRECT`）。

##### 4) 服务端 Phase 1 用户态慢路径与跨通道桥接
- **多 worker 慢路径**：接收内核回退或纯用户态包，按内层载荷执行 `ByteTokenBucket` 限速（首次超限经 WS 发一次 `Status::RateLimited`），统一调用 `record_sent_to` 并在必要时通知 Map Sync Actor 写入 `PAIR_SEEN_MAP`；目标绑定 UDP 时原地改写头经 `UdpRelaySender`（在多 worker socket 间轮询发送）发出，否则写入目标 WS 队列。
- **三阶段异步状态同步**：后台 Map Sync Actor 每 `2s` 先在无锁下收集活跃 `session_id`，在 `DashMap` 分片锁外调用 `SYS_bpf` 查询 `SESSION_STATE_MAP`，再回写用户态 `last_seen` 与 `Status::RateLimited` 通知，杜绝锁内系统调用。

#### 阶段四：自愈、黑洞热回落与最小权限运维

1. **CGNAT 静默端口漂移自愈**：服务端收到源地址与 `bound_addr` 不一致的 `Ping` 时**不续租 TTL**并在 `Pong` 中置 `PONG_FLAG_ADDR_MISMATCH`；对已绑定会话收到源地址漂移的 `Data` 包则按每 2s 限频经 WS 发送 `UdpSessionControl::RebindRequired`，客户端立即发起新一轮两步重绑（旧绑定在确认前保持有效）。
2. **流量驱动快速黑洞检测与迟滞防抖**：`UdpActive` 下若存在出站 `Data` 流量且超过 `max(3 * rtt, 1000ms)` 未收到任何入站 UDP 包，立即发出 `Ping`（`1500ms` 超时重试 1 次，约 3~4s 内发现黑洞）；空闲或只收不发连接由 15s 保活 `Ping` 超时兜底。判定黑洞后切换至 `UdpDegraded`（流量立刻回落 WS）、经 WS 发送 `UdpStateReport::DegradedToWs`（服务端先删 `PEER_MAP` 再降级 `SESSION_MAP` 为 `UNBOUND`），并施加至少 **`10s` 迟滞冷却窗口**与 `10s → 30s → 60s` 指数退避，避免弱网边界震荡。
3. **零断流凭据轮换（`RotateCredentials`）**：服务端可通过 `Clients::rotate_udp_credentials` 下发新凭据并保留 15s 重叠窗口；客户端在旧会话维持 `UdpActive` 发包的同时完成新凭据两步绑定，收到新 `BindAck` 后无感切换，旧会话经 5s 宽限期排空后回收。
4. **单线程预绑定丢权与热旁路**：`iroh-relay` 在创建多线程 Tokio 运行时**之前**（`Threads == 1` 单线程阶段）完成 HTTP/HTTPS/QUIC/UDP 全端口绑定与 eBPF 挂载，随后调用 `PR_SET_NO_NEW_PRIVS` + `SYS_capset` 清除所有有效/允许/可继承能力位并校验 `/proc/self/status`（包含失败降级分支）。运行期间向 `iroh-relay` 发送 `SIGUSR1`（`kill -USR1 $(pidof iroh-relay)`）即可翻转 `CONFIG_MAP[0]` 开关，实现零断流热旁路或恢复内核快路径。

---

### 3. 快速使用与配置

#### 客户端配置（`iroh`）

默认即为 `RelayUdpMode::Auto`（会在协商到 `iroh-relay-v4` 且未配置 `proxy_url` 时自动探测启用 UDP）；对链路元数据隐私极其敏感的场景可显式关闭：

```rust
use iroh::{Endpoint, RelayUdpMode, endpoint::presets};

// 默认开启 UDP 优先中继（Auto）；若需仅走 WSS 可改为 RelayUdpMode::Disabled
let endpoint = Endpoint::builder(presets::Minimal)
    .relay_udp_mode(RelayUdpMode::Auto)
    .bind()
    .await?;
```

#### 服务端 TOML 配置与 eBPF 构建部署（`iroh-relay`）

1. 若启用 Phase 2 Linux eBPF 快路径，先编译内核 ELF 对象并关闭网卡 UDP GRO forwarding：

```bash
./iroh-relay-ebpf/build.sh
sudo ethtool -K eth0 rx-udp-gro-forwarding off
```

2. 在服务端配置文件中添加 `[udp_relay]` 与可选 `[udp_relay.ebpf]`（注意必须同时配置 `relay_urls` 才会协商 `iroh-relay-v4`）：

```toml
relay_urls = ["https://relay.example.com/"]

[udp_relay]
bind_addrs = ["0.0.0.0:3341", "[::]:3341"]
advertised_addrs = ["203.0.113.1:3341"] # 若与 WS 同机无 L7 代理，也可改用 advertised_same_host_port = 3341
max_udp_payload = 1280
keepalive_interval_ms = 15000
session_ttl_ms = 45000

[udp_relay.ebpf]
elf_path = "/path/to/iroh-relay-ebpf/target/iroh-relay-ebpf.o"
interfaces = ["eth0"]
strict = false           # 加载/挂载失败时是否阻断启动；false 时降级为 Phase 1 用户态 UDP
allow_legacy_tc = false  # Linux 5.10..6.5 回退传统 clsact 时设为 true
drop_capabilities = true # 初始化后永久丢弃进程权限
```

3. 启动服务端时开启 `ebpf-fastpath` 特性（Phase 1 纯用户态模式无需此特性）：

```bash
cargo run -p iroh-relay --features server,ebpf-fastpath -- --config-path relay.toml
```

更多架构细节、运维拓扑矩阵、防火墙注意事项及代码评审记录，请查阅：
- 架构与协议设计：[docs/udp-relay-ebpf-design.md](docs/udp-relay-ebpf-design.md)
- 部署与运维手册：[docs/udp-relay-ebpf-ops.md](docs/udp-relay-ebpf-ops.md)
- 代码评审报告：[docs/udp-relay-ebpf-design-code-review.md](docs/udp-relay-ebpf-design-code-review.md)

## Repository Structure

This repository contains a workspace of crates:
- `iroh`: The core library for hole-punching & communicating with relays.
- `iroh-relay`: The relay client and server implementation. This is the code we run in production for the public relays (and you can, too!).
- `iroh-relay-ebpf-common`: Shared `no_std` `#[repr(C)]` ABI definitions and layout assertions for the Linux eBPF relay fastpath.
- `iroh-relay-ebpf/`: Standalone C TC eBPF fastpath program (`relay_tc.bpf.c`), build script (`build.sh`), and `BPF_PROG_TEST_RUN` kernel test suite (excluded from default Cargo workspace builds).
- `iroh-base`: Common types like `EndpointId` or `RelayUrl`.
- `iroh-dns-server`: DNS server implementation powering the DNS/Pkarr address lookup for EndpointIds, running at dns.iroh.link.

## License

Copyright 2025 N0, INC.

This project is licensed under either of

 * Apache License, Version 2.0, ([LICENSE-APACHE](LICENSE-APACHE) or
   https://www.apache.org/licenses/LICENSE-2.0)
 * MIT license ([LICENSE-MIT](LICENSE-MIT) or
   https://opensource.org/licenses/MIT)

at your option.

## Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.

[QUIC]: https://en.wikipedia.org/wiki/QUIC
[BLAKE3]: https://github.com/BLAKE3-team/BLAKE3
[noq]: https://github.com/n0-computer/noq
[iroh-blobs]: https://github.com/n0-computer/iroh-blobs
[iroh-gossip]: https://github.com/n0-computer/iroh-gossip
[iroh-docs]: https://github.com/n0-computer/iroh-docs
[iroh-doctor]: https://github.com/n0-computer/iroh-doctor
[willow protocol]: https://willowprotocol.org
[iroh-ffi]: https://github.com/n0-computer/iroh-ffi
[iroh-yt-video]: https://www.youtube.com/watch?v=RwAt36Xe3UI_
[Iroh Examples]: https://github.com/n0-computer/iroh-examples
[Iroh Experiments]: https://github.com/n0-computer/iroh-experiments
[echo-rs]: /iroh/examples/echo.rs
[iroh-perf]: https://perf.iroh.computer
[docs]: https://docs.iroh.computer
