# iroh 系统部署架构、节点上线鉴权与 P2P 建连流程

> **文档基线**：基于当前仓库 `iroh 1.6.0` Workspace（包含 `iroh`、`iroh-base`、`iroh-relay`、`iroh-relay-ebpf-common`、`iroh-dns`、`iroh-dns-server`），涵盖仓库新增的 `iroh-relay-v4` UDP 数据面与 Linux TC eBPF 快路径特性（详见 [`docs/udp-relay-ebpf-design.md`](./udp-relay-ebpf-design.md)），并结合北美实机验证集群配置（详见 [`docs/iroh-na-deployment.md`](./iroh-na-deployment.md)）进行说明。

---

## 一、1 套完整 iroh 系统部署的逻辑节点

### 1.1 总体部署拓扑图

```mermaid
flowchart TB
    subgraph ClientSideA["业务客户端侧 A"]
        PEER_A["Peer A (iroh::Endpoint + noq QUIC + QNT + TLS 1.3 RPK)"]
        NAT_A["本地 NAT 网关 (UPnP / PCP / NAT-PMP)"]
    end

    subgraph ClientSideB["业务客户端侧 B"]
        PEER_B["Peer B (iroh::Endpoint + Router + EndpointHooks)"]
        NAT_B["本地 NAT 网关 (UPnP / PCP / NAT-PMP)"]
    end

    subgraph RelayCluster["中继与地址发现集群 (iroh-relay, Shared-Nothing 多区域部署)"]
        RELAY_A["Home Relay A: HTTP/HTTPS WS 控制面 + QAD(7842) + UDP数据面(3341)/eBPF + Metrics(9090)"]
        RELAY_B["Home Relay B: HTTP/HTTPS WS 控制面 + QAD(7842) + UDP数据面(3341)/eBPF + Metrics(9090)"]
    end

    subgraph DiscoveryPlane["地址发现与寻址平面 (iroh-dns-server)"]
        DNS_SRV["iroh-dns-server: Pkarr HTTP(/pkarr) + DoH(/dns-query) + DNS(53) + ZoneStore + Metrics(9117)"]
        DHT["BitTorrent Mainline DHT (可选兜底)"]
        REC_DNS["上游递归 DNS / 权威域 NS 解析"]
    end

    subgraph InfraAndAuth["基础设施与辅助节点 (按需部署)"]
        AUTH_HTTP["外部 HTTP 鉴权服务 (access.http.url, 可选)"]
        CA["ACME/Let's Encrypt 或私有 Root CA"]
        OBS["可观测性系统 (Prometheus / Grafana)"]
    end

    PEER_A <-->|"直连 UDP / QNT 打洞 / Multipath 直连路径"| NAT_A
    NAT_A <-->|"直连 UDP (打洞成功后升级为主路径)"| NAT_B
    NAT_B <-->|"直连 UDP"| PEER_B

    PEER_A -->|"QAD UDP 7842 + HTTP/WSS + v4 UDP 3341"| RELAY_A
    PEER_A <-->|"跨中继按需拨号 Relay_B (WSS/WS + v4 UDP)"| RELAY_B
    PEER_B <-->|"长连 Home Relay_B (WSS/WS + v4 UDP)"| RELAY_B

    PEER_A -->|"PUT / GET /pkarr/z32_id"| DNS_SRV
    PEER_B -->|"PUT / GET /pkarr/z32_id"| DNS_SRV
    PEER_A -->|"TXT _iroh.z32_id.origin"| REC_DNS
    REC_DNS -->|"权威 DNS 查询"| DNS_SRV
    DNS_SRV -.->|"可选回源查询"| DHT

    RELAY_A -.->|"POST X-Iroh-Endpoint-Id"| AUTH_HTTP
    RELAY_B -.->|"POST X-Iroh-Endpoint-Id"| AUTH_HTTP
    CA -.->|"签发/校验 TLS 证书"| RELAY_A
    CA -.->|"签发/校验 TLS 证书"| RELAY_B
    CA -.->|"签发/校验 TLS 证书"| DNS_SRV
    OBS -.->|"抓取 /metrics"| RELAY_A
    OBS -.->|"抓取 /metrics"| RELAY_B
    OBS -.->|"抓取 /metrics"| DNS_SRV
```

### 1.2 逻辑节点总览表

| 逻辑节点 | 对应组件 / 二进制 | 默认端口与协议 | 必需性 | 核心职责 | 关键源码 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **业务 Peer 节点** | 嵌入 `iroh` SDK 的应用进程（`iroh::Endpoint`） | 本地随机 UDP 端口（`IpTransport`）+ 出站 TCP/UDP 客户端 | **核心必需** | 持有 Ed25519 密钥对与 `EndpointId`；内嵌 `noq` Multipath QUIC、QNT 打洞、TLS 1.3 RPK 双向认证、地址发布/解析及业务路由 | `iroh/src/endpoint.rs`<br>`iroh/src/socket.rs` |
| **中继与 QAD 服务器** | `iroh-relay`（单二进制承载 4 个功能面） | TCP `:443`（HTTPS/WSS）<br>TCP `:80`（HTTP，`--dev` 默认 `:3340`）<br>UDP `:7842`（QAD QUIC）<br>UDP `:3341`（`v4` 数据面 + eBPF）<br>TCP `:9090`（Metrics） | **公网/跨 NAT 必需**（纯直连局域网可用 `RelayMode::Disabled`） | 1. WebSocket `/relay` 控制面与兜底转发<br>2. QAD 公网地址反射与 RTT 探测<br>3. `v4` 裸 UDP 数据面与 Linux TC eBPF 内核快路径直转<br>4. 客户端接入鉴权与限速 | `iroh-relay/src/main.rs`<br>`iroh-relay/src/server.rs`<br>`iroh-relay/src/server/http_server.rs`<br>`iroh-relay/src/server/clients.rs` |
| **寻址与 DNS 服务器** | `iroh-dns-server` | UDP/TCP `:53`（dev 默认 `:5300`）<br>HTTP `:8080` / HTTPS `:8443`（`/pkarr`、`/dns-query`）<br>TCP `:9117`（Metrics） | **推荐必需**（仅当改用带外 Ticket/`MemoryLookup`/mDNS 时可省） | 接收客户端 Ed25519 签名的 `SignedPacket`（`PUT /pkarr`），持久化到 `ZoneStore`，并通过 `/pkarr`、标准 DNS `TXT` 及 DoH `/dns-query` 对外提供寻址解析 | `iroh-dns-server/src/server.rs`<br>`iroh-dns-server/src/config.rs`<br>`iroh-dns-server/src/http/pkarr.rs` |
| **外部 HTTP 鉴权服务** | 业务自建 HTTP 服务 | HTTPS `POST`（`access.http.url`） | **可选** | 仅当 `iroh-relay` 配置 `access.http` 时存在，按连接请求校验 `EndpointId` 准入资格 | `iroh-relay/src/main.rs`（`HttpAccess`） |
| **证书与 CA 体系** | Let's Encrypt ACME 或私有 Root CA | HTTPS / ACME | **按 TLS 模式必需** | 为 `iroh-relay`（HTTPS + QAD `:7842`）与 `iroh-dns-server`（HTTPS/DoH）提供 TLS 证书；私有 CA 时客户端通过 `CaTlsConfig::custom_roots` 信任 | `iroh-relay/src/main.rs`<br>`iroh-relay/src/tls.rs`<br>`docs/iroh-na-deployment.md` |
| **基础网络与辅助设施** | 递归 DNS / Mainline DHT / NAT 网关 / Prometheus | UDP/TCP `:53`、UDP DHT、UPnP/PCP/NAT-PMP、HTTP `:9090`/`:9117` | **可选 / 环境自带** | 域名前置解析、去中心化 DHT 兜底解析、客户端端口映射探测以及服务端监控指标抓取 | `iroh/src/portmapper.rs`<br>`iroh-dns-server/src/config.rs` |

---

### 1.3 各逻辑节点详述

#### 1) 业务 Peer 节点（`iroh::Endpoint`）
- **去中心化身份**：每个 Peer 本地生成或加载一对 Ed25519 密钥（`SecretKey` / `PublicKey`），其 32 字节公钥即为全局唯一节点标识 `EndpointId`，不依赖任何中心化身份签发服务器（CA）。
- **内嵌核心模块**：
  - **传输层（`Transports`）**：包括 IP UDP 传输（`IpTransport`）、中继传输（`RelayTransport` + `RelayActor`）以及可选的自定义传输（`CustomTransport`）。
  - **QUIC 与多路径核心（`noq::Endpoint`）**：支持 Multipath QUIC、QNT（QUIC NAT Traversal）打洞协议扩展，以及基于 **TLS 1.3 Raw Public Keys（RFC 7250）** 的点对点双向认证。
  - **网络感知与选路**：`net_report::Client`（执行 QAD 与 HTTP 探活）、`portmapper`（UPnP/PCP/NAT-PMP 探测）、`netmon::Monitor`（系统网卡变化监听）、`RemoteMap` / `RemoteStateActor`（每对端状态机与打洞调度）以及 `BiasedRttPathSelector`（主/备路径与 RTT 选路）。
  - **服务发现与路由接入**：`AddressLookupServices`（聚合 `PkarrPublisher`、`PkarrResolver`、`DnsAddressLookup`、`MemoryLookup` 等），以及应用层协议路由器 `Router`（按 ALPN 分发 `ProtocolHandler`）和连接生命周期拦截钩子 `EndpointHooks`（`before_connect`、`after_handshake`）。

#### 2) 中继与地址发现服务器集群（`iroh-relay`）
- **Shared-Nothing 集群架构**：多台 `iroh-relay` 节点（如生产默认北美东/美西/欧洲/亚太 4 节点，或 `docs/iroh-na-deployment.md` 中的洛杉矶/纽约/芝加哥/达拉斯 4 节点验证集群）之间**完全无状态同步、无内部 Mesh 组网**。水平扩展时只需增加节点并更新客户端 `RelayMap` 即可；跨节点通信由发起方按需直连对端所在的 Home Relay 完成。
- **单二进制承载的 4 个功能面**（`iroh-relay/src/main.rs`、`iroh-relay/src/server.rs`）：
  1. **HTTP/HTTPS + WebSocket 中继与控制面**（生产默认 TCP `:443` HTTPS/WSS + `:80` HTTP；`--dev` 默认 `:3340`，也可如北美验证集群显式指定 `http_bind_addr = "[::]:80"`）：
     - `/relay`（兼容旧路径 `/derp`）：WebSocket Upgrade 入口，协商协议版本 `iroh-relay-v4` / `v3` / `v2` / `v1`；完成节点身份握手、访问控制校验，并在 `v4` 下充当控制面（下发 `UdpSessionConfig` / `UdpSessionControl`）与兜底数据面。
     - `/generate_204`：Captive Portal（强制门户）探测端点。
     - `/ping`：HTTP 延迟测速与探活端点。
  2. **QAD（QUIC Address Discovery）地址发现面**（默认 UDP `:7842`，配置项 `enable_quic_addr_discovery = true`，**强制要求配置 `[tls]` 证书**）：
     - 替代传统 STUN 协议，通过 QUIC 连接反射客户端真实的公网映射 IPv4/IPv6 地址与端口（Observed Address），同时测量端到端 QUIC RTT。
     - 支持独立运行：当设置 `enable_relay = false` 且 `enable_quic_addr_discovery = true` 时，该节点仅作为“纯打洞辅助节点”提供 QAD，不代理任何业务流量。
  3. **`iroh-relay-v4` UDP 数据面与 Linux TC eBPF 快路径**（配置段 `[udp_relay]`，默认 UDP `:3341`）：
     - **Phase 1 用户态慢路径**：支持 `SO_REUSEPORT` 多 worker 并发收发、`IP_PKTINFO` / `IPV6_RECVPKTINFO` 多宿主回包源 IP 绑定、两步可达性挑战（`BindReq` / `BindChallenge` / `BindConfirm` / `BindAck`）、每会话令牌桶限速及 UDP↔WS 无缝桥接。
     - **Phase 2 内核态 eBPF 快路径**（配置段 `[udp_relay.ebpf]`，共享 ABI 定义于 `iroh-relay-ebpf-common`）：在 Linux ≥ 6.6 优先挂载 `tcx` BPF Link（5.10..6.5 可配置 `allow_legacy_tc = true` 回退 `clsact`），对同协议族双端 UDP 流量在内核态直接校验 `SESSION_MAP`、扣减 `SESSION_STATE_MAP` 令牌桶、原地改写 40 字节中转头并经 `bpf_redirect_neigh` 转发，绕过用户态拷贝。
  4. **Prometheus Metrics 暴露面**（默认 `:9090`，无内建鉴权，建议绑定至 `127.0.0.1:9090` 或内网 IP）：暴露 `relayserver_*`、`qad_*` 等运行指标。

#### 3) 地址发现与寻址服务节点（`iroh-dns-server`）
- 独立运行的无状态前端 + 持久化存储服务（`iroh-dns-server/src/server.rs`、`iroh-dns-server/src/config.rs`）：
  - **Pkarr HTTP/HTTPS Relay**：
    - `PUT /pkarr/<z32_pubkey>`：接收 Peer 用私钥签名的 `SignedPacket`（内含 `pkarr_put_rate_limit` 限流与 Ed25519 验签）。
    - `GET /pkarr/<z32_pubkey>`：返回二进制 `application/x-pkarr-signed-packet` 载荷。
  - **权威 DNS 与 DoH（DNS-over-HTTPS）**：
    - 监听 UDP/TCP `:53`（默认配置示例为 `:5300`）以及 HTTP(S) `/dns-query`（RFC 8484）。
    - 将已验证的 Pkarr 记录实时映射为 `_iroh.<z32-endpoint-id>.<origin-domain>` 的 DNS `TXT` 记录（如 `relay=https://...`）。
  - **持久化存储与可选 DHT 兜底**：
    - `ZoneStore` 将签名记录持久化至 `<data_dir>/signed-packets-1.db`，支持批量提交与按 `eviction` 周期淘汰过期记录。
    - 可配置 `[mainline] enabled = true` 开启 BitTorrent Mainline DHT 回源查询兜底。
  - **Metrics 端点**：默认绑定 `127.0.0.1:9117`。
- **可替代寻址模式**：在私有或离线部署中，若应用直接通过带外信令传递完整 `EndpointAddr`（含 Relay URL/直连 IP）或使用 `MemoryLookup`、局域网 `iroh-mdns-address-lookup`、去中心化 `iroh-mainline-address-lookup`，则可不部署 `iroh-dns-server`。

#### 4) 外部 HTTP 鉴权服务（可选）
- 当 `iroh-relay` 配置 `[access.http]`（`url` 与可选 `bearer_token` / 环境变量 `IROH_RELAY_HTTP_BEARER_TOKEN`）时启用。
- Relay 在客户端通过加密签名认证后，向该 URL 发起 `POST` 请求（携带请求头 `X-Iroh-Endpoint-Id` 与向后兼容的 `X-Iroh-NodeId`，以及可选 `Authorization: Bearer <token>`）；返回 HTTP `200` 且响应体严格为 `true` 时放行。

#### 5) 基础与辅助节点（按部署模式可选）
- **TLS CA / 证书签发节点**：`CertMode::LetsEncrypt` 依赖外部 ACME 服务器；`CertMode::Manual` / `Reloading` 可使用私有 Root CA 签发带 IP-SAN/DNS-SAN 的叶子证书，并由业务端配置 `CaTlsConfig::custom_roots`。
- **递归 DNS 与域名 NS 托管**：当使用 `DnsAddressLookup` 解析 `_iroh.<z32>.<origin>` 时，需确保公网/内网递归 DNS 能将该域名的 NS 指向 `iroh-dns-server`。
- **客户端 NAT 网关**：路由器提供的 UPnP / PCP / NAT-PMP 服务，供 `portmapper` 自动映射本地 UDP 端口。
- **监控平台**：Prometheus / Grafana 抓取 Relay（`:9090`）与 DNS（`:9117`）指标。

---

## 二、用户 Peer 节点上线与鉴权流程

### 2.1 端到端上线与鉴权时序图

```mermaid
sequenceDiagram
    participant Peer as "业务 Peer (iroh::Endpoint)"
    participant NAT as "本地 NAT 网关"
    participant Relays as "Relay 集群 (QAD:7842 / HTTP)"
    participant HomeRelay as "选定的 Home Relay (WS + UDP:3341 + eBPF)"
    participant AuthSvc as "外部 HTTP 鉴权服务 (可选)"
    participant DNS as "iroh-dns-server (/pkarr)"

    Note over Peer: 阶段 1: 本地身份初始化与传输层绑定
    Peer->>Peer: 生成/加载 Ed25519 SecretKey -> 计算 EndpointId
    Peer->>Peer: 绑定 IpTransport UDP Socket + noq::Endpoint(TLS 1.3 RPK) + 启动 netmon
    Peer->>NAT: Portmapper 探测 (UPnP / PCP / NAT-PMP 映射本地 IPv4 UDP 端口)

    Note over Peer,Relays: 阶段 2: 网络探测与 Home Relay 选路
    par 并发探测 RelayMap 内所有节点
        Peer->>Relays: QAD QUIC 探测 (UDP :7842, CaTlsConfig 校验服务端证书)
        Relays-->>Peer: 返回观察到的公网 IPv4/IPv6 地址与端口 (ObservedAddr)
        Peer->>Relays: GET /generate_204 & /ping
        Relays-->>Peer: 204 / 200 响应 (测算 HTTP RTT 与 Captive Portal 状态)
    end
    Peer->>Peer: 汇总 local_direct_addrs 并选定延迟最低的 Home Relay

    Note over Peer,AuthSvc: 阶段 3: 连接 Home Relay 与双向认证 / 准入鉴权
    Peer->>HomeRelay: HTTP(S) GET /relay (WebSocket Upgrade, Sec-WebSocket-Protocol: iroh-relay-v4/v3/v2/v1)
    Note right of Peer: 可选附带 X-Iroh-Client-Auth (0-RTT TLS ExportKeyingMaterial 签名) + Bearer Token
    HomeRelay-->>Peer: 101 Switching Protocols (协商确认协议版本, 如 iroh-relay-v4)
    alt 未提供有效 0-RTT KeyMaterialClientAuth (HTTP / 代理 / 浏览器)
        HomeRelay-->>Peer: ServerChallenge (16B 随机数)
        Peer->>HomeRelay: ClientAuth (pubkey + 私钥签名 BLAKE3(challenge + canonical_relay_url))
    end
    HomeRelay->>HomeRelay: 验签确认 Peer 持有 EndpointId 对应私钥
    alt access = "http" (外部 HTTP 鉴权)
        HomeRelay->>AuthSvc: POST access.http.url (Header: X-Iroh-Endpoint-Id)
        AuthSvc-->>HomeRelay: HTTP 200 + body "true"
    else everyone / allowlist / denylist / shared_token
        HomeRelay->>HomeRelay: 本地 AccessControl::on_connect 校验
    end
    HomeRelay-->>Peer: ServerConfirmsAuth (注册进 Clients; endpoint.online().await 返回)

    Note over Peer,HomeRelay: 阶段 4 (iroh-relay-v4): UDP 数据面两步绑定与 eBPF 激活 (非阻塞)
    HomeRelay->>HomeRelay: 预写入 eBPF SESSION_MAP[session_id] (FLAG_UNBOUND)
    HomeRelay-->>Peer: WS 下发 UdpSessionConfig (session_id, session_key[32], udp_endpoint, TTL=45s)
    Peer->>HomeRelay: UDP BindReq (48B, client_nonce, BLAKE3 MAC)
    HomeRelay-->>Peer: UDP BindChallenge (56B, echo_nonce, server_token, BLAKE3 MAC)
    Peer->>HomeRelay: UDP BindConfirm (48B, server_token, BLAKE3 MAC)
    HomeRelay->>HomeRelay: 提交 bound_addr -> Map Sync Actor 更新 SESSION_MAP(ACTIVE) & PEER_MAP
    HomeRelay-->>Peer: UDP BindAck (48B, fastpath_enabled 标志, BLAKE3 MAC)
    Note over Peer,HomeRelay: Peer 切换为 UdpActive (后续周期 Ping/Pong 保活, 断流 3~4s 热回落 WS)

    Note over Peer,DNS: 阶段 5: 地址信息发布
    Peer->>Peer: 构建 EndpointData (默认 AddrFilter::relay_only 仅含 Home Relay URL)
    Peer->>Peer: 使用 SecretKey 构造并签名 pkarr SignedPacket (TTL=30s)
    Peer->>DNS: PUT /pkarr/<z32_endpoint_id>
    DNS->>DNS: 校验 Ed25519 签名与速率限制 -> 写入 ZoneStore
    DNS-->>Peer: 204 No Content (此后每 5 分钟自动重发布)
```

### 2.2 阶段与逻辑节点配合矩阵

| 阶段 | 参与逻辑节点 | 核心协议 / 接口 | 配合处理内容 |
| :--- | :--- | :--- | :--- |
| **1. 本地初始化** | Peer 节点 + NAT 网关 | Ed25519、UPnP/PCP/NAT-PMP | 生成/加载本地密钥对（`EndpointId`）；绑定 `IpTransport` UDP socket 与 `noq` QUIC 实例；探测本地网卡及网关端口映射 |
| **2. 网络探测选路** | Peer 节点 + `iroh-relay` 集群 | QUIC QAD（UDP `:7842`）、HTTP(S) `/generate_204`、`/ping` | 探测全量 `RelayMap` 节点延迟与公网映射地址；生成 `local_direct_addrs`；选出 RTT 最优的 **Home Relay** |
| **3. Relay 认证鉴权** | Peer 节点 + Home Relay + 外部 HTTP 鉴权服务（可选） | WebSocket `/relay`、`iroh-relay-v4/v3` 握手帧、HTTPS `POST` | 验证 TLS 证书（`CaTlsConfig`）；通过 TLS keying material 或 Challenge-Response 验证客户端私钥所有权；执行 `AccessControl` 准入控制；完成后 `endpoint.online().await` 返回 |
| **4. `v4` UDP 绑定** | Peer 节点 + Home Relay（用户态慢路径 + eBPF 快路径） | WS 控制帧（`14`/`15`/`16`）+ `iroh-relay-v4` UDP（`:3341`） | WS 下发 `UdpSessionConfig`；UDP 四次握手（`BindReq`→`BindChallenge`→`BindConfirm`→`BindAck`）完成回程可达性验证并激活内核 eBPF `SESSION_MAP` / `PEER_MAP` |
| **5. 地址发布** | Peer 节点 + `iroh-dns-server` | HTTPS `PUT /pkarr/<z32>`（`SignedPacket`） | Peer 用私钥签名自身 `EndpointInfo`（默认仅包含 Home Relay URL）并上传至 `iroh-dns-server`，由后者验签入库并同步为 DNS `TXT` 记录 |

### 2.3 各阶段详细机制

1. **本地身份初始化与传输层绑定**（`iroh/src/endpoint.rs::Builder::bind`、`iroh/src/socket.rs::EndpointInner::bind`）
   - 若未显式传入 `SecretKey`，调用 `SecretKey::generate()` 生成本地 Ed25519 密钥；其公钥即为 `EndpointId`。
   - 初始化 `noq::Endpoint`（配置 TLS 1.3 Raw Public Key 服务端与客户端配置，关闭 QUIC grease fixed bit 以透传非 QUIC 控包），并绑定本地 IPv4/IPv6 UDP 端口。
   - 若启用 `PortmapperConfig::Enabled`（默认），将本地 IPv4 UDP 端口通知 `portmapper` 尝试通过 UPnP/PCP/NAT-PMP 申请网关公网端口映射。

2. **网络探测与 Home Relay 选路**（`iroh/src/net_report.rs`、`iroh/src/net_report/reportgen.rs`）
   - `net_report::Client` 对 `RelayMap` 中的所有 Relay 并发执行探测：
     - **QAD（UDP `:7842`）**：使用 `CaTlsConfig`（系统根证书或私有 CA）与 Relay 的 QUIC 端口建连，获取对端观察到的本端公网 IP:Port（IPv4/IPv6）及 QAD RTT。
     - **HTTP(S) 探测**：访问 `/generate_204` 与 `/ping` 检测是否存在 Captive Portal 并测量 HTTP RTT。
   - 综合探测结果更新 `local_direct_addrs`（本地接口 IP + Portmapper 映射 + QAD 反射地址）并选定延迟最优的 **Home Relay**。

3. **连接 Home Relay 与身份认证 / 准入鉴权**（`iroh-relay/src/server/http_server.rs`、`iroh-relay/src/protos/handshake.rs`、`iroh-relay/src/main.rs`）
   - **WebSocket Upgrade 与版本协商**：客户端向 Home Relay 的 `/relay` 发起 `GET` Upgrade 请求，并在 `Sec-WebSocket-Protocol` 中携带支持的版本列表（如 `iroh-relay-v4, iroh-relay-v3, iroh-relay-v2, iroh-relay-v1`）。若服务端配置了 `relay_urls`，将优先协商最高版本 `V4`/`V3`。
   - **身份认证（Authentication：证明私钥所有权）**：
     - **0-RTT 快速路径**：在 HTTPS 直连且无破坏性中间代理时，客户端与服务端分别调用 TLS `ExportKeyingMaterial`（label = `"iroh-relay handshake v1"`，context = 公钥）导出 32 字节密钥材料；客户端对前 16 字节签名并附带后 16 字节后缀置于 `X-Iroh-Client-Auth` 请求头。若后缀与服务端一致且验签通过，直接跳过挑战省去 1 RTT。
     - **1-RTT 挑战回退路径**：当使用明文 HTTP（如 `--dev`）、浏览器 WASM 或经过 TLS 代理导致 keying material 不一致时，服务端下发 16 字节随机 `ServerChallenge`。客户端计算 `BLAKE3` 派生摘要并用私钥签名后回传 `ClientAuth`。在 **`V3`/`V4` 协议**中，签名摘要绑定了客户端所拨号的规范化 `relay_url`（域分离串 `"iroh-relay handshake v3 challenge signature"`），防止恶意中继将签名重放到其他 Relay 节点。
   - **访问控制鉴权（Authorization：准入策略）**：验签通过后，服务端调用 `SuccessfulAuthentication::authorize_with` 执行配置的 `AccessControl::on_connect`：
     - `everyone`：全部放行；
     - `allowlist` / `denylist`：按已认证的 `EndpointId` 白/黑名单放行或拒绝；
     - `shared_token`：校验请求头 `Authorization: Bearer <token>` 或查询参数 `?token=`（也支持环境变量 `IROH_RELAY_ACCESS_TOKEN` 覆盖）；
     - `http`：由 Relay 携带 `X-Iroh-Endpoint-Id`（及兼容头 `X-Iroh-NodeId`）和可选 `Authorization: Bearer` 向外部鉴权服务发起 `POST`，返回 `200` 且 body 为 `"true"` 方可放行。
   - **上线就绪**：服务端下发 `ServerConfirmsAuth` 并将连接注册至 `Clients`（若同一 `EndpointId` 已有旧连接，旧连接会被降级至 `inactive` 并收到 `Status::SameEndpointIdConnected`）。客户端收到确认后，`endpoint.online().await` 返回。

4. **`iroh-relay-v4` UDP 数据面绑定与 eBPF 快路径激活**（`iroh-relay/src/protos/udp.rs`、`iroh-relay/src/server/clients.rs`）
   - 若协商版本为 `V4`、服务端启用了 `[udp_relay]` 且客户端未禁用 UDP（配置 `proxy_url`、设置 `RelayUdpMode::Disabled` 或处于 `wasm_browser` 时自动保持 `WsOnly`）：
     - 服务端分配非零随机 `session_id`（32-bit）与 `session_key`（256-bit），预写 eBPF `SESSION_MAP`（置 `SESSION_FLAG_UNBOUND`），通过 WS 下发 `UdpSessionConfig`。
     - 客户端非阻塞向 `UdpEndpointHint`（`Explicit` 地址列表或 `SameHostPort`）发起两步回程可达性绑定：`BindReq`（48B，严格递增 `client_nonce`）→ `BindChallenge`（56B，服务端返回绑定源地址的 `server_token`）→ `BindConfirm`（48B）→ `BindAck`（48B，指示是否开启 eBPF `BIND_ACK_FLAG_FASTPATH`）。所有控制帧均携带 `BLAKE3` keyed MAC 与方向标记（`DIR_C2S=0x01` / `DIR_S2C=0x02`）防止反射与伪造。
     - 绑定成功后，服务端提交 `bound_addr` 并经单线程 Map Sync Actor 更新 `SESSION_MAP`（激活 `SESSION_FLAG_ACTIVE`）与 `PEER_MAP[endpoint_id]`；客户端切换为 `UdpActive`，随后周期性发送 32B `Ping`/`Pong` 保活；若遭遇 UDP 黑洞，流量驱动的快速探测在 3~4 秒内触发热回落至 `UdpDegraded`（发送 `UdpStateReport::DegradedToWs` 并走 WS 收发，10s 迟滞防抖）。

5. **地址信息发布**（`iroh/src/address_lookup/pkarr.rs`、`iroh-dns-server/src/http/pkarr.rs`）
   - 当 Home Relay 地址或本地地址更新时，`AddressLookupServices::publish` 触发 `PkarrPublisher`。
   - 出于隐私保护，默认采用 `AddrFilter::relay_only()`（仅发布 Home Relay URL，不向公网泄露本地/公网 IP；如需直连加速可改用 `AddrFilter::unfiltered()`）。
   - Peer 用私钥生成 pkarr `SignedPacket`（默认 TTL 30s），通过 `PUT /pkarr/<z32_endpoint_id>` 提交给 `iroh-dns-server`。服务端直接用 URL 中的公钥校验签名（无需登录态），受 `pkarr_put_rate_limit` 限流保护；之后客户端每 5 分钟（`DEFAULT_REPUBLISH_INTERVAL`）自动重发布一次。

### 2.4 iroh 三层鉴权边界对比

| 鉴权层级 | 发生位置 | 校验主体与凭据 | 解决的安全问题 | 关键源码 |
| :--- | :--- | :--- | :--- | :--- |
| **1. Relay 接入鉴权** | Peer ↔ `iroh-relay` | **认证**：TLS Keying Material 或 Challenge + URL 绑定 Ed25519 签名<br>**授权**：`everyone` / `allowlist` / `denylist` / `shared_token` / 外部 HTTP POST | 防止未授权节点消耗中继带宽，防恶意中继跨节点重放签名，防 UDP 反射放大 | `iroh-relay/src/protos/handshake.rs`<br>`iroh-relay/src/protos/udp.rs`<br>`iroh-relay/src/main.rs` |
| **2. 寻址记录自认证** | Peer ↔ `iroh-dns-server` | URL 中的 `z32(EndpointId)` 公钥 + `SignedPacket` 内置 Ed25519 签名 | 无需账号体系即可确保只有私钥持有者能更新自己的路由记录，防止寻址记录被篡改/投毒 | `iroh-dns-server/src/http/pkarr.rs`<br>`iroh/src/address_lookup/pkarr.rs` |
| **3. Peer 端到端双向鉴权** | Peer A ↔ Peer B | **传输层**：TLS 1.3 Raw Public Key（RFC 7250）双向 Ed25519 校验<br>**应用层**：`EndpointHooks`（`before_connect` / `after_handshake`） | 确保“连接到的节点就是目标 `EndpointId`”，防止 Relay 窃听/篡改，并支持业务级自定义准入（如预认证 Token Hook） | `iroh/src/tls/verifier.rs`<br>`iroh/src/endpoint/hooks.rs`<br>`iroh/examples/auth-hook.rs` |

---

## 三、Peer A 连接 Peer B 流程

### 3.1 端到端建连与直连升级时序图

```mermaid
sequenceDiagram
    participant PeerA as "Peer A (发起端)"
    participant DNS as "iroh-dns-server / 递归 DNS"
    participant RelayB as "Peer B 的 Home Relay (WS + UDP/eBPF)"
    participant PeerB as "Peer B (接收端)"

    Note over PeerA,DNS: 阶段 1: 前置 Hook 与地址解析
    PeerA->>PeerA: EndpointHooks::before_connect(&remote_addr, alpn)
    alt 传入的 EndpointAddr 未包含可用地址
        par 并发 AddressLookup 解析
            PeerA->>DNS: GET /pkarr/<z32_B> (PkarrResolver)
            DNS-->>PeerA: SignedPacket (Pkarr 验签 -> Relay_B URL)
            PeerA->>DNS: DNS TXT _iroh.<z32_B>.<origin> (DnsAddressLookup)
            DNS-->>PeerA: TXT "relay=..."
        end
    end
    PeerA->>PeerA: 写入 RemoteStateActor 路径池并分配 EndpointIdMappedAddr

    Note over PeerA,RelayB: 阶段 2: 按需连接 Peer B 的 Home Relay (Relay_B)
    alt Relay_B != Relay_A 且尚无连接
        PeerA->>RelayB: WebSocket /relay 握手 + 鉴权 (+ 可选 v4 UDP 两步绑定)
        RelayB-->>PeerA: 认证授权通过 (ServerConfirmsAuth / BindAck)
    end

    Note over PeerA,PeerB: 阶段 3: Relay-First QUIC 建连与端到端双向认证
    PeerA->>RelayB: 发送 QUIC Initial (经 v4 UDP Data 头 40B 或 WS Frame)
    alt Peer A 与 Peer B 均为 v4 UDP 同协议族且启用 eBPF
        Note over RelayB: 首包 miss PAIR_SEEN_MAP -> PASS 用户态记录 sent_to 并回填；后续包在 TC eBPF 内核态原地改写 [4..40] 并直接转发
        RelayB->>PeerB: 内核态转发 UDP Data (dst_session_id, src=PeerA)
    else 跨协议族 / UDP<->WS / WS<->WS
        RelayB->>PeerB: 用户态 Clients::send_packet 查表并跨通道转发
    end
    PeerA<<-->>PeerB: 端到端 QUIC + TLS 1.3 RPK 双向认证 (校验双方 Ed25519 SPKI) & ALPN 协商
    PeerA->>PeerA: EndpointHooks::after_handshake(&conn)
    PeerB->>PeerB: EndpointHooks::after_handshake(&conn) -> Router 按 ALPN 分发 Accept

    Note over PeerA,PeerB: 阶段 4: QNT 候选地址交换与并发打洞 (基于已建连的中继通道)
    PeerA<<-->>PeerB: 加密通道内通过 QNT 帧交换双方 local_direct_addrs (公网映射 + 局域网 IP)
    PeerA->>PeerA: 客户端调用 initiate_nat_traversal_round()
    par 双端同步发包打洞 (穿越 NAT)
        PeerA->>PeerB: UDP PATH_CHALLENGE (直接探测 Peer B 候选地址)
        PeerB->>PeerA: UDP PATH_CHALLENGE (直接探测 Peer A 候选地址)
    end

    Note over PeerA,PeerB: 阶段 5: Multipath 路径验证、无缝直连升级与 Relay 热备
    PeerA<<-->>PeerB: 至少一条直连 UDP 路径验证成功 (NoqPathEvent::Established)
    PeerA->>PeerA: BiasedRttPathSelector 选路 (Primary 直连 > Backup Relay)
    PeerA->>PeerB: 直连路径置 PathStatus::Available; Relay_B 退为 PathStatus::Backup 热备
    Note over PeerA,PeerB: 业务 Stream/Datagram 无感知零丢包迁移至直连路径, 流量不再经过 Relay_B
```

### 3.2 阶段与逻辑节点配合矩阵

| 阶段 | 参与逻辑节点 | 核心协议 / 接口 | 配合处理内容 |
| :--- | :--- | :--- | :--- |
| **1. 前置拦截与解析** | Peer A + `iroh-dns-server` / DNS | `EndpointHooks::before_connect`、HTTPS `/pkarr`、DNS `TXT` | 执行发送前应用拦截；若无已知地址则并发查询 Pkarr 与 DNS（及可选 DHT/mDNS/`MemoryLookup`）获取 Peer B 的 `Relay_B` URL 与候选地址 |
| **2. 按需连入 Relay_B** | Peer A + `Relay_B` | WebSocket `/relay` + `v4` UDP `:3341` | 当 `Relay_B != Relay_A` 时，Peer A 对 `Relay_B` 发起按需拨号并完成与上线阶段相同的签名认证、准入鉴权及可选 UDP 绑定 |
| **3. Relay-First 建连** | Peer A + `Relay_B` + Peer B | QUIC + TLS 1.3 RPK、`v4` UDP/eBPF 或 WS | 经 `Relay_B` 立即建立端到端加密 QUIC 连接（Relay 仅透传密文帧）；完成双端 Ed25519 公钥互验及 `after_handshake` Hook |
| **4. QNT 协同打洞** | Peer A + Peer B（控制信令走 `Relay_B`，探测包走直连 UDP） | `noq` QNT 扩展帧、UDP `PATH_CHALLENGE`/`RESPONSE` | 借助已建立的 Relay QUIC 加密通道交换双方直连候选地址；由客户端触发同步打洞轮次，双端并发向对方候选 IP:Port 发包打通 NAT 映射 |
| **5. 无缝直连升级** | Peer A + Peer B（`Relay_B` 退居热备） | Multipath QUIC `PATH_STATUS` | 路径建立后 `BiasedRttPathSelector` 自动将直连路径设为 `Available`，`Relay_B` 路径保留为 `Backup` 热备并关闭多余直连路径 |
| **6. 网络切换与自愈** | Peer A + Peer B + `Relay_B` | `netmon`、`NetworkChange` | 若直连中断则毫秒级回落至 `Backup` Relay 路径，同时触发重探与新一轮 QNT 打洞；双端对称 NAT 无法打通时稳定保持在 `Relay_B` 通信 |

### 3.3 各阶段详细机制

1. **本地前置拦截与地址解析**（`iroh/src/endpoint.rs::Endpoint::connect_with_opts`、`iroh/src/socket/remote_map/remote_state.rs`）
   - 发起 `endpoint.connect(remote_addr, alpn)` 时，先检查 `before_connect` Hook（如 [`iroh/examples/auth-hook.rs`](../iroh/examples/auth-hook.rs) 所示，可先用专用预认证 ALPN 连接对端校验应用 Token）。
   - 调用 `resolve_remote` 通知 `RemoteStateActor`：将已知的 `EndpointAddr` 地址加入候选路径池；若尚无可用地址（如只传入了 `EndpointId`），`AddressLookupServices::resolve` 并发启动 `PkarrResolver`（`GET /pkarr/<z32_B>`）和 `DnsAddressLookup`（错峰查询 `TXT _iroh.<z32_B>.<origin>`），收到任一有效结果即刻注入候选池，同时返回映射地址 `EndpointIdMappedAddr` 供 `noq` 拨号使用。

2. **按需连接 Peer B 的 Home Relay（`Relay_B`）**（`iroh/src/socket/transports/relay/actor.rs`）
   - 若 Peer B 的 Home Relay 与 Peer A 相同（`Relay_B == Relay_A`），直接复用已建立的连接。
   - 若不同，Peer A 的 `RelayActor` 按需与 `Relay_B` 建立客户端连接（完整经历 WS Upgrade、URL 绑定签名认证、`Relay_B` 的 `AccessControl` 准入鉴权，以及可选的 `v4` UDP 绑定），同时维持 Peer A 自身在 `Relay_A` 的在线注册不变。

3. **Relay-First QUIC 建连、中继转发与端到端双向认证**（`iroh/src/tls/verifier.rs`、`iroh-relay/src/server/clients.rs`）
   - **Relay-First 建连策略**：在没有预先缓存直连路径的情况下，`RemoteStateActor::handle_msg_send_datagram` 向已知候选路径发送 QUIC Initial 包；在 NAT 后方，Relay 路径（`PathId(0)`）通常会最先完成建连，保证业务连接秒级可用（实测北美集群建连约 `175ms`）。
   - **Relay_B 转发平面**：
     - **eBPF 快路径（`v4` UDP ↔ UDP 同协议族）**：首包未命中 `PAIR_SEEN_MAP` 时 `PASS` 交由用户态记录 `sent_to[A].insert(B)`（保障 Peer A 离线时能收到 `EndpointGone` 通知）并回填表项；后续数据包由内核 TC eBPF 校验源地址与速率后，原地改写 40B 头部的 `[4..8]`（`dst_session_id`）与 `[8..40]`（`src_endpoint_id`），增量更新 L3/L4 校验和并调用 `bpf_redirect_neigh` 直接发包。
     - **用户态桥接（跨协议族 / UDP↔WS / WS↔WS）**：由 `Clients::send_packet` / `handle_udp_data` 自动完成帧封装与跨通道投递，对双端完全透明。
     - **零信任中继**：Relay 只能看到路由所需的外层元信息（`EndpointId` / `session_id`），内层 QUIC 载荷全程采用端到端 TLS 1.3 加密，Relay 无法解密也无法伪造业务数据。
   - **Peer A ↔ Peer B 端到端双向认证**：
     - `ServerCertificateVerifier` 校验 Peer B 返回的 Raw Public Key（SPKI）与拨号时编码在 SNI 中的 `EndpointId_B` 严格一致，并验证 Ed25519 握手签名。
     - `ClientCertificateVerifier` 强制要求客户端证书（`offer_client_auth() == true`），校验无中间证书且签名合法，服务端通过 `conn.remote_id()` 提取经密码学验证的 `EndpointId_A`。
     - 握手后双方依次执行 `EndpointHooks::after_handshake(&conn)`；若任一 Hook 返回 `AfterHandshakeOutcome::Reject`，连接立即被关闭并向对端发送错误码。

4. **QNT 候选地址交换与并发打洞**（`iroh/src/socket/remote_map/remote_state.rs`）
   - 连接加入 `RemoteStateActor`（`handle_msg_add_connection`）时，立即调用 `update_qnt_candidates` 将本端 `local_direct_addrs` 写入 `noq` 连接；随后双端在已加密的 Relay QUIC 通道上通过 QNT 帧互换各自最新的候选地址列表。
   - 由客户端侧连接（`conn.side().is_client()`，按最小 `ConnId` 选取）调用 `conn.initiate_nat_traversal_round()`，协调双端在同步时间窗口内并发向对方候选地址发送 UDP `PATH_CHALLENGE` 探针，在双端 NAT 路由器上创建出站/入站映射会话。
   - 若尚未取得满足低延迟的直连路径（`GOOD_ENOUGH_LATENCY = 10ms`），当本地或远端候选地址变更时按最小 5 秒间隔（`HOLEPUNCH_ATTEMPTS_INTERVAL`）重试，并每 60 秒（`UPGRADE_INTERVAL`）周期检查是否需要重新尝试升级。

5. **Multipath QUIC 路径验证、无缝直连升级与 Relay 热备**（`iroh/src/socket/biased_rtt_path_selector.rs`、`RemoteStateActor::select_path` / `apply_selected_path`）
   - 任一 UDP 打洞路径收到对端 `PATH_RESPONSE` 并触发 `NoqPathEvent::Established` 后，调用 `BiasedRttPathSelector::select` 进行路径裁决：
     - **分层优先**：`Primary` 层（`IpV4`、`IpV6`、自定义传输）永远优先于 `Backup` 层（`Relay`），即使直连 RTT 高于 Relay 也会立即切换。
     - **IPv6 偏好**：同层比较时，`IpV6` 默认享有 `3ms` 的 RTT 优势（`IPV6_RTT_ADVANTAGE`）。
     - **防抖粘滞**：同层之间切换要求候选路径的带偏置 RTT 至少比当前路径优 `5ms`（`RTT_SWITCHING_MIN`），避免抖动导致频繁切路。
   - 选定最优直连路径后，客户端将直连路径设为 `PathStatus::Available`，将 `Relay_B` 路径降级为 `PathStatus::Backup`（保留连接并设置较长的 `RELAY_PATH_MAX_IDLE_TIMEOUT` 作为热备），并由客户端侧关闭多余的冗余 IP 路径（每连接最多保留 1 条活跃直连 IP 路径）。整个升级过程对上层 QUIC Stream 与 Datagram **零中断、无感知**，后续业务流量直接绕过 `Relay_B`。

6. **运行期网络切换与回落自愈**（`iroh/src/socket.rs`、`iroh/src/socket/remote_map/remote_state.rs`）
   - 当终端发生切网（如 Wi-Fi 切换至 4G/5G），`netmon::Monitor` 触发 `NetworkChange`：立即对所有路径发起 ping 加快丢包检测；若直连失效，Multipath QUIC 瞬间回落至仍保活的 `Backup` Relay 路径不断流，同时重新生成 `net_report`、更新 `PkarrPublisher` 并再次触发 QNT 打洞升级。
   - 若双端均处于严格对称 NAT（Symmetric NAT）或防火墙完全封锁 UDP 出口，系统会稳定驻留在 `Relay_B` 路径上持续通信（UDP 可达时走 `v4` UDP/eBPF，UDP 被封锁时自动走 WebSocket）。

---

## 四、关键源码与文档索引

| 主题 | 关键文件 |
| :--- | :--- |
| **Endpoint 生命周期、上线与拨号入口** | [`iroh/src/endpoint.rs`](../iroh/src/endpoint.rs) |
| **传输绑定、网络监听与连接编排** | [`iroh/src/socket.rs`](../iroh/src/socket.rs) |
| **NAT 打洞调度与 Multipath 状态机** | [`iroh/src/socket/remote_map/remote_state.rs`](../iroh/src/socket/remote_map/remote_state.rs) |
| **路径选择策略（直连优先 / 防抖）** | [`iroh/src/socket/biased_rtt_path_selector.rs`](../iroh/src/socket/biased_rtt_path_selector.rs) |
| **TLS 1.3 Raw Public Key 双向校验** | [`iroh/src/tls/verifier.rs`](../iroh/src/tls/verifier.rs) |
| **连接拦截与鉴权 Hook** | [`iroh/src/endpoint/hooks.rs`](../iroh/src/endpoint/hooks.rs)、[`iroh/examples/auth-hook.rs`](../iroh/examples/auth-hook.rs) |
| **网络探测（QAD + HTTP）与端口映射** | [`iroh/src/net_report.rs`](../iroh/src/net_report.rs)、[`iroh/src/portmapper.rs`](../iroh/src/portmapper.rs) |
| **地址发现与 Pkarr / DNS 解析** | [`iroh/src/address_lookup.rs`](../iroh/src/address_lookup.rs)、[`iroh/src/address_lookup/pkarr.rs`](../iroh/src/address_lookup/pkarr.rs)、[`iroh/src/address_lookup/dns.rs`](../iroh/src/address_lookup/dns.rs) |
| **Relay 服务端配置与 AccessControl** | [`iroh-relay/src/main.rs`](../iroh-relay/src/main.rs)、[`iroh-relay/src/server/http_server.rs`](../iroh-relay/src/server/http_server.rs)、[`iroh-relay/src/server/clients.rs`](../iroh-relay/src/server/clients.rs) |
| **Relay WS 认证握手与 v4 UDP 协议** | [`iroh-relay/src/protos/handshake.rs`](../iroh-relay/src/protos/handshake.rs)、[`iroh-relay/src/protos/udp.rs`](../iroh-relay/src/protos/udp.rs) |
| **DNS / Pkarr 服务端** | [`iroh-dns-server/src/server.rs`](../iroh-dns-server/src/server.rs)、[`iroh-dns-server/src/config.rs`](../iroh-dns-server/src/config.rs)、[`iroh-dns-server/src/http/pkarr.rs`](../iroh-dns-server/src/http/pkarr.rs) |
| **实机集群部署与 v4/eBPF 设计参考** | [`docs/iroh-na-deployment.md`](./iroh-na-deployment.md)、[`docs/udp-relay-ebpf-design.md`](./udp-relay-ebpf-design.md) |
