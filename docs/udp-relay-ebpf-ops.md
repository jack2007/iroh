# `iroh-relay` UDP 与 eBPF 快路径运维手册

本文档面向部署和运维开启 `iroh-relay-v4` UDP 数据面及可选 Linux 内核 TC eBPF 快路径的工程师，说明网卡/拓扑约束、内核版本行为、防火墙/路由副作用及应急旁路处置流程。

## 1. 拓扑与网卡支持矩阵

| 拓扑 / 设备类型 | Phase 1 用户态 UDP | Phase 2 TC eBPF 快路径 | 注意事项与要求 |
| --- | --- | --- | --- |
| 单机物理网卡 / 云虚拟网卡 (`eth0`, `ens*`, `virtio_net`, `ena`, `mlx5`) | 完全支持 | 推荐支持 | 必须关闭 `rx-udp-gro-forwarding`（见第 2 节） |
| 多宿主多网卡（不同物理网卡间转发） | 完全支持 | 支持（无 VLAN 标签场景） | 跨网卡无 VLAN 由 `bpf_redirect_neigh(peer.tx_ifindex)` 转发；若入站报文带 VLAN 标签且 `target_ifindex != skb->ifindex`，eBPF 会主动回退用户态 (`TC_ACT_OK`) |
| 802.1Q / 802.1ad VLAN 子接口 | 完全支持 | 支持同接口回传 | 最多解析 2 层内联 VLAN 或硬件 `skb->vlan_present` |
| Linux Bridge / Bond | 完全支持 | 谨慎验证 | 需将 `ebpf.interfaces` 挂在承载流量的物理口或聚合口上并实测 `bpf_redirect_neigh` 邻居解析 |
| 纯 L3 隧道 / 无以太网头接口 (`tun*`, WireGuard, IP-in-IP) | 完全支持 | **不支持** | eBPF 解析 `struct ethhdr`，L3-only 设备请勿加入 `ebpf.interfaces`，或设置 `strict = false` 自动回退 Phase 1 |
| IPv4 <-> IPv6 跨族中转 | 完全支持 | 透明回退用户态 | eBPF 检测到 `peer.addr_family != pkt_af` 时递增 `ebpf_pass_cross_af_total` 并返回 `TC_ACT_OK` 由用户态完成地址族转换 |

> 多端口限制：启用 eBPF 时，配置中的所有 `udp_relay.bind_addrs` **必须共享同一个 UDP 端口号**（启动期由 `PreboundUdpRelay::bind_sockets` 强制校验）。

---

## 2. 网卡 Offload 与 `ethtool` 必做配置

在 Linux 上如果网卡或驱动启用了 UDP GRO forwarding，或本地 UDP socket 启用了 Linux `UDP_GRO`（内核把多个短 UDP 报文聚合为 `SKB_GSO_UDP_L4` 超大 `skb`），TC ingress 在 eBPF 中仅能改写首段头而无法拆包重算后续分段；因此：

1. 内核快路径遇到 `skb->gso_segs > 1 || skb->gso_size != 0` 会主动递增 `ebpf_pass_gso_total` 并回退用户态 (`TC_ACT_OK`)。
2. `iroh-relay` 在成功挂载 eBPF 快路径后，会自动对其绑定的中继 UDP socket 调用 `setsockopt(IPPROTO_UDP, UDP_GRO, 0)` 关闭本地 socket 级 `UDP_GRO` 聚合（无需关闭网卡全局 `generic-receive-offload`，Phase 1 纯用户态及降级模式仍保留 `UDP_GRO` 批收性能）。
3. 为防止硬件/转发路径上的 UDP GRO 聚合导致快路径退化，仍请在挂载的每张网卡上永久关闭 `rx-udp-gro-forwarding`：

```bash
ethtool -K eth0 rx-udp-gro-forwarding off
```

可通过 `ethtool -k eth0 | grep udp-gro-forwarding` 确认输出为 `rx-udp-gro-forwarding: off`。

---

## 3. `bpf_redirect_neigh` 对 Netfilter / 防火墙 / Conntrack 的影响

TC ingress 快路径直接调用内核 helper `bpf_redirect_neigh(target_ifindex, NULL, 0, 0)` 完成路由与邻居 MAC 解析并注入目标网卡发送队列：

- **绕过本机 Netfilter INPUT / FORWARD / OUTPUT 链**：走快路径的 `Data` 报文不会进入内核 `iptables` / `nftables` 过滤链，也不会刷新或查询内核 `nf_conntrack` 状态表。
- **状态防火墙影响**：
  - 上/下行控制包（`BindReq`/`BindConfirm`/`Ping`/`Pong`）仍走协议栈与用户态 Socket，因此控制流可见于本机防火墙和 `ss`/`netstat`；
  - 对上游或本机状态防火墙配置安全策略时，必须显式放行发往 UDP 中转端口（如 `UDP/3341`）的**无状态双向 UDP 报文**（不要仅依赖 `RELATED,ESTABLISHED` 放行 UDP 回包，尤其在非对称网卡出口或多宿主机场景）。
- **云 1:1 NAT / 多网卡环境**：`PEER_MAP[endpoint_id].relay_ip` 记录用户态收到 `BindReq` 时的本机接收接口 IP（来自 `IP_PKTINFO`/`IPV6_RECVPKTINFO`），但仅在该地址非未指定 (`0.0.0.0`/`::`) 且地址族与目标匹配时注入内核；若本机网卡拓扑异常，`PEER_MAP` 同步会被抑制并保持走用户态。

---

## 4. Linux 内核版本矩阵：`tcx` (≥ 6.6) vs 传统 `clsact` (5.10..6.5)

| 内核版本 | 挂载模式 | 配置开关 | 进程崩溃 (`SIGKILL`) 清理特性 |
| --- | --- | --- | --- |
| **Linux ≥ 6.6** | `tcx` BPF Link (`TcLink`) | 默认自动优先尝试 | `TcLink` 绑定在进程文件描述符上；进程正常退出或 `SIGKILL` 崩溃后由内核自动关闭 FD 并卸载钩子，**无残留风险** |
| **Linux 5.10 .. 6.5** | 传统 `clsact` TC ingress filter | 需配置 `allow_legacy_tc = true` | 依赖用户态优雅退出清理；若进程被 `SIGKILL` 强制杀死，可能残留 `clsact` filter |

> 若在 Linux 5.10..6.5 上未显式开启 `allow_legacy_tc = true`，当 `strict = true` 时进程拒绝启动；当 `strict = false` 时打印告警并降级至 Phase 1 用户态 UDP 中转。

若发生旧内核 `SIGKILL` 后 `clsact` 残留需人工清理：

```bash
tc filter show dev eth0 ingress
tc filter del dev eth0 ingress
```

---

## 5. 运行时权限模型与进程安全验证

为了避免面向公网 TLS / UDP 输入的运行时进程长期持有 `CAP_BPF` 和 `CAP_NET_ADMIN`：

- `iroh-relay` 在进入 Tokio 多线程运行时之前（`Threads == 1` 单线程阶段），先同步完成 HTTP / HTTPS / QUIC / UDP 全部套接字 `bind`，再加载 eBPF 程序并挂载 TC 钩子；
- 当 `ebpf.drop_capabilities = true`（默认值）时，无论是 eBPF 成功挂载还是在 `ebpf.strict = false` 下初始化失败降级回 Phase 1 用户态 UDP，进程都会立即调用 `prctl(PR_SET_NO_NEW_PRIVS, 1, ...)` 与 `SYS_capset` 清除所有有效/允许/可继承权限位，并强制校验 `/proc/self/status`（单线程 `Threads == 1`）及 `/proc/thread-self/status` 满足：
  - `Threads == 1`（单线程预初始化模式）
  - `NoNewPrivs == 1`
  - `CapInh == 0`、`CapPrm == 0`、`CapEff == 0`
- 若以 systemd 运行，建议在单元中仅授予启动所需的 `AmbientCapabilities=CAP_BPF CAP_NET_ADMIN CAP_NET_BIND_SERVICE`（或在 Linux < 5.8 需要时授予 `CAP_SYS_ADMIN`），主进程在开启网络事件循环前会自动永久降权。

---

## 6. 紧急旁路（Zero-Drop Bypass）与可观测性检查清单

### 一键应急关闭 / 恢复内核快路径（无需重启、连接零中断）

进程运行期向 `iroh-relay` 发送 `SIGUSR1` 信号即可原地翻转 `CONFIG_MAP[0].flags`（`enabled` 位）与 `ebpf_fastpath_enabled` 指标：

```bash
kill -USR1 $(pidof iroh-relay)
```

- 关闭快路径后，所有原本命中 `SESSION_MAP` 的报文立即按 `TC_ACT_OK` 上送 Phase 1 用户态 UDP worker 接管，客户端无感且不丢连接；
- 再次发送 `SIGUSR1` 可恢复内核快路径转发。

### 关键 Prometheus 指标监控清单

- **开关与总体流量**：
  - `ebpf_fastpath_enabled`（1 = 开启，0 = 已旁路）
  - `ebpf_rx_udp_packets_total` / `ebpf_fastpath_tx_packets_total` / `ebpf_fastpath_tx_bytes_total`
  - `udp_sessions_active` / `udp_packets_recv_total` / `udp_packets_sent_total`
- **异常回退排查**：
  - `ebpf_pass_gso_total` 持续增长 → 检查 `ethtool -K <iface> rx-udp-gro-forwarding off` 是否生效；
  - `ebpf_pass_pair_miss_total` 持续偏高 → 检查是否为大量短连接或 `PAIR_SEEN_MAP` 容量（默认 `262144`）被打满；
  - `ebpf_drop_unknown_session_total` / `udp_packets_dropped_unknown_session_total` 飙升 → 存在伪造/过期 `session_id` 探测或泛洪；
  - `ebpf_drop_redirect_err_total` 非零 → 检查目标网卡状态、路由表及 ARP/ND 邻居表解析。
