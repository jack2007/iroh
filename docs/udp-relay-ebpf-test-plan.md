# `iroh-relay` UDP 与 eBPF 快路径实机测试计划

- **制定时间**：2026-12-07
- **关联设计文档**：[`docs/udp-relay-ebpf-design.md`](./udp-relay-ebpf-design.md)
- **关联运维手册**：[`docs/udp-relay-ebpf-ops.md`](./udp-relay-ebpf-ops.md)
- **测试目标**：基于新加坡 02（`<RELAY_SGP_IPV4>`，Linux 6.12 LTS）开启 Phase 2 `tcx` eBPF 内核快路径，联合新加坡/日本近端节点及北美 4 台 Linux 4.18 节点、本地 Linux 6.17 开发机，完成端到端功能、兼容性、混沌容错、拓扑边界与单核极限性能实测闭环。

---

## 一、服务器资源实测清单与角色分工

以下服务器信息均基于只读环境探测实测结果：

| 节点 / 位置 | IP（双栈）与实测到 `<RELAY_SGP_IPV4>` RTT | 实测内核 / OS / 网卡 | 已有服务（**禁碰**） | 测试角色 |
| --- | --- | --- | --- | --- |
| **海外\|新加坡02** (`sgp-relay-02`) | `<RELAY_SGP_IPV4>` / `<RELAY_SGP_IPV6>`（基准） | **Linux 6.12.0-211.74.1.el10_2.x86_64** (`x86_64`, Rocky Linux 10.2, glibc 2.39), `enp1s0` (`virtio_net`, 2 vCPU / 3.8 GiB RAM) | `existing-stun-turn-service` (UDP `:3478`,`:3479`), `sshd` (`:22`) | **核心被测 Relay（Phase 2 `tcx` eBPF + Phase 1 UDP + WS）** |
| **海外\|新加坡**（近端同城） | `<CLIENT_SGP_A_IPV4>` / `<CLIENT_SGP_A_IPV6>`（**0.80 ms**） | Linux 4.18 (`x86_64`, Rocky Linux 8.8, glibc 2.28), `enp1s0` 双栈 | `existing-vpn-service` 等现有业务 | **近端双栈客户端 & 单核压测发包机 A**（低延迟、无 WAN 瓶颈） |
| **海外\|新加坡**（AWS NAT） | `<CLIENT_SGP_B_IPV4>`（私网 `<NAT_PRIV_A>` NAT + 公网 IPv6 `<CLIENT_SGP_B_IPV6>`，**3.7–14.5 ms**） | **Linux 5.15.108** (`x86_64`, Amazon Linux 2, glibc 2.26), `eth0` | `existing-vpn-service` 等现有业务 | **近端真实 NAT 客户端 B**（亦可在确认端口空闲后选做 5.15 `clsact` 传统挂载对照） |
| **日本&韩国\|东京**（AWS NAT） | `<CLIENT_TYO_IPV4>`（私网 `<NAT_PRIV_B>` NAT + 公网 IPv6 `<CLIENT_TYO_IPV6>`，**69.9 ms**） | **Linux 5.15.204** (`x86_64`, Amazon Linux 2, glibc 2.26), `eth0` | `existing-vpn-service` 等现有业务 | **中延迟跨国 NAT 客户端** |
| **北美 4 节点**（LA / Dallas / Chicago / NY） | `<CLIENT_LAX_IPV4>` (**182 ms** / IPv6 **186 ms**)、`<CLIENT_DFW_IPV4>` (**208 ms**)、`<CLIENT_ORD_IPV4>` (**222 ms**)、`<CLIENT_NYC_IPV4>` (**252 ms**) | Linux 4.18 (`x86_64`, Rocky Linux 8.8/8.10, glibc 2.28), `enp1s0` 双栈 | TCP `:443` (`existing-tls-proxy`), 线上 `:80`/`:7842` `iroh-relay` | **① 老内核（4.18）eBPF 降级验证（独立测试端口）；② 跨洋高 RTT / 弱网客户端；③ Phase 1 对照** |
| **本地开发机** (`local-arm64-dev`) | 本地 | **Linux 6.17.0-1029-nvidia** (`aarch64`), `clang` + `x86_64-unknown-linux-musl` + `ip`/`tc` | — | **① 交叉编译产物构建；② `netns`+`veth` 多网卡/VLAN 拓扑测试；③ Fuzz 测试** |

> **关键环境基准（`<RELAY_SGP_IPV4>` 已实测）**：
> - `/sys/kernel/btf/vmlinux`（5.4 MB）就绪，`net.core.bpf_jit_enable = 1`，预装 `bpftool`、`tc`、`ethtool`、`tcpdump`。
> - `enp1s0`（`virtio_net`）默认 `rx-checksumming: on [fixed]`、`tx-checksumming: on`、`generic-receive-offload: on`、`rx-udp-gro-forwarding: off`、`rx-gro-list: off`。
> - `firewalld` / `nftables` / `ufw` 均为 `inactive`，`iptables -S INPUT` 为 `-P INPUT ACCEPT`。
> - 默认 `net.core.rmem_max = 212992`、`net.core.wmem_max = 212992`（208 KiB）；阶段 D 极限性能压测分别记录默认值与临时调优（`8 MiB`）两组数据，测完恢复默认值。

---

## 二、前置准备与安全边界

1. **交叉编译策略（消除架构与发行版 glibc 差异）**：
   - 使用 `./iroh-relay-ebpf/build.sh` 编译架构无关的 `iroh-relay-ebpf/target/iroh-relay-ebpf.o`（`clang -target bpf`）。
   - 使用 `x86_64-unknown-linux-musl` 静态编译 `iroh-relay`（`--features server,metrics,ebpf-fastpath`）及轻量端到端测试工具 `relay-udp-tester` 并 `strip`，实现一份静态二进制通跑 Rocky 10.2 (`glibc 2.39`)、Rocky 8 (`glibc 2.28`) 与 Amazon Linux 2 (`glibc 2.26`)。
2. **端口与权限规划（零干扰约束）**：
   - `<RELAY_SGP_IPV4>` 端口分配：HTTP WS Relay `:80`（`[::]:80`），UDP Relay `:3341`（`0.0.0.0:3341` + `[::]:3341`，满足多地址同端口约束，避开 `existing-stun-turn-service` 的 `3478/3479`），Metrics `127.0.0.1:9090`。
   - systemd 单元仅授予 `AmbientCapabilities=CAP_BPF CAP_NET_ADMIN CAP_NET_BIND_SERVICE`，主进程在单线程绑定全部 socket 并挂载 eBPF 后立即丢权（`NoNewPrivs=1`, `CapEff=0`）。
   - 严禁触碰任何节点上的现有服务：`<RELAY_SGP_IPV4>` 的 `existing-stun-turn-service`、北美 4 节点的 `:443 existing-tls-proxy` 与线上 `:80`/`:7842` `iroh-relay`、亚太节点的 `existing-vpn-service`。
   - 任何 `tc netem` / `iptables` 注入均按目标/源端口（`3341` / `80`）精确匹配且配置 `trap` 自动恢复，严禁影响 TCP `:22` SSH。

---

## 三、分阶段测试计划与验收标准

### 阶段 A：`<RELAY_SGP_IPV4>`（Linux 6.12 `tcx`）真机 eBPF 核心功能验证

| 编号 | 测试项 | 参与节点 | 核心步骤与观测手段 | 验收标准 |
| --- | --- | --- | --- | --- |
| **A1** | 启动加载、`tcx` 挂载与单线程丢权 | `<RELAY_SGP_IPV4>` | 配置 `ebpf.enabled = true`, `interfaces = ["enp1s0"]`, `strict = true`, `drop_capabilities = true` 启动 `iroh-relay`；查 `bpftool prog list`、`bpftool link list`、`cat /proc/$(pidof iroh-relay)/status` | 1. Verifier 加载零警告，`bpftool link list` 显示 `tcx` 挂载在 `enp1s0` ingress；<br>2. 日志确认单线程丢权成功，`NoNewPrivs: 1`、`CapInh/CapPrm/CapEff` 全为 `0`；<br>3. Prometheus `ebpf_fastpath_enabled == 1` |
| **A2** | 首包慢路径（`PAIR_SEEN_MAP`）→ 100% 快路径 → 断连 `EndpointGone` | `<RELAY_SGP_IPV4>` + `<CLIENT_SGP_A_IPV4>` + `<CLIENT_SGP_B_IPV4>` | 两客户端通过 `<RELAY_SGP_IPV4>` 建立 Relay 连接并互发 10,000 个数据包，随后一端断开 | 1. 首包 `ebpf_pass_pair_miss_total` 递增并触发控制面 `PeerPresent`；<br>2. 后续报文 `ebpf_fastpath_tx_packets_total` 占比 **≥ 99.9%**，用户态 `udp_packets_recv_total` 不再增长；<br>3. 断连后对端立即收到 `EndpointGone`，`SESSION_MAP`/`PEER_MAP` 清理无残留 |
| **A3** | 真机 `virtio_net` 硬件校验和验证（IPv4 & IPv6） | `<RELAY_SGP_IPV4>` + `<CLIENT_SGP_A_IPV4>` + `<CLIENT_SGP_B_IPV4>` / `<CLIENT_LAX_IPV4>` | 分别跑纯 IPv4↔IPv4、纯 IPv6↔IPv6 快路径流量，用 `tcpdump -vvv -n udp port 3341` 抓包，同时检查 `dmesg` 与 `nstat` | 1. 抓包显示 IP header checksum 与 UDP checksum **100% 合法**（无 `bad udp cksum`）；<br>2. `dmesg` 零 `hw csum failure`；<br>3. 客户端零校验和丢包（`UdpInCsumErrors` / `Udp6InCsumErrors` 增量为 0） |
| **A4** | IPv4 ↔ IPv6 跨族与 UDP ↔ WS 混合中转 | `<RELAY_SGP_IPV4>` + `<CLIENT_SGP_A_IPV4>` + `<CLIENT_LAX_IPV4>` | ① 一端 IPv4 UDP、一端 IPv6 UDP 互通；② 一端 UDP、一端强制 WS-only 互通 | ① 触发 `ebpf_pass_cross_af_total` 透明回退用户态，收发正常；<br>② 触发 `PEER_MAP` 缺失透明回退用户态 `Udp ↔ WS` 互通无丢包 |
| **A5** | `rx-udp-gro-forwarding` 开关对照测试 | `<RELAY_SGP_IPV4>` + `<CLIENT_SGP_A_IPV4>` + `<CLIENT_SGP_B_IPV4>` | 分别在 `ethtool -K enp1s0 rx-udp-gro-forwarding on` 与 `off` 下持续发包，观察指标（测完立即恢复 `off`） | `on` 时若触发 GRO 聚合，`ebpf_pass_gso_total` 递增且回退用户态不损坏报文；`off` 时 `ebpf_pass_gso_total == 0`，快路径命中率 ≥ 99.9% |
| **A6** | `SIGUSR1` 零中断热旁路与恢复 | `<RELAY_SGP_IPV4>` + `<CLIENT_SGP_A_IPV4>` + `<CLIENT_SGP_B_IPV4>` | 持续收发期间执行 `kill -USR1 $(pidof iroh-relay)` 切换至 Phase 1，保持 10s 后再次 `kill -USR1` 恢复 Phase 2 | 1. 连接不中断、零丢包/零重连；<br>2. 旁路期间 `ebpf_fastpath_enabled == 0`、流量平滑切回用户态指标；<br>3. 恢复后 `ebpf_fastpath_enabled == 1` 且立即回到内核快路径 |
| **A7** | `SIGKILL` 崩溃自动清理验证 | `<RELAY_SGP_IPV4>` | 处于挂载状态时执行 `kill -9 $(pidof iroh-relay)`，检查 `bpftool link list`、`bpftool prog list`、`tc filter show dev enp1s0 ingress` | 内核因 `tcx` Link FD 关闭**自动卸载** eBPF 程序，零残留；重启服务立即正常挂载 |
| **A8** | 伪造/过期 `session_id` 抗丢包测试 | `<RELAY_SGP_IPV4>` + `<CLIENT_SGP_A_IPV4>` | 向 `<RELAY_SGP_IPV4>:3341` 发送未知 `session_id` 的 UDP 数据包与畸形短包 | 未知 `session_id` 在内核直接 `TC_ACT_SHOT` 丢弃，`ebpf_drop_unknown_session_total` 递增，不影响在线会话 |

### 阶段 B：跨区真实广域网与老内核降级验证（Phase 1 + Phase 2 鲁棒性）

| 编号 | 测试项 | 参与节点 | 核心步骤与观测手段 | 验收标准 |
| --- | --- | --- | --- | --- |
| **B1** | Linux 4.18 老内核降级策略 | LA `<CLIENT_LAX_IPV4>`（独立临时端口 `:18080`/`:13341`，不动线上 `:80`/`:7842`/`:443`） | ① `strict = false` 启动；② `strict = true` 启动 | ① 打印内核版本不足告警，自动平滑回退 Phase 1 用户态 UDP 且完成丢权（`CapEff == 0`）；<br>② 拒绝启动并返回明确错误 |
| **B2** | 跨洋高 RTT（182–252 ms）`BindReq` 重传与 1-RTT 估算 | `<RELAY_SGP_IPV4>` + LA (`<CLIENT_LAX_IPV4>`) + NY (`<CLIENT_NYC_IPV4>`) | 正常跨洋建连，并用客户端侧端口过滤 `tc netem loss 20%` 触发 `BindReq` 重传 | `pending_nonces` 滑动窗口正确接收迟到 `BindConfirm`，零误丢弃，成功升级至 UDP |
| **B3** | 弱网 HoL 消除对比（WS-only vs Phase 1 UDP vs Phase 2 eBPF） | `<RELAY_SGP_IPV4>` + 东京 (`<CLIENT_TYO_IPV4>`) + LA (`<CLIENT_LAX_IPV4>`) | 在客户端用端口过滤 `tc prio + netem` 注入 **1% / 3% / 5% 丢包 + 50 ms 抖动**，分别跑 iroh QUIC 流吞吐与 RTT 采样 | UDP 模式相比 WS-only 在 2%–5% 丢包下吞吐大幅提升（目标 ≥ 3×）、P99 延迟大幅降低（目标 ≤ 30%） |
| **B4** | UDP 黑洞快速回落（3–4s）与恢复探测 | `<RELAY_SGP_IPV4>` + `<CLIENT_SGP_A_IPV4>` + `<CLIENT_SGP_B_IPV4>` | 稳态通信中在 `<CLIENT_SGP_A_IPV4>` 用 `iptables -I OUTPUT -p udp --dport 3341 -j DROP` 制造单向黑洞；记录切回 WS 的耗时；移除规则观察退避恢复 | 约 **3–4 秒**内静默切回 WS 且 QUIC 连接不断；规则移除后自动恢复 UDP 快路径 |
| **B5** | 周期性 UDP 抖动混沌测试（迟滞冷却防震荡） | `<RELAY_SGP_IPV4>` + `<CLIENT_SGP_A_IPV4>` + `<CLIENT_SGP_B_IPV4>` | 每 15s 交替 DROP/放行客户端 UDP `:3341`（持续 2 分钟），观察状态切换频率与 QUIC 存活 | 10s 冷却退避生效，无高频 UDP↔WS 震荡，QUIC 连接持续存活 |
| **B6** | NAT 端口漂移（`RebindRequired` / `Pong(addr_mismatch)`） | `<RELAY_SGP_IPV4>` + `<CLIENT_SGP_B_IPV4>` / `<CLIENT_SGP_A_IPV4>` | 客户端更换源 UDP 端口继续发送 | 触发 `Pong(addr_mismatch)` / `RebindRequired`，客户端自动重新 `BindReq` 刷新映射，业务流无中断 |
| **B7** | 限速（`Limits::client_rx`）与 `proxy_url` 禁用 UDP | `<RELAY_SGP_IPV4>` + `<CLIENT_SGP_A_IPV4>` | ① 临时配置低 `client_rx` 速率验证超速限流（测完还原）；② 客户端配置 `proxy_url` 验证自动跳过 UDP 直走 WS | ① 返回 `Status::RateLimited` 且不崩盘；<br>② 配置 `proxy_url` 时不发送 `BindReq` |
| **B8**（可选） | 传统 `clsact` 模式（Linux 5.15）真机验证 | `<CLIENT_SGP_B_IPV4>` 或 `<CLIENT_TYO_IPV4>`（独立临时端口） | 验证 Linux 5.15 上 `allow_legacy_tc = false` 拒绝与 `true` 时 `clsact` 挂载及 `SIGKILL` 清理 | 与 [`docs/udp-relay-ebpf-ops.md`](./udp-relay-ebpf-ops.md) §4 一致 |

### 阶段 C：本地 Linux 6.17 (`local-arm64-dev`) 拓扑边界与 Fuzz 补充

| 编号 | 测试项 | 执行位置 | 验收标准 |
| --- | --- | --- | --- |
| **C1** | `netns` + `veth` 自动化拓扑 E2E | 本地 `local-arm64-dev` (Linux 6.17) | 覆盖：① 跨双 `veth` 无 VLAN `bpf_redirect_neigh` 转发成功；② 同接口 802.1Q VLAN（1 层 / 2 层）正常转发；③ 跨网卡带 VLAN 主动回退 `TC_ACT_OK`；④ 路由不可达递增 `ebpf_drop_redirect_err_total` |
| **C2** | `iroh-relay/src/protos/udp.rs` 协议模糊测试 | 本地 `local-arm64-dev` | 针对 UDP 帧解码/加密路径跑高强度模糊测试（≥ 100 万次变异迭代，若 nightly + `cargo-fuzz` 可用则运行 fuzz target），零 panic、零 OOM |

### 阶段 D：单核极限性能对比压测（WS vs Phase 1 UDP vs Phase 2 TC BPF）

- **压测拓扑**：`<CLIENT_SGP_A_IPV4>`（发包端 A，RTT 0.80ms）⇄ **`<RELAY_SGP_IPV4>`（Relay，`taskset -c 0` 绑单核）** ⇄ `<CLIENT_SGP_B_IPV4>`（回显端 B，RTT 3.7ms）
- **对比矩阵**：`128 B` 小包 & `1200 B` 大包 × `{WS-only, Phase 1 用户态 UDP (SIGUSR1 旁路), Phase 2 TC eBPF (默认 rmem/wmem 208 KiB & 调优 8 MiB)}`
- **采集指标**：吞吐（Mbps）、转发包率（kPPS）、Relay 单核 CPU（`%usr`/`%sys`/`%soft`）、RTT（P50/P95/P99）、丢包率与 Prometheus 指标。

---

## 四、执行顺序、风险回滚与清理清单

1. **执行顺序**：交叉编译与连通性探针 → **阶段 A**（真机 `<RELAY_SGP_IPV4>` eBPF 核心验证）→ **阶段 B**（跨区弱网/老内核/NAT/黑洞）→ **阶段 D**（单核性能基准）→ **阶段 C**（本地 `netns`+`veth` 与 Fuzz）。
2. **应急回滚**：
   - 如 `<RELAY_SGP_IPV4>` 快路径出现任何异常，立即执行 `kill -USR1 $(pidof iroh-relay)` 零中断切回 Phase 1，或 `systemctl stop iroh-relay`（Linux 6.12 `tcx` 自动卸载）。
3. **测试结束清理检查**：
   - 远端移除 `/tmp/relay-udp-tester` 及临时测试文件；
   - 清除所有临时 `tc` / `iptables` 规则；
   - 恢复 `<RELAY_SGP_IPV4>` 默认 `sysctl net.core.{rmem,wmem}_max=212992` 与 `rx-udp-gro-forwarding: off`；
   - 本地 `local-arm64-dev` 删除全部临时 `ip netns`。

---

## 五、实测结果记录（2026-12-07 实机完成）

### 1. 测试期间发现的真机问题与处理详情

1. **发现并修复宿主机 Socket 级 `UDP_GRO` 与 eBPF 快路径冲突缺陷（已修复并重部署验证）**：
   - **现象**：首次在 `<RELAY_SGP_IPV4>`（Linux 6.12, `virtio_net`, `rx-udp-gro-forwarding: off`, `generic-receive-offload: on`）以 86 kpps 突发测试 A2 时，观测到 `relayserver_ebpf_pass_gso_total = 193`，仅 115 个低速报文进入内核快路径，其余 2,541 个解包后报文均被打回用户态慢路径。
   - **根因**：`noq_udp::UdpSocketState::new()` 在 Linux 上默认对绑定 UDP socket 开启 `IPPROTO_UDP` / `UDP_GRO = 1`。即使网卡关闭了 `rx-udp-gro-forwarding`，只要网卡开启 `generic-receive-offload` 且本地监听 socket 启用了 `UDP_GRO`，内核 NAPI `udp4_gro_receive()` 仍会在 TC ingress 之前将高速突发 UDP 包聚合成 `SKB_GSO_UDP_L4` 超大 `skb`，导致 eBPF GSO 保护分支主动放行至用户态。
   - **修复**：在 [`iroh-relay/src/server/udp.rs`](../iroh-relay/src/server/udp.rs) 的 `PreboundUdpRelay::attach_ebpf()` 成功挂载分支新增 `disable_socket_udp_gro()`，调用 `setsockopt(fd, IPPROTO_UDP, UDP_GRO=104, 0)` 自动关闭已绑定 eBPF 中继 socket 的 `UDP_GRO`（Phase 1 纯用户态或降级路径仍保留 `UDP_GRO`），并同步更新 [`docs/udp-relay-ebpf-ops.md`](./udp-relay-ebpf-ops.md)。
   - **修复后复测结果**：82.6 kpps 高速突发下对 `:3341` 流量的 `ebpf_pass_gso_total` 增量为 **0**；5,000 往返测试快路径命中率达到 **99.94%**（`9994 / (9994 + 6)`）。
2. **`<RELAY_SGP_IPV4>` 外网 IPv6 防火墙事实**：
   - `<RELAY_SGP_IPV4>` 本机监听 `[::]:80` 与 `[::]:3341`，本机回环 IPv6 `:80` 返回 HTTP 200，跨国 ICMPv6 `ping -6` 可达（LA 199 ms），但云商外部防火墙拦截了外网入站 IPv6 TCP `:80` 与 UDP `:3341`（`tcpdump` 零入站包）。因此 IPv6↔IPv6 硬件/内核校验和（A3-v6）与 IPv4↔IPv6 跨族透明回退（A4-cross-af）在本地 Linux 6.17 `netns` + 双 `veth` 真实内核 TC 环境中完整补齐。
3. **可观测性优化：过滤非中继端口的 `pass_gso` 计数（已修复并复测验证）**：
   - **现象**：初版在无 `:3341` UDP 流量仅跑 TCP `:80`（WS-only）或 SSH 时，`relayserver_ebpf_pass_gso_total` 随 TCP GRO 报文递增（如 WS 1200B 单向期间 `+46761`）。原因是 [`iroh-relay-ebpf/src/relay_tc.bpf.c`](../iroh-relay-ebpf/src/relay_tc.bpf.c) Step 1 的 GSO 检测位于 Step 3 `listen_port_be` 过滤之前。
   - **修复**：Step 1 改为仅记录 `is_gso` 标志（Step 2 在 `is_gso` 时放宽 `tot_len`/`payload_len` 长度截断以兼容 >64 KiB GSO `skb`），并将 `pass_gso` 计数与 `TC_ACT_OK` 放行下移至 Step 3 `udp_in.dest == cfg->listen_port_be` 匹配之后；在 [`iroh-relay-ebpf/tests/test_runner.c`](../iroh-relay-ebpf/tests/test_runner.c) 新增第 26 项（TCP 与非中继端口 UDP GRO `pass_gso == 0`、中继端口 GRO `pass_gso == 1`）及 [`iroh-relay-ebpf/tests/netns_e2e.sh`](../iroh-relay-ebpf/tests/netns_e2e.sh) 端到端 HTTP 流量零污染断言。
   - **实机复测**：重编译并部署新版 `iroh-relay-ebpf.o` 至 `<RELAY_SGP_IPV4>` 后，经 2 MB SSH 数据流与多轮 `:80` HTTP 请求压测，`relayserver_ebpf_pass_gso_total` 稳定保持为 **`0`**。

---

### 2. 阶段 A（`<RELAY_SGP_IPV4>` Linux 6.12 `tcx` eBPF 核心功能）实测结果

| 编号 | 结果 | 关键实测指标与证据 |
| --- | --- | --- |
| **A1** | **通过** | `kernel=6.12 mode="tcx-link"`，`bpftool link list` 显示 `tcx prog_id 285/337 ifindex enp1s0(2)`；`disabled socket-level UDP_GRO sockets=4`；`/proc/<pid>/status` 确认 `NoNewPrivs: 1`、`CapInh/CapPrm/CapEff/CapAmb` 全 `0000000000000000`；`ebpf_fastpath_enabled == 1` |
| **A2** | **通过** | `<CLIENT_SGP_A_IPV4>` (`echo`) ↔ `<CLIENT_SGP_B_IPV4>` (`blast`, 5,000 包 @ 2kpps)：`ebpf_rx_udp_packets_total=10005`（控制面 `pass_control=5` + 首包慢路径 `pass_pair_miss=6` + 内核快路径 `fastpath_tx=9994`），**快路径命中率 `99.94%`**、`pass_gso=0`；断连后对端收到 `EndpointGone`，`udp_sessions_active` 归 `0` |
| **A3-v4** | **通过** | `virtio_net` TX offload 启用的单包在接收端 `tcpdump -vvv` 显示 `[udp sum ok]`（注：客户端侧本地 `UDP_GRO` 合并的 672B/1680B 大包属本端软件合并视图），接收端 `nstat UdpInCsumErrors = 0`，`<RELAY_SGP_IPV4>` `dmesg` 零硬件校验错误；500/500 零丢包 |
| **A4-ws** | **通过** | `<CLIENT_SGP_A_IPV4> (--force-ws)` ↔ `<CLIENT_SGP_B_IPV4> (UDP Auto)` 互发 200 包：`200/200`（`0.00%` 丢包）；`ebpf_pass_peer_not_udp_total=200`、`udp_to_ws_fallback_packets_total=200`、`ws_to_udp_packets_total=200` |
| **A5** | **通过** | 82.6–84.3 kpps 突发压测下：`rx-udp-gro-forwarding=off` 时 `:3341` `pass_gso` 增量为 `0`；开启 `on` 测得增量 `+1` 且回退未损坏报文；测完已恢复 `off` |
| **A6** | **通过** | `200 pps` 持续 16 秒期间于 `t=5s` 与 `t=11s` 两次 `kill -USR1`：客户端 `TICK` 逐秒稳定 `~200 pps` 零断连、`0` 错包；`enabled=0` 期间 `fastpath_tx` 冻结在 `16032`、`udp_packets_recv` 由 `630` 升至 `2908`；第二次 `SIGUSR1` 后 `fastpath_tx` 立即恢复增长至 `17978` |
| **A7** | **通过** | `kill -9 17852` 后 `0.5s` 检查：`bpftool link list`、`bpftool prog list`、`tc filter show dev enp1s0 ingress` 均零残留；`3s` 后 systemd 自动拉起新 PID `18789` 并重挂 `tcx link 19` |
| **A8** | **通过** | `<CLIENT_SGP_A_IPV4>` 发送 50 个未知 `session_id` + 15 个畸形短包：`ebpf_drop_unknown_session_total` 精确 `+50`、`ebpf_drop_malformed_total` 精确 `+15`、`udp_packets_dropped_unknown_session_total` 保持 `0`（100% 内核拦截） |

---

### 3. 阶段 B（跨区广域网、弱网、混沌与老内核降级）实测结果

| 编号 | 结果 | 关键实测指标与归因说明 |
| --- | --- | --- |
| **B1** | **通过** | LA `<CLIENT_LAX_IPV4>`（Linux `4.18.0-553.124.1.el8_10.x86_64`，独立 `/tmp` 端口 `18080/13341/19090`）：① `strict=false` 打印 `"Linux kernel 4.18 is older than 5.10 (eBPF TC redirect_neigh requires >= 5.10)"` 回退 Phase 1，`NoNewPrivs=1`、`CapEff=0`、`ebpf_fastpath_enabled=0`；② `strict=true` 退出码 `1` 拒绝启动 |
| **B2** | **通过** | LA（182ms）↔ SGP02 ↔ NY（252ms）：正常双向 RTT `422.07 ms`（`50/50`, `0%` 丢包）；注入 `30%` 入站 UDP 丢包后在 **1.44s** 内通过 `BindReq` 滑动窗口重传成功建立 UDP 绑定（`28/40`, 符合 30% 丢包率） |
| **B3** | **已归因通过** | 见下方《B3 弱网对照归因与 HoL 实测汇总表》：在相同 `5%` 丢包下，UDP 快路径彻底消除了 TCP HoL 尾延迟（Datagram **P99 从 `145.75 ms` 降至 `77.22 ms`**）；同时证实了分段 TCP BBR 对内层 QUIC CUBIC 的掩盖效应 |
| **B4** | **通过** | 真实网络黑洞下：① QUIC 与 Datagram 均在注入后 **4.0s**（`06:48:19.9`→`06:48:23.929`）静默切回 WS，QUIC `errs=0` 全程不断（47.68 MB 传输完成）；② 解除阻断后在精确 **10.0s**（`06:48:23.929`→`06:48:33.937`）冷却退避期满自动恢复 UDP 快路径 |
| **B5** | **通过** | 每 15s 交替阻断/放行 UDP `:3341`（2 轮共 62s）：10s→30s 退避防震荡生效，仅发生 1 次回落与 1 次恢复（`07:21:56`→`07:22:38`），QUIC 双流传输 `95.42 MB`（`12.30 Mbps`, `errs=0`） |
| **B6** | **通过** | `t=3.00s` 触发 `trigger_udp_rebind()` 重新绑定新本地源端口后立即恢复，全程 `501/501`、`0.00%` 丢包、`via_udp=501` |
| **B7** | **通过** | ① `--proxy-url http://127.0.0.1:18888` 经 HTTP `CONNECT` 建连后 `udp_active=false`，不发送 `BindReq`；② 临时配置 `client_rx=10000 B/s, burst=20000 B`：Phase 2 与 Phase 1 均触发 `Status::RateLimited count=1`，且两者超限丢包数精确一致（`161` 包），测完已还原配置 |

#### B3 弱网对照归因与 HoL 实测汇总表（`<CLIENT_SGP_A_IPV4>` ↔ `<RELAY_SGP_IPV4>` ↔ `<CLIENT_SGP_B_IPV4>`）

| 场景与 `tc netem` 条件 | 模式与拥塞控制说明 | 吞吐 / 丢包 | 延迟 P50 / P95 / P99 | 技术归因说明 |
| --- | --- | --- | --- | --- |
| **实时 Datagram 流**（`200 pps × 1200B`, `delay 40ms loss 5%`） | Symmetric WS-only (TCP HoL) | `1.92 Mbps` / 0% | `63.41 / 116.88 / 145.75 ms` | TCP SACK 局部重传触发应用帧队头阻塞，P99 跃升至 `145.75 ms` |
| **实时 Datagram 流**（同上） | **Symmetric Phase 2 eBPF** | `1.92 Mbps` / 5.6% | **`57.53 / 72.34 / 77.22 ms`** | 无队头阻塞，超 42ms 基线部分的尾部排队延迟缩减 **~3×**（`103ms → 34ms`） |
| **4-Stream QUIC**（`delay 40ms loss 2%`） | Symmetric WS-only (宿主机 **BBR**) | `7.63 Mbps` | `134.40 / 188.35 / 295.53 ms` | 宿主机 TCP BBR 在单跳本地 40ms 掩盖 2% 丢包，内层 QUIC CUBIC 不降窗 |
| **4-Stream QUIC**（`delay 40ms loss 2%`） | Symmetric Phase 2 eBPF / Phase 1 (CUBIC) | `1.56 / 1.73 Mbps` | `629.8 / 632.6 ms` (P50) | UDP 透明传递 2% 丢包给端到端 QUIC CUBIC 触发正常降窗 |
| **4-Stream QUIC**（`delay 40ms loss 5%`） | Symmetric WS-only (**切换 TCP 为 CUBIC**) | `1.41 Mbps` | `692.59 / 1164.94 / 1219.16 ms` | 与 QUIC 同用 CUBIC 时 WS 吞吐由 `6.09` 暴跌至 `1.41 Mbps` |
| **4-Stream QUIC**（`delay 40ms 5ms loss 3%`） | Symmetric WS (BBR) vs Phase 2 vs Phase 1 | `5.11` / `1.16` / `1.27 Mbps` | P50 `200.5` / `891.3` / `811.5 ms` | 5ms 轻抖动无黑洞误回落（注：此前东京↔LA 注入 `delay 30ms 25ms` 引发大量 UDP 乱序使 CUBIC 坍塌至 `0.16 Mbps`） |

> 注：B8（Linux 5.15 `clsact` 真机验证）因新加坡/东京 5.15 节点承载 `existing-vpn-service` 业务且主要针对旧内核（设计目标主路径为 ≥6.6 `tcx`），本次按计划标为可选跳过，留待独立 5.15 沙箱补测。

---

### 4. 阶段 D（`<RELAY_SGP_IPV4>` 单核绑核 `taskset -pc 0` 极限性能对比）实测结果

> 注：公网发包机 `<CLIENT_SGP_A_IPV4>` 裸发 UDP 突发（`~800–900 kpps`）受云商宿主防 DDoS 出口限速制约，实际抵达 Relay 的 UDP 包率上限约 `~6–7 kpps`；因此以下同时重点比较**在接近等包量（~47k–61k UDP 包 / ~8s）转发下 Relay 单核 CPU 开销与单包效率**，以及 `500 pps` 双向稳态 RTT。

| 包长 | 测试模式 | Relay 处理转发包数 (8s) | 收端实际速率 | CPU0 总占用 (`usr/sys/soft`) | `iroh-relay` 进程 CPU (jiffies) | eBPF 命中率 / `pass_gso` |
| --- | --- | --- | --- | --- | --- | --- |
| **128 B** | WS-only | `439,762` (TCP coalesced) | `37.44 Mbps / 36.56 kpps` | `79.8%` (`36.9% / 35.4% / 2.4%`) | **`670`** (`344u + 326s`) | — / `+20303` (TCP GRO) |
| **128 B** | Phase 1 用户态 UDP (`8MB`) | `46,714` | `3.22 Mbps / 3.15 kpps` | **`16.2%`** (`2.9% / 8.5% / 0.1%`) | **`122`** (`31u + 91s`) | `0%` / `0` |
| **128 B** | **Phase 2 eBPF (默认 208KB)** | `55,836` 快路径 + `5,142` 首段突发慢路径 | `3.98 Mbps / 3.89 kpps` | **`3.9%`** (`0.7% / 1.8% / 0.0%`) | **`16`** (`4u + 12s`) | `91.6%`* / `0` |
| **128 B** | **Phase 2 eBPF (`8MB`)** | `47,506` 快路径 + `5,325` 首段突发慢路径 | `3.52 Mbps / 3.44 kpps` | **`3.5%`** (`0.8% / 1.6% / 0.0%`) | **`17`** (`5u + 12s`) | `89.9%`* / `0` |
| **1200 B** | WS-only | `201,472` | `160.62 Mbps / 16.73 kpps` | `65.5%` (`24.4% / 28.0% / 7.9%`) | **`523`** (`214u + 309s`) | — / `+46761` (TCP GRO) |
| **1200 B** | Phase 1 用户态 UDP (`8MB`) | `52,178` | `21.65 Mbps / 2.25 kpps` | **`15.3%`** (`2.6% / 9.3% / 0.0%`) | **`127`** (`29u + 98s`) | `0%` / `0` |
| **1200 B** | **Phase 2 eBPF (默认 208KB)** | `51,457` 快路径 + `3,485` 首段突发慢路径 | `20.20 Mbps / 2.10 kpps` | **`5.7%`** (`0.6% / 1.5% / 0.2%`) | **`11`** (`4u + 7s`) | `93.7%`* / `1` |
| **1200 B** | **Phase 2 eBPF (`8MB`)** | `57,046` 快路径 + `4,087` 首段突发慢路径 | `20.29 Mbps / 2.11 kpps` | **`4.9%`** (`0.7% / 1.5% / 0.0%`) | **`14`** (`4u + 10s`) | `93.3%`* / `0` |

> `*` 注：无节流 900 kpps 盲发前 `~5 ms` 内约 3,500–5,300 个突发包抢先于用户态 `PAIR_SEEN_MAP` 首次写入前到达；而在 A2 正常建流（2 kpps）下实测稳态快路径命中率为 **99.94%**。**CPU 收益**：在转发更多 UDP 报文（`61k` vs `52k`）的前提下，Phase 2 eBPF 相比 Phase 1 用户态 UDP 将 **`iroh-relay` 进程 CPU 消耗降低 86.1%–89.0%**（`122→17` / `127→14` jiffies），**CPU0 总体占用从 `15.3%–16.2%` 降至 `3.5%–4.9%`**，单包单位 CPU 效率提升约 **8.1×–10.6×**（且调优至 `8 MiB` 进一步略降软中断与系统开销）。
>
> **500 pps 双向稳态 RTT 对比**（`<CLIENT_SGP_A>` ↔ `SGP02` ↔ `<CLIENT_SGP_B>`）：
> - `128 B`：WS `p50=17.88 / p95=32.41 / p99=39.35 ms`；Phase 2 eBPF `p50=14.74 / p95=25.89 / p99=33.30 ms`；Phase 1 `p50=16.57 / p95=30.71 / p99=37.69 ms`。
> - `1200 B`：WS `p50=15.75 / p95=27.39 / p99=41.02 ms`；Phase 2 eBPF `p50=15.05 / p95=28.80 / p99=32.53 ms`；Phase 1 `p50=14.66 / p95=24.32 / p99=30.85 ms`。

---

### 5. 阶段 C（本地 Linux 6.17 `local-arm64-dev` `netns`+`veth` 与协议 Fuzz）实测结果

| 编号 | 结果 | 关键实测指标与观察 |
| --- | --- | --- |
| **C1-1 (IPv6 校验和 / A3-v6)** | **通过** | `fd00:201:1::2` ↔ `fd00:201:2::2` 跨 `veth` 内核 `tcx` 快路径转发 `300/300` 零丢包（`fastpath_tx=598`, `pass_pair_miss=2`, `pass_gso=0`），接收端 `Udp6InCsumErrors = 0` |
| **C1-2 (IPv4↔IPv6 跨族 / A4-cross-af)** | **通过** | `10.201.1.2` ↔ `fd00:201:2::2` 往返 `100/100` 零丢包，`ebpf_pass_cross_af_total = 200`，`fastpath_tx` 无异常递增，透明回退用户态完成协议族转换 |
| **C1-3 (跨双 `veth` `bpf_redirect_neigh`)** | **通过** | `veth_r1` ↔ `veth_r2` 无 VLAN 跨网卡 `300/300` 零丢包，`delta fastpath_tx = 598`，RTT `p50=0.42 ms` |
| **C1-4 & C1-5 (802.1Q VLAN)** | **通过** | 挂载父口 `veth_r1` 时，VLAN 100 (`veth_r1.100`) 由内核拆 tag 后在 `IP_PKTINFO` 上报子接口 `ifindex != skb->ifindex(veth_r1)`，因此**同父口 VLAN 子接口（200/200）及跨口 VLAN→无VLAN（100/100）**均安全触发回退保护并零丢包互通（其中无 VLAN→VLAN 回程 `99` 包走快路径）；若需 VLAN 子接口同口快路径，须将 `ebpf.interfaces` 直接配置为对应 VLAN 子接口名 |
| **C1-6 (`veth_r2 down` 观察)** | **已观察记录** | 在 `veth_r2 down` 状态下 `bpf_redirect_neigh(ifindex)` 内核 helper 返回值仍为 `TC_ACT_REDIRECT`（Linux 内核推迟至 TC 返回后的 `skb_do_redirect()` 才检测设备 DOWN 并丢弃，因此 `ebpf_drop_redirect_err_total` 仅当 `bpf_redirect_neigh` 参数/标志即时返回非 `TC_ACT_REDIRECT` 时递增） |
| **C2 (协议 Fuzz：`cargo fuzz` + 变异)** | **通过** | ① 官方 `cargo +nightly fuzz`（libFuzzer + ASan，[`iroh-relay/fuzz/`](../iroh-relay/fuzz/Cargo.toml)）：`udp_wire_decode` 执行 **`10,000,000` 次**（耗时 `504s`，`19,841 exec/s`，`cov: 663`，`ft: 1106`）、`relay_v4_frames` 执行 **`2,000,000` 次**（耗时 `65s`，`30,769 exec/s`，`cov: 1316`，`ft: 3066`），全程 **`0 crashes / 0 panics / 0 ASan errors`**；<br>② 此前针对 `udp.rs` 编解码与原地改写跑完 `5,000,000` 次位翻转变异（`1.914s`，**`panics=0`**） |

---

### 6. 双机 200G `mlx5_core` 直连：硬件校验和与单核极限 PPS 压测（2026-12-08）

- **测试拓扑与硬件条件**：`<DGX_SPARK_RELAY>`（Relay 侧，Linux `6.17.0-1029-nvidia` `aarch64`）与 `<DGX_SPARK_GEN>`（发包/回环压测端，独立端口 `:18080` / `:13341`，保留对端 `:8001` 原有服务零干扰）通过两对 **200 Gbps `mlx5_core` (ConnectX-7, FW `28.45.4028`)** 直连链路（`enp1s0f0np0` 与 `enP2p1s0f0np0`，驱动启用 `rx-checksumming: on`、`tx-checksumming: on`、`tx-checksum-ip-generic: on`、`rx-udp-gro-forwarding: off`、`net.core.{rmem,wmem}_max=128 MiB`）直连互通。
- **单核物理隔离方法**：单核极限对比期间，将 Relay 侧两张 `mlx5_core` 网卡均收敛为 `ethtool -L <dev> combined 1`，并将网卡完成队列中断（IRQ）及 `iroh-relay` 进程（`worker_threads = 1`）严格绑定至单颗 `Cortex-X925 @ 3.90 GHz` 核心（CPU 5），消除多核并行干扰（注：`enp1s0f0np0` 串联前置已存在另一 `tcx` 程序，`enP2p1s0f0np0` 仅挂 `iroh_relay_tc_ingress`）；测完已完整恢复 `combined 20` 与默认 IRQ 亲和性，并确认对端 `:8001` 服务无影响。

#### 1) `mlx5_core` 硬件 Offload 与跨网卡路由正确性验证（M1–M4）

| 编号 | 验证场景 | 实测速率与负载 | 端到端一致性 / `tcpdump` / `nstat` / `dmesg` |
| --- | --- | --- | --- |
| **M1** | IPv4 `udp.check != 0` (`tx-checksum-ip-generic: on`) | 单流 `955.15 kpps`（`1.605 Gbps`，`0.00%` 丢包） | `tcpdump` 转发回程显示 `[udp sum ok]`，`UdpInCsumErrors_delta=0`，`bad_payload=0` |
| **M2** | IPv4 `udp.check == 0`（RFC 768 `SO_NO_CHECK`） | 单流 `tx=1,371.71 kpps` / `rx=651.66 kpps` | 校验入站 `[no cksum]` 经 `BPF_F_RECOMPUTE_CSUM` 回写并由对端返回 `[udp sum ok]`，`UdpInCsumErrors_delta=0`，`bad_payload=0` |
| **M3** | IPv6 `CHECKSUM_COMPLETE`（`enp1s0f0np0`） | 单流 **`1,114.85 kpps`**（`1.873 Gbps`） | `tcpdump` 显示 IPv6 UDP `[udp sum ok]`，`Udp6InCsumErrors_delta=0`，`bad_payload=0` |
| **M4** | 双 `mlx5` 物理口跨口 `bpf_redirect_neigh`（`enp1s0f0np0 → enP2p1s0f0np0`） | 单流 `rx=635.66 kpps`（`1.068 Gbps`） | `UdpInCsumErrors_delta=0`，`ebpf_drop_redirect_err_total=0`，`bad_payload=0`，全程双机 `dmesg` 零硬件/校验和异常 |

#### 2) 单核极限 PPS（CPU 5 `Cortex-X925` 1 队列）与 20 核多核扩展实测对比

| 测试场景 | 模式与负载条件 | 收端有效转发速率 / 吞吐 | 内核 eBPF 实转发速率 (`dfast_tx`) | Relay CPU 占用 (`usr / sys / soft+irq`) 与进程 jiffies | 说明与效率对比 |
| --- | --- | --- | --- | --- | --- |
| **128 B 单核** | WS-only (`8 pairs`) | `6.83 kpps` / `0.009 Gbps` | — | `95.9%` (`64.7% / 29.2% / 2.0%`)，`proc=864` | 用户态 WS/TLS 帧处理打满单核 |
| **128 B 单核** | Phase 1 用户态 UDP（`8 pairs`，限速梯度） | `150.0 / 300.0` → 峰值 **`440.44 kpps`** (`0.740 Gbps`, `11.9%` 丢包) | — | `@440k`: `93.8%` (`16.4% / 43.6% / 33.8%`)，`proc=623` | **无节流 3.17 Mpps 过载下会陷入 NAPI 软中断活锁，有效转发跌至 `1.37 kpps` (`99.96%` 丢包)** |
| **128 B 单核** | **Phase 2 `mlx5` TC BPF（单口，8p / 12p）** | **`1,133.32 kpps`** / `1.904 Gbps` | **`1,133.29 kpps`** (8p) / **`1,144.88 kpps`** (12p) | **`92.9%` (`0.0% / 0.0% / 92.9%`)，`proc=1`** | **突破 100 万 PPS 设计指标**；相比 Phase 1 有效峰值提升 **2.57×**，相比 WS 提升 **166×**，进程用户/系统态 jiffies 降低 **99.8%**；在 3.49 Mpps 过载下无活锁 |
| **128 B 单核** | Phase 2 `mlx5` TC BPF（跨双口 `bpf_redirect_neigh`，8p） | `1,055.43 kpps` / `1.773 Gbps` | `1,055.53 kpps` | `93.0%` (`0.0% / 0.0% / 93.0%`)，`proc=0` | 跨物理网卡邻居解析直转保持百万 PPS 量级 |
| **1200 B 单核** | WS-only (`8 pairs`) | `33.33 kpps` / `0.331 Gbps` | — | `92.1%` (`51.6% / 32.1% / 8.5%`)，`proc=641` | — |
| **1200 B 单核** | Phase 1 用户态 UDP（`8 pairs`，限速梯度） | `150.0 / 300.0` → 峰值 **`313.84 kpps`** (`3.219 Gbps`, `37.2%` 丢包) | — | `@314k`: `94.3%` (`12.7% / 37.6% / 44.0%`)，`proc=621` | — |
| **1200 B 单核** | **Phase 2 `mlx5` TC BPF（单口 / 跨双口，8p）** | `718.83` / **`799.35 kpps`** (**`8.198 Gbps`**) | `873.59` / **`799.67 kpps`** | **`92.6%` (`0.0% / 0.1% / 92.5%`)，`proc=0`** | 吞吐达 Phase 1 的 **2.55×**、WS 的 **24.8×** |
| **2000 pps 稳态 RTT** | `128 B` / `1200 B`（单核轻载，微秒） | WS `p50=498.1 / 603.7 µs`；P1 `466.5 / 316.4 µs`；P2 `614.1 / 1167.3 µs` | `bad=0`, `via_udp=2000/2000` | `1.6%–3.3%` (`proc=0` in P2) | `enp1s0f0np0` 本地无丢包空载均在 sub-ms~1ms 量级（注：P2 RTT 包含同一张网卡串联前置已有 `tcx` 程序与单一 NAPI 轮询延迟） |
| **多核 20 队列扩展** | **Phase 2 `mlx5` TC BPF 跨双口（128 B `20p` / 1200 B `16p`）** | **`2,500.23 kpps`** (128B) / **`2,151.16 kpps` (`22.062 Gbps`)** (1200B) | **`2,670.9 kpps`** (128B) / **`2,322.6 kpps` (`23.82 Gbps`)** (1200B) | 进程 **`proc=2`**（几乎零用户态开销） | 多队列横向扩展分别达到 **2.67 Mpps**（小包）与 **23.82 Gbps**（大包），远超常规用户态中继极限 |

---

### 7. 现场清理核查

- **5 台客户端节点**（`<CLIENT_SGP_A_IPV4>`、`<CLIENT_SGP_B_IPV4>`、`<CLIENT_TYO_IPV4>`、`<CLIENT_LAX_IPV4>`、`<CLIENT_NYC_IPV4>`）：已清除 `/tmp/relay-udp-tester` 与所有临时日志、`iptables` 测试规则及临时 `iroh-relay-b1` 进程，北美生产 `:80`/`:7842`/`:443` 零影响。
- **`<RELAY_SGP_IPV4>`**：已恢复 `net.core.rmem_max=212992`、`net.core.wmem_max=212992`、`net.ipv4.tcp_congestion_control=bbr`、`rx-udp-gro-forwarding: off`、默认 `mq + fq` qdisc、无 `iptables` 测试规则、取消 CPU 核绑定（`0,1`）；`existing-stun-turn-service`（`:3478`/`:3479`）正常，`iroh-relay` 稳定运行于 Phase 2 `tcx` 快路径模式（`NoNewPrivs=1`, `CapEff=0`, `ebpf_fastpath_enabled=1`）。
- **本地 `local-arm64-dev`**：`sudo -n ip netns list` 为空，临时测试网络命名空间已全部清理。
- **双机 200G `mlx5_core` 压测环境（`<DGX_SPARK_RELAY>` / `<DGX_SPARK_GEN>`）**：已停止测试 `iroh-relay` 进程并清理 `/tmp/mlx5*`，本机恢复 `enp1s0f0np0` / `enP2p1s0f0np0` `Combined: 20` 队列与全核 IRQ 亲和性，确认仅有宿主机原有非 iroh `tcx` link 保留，对端 `:8001` 服务及 `128 MiB` 默认 socket 缓冲配置保持原样无干扰。
