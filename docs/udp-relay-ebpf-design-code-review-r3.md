# Iroh Relay UDP 优先传输与 eBPF 快路径实现代码评审报告

> **评审日期**：2026-12-05  
>   
> **评审基准**：udp-relay-ebpf-design.md（v2.1，Phase 1 \+ Phase 2）  
>   
> **总体结论**：**有条件通过 / 需修订后再合入生产**。目前已完成 Phase 1 与 Phase 2 的主体代码落地，整体架构与设计文档高度一致；但评审核查出 **5 个 P0 阻塞问题**（涵盖 Linux 多线程丢权失效与特权端口绑定时序、`CHECKSUM_COMPLETE` 硬件校验和破坏、`CTRL_RATELIMIT_MAP` 无锁下溢、`SESSION_MAP` 撕裂读与 `DashMap` 锁内调 `SYS_bpf`、客户端缺失 `DF=1`/ECN 及 `Client::split()` 破坏 `Sink` 契约）、**8 个 P1 重要问题** 以及 **4 组 P2 改进建议**，需修复后再上线。  
>   
> **修订状态**：✅ **已完成评审处理与全量复验** —— 全部 **5 个 P0**、**7 个 P1 全部及 P1-8 子项 1\~3**、以及 **P2 已采纳项** 均已修复落地，设计文档与运维手册已同步；**P1-8 子项 4、P2-2 子项 2（`UdpEndpointHint` 前向兼容）、P2-3 子项 4\~5** 经技术评估予以**拒绝**（拒绝原因见下文对应条目），**P2-4 中 `cargo fuzz` 与真实 `netns`/`veth` 实测** 延后至 Phase 2.3 联调阶段。

## 1\. 评审范围与构建测试核实

### 1.1 评审覆盖文件清单

| 分层 | 涉及文件 |
| :---- | :---- |
| **协议与编解码** | http.rs、defaults.rs、protos/common.rs、protos/relay.rs、protos/udp.rs |
| **客户端与 `iroh` 集成** | client.rs、client/conn.rs、client/udp.rs、endpoint.rs、socket.rs、socket/metrics.rs、socket/transports/relay/actor.rs |
| **服务端慢路径与控制面** | main.rs、server.rs、server/http\_server.rs、server/client.rs、server/clients.rs、server/udp.rs、server/metrics.rs |
| **Phase 2 eBPF** | iroh-relay-ebpf-common/src/lib.rs、iroh-relay-ebpf/src/common.h、iroh-relay-ebpf/src/relay\_tc.bpf.c、iroh-relay-ebpf/build.sh、iroh-relay-ebpf/tests/test\_runner.c、server/ebpf.rs |
| **集成测试与构建配置** | tests/relay\_udp.rs、Cargo.toml、iroh-relay/Cargo.toml |

### 1.2 构建与测试实测状态

在当前工作区运行以下校验命令的结果：

* `cargo test -p iroh-relay-ebpf-common`：通过（1 passed，C/Rust ABI 布局静态断言与偏移对齐校验通过）。  
    
* `cargo check -p iroh-relay --features ebpf-fastpath --tests`：通过（`aya` 与 `ebpf-fastpath` 特性链路可正常编译）。  
    
* `cargo check --target wasm32-unknown-unknown -p iroh-relay`：通过（WASM 目标零侵入编译正常）。  
    
* `cargo test -p iroh-relay -- udp`：通过（`iroh_relay` 单测中匹配 `udp` 的 4 项测试通过）。  
    
* `cargo test -p iroh --test relay_udp`：通过（2 项端到端 `iroh::Endpoint` UDP / 混合互通测试通过）。

>   
> 说明：C eBPF 测试套件 `iroh-relay-ebpf/tests/test_runner.c` 与真实网卡 / `netns` \+ `veth` 环境本次未执行内核运行时测试，内核快路径行为结论基于源码审查得出。

### 1.3 肯定亮点

1. **协议层与安全模型落地严谨**：`ProtocolVersion::V4` 继承 `binds_relay_url()` 门控（`Inner::offered` 在无 `relay_urls` 时自动过滤 `V4`）；`UdpBindReq` → `UdpBindChallenge` → `UdpBindConfirm` → `UdpBindAck` 两步挑战与 BLAKE3 keyed MAC（含独立 domain 与 `DIR_C2S`/`DIR_S2C` 方向字节）实现完整；`UdpSessionControl`/`UdpStateReport` 正确支持未知 `u32` tag 前向兼容。  
     
2. **ABI 与线缆定长设计统一**：iroh-relay-ebpf-common/src/lib.rs 与 common.h 对 40B `Data` 头、Map 结构体大小及字段偏移做了严格静态断言对齐；通过 `SCRATCH_MAP`（per-CPU 数组）规避了 eBPF 512B 栈空间溢出限制。  
     
3. **跨目标构建隔离良好**：`iroh-relay-ebpf` 采用标准 C \+ `clang -target bpf` 独立构建，未污染 `cargo build --workspace` 默认工具链与 `wasm32-unknown-unknown` 目标。

### 1.4 问题汇总表

| 编号 | 严重度 | 所属模块 | 摘要 | 处理结论 |
| :---- | :---- | :---- | :---- | :---- |
| **P0-1** | P0 | `ebpf.rs` / `server.rs` / `main.rs` | `drop_linux_capabilities()` 仅对单线程生效且早于特权端口绑定 | ✅ 已接受并修复 |
| **P0-2** | P0 | `relay_tc.bpf.c` / 设计文档 §5.3-7 | `CHECKSUM_COMPLETE` 网卡下误叠加 `BPF_F_RECOMPUTE_CSUM` 破坏 `skb->csum` | ✅ 已接受并修复 |
| **P0-3** | P0 | `relay_tc.bpf.c` | `CTRL_RATELIMIT_MAP` 无锁并发扣减导致 `tokens` 下溢为 `u64::MAX`，永久击穿限速 | ✅ 已接受并修复 |
| **P0-4** | P0 | `relay_tc.bpf.c` / `ebpf.rs` / `clients.rs` | `SESSION_MAP` 免锁读与 `BPF_F_LOCK` 原地写撕裂；`DashMap` 写锁内调 `SYS_bpf` | ✅ 已接受并修复 |
| **P0-5** | P0 | `client/udp.rs` / `client/conn.rs` | 客户端 UDP 缺失 `DF=1` 与双向 ECN；`Conn::poll_next` 与 `ClientSink` 并发破坏 `Sink` 契约 | ✅ 已接受并修复 |
| **P1-1** | P1 | `clients.rs` / `relay_tc.bpf.c` | 服务端 WS→UDP 超长包回落 WS 引发乱序；eBPF 未校验 `max_udp_payload` | ✅ 已接受并修复 |
| **P1-2** | P1 | `client/udp.rs` / `clients.rs` | `RotateCredentials` 在非首目标销毁旧 socket；`Suspended` 期间轮换凭据被 15s 提前淘汰 | ✅ 已接受并修复 |
| **P1-3** | P1 | `clients.rs` / `client/udp.rs` | 未绑定/已降级会话收到 UDP `Data` 触发 `RebindRequired`，可击穿 10s 迟滞冷却 | ✅ 已接受并修复 |
| **P1-4** | P1 | `relay_tc.bpf.c` / `clients.rs` | eBPF 令牌桶余数截断、1s 耗时上限截断，以及 Phase 1/2 计费口径差 40B | ✅ 已接受并修复 |
| **P1-5** | P1 | `relay_tc.bpf.c` / `clients.rs` / `udp.rs` / `ebpf.rs` | 放行非法 `msg_type`、透传 IPv4 Options、`relay_ip=0.0.0.0`、多端口未校验、跨口 VLAN 未处理 | ✅ 已接受并修复 |
| **P1-6** | P1 | `ebpf.rs` | 传统 `clsact` 模式 `SIGKILL` 后过滤器与旧 `SESSION_MAP` 永久残留导致重启后黑洞 | ✅ 已接受并修复 |
| **P1-7** | P1 | `server/udp.rs` / `main.rs` / `clients.rs` | 非 `SO_REUSEPORT` 平台多 worker 绑定冲突；`session_id` 分配存在 TOCTOU 竞态 | ✅ 已接受并修复 |
| **P1-8** | P1 | `client/udp.rs` | 高 RTT 下 `BindReq` 重传覆盖 `last_sent_nonce`；初始 RTT 误计 2 RTT；静默只收连接保活缺失超时降级 | ⚠️ 部分接受（子项 1\~3 修复；子项 4 拒绝） |
| **P2-1** | P2 | `server/udp.rs` / `clients.rs` / `ebpf.rs` | `recvmmsg` 每批堆分配、发送单 socket 锁竞争、WS→UDP 每包分配及 2s 全表写锁扫描 | ✅ 已接受并修复 |
| **P2-2** | P2 | `client/udp.rs` / `protos/relay.rs` / `actor.rs` | SSRF 检查需 fail-closed 与补全 RFC 6890 网段；`Unknown` 编解码不保真；UDP 收包重置 WS 心跳 | ⚠️ 部分接受（`UdpEndpointHint` 前向兼容拒绝） |
| **P2-3** | P2 | `ebpf.rs` / `clients.rs` / `metrics.rs` | `rx_udp_total` 未导出；轮换期 `udp_sessions_active` 双计；WS/UDP 限速状态割裂 | ⚠️ 部分接受（子项 1\~3 修复；子项 4\~5 拒绝） |
| **P2-4** | P2 | 测试与文档 | 缺真实 `proxy_url` 测试、`cargo fuzz`、`netns` 测试、抖动混沌测试、V1–V3 拒收测试及运维文档 | ⚠️ 部分接受（`cargo fuzz` 与真实 `netns` 延后） |

## 2\. P0 阻塞级问题（必须修复）

### P0-1：`drop_linux_capabilities()` 仅对单个 Tokio worker 线程丢权，且调用时机早于 80/443 特权端口绑定

* **位置**：  
    
  * ebpf.rs（`drop_linux_capabilities`、`init_ebpf_fastpath`）  
      
  * server.rs（`Server::spawn`）  
      
  * main.rs（`main`）


* **问题描述**：  
    
  1. **多线程进程丢权未生效**：设计文档 §5.4-4 / P1-10 要求主进程在加载并挂载 eBPF 后「永久清除所有有效、允许与可继承能力」。但 `drop_linux_capabilities()` 直接调用 `libc::prctl(PR_SET_NO_NEW_PRIVS, 1, ...)` 和 `libc::syscall(libc::SYS_capset, ...)`（`pid: 0`）。在 Linux 上，原始 `SYS_capset` 与 `prctl(PR_SET_NO_NEW_PRIVS)` 是按线程（per-thread）生效的系统调用，不会同步到同进程内的其他线程（区别于 glibc 的 `nptl` pthread wrapper 或 `libcap` 的 `psx` 跨线程同步）。`iroh-relay` 的 `main()` 使用 `#[tokio::main]`，在调用 `Server::spawn` 时 Tokio 多线程运行时与阻塞线程池已经启动；因此其余所有负责处理公网 TLS/HTTP/WS/UDP 的 worker 线程依然完整持有 `CAP_BPF` \+ `CAP_NET_ADMIN`，安全隔离名存实亡。  
       
  2. **调用顺序早于低端口绑定**：在 `Server::spawn` 中，代码先执行 `udp::UdpRelayBound::bind(udp_config)` → `init_ebpf_fastpath` → `drop_linux_capabilities()`，**之后**才在配置了 TLS 时绑定 `relay_config.http_bind_addr`（常见为 `:80`）或由 `http_server` / `QuicServer` 绑定低端口（`:443`）。若服务以非 root 用户携带 `CAP_NET_BIND_SERVICE` \+ `CAP_BPF` \+ `CAP_NET_ADMIN` 启动，执行该线程在丢权后会立刻在绑定 80/443 端口时因 `EACCES` 启动失败。


* **修复建议**：  
    
  * 将全部监听套接字预绑定（HTTP/HTTPS/UDP/QUIC）与 eBPF ELF 加载、Map 初始化及 `tcx` 挂载前移至创建多线程 Tokio 运行时**之前**的单线程初始化阶段（例如 `main.rs` 使用手动 `tokio::runtime::Builder` 替代 `#[tokio::main]`）；  
      
  * 确认所有特权端口绑定与 eBPF 挂载全部完成后，在派生任何线程池之前执行 `prctl(PR_SET_NO_NEW_PRIVS)` \+ `SYS_capset` 清零全部能力集，并通过读取 `/proc/self/status` 或断言校验保证有效；若作为库调用 `Server::spawn`，则需使用 `libcap`/`psx` 等全线程凭据同步机制或显式在文档与返回值中约束调用时机。


* **处理结论：✅ 已接受并修复**  
    
  * 已在 main.rs、server.rs、quic.rs、server/udp.rs 与 ebpf.rs 新增 `PreboundRelayEnv::bind_and_attach_single_thread`、`PreboundUdpRelay::bind_sockets/attach_ebpf`、`preattach_ebpf_fastpath`、`Server::spawn_prebound` 与 `drop_process_capabilities`。  
      
  * `main.rs` 移除 `#[tokio::main]`，在单线程（`Threads == 1`）完成 HTTP/HTTPS/QUIC/UDP 全端口绑定、eBPF 挂载与 `PR_SET_NO_NEW_PRIVS` \+ `SYS_capset` 清零能力，并通过 `/proc/self/status` 校验 `Threads == 1`、`NoNewPrivs == 1`、`CapInh == 0`、`CapPrm == 0`、`CapEff == 0` 后，再构建多线程 Tokio 运行时；库模式 `Server::spawn` 同样在 eBPF 挂载与丢权前完成全部端口绑定。

### P0-2：eBPF 快路径在 `CHECKSUM_COMPLETE` 网卡下错误叠加 `BPF_F_RECOMPUTE_CSUM`，破坏 `skb->csum`

* **位置**：  
    
  * relay\_tc.bpf.c（Step 7 IPv4/IPv6 改写与校验和更新逻辑）  
      
  * 设计文档 udp-relay-ebpf-design.md §5.3-7 步骤 B（文档自身存在笔误）


* **问题描述**：  
    
  * 在 Linux 内核 `net/core/filter.c` 中，当硬件驱动上报 `skb->ip_summed == CHECKSUM_COMPLETE` 时，`skb->csum` 保存着整个 L3+L4 数据报的硬件预计算校验和：  
      
    * `bpf_skb_store_bytes(..., BPF_F_RECOMPUTE_CSUM)` 会根据被覆盖字节的新旧差值去增量更新 `skb->csum`；  
        
    * `bpf_l3_csum_replace` **不会**回退/修改 `skb->csum`（内核假设 IPv4 头数据改动量与 `ip.check` 改动量之和恒为 0）；  
        
    * 不带 `BPF_F_PSEUDO_HDR` 的 `bpf_l4_csum_replace` **同样不会**修改 `skb->csum`（内核假设 L4 载荷/端口改动量与 `udp.check` 改动量之和恒为 0）；  
        
    * 只有带 `BPF_F_PSEUDO_HDR` 的 `bpf_l4_csum_replace` 会从 `skb->csum` 中减去伪首部差分。

    

  * 当前 `relay_tc.bpf.c` 的实现：  
      
    * **IPv4 路径**：对 `l3_off`、`l4_off`（端口）和 `relay_off`（40B 中转头）三次 `bpf_skb_store_bytes` **全部**传入了 `BPF_F_RECOMPUTE_CSUM`，随后又调用 `bpf_l3_csum_replace` 与不带 `BPF_F_PSEUDO_HDR` 的 `bpf_l4_csum_replace`。结果导致 `skb->csum` 凭空多叠加了 IPv4 头的 `ip4_hdr_diff`（伪首部外其余 IP 字段变化：TTL、DF、ECN 及 `ip.check` 自身变化未抵消）以及 `port_relay_diff`！  
        
    * **IPv6 路径**：对 `l4_off`（端口）和 `relay_off`（40B 中转头）两次 `bpf_skb_store_bytes` 传入了 `BPF_F_RECOMPUTE_CSUM`，随后调用不带 `BPF_F_PSEUDO_HDR` 的 `bpf_l4_csum_replace`，同样导致 `skb->csum` 多叠加了 `port_relay_diff`！

    

  * 因为 `test_runner.c` 基于 `BPF_PROG_TEST_RUN` 运行（`skb->ip_summed == CHECKSUM_NONE`），该 bug 在单测中完全不会暴露；一旦部署在支持 `rx-checksum` / `CHECKSUM_COMPLETE` 的物理网卡（如 `mlx5`、`ena`、`igb`/`ixgbe` 或部分 `virtio_net`）并经过内核转发出站或本机回环校验时，会触发内核 `hw csum failure` 告警或被接收端协议栈/对端丢弃。


* **修复建议**：  
    
  * **IPv4 `l3_off` 写入**：`bpf_skb_store_bytes(skb, l3_off, ...)` **必须传 `flags = 0`**（不要传 `BPF_F_RECOMPUTE_CSUM`）。因为紧接着会调用 `bpf_l3_csum_replace` 更新 `ip.check`，整个 IPv4 头部的校验和净增量与 `saddr`/`daddr` 单独通过 `BPF_F_PSEUDO_HDR` 影响一致——注意：**IPv4 伪首部变化不能靠 `l3_off` 整体 `RECOMPUTE_CSUM`，而是在 `udp.check != 0` 时由 `bpf_l4_csum_replace(..., BPF_F_PSEUDO_HDR)` 处理，不过对于 IPv4 头自身，因 `ip.check` 已平衡所有 IP 头字段，`skb->csum` 对整个 L3+L4 的净期望差正是 `-(ip4_saddr_daddr_diff)`，内核在 `BPF_F_PSEUDO_HDR` 下已处理了 `skb->csum` 更新**：  
      
    * 当 `has_udp_csum != 0` 时：`l3_off`、`l4_off`、`relay_off` 的 `bpf_skb_store_bytes` **均传 `0`**？请务必按内核 `bpf_skb_postpull_rcsum` / `inet_proto_csum_replace_by_diff` 精确语义核算：  
        
      * 实际上在 `CHECKSUM_COMPLETE` 下，`skb->csum` 涵盖 **自 L3 起始（含 IPv4 头）或自网络层载荷起始** 全部字节的一补和：对 IPv4，`l3_off` 修改了 `saddr`/`daddr`/`tos`/`ttl`/`frag_off`，随后 `bpf_l3_csum_replace` 修改了 `ip.check` 使其净和变化为 **0**（因此 IPv4 头全部改写 `bpf_skb_store_bytes` 传 `0` \+ `bpf_l3_csum_replace` 恰好保持整个 IPv4 头对 `skb->csum` 贡献不变！）；  
          
      * 对 UDP（`has_udp_csum != 0`）：`l4_off`（端口）和 `relay_off`（40B 头）的变动被 `bpf_l4_csum_replace(..., port_relay_diff, BPF_F_MARK_MANGLED_0)` **恰好抵消**（净和变化为 0），因此 `l4_off` 与 `relay_off` 的 `bpf_skb_store_bytes` 也**必须传 `0`**；而 `bpf_l4_csum_replace(..., ip_addr_diff, BPF_F_PSEUDO_HDR | ...)` 修改了 `udp.check`（单向增加了 `-ip_addr_diff`），内核 `BPF_F_PSEUDO_HDR` 会同步把它反映到 `skb->csum` 中，从而保持 `skb->csum` 完全一致；  
          
      * 当 IPv4 `udp.check == 0`（`!has_udp_csum`）时：因 `udp.check` 保持为 `0` 不做修改，此时 `l4_off`（端口）和 `relay_off`（40B 头）改变了包内容但没改 `udp.check`，因此**仅在这两个调用处传入 `BPF_F_RECOMPUTE_CSUM`**（`l3_off` 仍传 `0`）。

    

  * **IPv6 路径**：IPv6 无 L3 校验和字段，IPv6 头中 `saddr`/`daddr`/`hop_limit`/`flow_lbl` 被修改后，`saddr`/`daddr` 的差分通过 `BPF_F_PSEUDO_HDR` 影响 `skb->csum`，但 `hop_limit` 和 `flow_lbl`（ECN）不会在 `BPF_F_PSEUDO_HDR` 中体现——因此最稳妥的做法是在 IPv6 下对 `l3_off`、`l4_off`、`relay_off` 均精确对照 `bpf_csum_update` 并在真实 `CHECKSUM_COMPLETE` 驱动/测试（如构造 `CHECKSUM_COMPLETE` skb）下验证 `skb->csum` 增量（或只在 `l3_off` 的非伪首部字节如 `hop_limit`/`flow_lbl` 使用 `BPF_F_RECOMPUTE_CSUM`：具体而言，如果 `l3_off` 传 `BPF_F_RECOMPUTE_CSUM`，`skb->csum` 会加上 `ip6_hdr_diff = ip6_addr_diff + non_addr_diff`；接着 `bpf_l4_csum_replace(..., ip6_addr_diff, BPF_F_PSEUDO_HDR)` 内核对 `skb->csum` **减去** `ip6_addr_diff`（因为 `udp.check` 被减去 `ip6_addr_diff`，净和变化为 0），最终 `skb->csum` 恰好净增了 `hop_limit`/`flow_lbl` 的变化量！而 `l4_off` 和 `relay_off` **不能**传 `BPF_F_RECOMPUTE_CSUM`，因为 `udp.check` 同步加上了 `-port_relay_diff` 保持 L4 净和不变）。  
      
  * 同步修正设计文档 §5.3-7 步骤 B 的表述，并在 Linux `netns` \+ `veth`/真网卡上增加 `CHECKSUM_COMPLETE` 验证。


* **处理结论：✅ 已接受并修复**  
    
  * 已修正 relay\_tc.bpf.c：IPv4 `l3_off` 写入传 `flags = 0`，`l4_off`/`relay_off` 仅在 `udp.check == 0` 时传 `BPF_F_RECOMPUTE_CSUM`（有 UDP 校验和时传 `0`）；IPv6 `l3_off` 写入传 `BPF_F_RECOMPUTE_CSUM`，`l4_off`/`relay_off` 传 `0`。  
      
  * 已同步更新 udp-relay-ebpf-design.md §5.3-7 说明（注：基于真实 `netns`/`veth` 硬件 `CHECKSUM_COMPLETE` 运行时验证归入 P2-4 延后项）。

### P0-3：`CTRL_RATELIMIT_MAP` 无锁并发扣减存在 `u64` 下溢至 `u64::MAX` 漏洞，可永久击穿控制面限速

* **位置**：relay\_tc.bpf.c（`CTRL_RATELIMIT_MAP`、`check_ctrl_ratelimit`）  
    
* **问题描述**：  
    
  * `CTRL_RATELIMIT_MAP` 定义为全局共享的 `BPF_MAP_TYPE_LRU_HASH`，`struct ctrl_rate_val` 不含 `bpf_spin_lock`。  
      
  * 在 `check_ctrl_ratelimit()` 中，多个 CPU 核心（多 RSS 队列并发收包）可能同时查到同一攻击源 IP 的 `entry`，同时读取到 `entry->tokens == 1` 并通过 `if (entry->tokens == 0) return 0;` 检查，随后并发执行非原子写 `entry->tokens -= 1ULL;`（或一个核减到 0 后另一核再减 1）。  
      
  * 无符号 64 位整数下溢后，`entry->tokens` 变成 `0xFFFF_FFFF_FFFF_FFFF`（`u64::MAX`），`updated = entry->tokens + added` 若超过 `CTRL_RATE_BURST` 虽会在下次 refill 时被截断，但**只要攻击者保持高频发包（使 `added == 0` 或仅在 `now_ns > last_refill_ns` 尚未触发前消耗）**，在接下来约 `2^64` 个包期间该源 IP 的 `tokens` 将永远大于 `0`，彻底击穿控制面泛洪防护。


* **修复建议**：  
    
  * 将 `CTRL_RATELIMIT_MAP` 改为 `BPF_MAP_TYPE_LRU_PERCPU_HASH`（每核独立桶，完全免锁、无跨核数据竞争与下溢风险，或将突发阈值按核数合理设置）；或在 `ctrl_rate_val` 中加入 `struct bpf_spin_lock`。


* **处理结论：✅ 已接受并修复**  
    
  * 已在 relay\_tc.bpf.c 将 `CTRL_RATELIMIT_MAP` 改为 `BPF_MAP_TYPE_LRU_PERCPU_HASH`，消除跨核并发扣减导致的 `u64` 下溢问题，并同步更新 udp-relay-ebpf-design.md §5.2-5。

### P0-4：`SESSION_MAP` 免锁读与 `BPF_F_LOCK` 原地写存在撕裂读竞态，且用户态在 `DashMap` 写锁内调用 `SYS_bpf`

* **位置**：  
    
  * relay\_tc.bpf.c（Step 5 `rate_bps == 0` 分支）  
      
  * ebpf.rs（`apply_cmd`、`sync_sessions`）  
      
  * clients.rs（`sync_ebpf_sessions`）


* **问题描述**：  
    
  1. **撕裂读（Torn Read）竞态**：虽然 `SESSION_MAP` 开启了 `BPF_F_NO_PREALLOC`，但该标志只保证**删除节点**后由 RCU 延迟释放；当对**已存在的 key** 调用 `bpf_map_update_elem(..., BPF_ANY | BPF_F_LOCK)`（如 `ActivateSession` 将 `UNBOUND` 就地升级为 `ACTIVE`、`ClearBinding`、`SetSessionActive`、`UpdateRateLimit`）时，Linux 内核在原 map value 内存上持 `bpf_spin_lock` 原地 `memcpy` 覆写结构体！与此同时，`relay_tc.bpf.c` 在 `rate_bps == 0` 路径下**不加锁**直接读取 `flags`、`addr_family`、`port_be`、`ip`、`endpoint_id`，极易读到撕裂状态（例如新 `SESSION_FLAG_ACTIVE` 配旧零 `ip`、或半截 IPv6 地址），造成误放行或错误源 IP 校验。  
       
  2. **违反 §5.4-1 在 `DashMap` 写锁内调 `SYS_bpf`**：`EbpfFastpathRuntime::sync_sessions` 每 2 秒调用 `clients.sync_ebpf_sessions(metrics, |session_id| { bpf_map_lookup_locked(...) })`。而 `sync_ebpf_sessions` 内部在 `for mut item in self.0.udp_sessions.iter_mut()` 持有 `DashMap` 分片写锁的闭包内直接调用 `bpf_map_lookup_locked`（`SYS_bpf`）。这直接违背设计文档 §5.4-1 的强制禁止项，高并发会话下会阻塞所有 UDP worker（`handle_udp_data`/`handle_udp_bind_req`）与 WS 生命周期操作。  
       
  3. **read-modify-write 丢更新竞态**：`SetSessionActive`、`ClearBinding`、`UpdateRateLimit` 均先 `bpf_map_lookup_locked` 再 `bpf_map_update_locked`。在两步 syscall 之间若内核态对同一个 `session_id` 更新了 `tokens`、`rx_bytes`、`last_seen_ns` 或置位了 `SESSION_FLAG_RATELIMITED_HIT`，用户态的第二次 `update` 会用旧副本将内核的修改静默覆盖丢失（例如 `UpdateRateLimit` 关闭限速或开关状态切换时丢失 `RATELIMITED_HIT` 或 `last_seen_ns`）。


* **修复建议**：  
    
  * **拆分 Map 消除撕裂与丢更新**：将 `SESSION_MAP` 拆分为：  
      
    1. 只读元地表 `SESSION_META_MAP`（无 `bpf_spin_lock`，内核 RCU 替换更新：每次 `bpf_map_update_elem` 都会在 `BPF_F_NO_PREALLOC` 下分配新节点原子换指针，eBPF 读路径真正免锁且零撕裂）；  
         
    2. 独立的限速与活跃态写表 `SESSION_RATE_MAP`（含 `bpf_spin_lock` 保护令牌桶，以及可选 per-CPU/原子计数更新 `last_seen_ns` 和 `ratelimited_hit`）。

    

  * **消除锁内 syscall**：`sync_ebpf_sessions` 改为两阶段：先遍历收集待同步的 `session_id` 列表并立即释放 `DashMap` 锁，在锁外完成所有 `SYS_bpf` 查询后，再回写 `last_seen` 与 `ratelimit_notified`。


* **处理结论：✅ 已接受并修复**  
    
  * 已在 iroh-relay-ebpf-common/src/lib.rs、common.h、relay\_tc.bpf.c 与 ebpf.rs 将元数据拆分为无锁 RCU 的 `SESSION_MAP`（`SessionVal`, 72B）与自旋锁保护的 `SESSION_STATE_MAP`（`SessionStateVal`, 40B，用户态通过 `SYS_bpf` \+ `BPF_F_LOCK` 读写），内核先将 `*session` 拷贝到 `SCRATCH_MAP` 再鉴权，彻底消除撕裂读与覆写丢失；clients.rs 中 `bound_udp_session_ids` \+ `apply_ebpf_session_sync` 实现两阶段无锁同步。

### P0-5：客户端 UDP 缺失 `DF=1` 与双向 ECN 传递（违反 §3.3-1），且 `Conn::flush_udp_ws_reports` 在 `Client::split()` 下破坏 `Sink` 契约

* **位置**：  
    
  * client/udp.rs（`ensure_socket_for`、`try_send_datagrams`、`poll_recv`）  
      
  * client/conn.rs（`flush_udp_ws_reports`、`poll_next`、`poll_ready`、`start_send`）


* **问题描述**：  
    
  1. **客户端缺失 `DF=1` 与双向 ECN 传递**：设计文档 §3.3-1 明确规定「出站 UDP IP 头统一设置 DF \= 1」以及「入站 CE 合并：读取入站 IP 头 ECN 位」。服务端 server/udp.rs 正确使用了 `noq_udp::UdpSocketState` 获取 `RecvMeta::ecn`/`dst_ip` 并设置出站 `DF=1`/ECN；但客户端 client/udp.rs 仅使用裸 `tokio::net::UdpSocket::try_send_to` 和 `poll_recv_from`，**完全未配置 `DF`、未写入出站 `IP_TOS`/`IPV6_TCLASS` ECN 位、也未读取入站控制消息中的第二跳 CE 标记**（仅解码中转头 `hdr.ecn`）。这导致：  
       
     * 小 MTU 路径上客户端出站包会被中间路由器静默分片，破坏内层 `noq` DPLPMTUD；  
         
     * Relay → 客户端下行链路上若发生拥塞打标（CE），客户端丢失该信号；  
         
     * 客户端 → Relay 上行链路也无法在 IP 层携带内层 QUIC 设置的 ECT(0)/ECT(1) 标记。

     

  2. **`Client::split()` 并发下破坏 `futures::Sink` 契约与 waker 丢失**：`Client::split()` 将 `Conn` 拆分为 `ClientStream`（`Stream`）与 `ClientSink`（`Sink`），内部基于 `futures_util::stream::SplitStream`/`SplitSink`（实际由 `n0_future::split` 提供带锁双端共享）。在 `Conn::poll_next`（`ClientStream` 侧）中，每次轮询都会调用 `self.flush_udp_ws_reports(cx)` 直接对底层 `self.conn` 调用 `poll_ready` / `start_send` / `poll_flush`：  
       
     * 若上层在任务 A 中对 `ClientSink` 调用 `poll_ready` 返回 `Ready` 准备发帧（如 `Ping` 或 `Datagrams`），此时任务 B 的 `ClientStream::poll_next` 插入了 `self.conn.start_send(UdpStateReport)` 甚至将缓冲区写满，导致随后任务 A 的 `ClientSink::start_send` 在未就绪状态下崩溃或覆盖底层 `tokio_websockets` 发送状态；  
         
     * 更隐蔽的是，`ClientStream::poll_next` 在底层 `self.conn.poll_ready(cx)` 或 `poll_flush(cx)` 返回 `Pending` 时会把写 waker 注册到 `Stream` 任务的 `cx` 上，覆盖 `ClientSink` 任务的写 waker，造成 WS 发送饥饿或卡死。

     

  3. **WS 写背压阻塞 UDP 发包**：`Conn::poll_ready` 直接委托给 `self.conn.poll_ready(cx)`。当客户端处于 `UdpActive` 时，如果底层 WS TCP 缓冲区因控制面拥塞或半断流而写满（`poll_ready` 返回 `Pending`），`ActiveRelayActor` 调用 `client_sink.send_all(...)` 就会被卡在 `poll_ready`，连带把所有本应走 UDP 的 QUIC 数据报一起阻塞，违背消除 TCP HOL 阻塞的设计目标。


* **修复建议**：  
    
  * 客户端 UDP socket 接入 `noq_udp::UdpSocketState`（如服务端 `BoundUdpSocket` 一样在非 WASM 目标使用 `noq_udp` 收发接口），启用 `DF=1`、出站 ECN 写入及入站 `CE` 合并（`(inbound_ce, hdr.ecn)`）；  
      
  * 通过专用状态协调或显式内部写锁队列保证 `UdpStateReport` 不在 `Stream::poll_next` 中裸调 `self.conn` 的 `Sink` 方法（例如在 `Conn` 内部维护轻量内部待发控制帧或仅在持有 `Sink` 侧 `poll_ready`/`poll_flush` 时刷写，必要时由 `wake_stream` 驱动或通过 `ClientSink` 侧优先排空）；  
      
  * 在 `UdpActive` 状态下（或 `self.udp.is_active()` 时）让 `Conn::poll_ready` 立即返回 `Poll::Ready(Ok(()))`（仅当待回落 WS 发送时再检查 `self.conn.poll_ready`）。


* **处理结论：✅ 已接受并修复**  
    
  * 已在 iroh-relay/Cargo.toml 将 `noq-udp` 接入非 WASM 客户端依赖，在 client/udp.rs 为 `ClientUdpSocket` 接入 `noq_udp::UdpSocketState` 实现出站 `DF=1`/ECN 与入站 `Ce` 合并，并修复新建 `UdpSocket` 初次 `try_send` 绕过未初始化 `Interest::WRITABLE` 就绪位以免首包 `BindReq` 丢失。  
      
  * 已在 protos/streams.rs 新增仅更新 `stream_waker` 的 `poll_ready_from_stream`/`poll_flush_from_stream`，并在 client/conn.rs 引入 `pending_ws_frames` / `sink_slot_reserved` 状态机与 `owns_datagram_tx()` 下 `Sink::poll_ready`/`poll_flush` 非阻塞放行，通过新增单测 `conn_split_ws_backpressure_does_not_block_udp` 验证。

## 3\. P1 重要问题（强烈建议在上线前修复）

### P1-1：服务端 `Clients::send_packet`（WS→UDP）超长包静默回落 WS，且 eBPF 未校验 `max_udp_payload`

* **位置**：clients.rs（`Clients::send_packet`）、relay\_tc.bpf.c（Step 4）  
    
* **问题描述**：  
    
  1. 在 `Clients::send_packet`（WS→UDP 路径）中，代码判断 `if fits_udp { TargetKind::Udp(target) } else { TargetKind::Ws }`，当某个报文的 `segment_size`（或单包长度）超过 `max_udp_payload` 时，**静默改走 WS 下发给已激活 UDP 的接收端**。这与设计文档附录 A P0-5 明确指出的缺陷完全一致：当 Peer B 处于 WS 模式而 Peer A 处于 UDP 模式时，Peer B 发出的 1400B PMTUD 探测包会经由服务端 WS 通道绕过 UDP 边界送达 Peer A，使内层 `noq` 误判路径 MTU ≥ 1400 并持续发送大包，最终全部退化回 WS 且与小包混用引发严重乱序。  
       
  2. eBPF 快路径 relay\_tc.bpf.c 只检查了 `udp_payload_len >= DATA_HEADER_LEN + 1`，未在 `CONFIG_MAP` 中携带 `max_udp_payload` 做上限校验，导致 Phase 2 内核直转允许超长包发出，而 Phase 1 `Clients::handle_udp_data`（`clients.rs`）会静默丢弃 `payload_len > max_udp_payload` 的包，两阶段边界不一致。


* **修复建议**：  
    
  * `Clients::send_packet` 中，只要对端 `client.active.udp_target()` 存在（处于 UDP 活跃态），对超过 `max_udp_payload` 的段应**按段丢弃并递增丢包指标**（而不是回落 WS）；  
      
  * 在 `RelayEbpfConfig` 中补充 `max_udp_payload: u16` 字段，并在 `relay_tc.bpf.c` 中统一丢弃超限包（`drop_malformed` 或新增计数器）。


* **处理结论：✅ 已接受并修复**  
    
  * 已在 clients.rs 修复 WS→UDP 路径对超限段严格按段丢弃并计数 `udp_packets_dropped_oversized_total` 与 `send_packets_dropped`（不再回落 WS），并补充单测 `ws_to_udp_oversized_drops_without_ws_fallback`。  
      
  * 已在 RelayEbpfConfig 增加 `max_udp_payload` 字段，在 relay\_tc.bpf.c 统一校验并丢弃超限包（覆盖 `test_runner.c` Case 22），同时在 ebpf.rs 的 `SetBypass` 中保留该上限配置。

### P1-2：`RotateCredentials` 在非首目标销毁旧 socket，且 `Suspended` 状态下的新凭据会被 15s 提前淘汰

* **位置**：client/udp.rs（`on_session_control`、`start_probing`、`handle_probe_timeout`）、clients.rs（`rotate_udp_credentials`、`reap_expired_udp_sessions`）  
    
* **问题描述**：  
    
  1. **非首目标轮换破坏零断流**：在 `UdpSessionControl::RotateCredentials` 处理中，客户端调用 `self.start_probing(new_creds, false, Some(act), false)`，默认从 `self.targets[0]` 开始探测。如果当前活跃连接实际上连接在 `self.targets[1]`（例如双栈回退到了第二个地址，且地址族与 `targets[0]` 不同，如 IPv4 vs IPv6），`start_probing` 调用 `ensure_socket_for(self.targets[0], false)` 会**重建并覆盖 `self.socket`**，立即导致 `keep_active` 的旧会话无法再用原端口收发包，零断流承诺失效！  
       
  2. **`Suspended` 期间轮换导致永久淘汰**：当客户端处于 `UdpPhase::Degraded(deg)` 且 `deg.suspended == true` 时收到 `RotateCredentials`，客户端将 `new_creds` 存入 `deg.creds` 并等待 `SuspendUdp` 退避结束（可能 \>15s）再探测。但服务端 `rotate_udp_credentials` 给 `new_sid` 固定设置了 `retire_at = Some(now + 15s)`，15s 后 `reap_expired_udp_sessions` 会直接把 `new_sid` 删除，同时保留 `old_sid`；当客户端稍后解除挂起并用 `new_sid` 探测时，`BindReq` 将永远报 `unknown_session` 失败！


* **修复建议**：  
    
  * 凭据轮换时，若存在 `keep_active`，优先探测 `keep_active.server_addr` 对应的 `target_idx`，或为探测维持临时 socket 直到 `BindAck` 成功后再替换 `self.socket`；  
      
  * 若 `SuspendUdp` 期间发生轮换，要么延后 `retire_at`（如仅在收到新会话 `BindReq` 或客户端未处于 suspended 时计时），要么在 `ResumeUdp` 时再重新下发一次有效凭据。


* **处理结论：✅ 已接受并修复**  
    
  * 已在 client/udp.rs 为 `ProbeState` 增加 `targets_tried`，在 `RotateCredentials` 时按当前 `act.server_addr` 对齐起始 `target_idx`（并补充单测 `rotate_credentials_preserves_non_first_target_and_wraps`）。  
      
  * 已在 clients.rs 修复 `rotate_udp_credentials`：当 `old_entry.bound.is_none()`（未绑定或挂起期）时保留新会话为永久有效（`retire_at = None`）。

### P1-3：`handle_udp_data` 对未绑定或已 `DegradedToWs` 的会话下发 `RebindRequired`，可击穿 10s 迟滞冷却

* **位置**：clients.rs（`handle_udp_data`）、client/udp.rs（`on_session_control`）  
    
* **问题描述**：  
    
  * 在 `Clients::handle_udp_data` 中，当 `entry.bound.as_ref().is_none_or(|b| b.remote_addr != src_addr)` 时，只要 `entry.is_active` 就每 2s 通过 WS 发送一次 `UdpSessionControl::RebindRequired`。  
      
  * 这意味着哪怕客户端刚刚因为黑洞降级并发送了 `DegradedToWs`（服务端 `entry.bound` 已清空为 `None`，客户端进入了强制 10s 迟滞冷却窗口），只要路径上存在延迟到达的在途 `Data` 包或任意伪造源 IP 的攻击者发送带明文 `session_id` 的 UDP `Data` 包，服务端就会向客户端 WS 发送 `RebindRequired`。  
      
  * 而客户端在 `UdpPhase::Degraded(deg)` 且 `!deg.suspended` 收到 `RebindRequired` 时，会**无视 `HYSTERESIS_COOLDOWN`（10s）立刻调用 `start_probing`**，从而被外部包强行击穿迟滞保护窗口，触发频繁重连与震荡。


* **修复建议**：  
    
  * 服务端仅当 `entry.bound.is_some()`（确实存在已绑定地址且发生了源地址漂移）时才发送 `RebindRequired`（与设计文档 §3.2-2 定义一致：`entry.bound == None` 直接静默丢弃）；  
      
  * 客户端在 `Degraded` 冷却期内收到 `RebindRequired` 亦应尊重冷却期或仅标记需要重置探测，不得绕过迟滞窗口。


* **处理结论：✅ 已接受并修复**  
    
  * 已在 clients.rs 限定仅当 `entry.bound.is_some()` 时下发 `RebindRequired`（未绑定或已降级会话直接丢弃并计入 `udp_packets_dropped_unknown_session_total`，补充单测 `degraded_session_ignores_spoofed_data_and_counts_drops`）。  
      
  * 已在 client/udp.rs 移除 `Degraded` 状态对 `RebindRequired` 的立即探测响应，严格尊重 10s 迟滞冷却（补充单测 `rebind_required_ignored_during_degraded_cooldown`）。

### P1-4：eBPF 令牌桶存在余数截断、1s 上限截断及 Phase 1/2 计费口径差异

* **位置**：relay\_tc.bpf.c（Step 5 令牌桶逻辑）、clients.rs（`ByteTokenBucket`、`handle_udp_data`）  
    
* **问题描述**：  
    
  1. **余数时间丢失导致 `last_refill_ns = now_ns` 吞掉配额**：在 `relay_tc.bpf.c` Step 5 中：

```
__u64 added = (elapsed * rate_bps) / NS_PER_SEC;
if (added > 0) {
    ...
    session->last_refill_ns = now_ns;
}

```

     如果 `rate_bps = 100_000`（100 KB/s），每次包间隔为 15 µs（即 `elapsed * rate_bps = 1.5e9`，`added = 1` 字节），每次 `added = 1` 都会直接把 `last_refill_ns` 推到 `now_ns`，丢弃了 `0.5` 字节对应的 `5 µs` 余数时间，导致实际可用带宽相比配置值缩水达 **33% 以上**！（对比之下，同文件的 `check_ctrl_ratelimit` 正确使用了 `last_refill_ns += (added * NS_PER_SEC) / CTRL_RATE_PPS` 保留余数，而用户态 `ByteTokenBucket` 则用纳秒级 `tokens_nano` 精度）。

     

  2. **`elapsed > NS_PER_SEC` 截断导致长空闲后突发桶无法回满**：Step 5 将 `if (elapsed > NS_PER_SEC) elapsed = NS_PER_SEC;` 截断在 1 秒。当 `burst_bytes > rate_bps`（例如突发配置为 2\~5 秒带宽）时，连接空闲哪怕 10 秒，也最多只补充 `1 * rate_bps` 的令牌，永远无法补满 `burst_bytes`（仅在单个包之后才继续慢慢累加）。应按 `burst_bytes` 所需时间或 `(NS_PER_SEC * burst_bytes / rate_bps + 1)` 设防溢出上限，或直接使用纳秒缩放令牌避免溢出。  
       
  3. **Phase 1 与 Phase 2 扣费口径不一致**：Phase 1 `clients.rs::handle_udp_data` 按 `payload_len`（不含 40B 中转头）扣减 `rx_limiter`；Phase 2 `relay_tc.bpf.c` 按 `udp_payload_len`（含 40B 中转头）扣减 `session->tokens`。同样配置的 `Limits::client_rx` 在快路径下可发送的内层数据量比慢路径少 40B/包（小包场景下差异显著）。


* **修复建议**：  
    
  * 修复余数前进计算（保留余数或使用字节-纳秒缩放桶 `tokens_nano`）；  
      
  * 取消硬编码 1 秒截断，改用防乘法溢出的饱和计算或按 `burst_bytes` 推导上限；  
      
  * 统一 Phase 1 与 Phase 2 的扣减口径（建议均按不含 40B 头的内层载荷 `udp_payload_len - DATA_HEADER_LEN` 或均按 `udp_payload_len`）。


* **处理结论：✅ 已接受并修复**  
    
  * 已在 relay\_tc.bpf.c 对 `SESSION_STATE_MAP` 令牌桶改用无 1s 截断、保留余数、溢出安全且满桶截断的补充算法，并统一按内层载荷 `udp_payload_len - DATA_HEADER_LEN` 计费（`test_runner.c` Case 17、24 覆盖验证）。

### P1-5：eBPF 报文校验与多网卡/多端口边界缺口

* **位置**：relay\_tc.bpf.c、clients.rs、ebpf.rs、udp.rs  
    
* **问题描述**：  
    
  1. **已绑定会话放行未知或非法 `msg_type`**：在 `relay_tc.bpf.c` Step 4 中，仅当 `s_flags & SESSION_FLAG_UNBOUND` 时限制只放行 `BindReq`/`BindConfirm`；一旦会话变为 `ACTIVE`，`if (msg_type != UDP_TYPE_DATA)` 会将 `BindChallenge (0x3)`、`BindAck (0x5)`、`Pong (0x7)` 乃至未定义的 `0x0`、`0x8..0xF` 全部计入 `pass_control` 放行到用户态慢路径。应仅在白名单 `{UDP_TYPE_BIND_REQ, UDP_TYPE_BIND_CONFIRM, UDP_TYPE_PING}` 内放行，其余直接 `TC_ACT_SHOT`。  
       
  2. **IPv4 Options (`ihl > 5`) 处理风险**：L2/L3 解析允许 `ihl >= 5` 且在 Step 7 用 `st->ip_out.v4 = st->ip_in.v4` 按固定 20B 写回，但计算 `ip4_hdr_diff` 时仅对前 20B 计算，且转发时保留了来自源客户端的 IPv4 Options（长度不变），而 L3 选项可能包含源路由或时间戳选项被透传给对端，且 `ip_out.v4.ihl` 应与标准无选项出站包统一或拒绝 `ihl != 5` 的畸形包直接 `PASS`/`SHOT`。  
       
  3. **`local_ip == None` 时写入 `0.0.0.0` 到 `PEER_MAP.relay_ip`**：在 clients.rs `handle_udp_bind_confirm` 和 `set_udp_session_active` 中，当 `target.local_ip` 为 `None` 时使用了 `unwrap_or(IpAddr::V4(0.0.0.0))` 写入 `PeerVal.relay_ip`。一旦发生此情况（例如双栈或未取到 `PKTINFO` 的环境），eBPF 快路径会将出站 IP 源地址改写为 `0.0.0.0` 直接发往公网，造成全量黑洞或被反欺骗丢弃。`local_ip` 为 `None` 或与 `remote_addr` 地址族不匹配时，应禁止写入 `PEER_MAP`（或明确仅允许已确认的同族接口地址进入快路径）。  
       
  4. **多 `bind_addrs` 端口未校验一致性**：udp.rs 支持配置多个 `bind_addrs`，但 `init_ebpf_fastpath(ebpf_cfg, local_addrs[0].port(), has_v6)` 仅传递了第一个监听端口。若配置了多个不同端口（或多个 `:0` 动态端口），除 `local_addrs[0]` 外的端口完全不会命中快路径（或被静默忽略）。应在初始化时校验所有 `bind_addrs` 端口一致或支持端口集合。  
       
  5. **跨网卡/VLAN 场景缺少硬件 VLAN `skb->vlan_present` 处理**：设计文档 §5.3-2 明确提及需检查硬件卸载 VLAN 标签（`skb->vlan_present`），但 `relay_tc.bpf.c` 仅解析了内联 `ETH_P_8021Q`/`ETH_P_8021AD` 标签。此外若入站帧带内联 VLAN tag 而 `bpf_redirect_neigh` 转发至另一张无 VLAN 或不同 VLAN ID 的出接口，未剥离/改写原 802.1Q 头会导致出站帧携带错误的入站 VLAN ID。


* **修复建议**：逐一收紧 `msg_type` 白名单、拒绝非标准 `ihl != 5`（或 `PASS`）、在 `relay_ip` 无效/跨族时跳过 `PEER_MAP` 写入回退用户态、校验 `local_addrs` 端口一致并补充 `skb->vlan_present` 检查与跨口 VLAN 说明/剥离逻辑。  
    
* **处理结论：✅ 已接受并修复**  
    
  * 已在 relay\_tc.bpf.c 严格限制控制包白名单、`ihl == 5` 校验（Options 与分片回退 `TC_ACT_OK`）及跨接口 VLAN 回退（`(l3_off != sizeof(struct ethhdr) || skb->vlan_present) && target_ifindex != skb->ifindex`）；在 ebpf.rs 与 server/udp.rs 增加 `relay_ip` 未指定/跨族拒绝写入 `PEER_MAP` 保护及多 `bind_addrs` 端口一致性启动校验（`test_runner.c` Case 19、21、25 覆盖）。

### P1-6：传统 `clsact` 回退模式（Linux 5.10..6.5）进程异常退出后残留旧程序导致重启永久黑洞

* **位置**：ebpf.rs（`init_ebpf_fastpath` 中 `!use_tcx` 分支）  
    
* **问题描述**：  
    
  * 当运行在 Linux 5.10..6.5 且开启 `allow_legacy_tc = true` 时，ebpf.rs 调用 `prog.attach(iface, TcAttachType::Ingress)` 并把 `SchedClassifierLinkId` 存储在 `_links` 中。  
      
  * 与 `tcx`（Linux ≥ 6.6 FD-backed BPF Link）不同，传统 netlink `clsact` filter **不具备进程崩溃（如 `SIGKILL` / OOM）自动卸载语义**。  
      
  * 更严重的是：`aya` 每次默认使用随机/递增优先级或自动分配 handle 挂载 `clsact` filter，**不会替换旧进程遗留的 filter**；而旧 filter 绑定的旧 `SESSION_MAP` 早已不再被新进程更新！因此一旦进程被 `SIGKILL` 后重启，网卡上会同时挂载着「旧的 `iroh_relay_tc_ingress`（排在前面）」与「新的 `iroh_relay_tc_ingress`」。旧程序查不到任何新 `session_id`，会将所有新会话包直接 `TC_ACT_SHOT` 丢弃，导致整个节点 UDP 永久瘫痪直到人工清理 `tc qdisc`！


* **修复建议**：  
    
  * 依据设计文档 §5.1 说明，在传统 `clsact` 模式下使用**固定优先级与固定 handle（或按程序名检测并先卸载/覆盖同位置已有 `iroh_relay_tc_ingress` filter）**，确保进程重启时能原子替换崩溃残留的旧 filter。


* **处理结论：✅ 已接受并修复**  
    
  * 已在 ebpf.rs 的 `!use_tcx` 分支中增加启动前通过 `aya::programs::tc::qdisc_detach_program(..., TcAttachType::Ingress, PROG_TC_INGRESS)` 遍历清理残留 `clsact` 滤波器的逻辑。

### P1-7：非 `SO_REUSEPORT` 平台多 worker 启动崩溃，且 `session_id` 分配存在 TOCTOU 竞态

* **位置**：server/udp.rs（`UdpRelayBound::bind`、`bind_one_udp_socket`）、main.rs、clients.rs（`register`、`rotate_udp_credentials`）  
    
* **问题描述**：  
    
  1. **非 `SO_REUSEPORT` 平台多 worker 绑定冲突**：`main.rs` 默认计算 `worker_threads = available_parallelism().min(4)`，通常 `> 1`。但在 `bind_one_udp_socket` 中，非 Unix 或 Solaris/illumos 平台（如 Windows）会跳过 `set_reuse_port(true)`，随后 `UdpRelayBound::bind` 的循环仍尝试对同一个 `resolved_addr` 多次绑定 UDP socket，必然触发 `AddrInUse` 导致启动失败。  
       
  2. **`session_id` 分配 TOCTOU 竞态**：设计文档 §4.2-2 明确要求「通过 `udp_sessions.entry(id)` 判重重试」。当前 `clients.rs` 在 `register` 和 `rotate_udp_credentials` 中先执行 `self.0.udp_sessions.contains_key(&candidate)` 判重，之后才调用 `self.0.udp_sessions.insert(...)`。并发注册两个客户端若极低概率撞车，后插入者会覆盖前一个活跃会话。


* **修复建议**：  
    
  * 在不支持 `SO_REUSEPORT` 的平台上将 `worker_threads` 强制钳制为 `1`（并打警告日志）或采用单 socket 收包 \+ 多 worker channel 分发；  
      
  * 使用 `self.0.udp_sessions.entry(candidate)` 的 `Entry::Vacant` 原子插入占位。


* **处理结论：✅ 已接受并修复**  
    
  * 已在 server/udp.rs 将非 `SO_REUSEPORT` 平台的 `worker_threads` 强制钳制为 `1` 并打印告警；已在 clients.rs 新增 `insert_unique_udp_session` 通过 `DashMap::entry` 原子查重插入占位。

### P1-8：客户端探测与保活边界问题（高 RTT 重传失配、初始 RTT 偏大、只收不发场景黑洞未探测）

* **位置**：client/udp.rs（`handle_probe_timeout`、`handle_udp_packet`、`on_timer_fired`、`on_network_change`）  
    
* **问题描述**：  
    
  1. **高 RTT 下 `BindReq` 重传覆盖 `last_sent_nonce` 导致首次探测失败**：`PROBE_RETRY_DELAYS[0]` 为 `200ms`。若客户端到 Relay 的单次 RTT 为 `250ms`（跨洲常见），客户端在 `t=200ms` 递增 `nonce=2` 重发 `BindReq`，将 `probe.last_sent_nonce` 改为 `2`；`t=250ms` 首个 `BindChallenge(echo_client_nonce=1)` 到达，因 `chal.echo_client_nonce != probe.last_sent_nonce` 被直接丢弃；`t=700ms` 若第二个 `BindReq` 又触发 `500ms` 超时前仍未等回，会在多次无效递增中频繁丢弃合法 Challenge。应记录最近几个已发 `nonce`（如滑动窗口或 `nonce >= initial_nonce && nonce <= last_sent_nonce`）。  
       
  2. **`BindAck` 初始 RTT 实测约为 `2 * RTT`**：`probe.sent_at` 在发送 `BindReq` 时记录，而在收到两步往返后的 `BindAck` 时计算 `Instant::now() - probe.sent_at`，其值等于 **2 RTT \+ 服务端处理耗时**（且若经历了重传还包含退避时间）。后续快速探测静音窗口 `3 * act.rtt` 会被放大为 **6 RTT**，加长黑洞检测耗时。应在发出 `BindConfirm` 时记录确认阶段起点来估算单次 RTT。  
       
  3. **只收不发（单向接收）或空闲连接的 15s 保活 `Ping` 无超时降级**：`SendKeepalive` 发出 `UdpPing` 后，仅重置了 `next_keepalive_at = now + keepalive_interval` 并记录 `last_keepalive_ping`，**没有设置等待 `Pong` 的超时判断**。如果客户端只收数据不发数据（或处于空闲状态），当 UDP 路径被中间防火墙静默回收/阻断时，`fast_probe` 永远不会触发（因无出站 `Data`），15s 保活 `Ping` 丢失也不会触发降级，导致接收端黑洞持续到服务端 45s TTL 过期才清理，期间下行全部丢失。  
       
  4. **`on_network_change` 立即切换新 socket 造成断流**：当网络变更（例如本地新增虚拟网卡或切换路由但原有出口仍短暂可达）触发 `CheckConnection` \-\> `trigger_udp_rebind()` 时，`on_network_change` 立即调用 `start_probing(creds, true, None, true)`：不仅把 `keep_active` 设为 `None`（立刻把出站切回 WS，违背平滑升级），还立刻创建新 `UdpSocket` 替换销毁旧 `self.socket`，立即丢弃旧端口在途下行 UDP 包。


* **修复建议**：  
    
  * 在 `ProbeState` 中保留当前探测允许匹配的 `nonce` 区间，并在发送 `BindConfirm` 时重置 RTT 采样起点；  
      
  * 为周期性保活 `Ping` 也增加超时回退（例如连续 2 次保活无 `Pong` 降级，或发送保活 `Ping` 后在 `FAST_PROBE_TIMEOUT` 内未收包触发重探）；  
      
  * 评估在 `on_network_change` 中保留旧 `ActiveState` 直到新绑定成功（或仅在本地 IP 确已失效时才强制销毁旧 socket）。


* **处理结论：⚠️ 部分接受（子项 1\~3 已修复；子项 4 拒绝）**  
    
  * **已接受修复（子项 1\~3）**：在 client/udp.rs 为 `ProbeState` 引入 `min_sent_nonce..=last_sent_nonce` 容忍窗口与 `confirm_sent_at`（基于 `BindConfirm` 阶段计量 1-RTT 初始估计），并为周期性保活 `UdpPing` 新增 `keepalive_pending`（超时重试后回落 `DegradedToWs`），补充单测 `high_rtt_delayed_bind_challenge_and_confirm_rtt` 与 `keepalive_timeout_triggers_retry_and_ws_fallback`。  
      
  * **子项 4 拒绝原因**：`trigger_udp_rebind()` 仅在操作系统发生链路/路由切换时被触发，此时旧 `UdpSocket` 在内核态往往绑定着已失效的本地源 IP 或缓存陈旧的内核路由；若强行保留 `keep_active`，不仅会把在途上行流量继续灌入已失效路由/错误源地址，还会在切回旧端口失败时加重丢包。网络切换涉及 1\~2 RTT 的重绑窗口期间，原有稳定连接的 WebSocket 通道可实现零丢包承接，无需也不会造成用户面断流。

## 4\. P2 改进建议（性能、安全细节、可观测性与测试/文档缺口）

### P2-1：性能优化建议

1. **热路径零堆分配**：  
     
   * server/udp.rs `run_udp_worker` 每次 `recvmmsg` 调用都会在栈外堆分配一次 `Vec<IoSliceMut>`；可通过预分配或复用索引切片/分批数组消除每批堆分配。  
       
   * server/udp.rs `UdpRelayBound::bind` 虽然开启了 `SO_REUSEPORT` 创建了 `worker_threads` 个收包 socket，但 `send_sockets` 只放入了每个地址的第 1 个 socket，导致多核 worker 转发及 WS→UDP 发送共享同一个 `Arc<BoundUdpSocket>` 争抢内部锁与内核 socket 锁。建议为每个 worker 分配专属发送 socket 或按 worker 索引哈希分片发送。  
       
   * clients.rs `send_packet`（WS→UDP 分支）每次调用都执行 `Vec::with_capacity` 堆分配 `pkt_buf`，可考虑复用 `thread_local!` 或栈缓冲。

   

2. **减少 eBPF 控制面锁扫描开销**：ebpf.rs `sync_sessions` 每 2 秒调用一次 `clients.refresh_udp_rate_limits()`，对全量 `udp_sessions` 获取分片写锁扫描 `watch::Receiver::has_changed()`。实际 `RelayService::set_client_rate_limit` 时已同步调用过 `refresh_udp_rate_limits()`，无需每 2 秒再全表写锁扫描（或先通过全局版本原子变量判断是否发生变化）。  
     
* **处理结论：✅ 已接受并修复**  
    
  * 已在 server/udp.rs 将 `run_udp_worker` 批接收向量改为栈上 `[IoSliceMut; 16]`，并将 `UdpRelaySender` 发送改用 `rr_cursor` 在全部 worker Socket 间轮询分片；在 clients.rs `send_packet` 改为 `[0u8; 2048]` 栈缓冲；在 ebpf.rs 移除 2 秒周期中冗余的 `refresh_udp_rate_limits()` 全表写锁扫描。

### P2-2：协议细节、SSRF 与边界加固

1. **SSRF 过滤补强**（client/udp.rs）：  
     
   * 当 `ws_peer_addr` 为 `None` 时 `ws_is_public` 为 `false`，未做私网过滤；建议对无法确认远端地址的情况采取 fail-closed（仅允许公网 IP）；  
       
   * `is_public_ip()` 当前未过滤 IPv4 `0.0.0.0/8`（"this" network）、`192.0.0.0/24`（IETF 协议保留）、`198.18.0.0/15`（基准测试网段）、`240.0.0.0/4`（保留地址）以及 IPv6 `2001:db8::/32`（文档地址，参考 `noq`/`iroh` 常见保留网段检查）。

   

2. **`Unknown(u32)` 编解码往返与 `UdpEndpointHint` 扩展性**（protos/relay.rs）：  
     
   * `UdpSessionControl::Unknown(tag)` 和 `UdpStateReport::Unknown(tag)` 派生了 `serde::Serialize`，但在 `postcard` 序列化的枚举中，将 `Unknown(9)` 编码再解码会变成 tag `4`（`Unknown` 自身在 Rust 枚举里的索引 `4`）而非 tag `9`；虽然通常只读不回发，建议禁止序列化 `Unknown` 或自定义序列化逻辑防误用。  
       
   * `UdpEndpointHint` 标记为 `#[non_exhaustive]` 但未采用 tag 前瞻式忽略机制，若未来 `V4` 内新增第三种提示变体，老客户端解码 `UdpSessionConfig` 会失败断连。

   

3. **WS 与 UDP 心跳解耦**（actor.rs）：  
     
   * `ActiveRelayActor::run_connected` 中每次收到 `client_stream.next()`（含来自 UDP 路径的 `Datagrams`）都会执行 `ping_interval.reset()`。在持续有单向入站 UDP 流量时，客户端侧 60s WS 保活 Ping 会被无限期推迟不再发送（仅靠服务端侧保活探测 WS 存活）。建议仅在收到来自 WS 的消息或显式控制帧时才重置 WS `ping_interval`。

   

* **处理结论：⚠️ 部分接受（子项 1、子项 2 `Unknown` 往返、子项 3 已修复；子项 2 `UdpEndpointHint` 前向兼容拒绝）**  
    
  * **已接受修复**：在 client/udp.rs 将 `resolve_udp_targets` 改为 fail-closed 并补齐 IPv4 `0.0.0.0/8`、`192.0.0.0/24`、`198.18.0.0/15`、`240.0.0.0/4` 与 IPv6 `2001:db8::/32` 过滤；在 protos/relay.rs 修复 `UdpSessionControl::Unknown` / `UdpStateReport::Unknown` 序列化按原始 varint tag 写入并在单测断言往返一致；在 client.rs、client/conn.rs 与 actor.rs 仅对非 UDP 路径收包重置 WS `ping_interval`。  
      
  * **拒绝原因（子项 2 `UdpEndpointHint` 前向兼容）**：`UdpEndpointHint`（包装为 `Option<UdpEndpointHint>`）位于 `postcard` 编码的 `UdpSessionConfig` 结构体首部（非尾部），而 `postcard` 对枚举变体和结构体字段均不带长度前缀。当旧客户端遇到未知 `UdpEndpointHint` 变体时，解析器无法在不识别变体负载布局的情况下安全跳过中间字节去解码后面的 `session_id`/`session_key`；因此 `UdpEndpointHint` 本身无法仅靠前瞻式跳过实现前向兼容，若未来需扩展新地址提示形态，应通过协议版本协商或帧尾部可选扩展字段解决。

### P2-3：指标与限速语义一致性

1. **`FastpathMetrics::rx_udp_total` 未导出**：common.h 统计了 `rx_udp_total`，但 server/metrics.rs 与 ebpf.rs 的 `sync_metrics` 未将该字段同步导出到 Prometheus 指标。  
     
2. **`udp_sessions_active` 短暂双计**：`RotateCredentials` 切换后，旧会话在 5s 宽限期（`retire_at`）内尚未被清理且 `entry.bound.is_some()` 仍为 true，会导致同一连接在 `udp_sessions_active` Gauge 中被计数为 `2`，直到 5s 后 reaper 清理。建议按连接去重或区分旋转中宽限会话。  
     
3. **静默丢弃缺乏指标**：`handle_udp_data` 丢弃超过 `max_udp_payload` 的非法/超长包以及服务端 `udp_sessions` 找不到 `session_id` 时没有任何计数器，不便于线上排障。  
     
4. **WS 与 UDP 限速器独立**：当前每个连接在 `streams::RateLimited`（WS TCP 读流）与 `UdpSessionEntry.rx_limiter`（UDP 通道）各自维护独立配额与独立 `ratelimit_notified` 标志，混用或切换期间可能触发两次 `Status::RateLimited` 通知与双倍突发额度。  
     
5. **Map Sync Actor 无界队列**：`EbpfFastpathHandle` 使用 `mpsc::unbounded_channel`，在极大规模连接震荡下建议评估有界队列或积压告警指标。  
     
* **处理结论：⚠️ 部分接受（子项 1\~3 已修复；子项 4\~5 拒绝）**  
    
  * **已接受修复（子项 1\~3）**：已在 server/metrics.rs、ebpf.rs 与 clients.rs 导出 `ebpf_rx_udp_packets_total`、新增 `udp_packets_dropped_unknown_session_total` / `udp_packets_dropped_oversized_total` 计数器，并增加 `counted_active` 标志位避免 5s 轮换宽限期内重复计数 `udp_sessions_active`（已由 `rotate_credentials_keeps_active_gauge_single_counted` 单测验证）。  
      
  * **子项 4 拒绝原因（统一 WS \+ UDP 共享限速桶）**：WS 限速通过 `AsyncRead` 睡眠施加 TCP 流控反压，而 UDP/eBPF 限速在内核 `SESSION_STATE_MAP` 内原地扣减并在超限时直接丢包（`TC_ACT_SHOT`）；同一连接在逻辑上同一时刻仅会激活一条数据通道，绝不在两条路径间并发混发上行数据。将两条路径强制共用一把跨用户态/内核态锁保护的共享桶，不仅没有实际防穿透收益，反而会为高频发包引入额外锁竞争，得不偿失。  
      
  * **子项 5 拒绝原因（Map Sync Actor 改用有界通道 \+ `try_send`）**：`RemoveSession` 与 `ClearBinding` 主要在连接断开清理和同步 `Drop` / `start_shutdown` 路径投递，这些同步析构路径无法 `.await`；若队列满时采用非阻塞 `try_send` 静默丢弃删表指令，会直接导致内核 `PEER_MAP` / `SESSION_MAP` 永久残留“幽灵表项”，把对端发来的下行包重定向至已关闭或他人复用的地址引发持久黑洞，危害远大于无界控制通道短时积压。

### P2-4：测试与文档缺口（对照设计文档 §7.2 与 §8.2）

1. **伪单测**：client/udp.rs 中的 `proxy_url_forces_udp_disabled` 仅手动构造 `UdpClientState::new(RelayUdpMode::Disabled, ...)` 断言 `is_enabled() == false`，并未测试 `ClientBuilder::new(...).proxy_url(...)` 端到端连接时真正强制降级 `RelayUdpMode::Disabled` 的路径。  
     
2. **eBPF `BPF_PROG_TEST_RUN` 测试覆盖缺口**（test\_runner.c）：尚未覆盖 `pass_gso`、`pass_inactive`、IPv4 分片、`ihl > 5`、IPv6 `udp.check == 0` 拒绝、`SESSION_FLAG_UNBOUND` 发送 `Ping` 拒绝、非法 `msg_type`、`CHECKSUM_COMPLETE` skb 校验。  
     
3. **缺少 §7.2 要求的多项关键集成与混沌测试**：  
     
   * `cargo fuzz` 针对 `protos/udp.rs` 解码器的长时模糊测试；  
       
   * Linux `netns` \+ `veth` 端到端 eBPF 转发测试（包含 `rx-udp-gro-forwarding on/off` 与 `tshark`/`tcpdump` 抓包校验及 `SIGKILL` 清理测试）；  
       
   * 「UDP/WS 频繁抖动切换」混沌测试（验证 10s 迟滞冷却防震荡）；  
       
   * `V1`/`V2`/`V3` 客户端发送 `UdpStateReport` 触发 `FrameNotAllowedInVersion` 断连的测试；  
       
   * 多连接同 `EndpointId` 抢占后（`inactive` → 淘汰 → 恢复 `active`）UDP 路由恢复测试。

   

4. **文档缺口**：  
     
   * §8.2 要求补充 `docs/` 运维部署指南（拓扑支持矩阵、`ethtool -K <iface> rx-udp-gro-forwarding off`、`bpf_redirect_neigh` 绕过 `netfilter`/`conntrack` 的防火墙注意事项），目前 `docs/` 中尚未创建；  
       
   * server/http\_server.rs 中 `RelayService::set_relay_urls` 的文档注释仍只提及 `ProtocolVersion::V3`，建议同步说明其同时控制 `V4` 的通告能力。

   

* **处理结论：⚠️ 部分接受（除 `cargo fuzz` 与真实 `netns`/`veth` 实测外，其余测试与文档缺口已全部补齐）**  
    
  * **已完成**：在 client/udp.rs 替换为真实 HTTP `CONNECT` 代理集成测试 `proxy_url_connect_forces_udp_disabled`、`high_rtt_delayed_bind_challenge_and_confirm_rtt`、`keepalive_timeout_triggers_retry_and_ws_fallback`、`rebind_required_ignored_during_degraded_cooldown`、`rotate_credentials_preserves_non_first_target_and_wraps` 与 `conn_split_ws_backpressure_does_not_block_udp`；在 test\_runner.c 扩充至 25 项内核测试；在 server/udp.rs 新增 `v1_v2_v3_udp_state_report_disconnects_client`、`duplicate_endpoint_preemption_and_promotion_udp_routing` 等 5 项服务端单测；新增运维手册 udp-relay-ebpf-ops.md 并更新 server/http\_server.rs 文档注释与 udp-relay-ebpf-design.md。  
      
  * **部分延后原因（`cargo fuzz` 与基于真实 `netns`/`veth` 的 `gso_segs`、`CHECKSUM_COMPLETE`、`SIGKILL` 运行时验证）**：Linux 内核 `BPF_PROG_TEST_RUN` 系统调用禁止向 `ctx_in` 中的只读字段 `gso_segs`、`gso_size` 与 `ip_summed`（`CHECKSUM_COMPLETE`）写入伪造值，因此在无 `veth`/物理网卡的单元测试加载器中无法直接模拟触发 GSO 拆分、硬件校验和增量或 `SIGKILL` 链路行为。相关校验已基于静态编码/25 项内核测试先行验证，上述真网络环境实测与长时 `cargo fuzz` 统一延后至下一阶段 Phase 2.3（4 台测试服务器与 `netns` 联调环境）一并执行。

## 5\. 建议修复优先级路线

1. **第一批（合入主干前必须修复）**：  
     
   * **P0-1**：调整运行时启动与 `drop_linux_capabilities()` 时序，确保全部端口绑定完成后且在线程池派生前对全进程彻底丢权；  
       
   * **P0-2**：修正 `relay_tc.bpf.c` 在 `CHECKSUM_COMPLETE` 下的 `BPF_F_RECOMPUTE_CSUM` 标志与文档 §5.3-7；  
       
   * **P0-3**：将 `CTRL_RATELIMIT_MAP` 改为 `BPF_MAP_TYPE_LRU_PERCPU_HASH`（或加锁）彻底消除下溢漏洞；  
       
   * **P0-4**：拆分 `SESSION_MAP` 元数据与限速态以消除免锁读撕裂与覆盖写，并将 `sync_ebpf_sessions` 中的 `SYS_bpf` 移出 `DashMap` 锁外；  
       
   * **P0-5**：客户端 UDP 接入 `noq_udp::UdpSocketState` 实现 `DF=1` 与双向 ECN，并修复 `Conn` 拆分后 `Stream::poll_next` 并发操作 `WsBytesFramed` 写端与 WS 背压阻塞 UDP 的问题。

   

2. **第二批（Phase 1 / Phase 2 生产化前修复）**：  
     
   * 解决 **P1-1** 至 **P1-8**（严格超长 MTU 丢弃与 eBPF 长度上限、多目标/挂起期凭据轮换、`RebindRequired` 范围收敛、令牌桶精度与口径统一、非 `SO_REUSEPORT` 多 worker 与 `clsact` 残留清理、高 RTT 探测与空闲保活超时）。

   

3. **第三批（性能加固与测试补齐）**：  
     
   * 落地 **P2-1** 至 **P2-4**，补全 `netns` 端到端 eBPF 测试、`cargo fuzz`、抖动混沌测试及运维部署文档。

## 6\. 修订后全量复验结果

以下结果均为最终代码与文档修改完成后的实测输出：

* **eBPF 编译与内核单元测试**：  
    
  * `./iroh-relay-ebpf/build.sh`：通过（生成 iroh-relay-ebpf.o，BTF 校验通过）。  
      
  * `sudo /tmp/iroh-ebpf-test iroh-relay-ebpf/target/iroh-relay-ebpf.o`：**25/25** `BPF_PROG_TEST_RUN` 内核测试全部通过。


* **Rust 测试与端到端校验**：  
    
  * `cargo test -p iroh-relay-ebpf-common`：**1 passed, 0 failed**。  
      
  * `cargo test -p iroh-relay --features server,metrics,test-utils,ebpf-fastpath`：**全部通过，0 failed**（`lib` 127 passed、`main.rs` 8 passed、`accept_emfile` 1 passed、`relay_axum` 1 passed、`relay_hyper` 1 passed、`runtime_auth` 6 passed、`timeouts` 7 passed、`doc-tests` 8 passed）。  
      
  * `cargo test -p iroh --test relay_udp`：**2 passed, 0 failed**。  
      
  * `cargo test -p iroh --lib socket::transports::relay`：**16 passed, 0 failed**（126 filtered）。


* **跨平台编译与静态检查**：  
    
  * `cargo check --target wasm32-unknown-unknown -p iroh-relay` 与 `cargo check --target wasm32-unknown-unknown -p iroh`：均通过。  
      
  * `cargo clippy -p iroh-relay-ebpf-common -p iroh-relay --all-targets --features server,metrics,test-utils,ebpf-fastpath -- -D warnings`：**0 warnings / 0 errors**。

## 7\. 复审结论与补充边界意见

### 7.1 复审结论

* **总体复审结果**：**通过（可进入 Phase 2.3 真机 / `netns` 联调）**。  
    
* 全部 **5 项 P0**（`P0-1` \~ `P0-5`）与已采纳的 **P1/P2** 修复均已复核落地、逻辑闭环；**P1-8 子项 4、P2-2 子项 2（`UdpEndpointHint` 前向兼容）、P2-3 子项 4\~5** 的拒绝理由以及 **P2-4** 的阶段延后安排在技术权衡上均成立、予以认可。

### 7.2 复审新增 2 处微小边界（P2，建议顺手修复）

#### R2-1：`client/conn.rs` 中 `Sink::start_send` 切入 UDP 快路径时未清除 `sink_slot_reserved`

* **位置**：client/conn.rs（`Sink<ClientToRelayMsg>::start_send`）  
    
* **问题描述**：若 `ClientSink::poll_ready` 在非 `UdpActive` 阶段（如 `UdpProbing`）将 `self.sink_slot_reserved` 置为 `true`，随后在 `start_send(ClientToRelayMsg::Datagrams { .. })` 调用前 UDP 恰好完成两步绑定切入 `UdpActive`，此时 `self.udp.try_send_datagrams(...)` 返回 `true` 并直接 `return Ok(())`，未将 `self.sink_slot_reserved` 复位为 `false`。这会导致后续 `Stream::poll_next` 中的 `flush_udp_ws_reports` 持续因 `if self.sink_slot_reserved { return; }` 跳过，直到下一次经 `ClientSink` 发送非数据帧（若期间空闲或只收不发触发保活超时降级，会延迟 `UdpStateReport::DegradedToWs` 上报）。  
    
* **修复建议**：在 `Sink::start_send` 中 `self.udp.try_send_datagrams(...)` 成功返回前的分支补充 `self.sink_slot_reserved = false;`。  
    
* **处理结论：✅ 已核实修复**（见 `iroh-relay/src/client/conn.rs:426-431`，已复位 `sink_slot_reserved = false` 并在队列非空或待刷新时触发 `wake_stream.notify_one()`）。

#### R2-2：`server/udp.rs` 中 `PreboundUdpRelay::attach_ebpf` 降级分支未执行进程丢权

* **位置**：server/udp.rs（`PreboundUdpRelay::attach_ebpf`）  
    
* **问题描述**：当 `ebpf_cfg.strict == false` 且 `ebpf::preattach_ebpf_fastpath(...)` 失败降级回 Phase 1 用户态 UDP 时，当前 `Err(reason)` 分支仅打印告警并直接返回 `Ok(())`，未调用 `ebpf::drop_process_capabilities(verify_single_thread)`。这会导致进程虽然降级运行于 Phase 1，但仍保留原本授予的 `CAP_BPF`/`CAP_NET_ADMIN` 能力，存在最小权限收缩遗漏。  
    
* **修复建议**：在 `ebpf_cfg.strict == false` 的降级分支中，当 `drop_capabilities && ebpf_cfg.drop_capabilities` 为真时同样调用 `ebpf::drop_process_capabilities(verify_single_thread)` 清零进程能力。  
    
* **处理结论：✅ 已核实修复**（见 `iroh-relay/src/server/udp.rs:441-446`，降级分支已补齐 `ebpf::drop_process_capabilities(verify_single_thread)`）。

## 8\. 深度一致性复核意见（2026-12-05，基于最新同步源码）

> **复核方式**：对照设计文档 v2.1（udp-relay-ebpf-design.md）逐文件核对最新源码（`relay_tc.bpf.c`、`common.h`、`ebpf.rs`、`server/udp.rs`、`server/clients.rs`、`server/client.rs`、`server/http_server.rs`、`server/metrics.rs`、`client/conn.rs`、`client/udp.rs`、`protos/udp.rs`、`protos/common.rs`、`http.rs`、`actor.rs`）。 **复核结论**：✅ **已全部闭环处理** —— 本轮新增 **R3-1 ~ R3-4、R3-5（子项 2）与 R3-6** 已全部接受并修复；**R3-5（子项 1：`rate_bps == 0` 路径新增 `SessionStateVal.rx_bytes` 每包写回与 2s 同步）** 经技术评估予以**拒绝**并同步修订设计文档 §5.4-3（理由见下文）。

### 8.1 本次新发现问题汇总

| 编号 | 严重度 | 所属模块 | 摘要 | 状态 |
| :---- | :---- | :---- | :---- | :---- |
| **R3-1** | P1 | `server/ebpf.rs` | `UpdateRateLimit` 在会话已删除时向 `SESSION_STATE_MAP` 写入永不清理的孤儿表项，且违背设计 §5.4-3“不破坏现有令牌与时钟” | ✅ 已接受并修复 |
| **R3-2** | P1 | `server/clients.rs` | `rotate_udp_credentials` 在 WS 控制面发送失败回滚时未恢复 `old_entry.retire_at`，导致旧会话 5s 后被误回收 | ✅ 已接受并修复 |
| **R3-3** | P1 | `client/udp.rs` | 客户端入站 ECN CE 合并未校验 `hdr.ecn` 为 ECT，可能将 Not-ECT 包误升为 `Ce`（违反 RFC 3168 与设计 §3.3-1） | ✅ 已接受并修复 |
| **R3-4** | P1 | `client/udp.rs` | `RotateCredentials` 过渡期收到旧会话 `Pong(addr_mismatch)` 会用旧凭据覆盖正在探测的新凭据 | ✅ 已接受并修复 |
| **R3-5** | P2 | `ebpf.rs` / `clients.rs` / `relay_tc.bpf.c` | 快路径 `rx_bytes` 未按设计 §5.4-3 增量同步；慢路径未绑定/错源 `Data` 丢包未计入 `udp_packets_dropped_unknown_session_total` | ⚠️ 部分接受（子项 2 修复；子项 1 拒绝改写，已同步文档） |
| **R3-6** | P2 | `docs/udp-relay-ebpf-design.md` | 设计文档 §5.4-2、§6、§8.2 与附录 B 残留 P0-4 拆分前关于 `SessionVal` 内置锁的过时描述 | ✅ 已接受并修复 |

### 8.2 问题详情与修复建议

#### R3-1（P1）：`ebpf.rs` `UpdateRateLimit` 在会话已删除时向 `SESSION_STATE_MAP` 写入孤儿表项，且与设计 §5.4-3 语义不完全一致

* **位置**：ebpf.rs（`EbpfFastpathRuntime::apply_cmd` `UpdateRateLimit` 分支，L789–816）  
    
* **问题描述**：  
    
  1. **孤儿表项泄漏**：处理 `UpdateRateLimit` 时，代码调用 `bpf_map_lookup_state_locked(state_fd, &session_id_be).ok().flatten().unwrap_or_default()` 后**无条件**执行 `bpf_map_update_state_locked`。若该 `session_id` 已先一步被 `RemoveSession` 清理（断连与动态调限竞态），`lookup` 返回 `None` 后 `.unwrap_or_default()` 会向 `SESSION_STATE_MAP` 重新插入一条**永不被回收的僵尸条目**，长期运行可能耗尽 65536 上限。  
       
  2. **与设计 §5.4-3 偏差**：设计 §5.4-3 要求 `UpdateRateLimit` 更新 `SESSION_MAP` 中的 `rate_bps`/`burst_bytes` 时“不破坏 `SESSION_STATE_MAP` 中的现有令牌与时钟”；当前实现每次调限都会先读再写整个 `SessionStateVal`，不仅重置 `tokens = burst_bytes`、`last_refill_ns = now`（在调小限速或频繁调限时赠送额外突发），还在两步 syscall 之间可能覆盖内核刚更新的 `rx_bytes`/`last_seen_ns`。


* **修复建议**：  
    
  * 先读取 `SESSION_MAP[session_id_be]`，若条目已不存在则直接 `return`，严禁向 `SESSION_STATE_MAP` 写入孤儿表项；  
      
  * 仅在 `cur.rate_bps == 0 && rate_bps > 0`（首次从不限速切入限速，需初始化 `tokens = burst_bytes`）或 `limit.is_none()`（清除 `SESSION_STATE_RATELIMITED_HIT`）且 `SESSION_STATE_MAP` 存在时才更新 `SESSION_STATE_MAP`，常规调限仅 RCU 替换 `SESSION_MAP`。

* **处理结论：✅ 已接受并修复**（见 [ebpf.rs](file:///home/jack/src/iroh/iroh-relay/src/server/ebpf.rs) `UpdateRateLimit` 分支：改为先查 `SESSION_MAP`，不存在则直接返回以免产生 `SESSION_STATE_MAP` 孤儿条目；仅当 `prev_rate_bps == 0 && rate_bps > 0` 或 `limit.is_none()` 时读取更新 `SESSION_STATE_MAP`，常规调限仅 RCU 替换 `SESSION_MAP` 中的 `rate_bps`/`burst_bytes`，不破坏现有令牌、时间戳与 `rx_bytes`）。

#### R3-2（P1）：`clients.rs` `rotate_udp_credentials` 发送失败回滚时漏掉恢复 `old_entry.retire_at`

* **位置**：clients.rs（`Clients::rotate_udp_credentials`，L661–685）  
    
* **问题描述**：当 `!old_was_bound`（旧会话处于未绑定/降级/挂起态）时，L661–665 预先将 `old_entry.retire_at` 设为 `Some(now + 5s)`。若随后 L675 `ws_control_tx.try_send(ctrl)` 因控制面队列满而失败，L676–684 仅删除了新分配的 `new_sid`，**没有将 `old_entry.retire_at` 回滚为 `None`**。5 秒后 `reap_expired_udp_sessions` 会将 `old_sid` 一并清理，导致该连接在服务端彻底丢失所有合法 `session_id`，后续 UDP 探测永久报 `unknown_session`。  
    
* **修复建议**：将 `old_entry.retire_at = Some(...)` 的写入移至 `ws_control_tx.try_send(ctrl)` 成功之后，或在 `is_err()` 回滚分支中显式恢复 `old_entry.retire_at = None`。

* **处理结论：✅ 已接受并修复**（见 [clients.rs](file:///home/jack/src/iroh/iroh-relay/src/server/clients.rs) `rotate_udp_credentials`，已将 `old_entry.retire_at = Some(...)` 的设置移至 `ws_control_tx.try_send(ctrl)` 成功之后，并新增单测 `rotate_udp_credentials_send_err_keeps_old_retire_at_none` 验证发送失败时旧会话永不被误回收）。

#### R3-3（P1）：客户端 `client/udp.rs` 入站 ECN CE 合并未校验 `hdr.ecn` 为 ECT

* **位置**：client/udp.rs（`UdpClientState::handle_udp_packet` `UdpMsgKind::Data` 分支，L1268–1272）  
    
* **问题描述**：设计文档 §3.3-1 明确要求“若入站 IP 头标记为 `CE (0b11)` **且中转头 `ecn` 为 ECT（`1=Ect1` 或 `2=Ect0`）**，则将中转头 `ecn` 升级为 `Ce (3)`”。服务端慢路径（`clients.rs:1139-1144`）与内核快路径（`relay_tc.bpf.c:471-472`）均严格实现了该条件；但客户端 `client/udp.rs:1268-1272` 写为 `if inbound_ce { Some(EcnCodepoint::Ce) } else { hdr.ecn }`，当 `hdr.ecn` 为 `None`（Not-ECT）时仍会无条件提升为 `Ce`，违背 RFC 3168 语义，可能导致内层 `noq` ECN 校验失败或误降拥塞窗口。  
    
* **修复建议**：统一改为：

```
let effective_ecn = match (inbound_ce, hdr.ecn) {
    (true, Some(noq_proto::EcnCodepoint::Ect0 | noq_proto::EcnCodepoint::Ect1)) => {
        Some(noq_proto::EcnCodepoint::Ce)
    }
    (_, ecn) => ecn,
};

```

* **处理结论：✅ 已接受并修复**（见 [client/udp.rs](file:///home/jack/src/iroh/iroh-relay/src/client/udp.rs) `UdpMsgKind::Data` 分支，已改为严格匹配 `Ect0 | Ect1` 时才升为 `Ce`，并新增单测 `inbound_ecn_ce_merge_respects_not_ect` 覆盖 `Not-ECT` / `ECT(0)` / `ECT(1)` 边界）。

#### R3-4（P1）：`client/udp.rs` 凭据轮换期间收到旧会话 `Pong(addr_mismatch)` 会丢弃新凭据

* **位置**：client/udp.rs（`UdpClientState::handle_udp_packet` `UdpMsgKind::Pong` 分支，L1194–1238）  
    
* **问题描述**：当客户端正在执行 `RotateCredentials`（处于 `UdpPhase::Probing(probe)`，`probe.creds` 为新凭据，`probe.keep_active = Some(old_act)` 为旧凭据）时，若旧会话收到带 `PONG_FLAG_ADDR_MISMATCH` 的 `Pong`，代码将 `rebind_creds = Some(act.creds)`（旧凭据）并调用 `self.start_probing(creds, true, None, false, 0)`，**直接用旧凭据覆写并丢弃了正在探测的 `new_creds`**。  
    
* **修复建议**：当 `self.phase` 为 `UdpPhase::Probing(probe)` 且由 `keep_active` 触发 `addr_mismatch` 时，仅清空 `probe.keep_active = None`（退回 WS 过渡）并继续使用 `probe.creds`（新凭据）完成绑定，避免丢失新凭据。

* **处理结论：✅ 已接受并修复**（见 [client/udp.rs](file:///home/jack/src/iroh/iroh-relay/src/client/udp.rs) `UdpMsgKind::Pong` 分支，当由 `keep_active` 收到 `PONG_FLAG_ADDR_MISMATCH` 时仅置 `probe.keep_active = None` 并更新 `udp_active = false`，保留正在探测的 `probe.creds`，并新增单测 `pong_addr_mismatch_during_rotation_preserves_new_creds`）。

#### R3-5（P2）：快路径 `rx_bytes` 同步与慢路径 `udp_packets_dropped_unknown_session_total` 口径未对齐设计文档

* **位置**：ebpf.rs（L964–996）、clients.rs（L1066–1085、L1266–1288）、relay\_tc.bpf.c（L423–428）  
    
* **问题描述**：  
    
  1. 设计 §5.4-3 要求 2s 同步任务从 `SESSION_STATE_MAP`“增量同步快路径 `rx_bytes`”，但 `ebpf.rs::sync_sessions` 与 `clients.rs::apply_ebpf_session_sync` 未读取或导出 `val.rx_bytes`（且 `relay_tc.bpf.c` 在 `rate_bps == 0` 时未累加 `state->rx_bytes`）。  
       
  2. 设计 §7.1 将 `udp_packets_dropped_unknown_session_total` 定义为“未知/未绑定/地址不匹配/异常 `Data` 丢包”，但 `clients.rs:1066-1085` 仅在查无 `session_id`（L1067）时递增；未绑定/已降级会话（L1084 `None => None`）、源地址不匹配（L1071）及头部解码失败（L1049）均未递增该指标（单测 `degraded_session_ignores_spoofed_data_and_counts_drops` 实际靠另发一个未知 `session_id` 报文通过断言）。


* **修复建议**：明确 `rx_bytes` 是否纳入导出（若仅由 `ebpf_fastpath_tx_bytes_total` 统计全局流量，则修订设计 §5.4-3）；同时在 `clients.rs:1071/1084` 补齐丢包计数以对齐设计 §7.1 口径。

* **处理结论：⚠️ 部分接受（子项 2 已修复；子项 1 拒绝新增每包 `rx_bytes` 写/同步，改为修订设计文档 §5.4-3）**
  * **子项 2 已接受修复**：已在 [clients.rs](file:///home/jack/src/iroh/iroh-relay/src/server/clients.rs) `handle_udp_data` 为解码失败、源地址不匹配与未绑定/已降级三处丢弃分支补齐 `metrics.udp_packets_dropped_unknown_session_total.inc()`，并在 [server/udp.rs](file:///home/jack/src/iroh/iroh-relay/src/server/udp.rs) 更新 `degraded_session_ignores_spoofed_data_and_counts_drops` 直接校验降级后发送迟到包即递增该计数器（然后再额外发未知 `session_id` 验证 `< 2` 递增）。
  * **子项 1 拒绝原因**：快路径全局流量已由每 CPU 无锁数组 `METRICS_MAP.fastpath_tx_bytes`（导出为 `ebpf_fastpath_tx_bytes_total`）以零跨核缓存行争用精确导出，且 `iroh-relay` 服务指标体系中没有按每会话导出 Prometheus 字节指标（防止高基数标签爆炸）。若在默认无限速（`rate_bps == 0`）无锁快路径上为 `SessionStateVal.rx_bytes` 增加每包共享 Map 写入，既会与多个 RSS 核写同一缓存行引发 `dirty` 缓存行乒乓与非原子丢更新竞态，也会抵消 `touch_interval_ns`（1s 节流懒写 `last_seen_ns`）的扩展性优化；因此保持内核代码不写该字段，并将设计文档 [udp-relay-ebpf-design.md](file:///home/jack/src/iroh/docs/udp-relay-ebpf-design.md) §5.4-3 修订对齐实现口径。

#### R3-6（P2）：设计文档残留 P0-4 拆分前的过时描述

* **位置**：udp-relay-ebpf-design.md（§5.4-2、§6、§8.2、附录 B P0-3 行）  
    
* **问题描述**：实现与设计 §5.2-2 均已将 `bpf_spin_lock` 令牌桶从 `SessionVal` 拆分至 `SESSION_STATE_MAP`（`SessionStateVal`），但 §6（「带宽滥用与 Map 耗尽」）与附录 B（P0-3 行）仍写 `SessionVal 内置 bpf_spin_lock` / `FLAG_RATELIMITED_HIT`；§8.2 改动清单漏列 `SessionStateVal`；§5.4-2 未补充 `SESSION_STATE_MAP` 与 `SESSION_MAP` 的建删先后顺序（代码已正确实现先建 `SESSION_STATE_MAP` 再写 `SESSION_MAP`、先删 `SESSION_MAP` 再删 `SESSION_STATE_MAP`）。  
    
* **修复建议**：同步更新设计文档上述 4 处表述，保持文档与代码完全一致。

* **处理结论：✅ 已接受并修复**（已同步更新 [udp-relay-ebpf-design.md](file:///home/jack/src/iroh/docs/udp-relay-ebpf-design.md) §5.4-2、§5.4-3、§6、§8.2 与附录 B，完全对齐拆分后的 `SESSION_MAP` / `SESSION_STATE_MAP` 架构）。