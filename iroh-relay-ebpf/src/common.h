#ifndef IROH_RELAY_EBPF_COMMON_H
#define IROH_RELAY_EBPF_COMMON_H

#include <linux/bpf.h>
#include <linux/types.h>

#define UDP_MAGIC 0x49
#define UDP_VERSION 1
#define DATA_HEADER_LEN 40

#define UDP_TYPE_DATA 0x1
#define UDP_TYPE_BIND_REQ 0x2
#define UDP_TYPE_BIND_CONFIRM 0x4
#define UDP_TYPE_PING 0x6

#define CONFIG_FLAG_ENABLED (1U << 0)
#define CONFIG_FLAG_ALLOW_IPV6 (1U << 1)

#define SESSION_FLAG_UNBOUND (1U << 0)
#define SESSION_FLAG_ACTIVE (1U << 1)

/* Bitmask stored in session_state_val.state_flags (protected by lock). */
#define SESSION_STATE_RATELIMITED_HIT (1U << 0)

#define PEER_FLAG_ACTIVE (1U << 0)

#define ADDR_FAMILY_V4 4
#define ADDR_FAMILY_V6 6

/* Control-plane per-source-IP token bucket: 50 pps, burst 100 tokens. */
#define CTRL_RATE_PPS 50ULL
#define CTRL_RATE_BURST 100ULL

/* Token scale factor for integer nanoseconds -> bytes arithmetic. */
#define NS_PER_SEC 1000000000ULL

struct relay_ebpf_config {
    __u32 flags;
    __be16 listen_port_be;
    __u16 max_udp_payload;
    __u64 touch_interval_ns;
};

/* Lock-free RCU-replaced source-session metadata stored in SESSION_MAP. */
struct session_val {
    __u8 endpoint_id[32];
    __u8 ip[16];
    __be16 port_be;
    __u8 addr_family;
    __u8 flags;
    __u32 _pad_u32;
    __u64 rate_bps;
    __u64 burst_bytes;
};

/* Mutable per-session rate-limiter and liveness state stored in SESSION_STATE_MAP. */
struct session_state_val {
    struct bpf_spin_lock lock;
    __u32 state_flags;
    __u64 tokens;
    __u64 last_refill_ns;
    __u64 rx_bytes;
    __u64 last_seen_ns;
};

struct endpoint_key {
    __u8 bytes[32];
};

struct peer_val {
    __be32 session_id_be;
    __be16 port_be;
    __u8 addr_family;
    __u8 flags;
    __u8 ip[16];
    __u8 relay_ip[16];
    __u32 tx_ifindex;
    __u32 _pad;
};

struct pair_key {
    __be32 src_session_id_be;
    __u8 dst_endpoint_id[32];
};

struct ip_key {
    __u8 bytes[16];
};

struct ctrl_rate_val {
    __u64 tokens;
    __u64 last_refill_ns;
};

struct fastpath_metrics {
    __u64 rx_udp_total;
    __u64 fastpath_tx_ok;
    __u64 fastpath_tx_bytes;
    __u64 pass_control;
    __u64 pass_pair_miss;
    __u64 pass_addr_mismatch;
    __u64 pass_peer_not_udp;
    __u64 pass_inactive;
    __u64 pass_cross_af;
    __u64 pass_gso;
    __u64 drop_unknown_session;
    __u64 drop_ratelimited;
    __u64 drop_malformed;
    __u64 drop_redirect_err;
};

_Static_assert(sizeof(struct bpf_spin_lock) == 4, "bpf_spin_lock size mismatch");
_Static_assert(sizeof(struct relay_ebpf_config) == 16, "relay_ebpf_config size mismatch");
_Static_assert(__builtin_offsetof(struct relay_ebpf_config, max_udp_payload) == 6, "max_udp_payload offset mismatch");
_Static_assert(sizeof(struct session_val) == 72, "session_val size mismatch");
_Static_assert(__builtin_offsetof(struct session_val, endpoint_id) == 0, "endpoint_id offset mismatch");
_Static_assert(__builtin_offsetof(struct session_val, ip) == 32, "ip offset mismatch");
_Static_assert(__builtin_offsetof(struct session_val, port_be) == 48, "port_be offset mismatch");
_Static_assert(__builtin_offsetof(struct session_val, addr_family) == 50, "addr_family offset mismatch");
_Static_assert(__builtin_offsetof(struct session_val, flags) == 51, "flags offset mismatch");
_Static_assert(__builtin_offsetof(struct session_val, rate_bps) == 56, "rate_bps offset mismatch");
_Static_assert(__builtin_offsetof(struct session_val, burst_bytes) == 64, "burst_bytes offset mismatch");
_Static_assert(sizeof(struct session_state_val) == 40, "session_state_val size mismatch");
_Static_assert(__builtin_offsetof(struct session_state_val, lock) == 0, "state lock offset mismatch");
_Static_assert(__builtin_offsetof(struct session_state_val, state_flags) == 4, "state_flags offset mismatch");
_Static_assert(__builtin_offsetof(struct session_state_val, tokens) == 8, "tokens offset mismatch");
_Static_assert(__builtin_offsetof(struct session_state_val, last_refill_ns) == 16, "last_refill_ns offset mismatch");
_Static_assert(__builtin_offsetof(struct session_state_val, rx_bytes) == 24, "rx_bytes offset mismatch");
_Static_assert(__builtin_offsetof(struct session_state_val, last_seen_ns) == 32, "last_seen_ns offset mismatch");
_Static_assert(sizeof(struct peer_val) == 48, "peer_val size mismatch");
_Static_assert(__builtin_offsetof(struct peer_val, ip) == 8, "peer ip offset mismatch");
_Static_assert(__builtin_offsetof(struct peer_val, relay_ip) == 24, "peer relay_ip offset mismatch");
_Static_assert(__builtin_offsetof(struct peer_val, tx_ifindex) == 40, "peer tx_ifindex offset mismatch");
_Static_assert(sizeof(struct pair_key) == 36, "pair_key size mismatch");
_Static_assert(sizeof(struct ctrl_rate_val) == 16, "ctrl_rate_val size mismatch");
_Static_assert(sizeof(struct fastpath_metrics) == 112, "fastpath_metrics size mismatch");

#endif /* IROH_RELAY_EBPF_COMMON_H */
