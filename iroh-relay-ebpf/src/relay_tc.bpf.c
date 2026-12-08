// SPDX-License-Identifier: MIT OR Apache-2.0

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <linux/udp.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "common.h"

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct relay_ebpf_config);
} CONFIG_MAP SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, __be32);
    __type(value, struct session_val);
} SESSION_MAP SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, __be32);
    __type(value, struct session_state_val);
} SESSION_STATE_MAP SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct endpoint_key);
    __type(value, struct peer_val);
} PEER_MAP SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 262144);
    __type(key, struct pair_key);
    __type(value, __u8);
} PAIR_SEEN_MAP SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct ip_key);
    __type(value, struct ctrl_rate_val);
} CTRL_RATELIMIT_MAP SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct fastpath_metrics);
} METRICS_MAP SEC(".maps");

struct vlan_hdr_wire {
    __be16 tci;
    __be16 encap_proto;
};

struct port_relay_blob {
    __be16 sport;
    __be16 dport;
    __u8 relay[DATA_HEADER_LEN];
} __attribute__((aligned(4)));

/* Single-entry per-CPU scratch keeps large header diff buffers off the 512B BPF stack. */
struct scratch_state {
    struct port_relay_blob old_blob;
    struct port_relay_blob new_blob;
    union {
        struct iphdr v4;
        struct ipv6hdr v6;
    } ip_in;
    union {
        struct iphdr v4;
        struct ipv6hdr v6;
    } ip_out;
    __u8 src_ep[32];
    struct pair_key pk;
    struct peer_val peer;
    struct session_val sess;
    __be32 old_addrs[8];
    __be32 new_addrs[8];
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct scratch_state);
} SCRATCH_MAP SEC(".maps");

static __always_inline struct fastpath_metrics *get_metrics(void)
{
    __u32 key = 0;
    return bpf_map_lookup_elem(&METRICS_MAP, &key);
}

static __always_inline int bytes_equal_16(const __u8 *a, const __u8 *b)
{
    __u64 a0, a1, b0, b1;
    __builtin_memcpy(&a0, a, 8);
    __builtin_memcpy(&a1, a + 8, 8);
    __builtin_memcpy(&b0, b, 8);
    __builtin_memcpy(&b1, b + 8, 8);
    return (a0 == b0) && (a1 == b1);
}

static __always_inline int check_ctrl_ratelimit(const struct ip_key *src_ip_key, __u64 now_ns)
{
    struct ctrl_rate_val *entry = bpf_map_lookup_elem(&CTRL_RATELIMIT_MAP, src_ip_key);
    if (!entry) {
        struct ctrl_rate_val init = {
            .tokens = CTRL_RATE_BURST - 1ULL,
            .last_refill_ns = now_ns,
        };
        bpf_map_update_elem(&CTRL_RATELIMIT_MAP, src_ip_key, &init, BPF_ANY);
        return 1;
    }

    if (now_ns > entry->last_refill_ns) {
        __u64 elapsed = now_ns - entry->last_refill_ns;
        if (elapsed > 10ULL * NS_PER_SEC)
            elapsed = 10ULL * NS_PER_SEC;
        __u64 added = (elapsed * CTRL_RATE_PPS) / NS_PER_SEC;
        if (added > 0) {
            __u64 updated = entry->tokens + added;
            if (updated > CTRL_RATE_BURST)
                updated = CTRL_RATE_BURST;
            entry->tokens = updated;
            entry->last_refill_ns += (added * NS_PER_SEC) / CTRL_RATE_PPS;
        }
    }

    if (entry->tokens == 0)
        return 0;

    entry->tokens -= 1ULL;
    return 1;
}

SEC("classifier")
int iroh_relay_tc_ingress(struct __sk_buff *skb)
{
    __u32 zero_key = 0;
    struct relay_ebpf_config *cfg = bpf_map_lookup_elem(&CONFIG_MAP, &zero_key);
    if (!cfg || (cfg->flags & CONFIG_FLAG_ENABLED) == 0)
        return TC_ACT_OK;

    struct fastpath_metrics *m = get_metrics();

    /* Step 1: Record GRO / GSO flag; defer pass_gso accounting until listen_port_be matches
     * so unrelated TCP/SSH/WS or other-port UDP GRO frames do not pollute pass_gso. */
    int is_gso = (skb->gso_segs > 1 || skb->gso_size != 0);

    struct scratch_state *st = bpf_map_lookup_elem(&SCRATCH_MAP, &zero_key);
    if (!st)
        return TC_ACT_OK;

    /* Step 2: Parse L2 Ethernet + up to 2 VLAN tags (802.1Q / 802.1ad). */
    struct ethhdr eth;
    if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)) < 0)
        return TC_ACT_OK;

    __u32 l3_off = sizeof(eth);
    __be16 eth_proto = eth.h_proto;

#pragma unroll
    for (int i = 0; i < 2; i++) {
        if (eth_proto == bpf_htons(ETH_P_8021Q) || eth_proto == bpf_htons(ETH_P_8021AD)) {
            struct vlan_hdr_wire vhdr;
            if (bpf_skb_load_bytes(skb, l3_off, &vhdr, sizeof(vhdr)) < 0)
                return TC_ACT_OK;
            eth_proto = vhdr.encap_proto;
            l3_off += sizeof(vhdr);
        }
    }

    __u8 pkt_af = 0;
    __u32 l4_off = 0;
    __u32 ip_payload_len = 0;
    struct ip_key src_ip_key;
    __builtin_memset(&src_ip_key, 0, sizeof(src_ip_key));
    __u8 in_tos = 0;

    if (eth_proto == bpf_htons(ETH_P_IP)) {
        if (bpf_skb_load_bytes(skb, l3_off, &st->ip_in.v4, sizeof(struct iphdr)) < 0)
            return TC_ACT_OK;
        /* Pass IPv4 packets with IP options (ihl != 5) to slow path rather than corrupting options. */
        if (st->ip_in.v4.version != 4 || st->ip_in.v4.ihl != 5)
            return TC_ACT_OK;
        __u32 ihl_bytes = sizeof(struct iphdr);
        __u32 tot_len = (__u32)bpf_ntohs(st->ip_in.v4.tot_len);
        if ((st->ip_in.v4.frag_off & bpf_htons(0x3FFF)) != 0)
            return TC_ACT_OK;
        if (st->ip_in.v4.protocol != IPPROTO_UDP)
            return TC_ACT_OK;
        if (!is_gso) {
            if (tot_len < ihl_bytes + sizeof(struct udphdr))
                return TC_ACT_OK;
            if (skb->len < l3_off + tot_len)
                return TC_ACT_OK;
            ip_payload_len = tot_len - ihl_bytes;
        }

        pkt_af = ADDR_FAMILY_V4;
        l4_off = l3_off + ihl_bytes;
        __builtin_memcpy(src_ip_key.bytes, &st->ip_in.v4.saddr, 4);
        in_tos = st->ip_in.v4.tos;
    } else if (eth_proto == bpf_htons(ETH_P_IPV6)) {
        if ((cfg->flags & CONFIG_FLAG_ALLOW_IPV6) == 0)
            return TC_ACT_OK;
        if (bpf_skb_load_bytes(skb, l3_off, &st->ip_in.v6, sizeof(struct ipv6hdr)) < 0)
            return TC_ACT_OK;
        if (st->ip_in.v6.version != 6 || st->ip_in.v6.nexthdr != IPPROTO_UDP)
            return TC_ACT_OK;
        __u32 payload_len = (__u32)bpf_ntohs(st->ip_in.v6.payload_len);
        if (!is_gso) {
            if (payload_len < sizeof(struct udphdr))
                return TC_ACT_OK;
            if (skb->len < l3_off + sizeof(struct ipv6hdr) + payload_len)
                return TC_ACT_OK;
            ip_payload_len = payload_len;
        }

        pkt_af = ADDR_FAMILY_V6;
        l4_off = l3_off + sizeof(struct ipv6hdr);
        __builtin_memcpy(src_ip_key.bytes, &st->ip_in.v6.saddr, 16);
        in_tos = (__u8)((st->ip_in.v6.priority << 4) | (st->ip_in.v6.flow_lbl[0] >> 4));
    } else {
        return TC_ACT_OK;
    }

    /* Step 3: Parse L4 UDP header, filter listen_port_be, cross-check udp.len & max_udp_payload. */
    struct udphdr udp_in;
    if (bpf_skb_load_bytes(skb, l4_off, &udp_in, sizeof(udp_in)) < 0)
        return TC_ACT_OK;
    if (udp_in.dest != cfg->listen_port_be)
        return TC_ACT_OK;

    /* Never rewrite segmented GSO/GRO skbs in kernel; account only for relay UDP port. */
    if (is_gso) {
        if (m)
            m->pass_gso += 1;
        return TC_ACT_OK;
    }

    __u32 udp_len = (__u32)bpf_ntohs(udp_in.len);
    if (udp_len < sizeof(udp_in) || udp_len > ip_payload_len) {
        if (m)
            m->drop_malformed += 1;
        return TC_ACT_SHOT;
    }
    if (m)
        m->rx_udp_total += 1;

    __u32 udp_payload_len = udp_len - sizeof(udp_in);
    if (cfg->max_udp_payload != 0 && udp_payload_len > (__u32)cfg->max_udp_payload) {
        if (m)
            m->drop_malformed += 1;
        return TC_ACT_SHOT;
    }
    __u32 relay_off = l4_off + sizeof(udp_in);

    /* Step 4: Relay prefix verification & session pre-check. */
    if (udp_payload_len < 8) {
        if (m)
            m->drop_malformed += 1;
        return TC_ACT_SHOT;
    }

    __u8 prefix[8];
    if (bpf_skb_load_bytes(skb, relay_off, prefix, sizeof(prefix)) < 0) {
        if (m)
            m->drop_malformed += 1;
        return TC_ACT_SHOT;
    }

    if (prefix[0] != UDP_MAGIC || (prefix[1] >> 4) != UDP_VERSION) {
        if (m)
            m->drop_malformed += 1;
        return TC_ACT_SHOT;
    }

    __u8 msg_type = prefix[1] & 0x0F;
    __be32 src_session_id_be;
    __builtin_memcpy(&src_session_id_be, &prefix[4], 4);

    struct session_val *session = bpf_map_lookup_elem(&SESSION_MAP, &src_session_id_be);
    if (!session) {
        if (m)
            m->drop_unknown_session += 1;
        return TC_ACT_SHOT;
    }

    __u64 now_ns = bpf_ktime_get_ns();

    /* Control packet path: strict client->relay whitelist (BindReq / BindConfirm / Ping). */
    if (msg_type != UDP_TYPE_DATA) {
        if (msg_type != UDP_TYPE_BIND_REQ &&
            msg_type != UDP_TYPE_BIND_CONFIRM &&
            msg_type != UDP_TYPE_PING) {
            if (m)
                m->drop_malformed += 1;
            return TC_ACT_SHOT;
        }
        __u8 s_flags = session->flags;
        if ((s_flags & SESSION_FLAG_UNBOUND) != 0 && msg_type == UDP_TYPE_PING) {
            if (m)
                m->drop_malformed += 1;
            return TC_ACT_SHOT;
        }
        if (!check_ctrl_ratelimit(&src_ip_key, now_ns)) {
            if (m)
                m->drop_ratelimited += 1;
            return TC_ACT_SHOT;
        }
        if (m)
            m->pass_control += 1;
        return TC_ACT_OK;
    }

    /* Data packets must contain full 40B header + >= 1B inner QUIC payload. */
    if (udp_payload_len < DATA_HEADER_LEN + 1) {
        if (m)
            m->drop_malformed += 1;
        return TC_ACT_SHOT;
    }

    st->old_blob.sport = udp_in.source;
    st->old_blob.dport = udp_in.dest;
    if (bpf_skb_load_bytes(skb, relay_off, st->old_blob.relay, DATA_HEADER_LEN) < 0) {
        if (m)
            m->drop_malformed += 1;
        return TC_ACT_SHOT;
    }

    /* Step 5: Authenticate source session via lock-free RCU snapshot, then enforce token bucket. */
    st->sess = *session;
    __u8 s_flags = st->sess.flags;

    if (s_flags & SESSION_FLAG_UNBOUND) {
        if (m)
            m->drop_malformed += 1;
        return TC_ACT_SHOT;
    }
    if ((s_flags & SESSION_FLAG_ACTIVE) == 0) {
        if (m)
            m->pass_inactive += 1;
        return TC_ACT_OK;
    }
    if (st->sess.addr_family != pkt_af ||
        st->sess.port_be != udp_in.source ||
        !bytes_equal_16(st->sess.ip, src_ip_key.bytes)) {
        if (m)
            m->pass_addr_mismatch += 1;
        return TC_ACT_OK;
    }
    __builtin_memcpy(st->src_ep, st->sess.endpoint_id, 32);

    struct session_state_val *state = bpf_map_lookup_elem(&SESSION_STATE_MAP, &src_session_id_be);
    __u64 rate_bps = st->sess.rate_bps;
    int rate_exceeded = 0;

    if (rate_bps > 0) {
        if (!state) {
            if (m)
                m->pass_inactive += 1;
            return TC_ACT_OK;
        }
        __u64 burst = st->sess.burst_bytes;
        __u64 inner_cost = (__u64)(udp_payload_len - DATA_HEADER_LEN);
        bpf_spin_lock(&state->lock);
        if (now_ns > state->last_refill_ns) {
            __u64 elapsed = now_ns - state->last_refill_ns;
            __u64 added = 0;
            if (elapsed <= 16ULL * NS_PER_SEC && rate_bps <= 1000000000ULL) {
                added = (elapsed * rate_bps) / NS_PER_SEC;
            } else {
                __u64 elapsed_ms = elapsed / 1000000ULL;
                if (elapsed_ms > 3600000ULL)
                    elapsed_ms = 3600000ULL;
                if (elapsed_ms == 0) {
                    /* High rate_bps (> 1 GB/s) sub-ms window: clamp elapsed to <= 1s. */
                    __u64 clamped = elapsed > NS_PER_SEC ? NS_PER_SEC : elapsed;
                    __u64 scaled = (clamped / 1000ULL) * (rate_bps / 1000000ULL);
                    added = scaled;
                } else if (rate_bps <= 1000000000000ULL / elapsed_ms) {
                    added = (elapsed_ms * rate_bps) / 1000ULL;
                } else {
                    added = burst;
                }
            }
            if (added > 0) {
                __u64 updated = state->tokens + added;
                if (updated >= burst || updated < state->tokens) {
                    state->tokens = burst;
                    state->last_refill_ns = now_ns;
                } else {
                    state->tokens = updated;
                    if (added <= 10000000000ULL) {
                        state->last_refill_ns += (added * NS_PER_SEC) / rate_bps;
                    } else {
                        state->last_refill_ns = now_ns;
                    }
                }
            }
        }
        if (state->tokens < inner_cost) {
            state->state_flags |= SESSION_STATE_RATELIMITED_HIT;
            rate_exceeded = 1;
        } else {
            state->tokens -= inner_cost;
            state->rx_bytes += inner_cost;
            state->last_seen_ns = now_ns;
        }
        bpf_spin_unlock(&state->lock);
    } else if (state) {
        if (now_ns > state->last_seen_ns &&
            (now_ns - state->last_seen_ns) >= cfg->touch_interval_ns) {
            state->last_seen_ns = now_ns;
        }
    }

    if (rate_exceeded) {
        if (m)
            m->drop_ratelimited += 1;
        return TC_ACT_SHOT;
    }

    /* Step 6: Destination peer lookup, cross-AF, cross-if VLAN, and PAIR_SEEN_MAP gate. */
    st->pk.src_session_id_be = src_session_id_be;
    __builtin_memcpy(st->pk.dst_endpoint_id, &st->old_blob.relay[8], 32);

    struct peer_val *peer_ptr = bpf_map_lookup_elem(&PEER_MAP, st->pk.dst_endpoint_id);
    if (!peer_ptr || (peer_ptr->flags & PEER_FLAG_ACTIVE) == 0) {
        if (m)
            m->pass_peer_not_udp += 1;
        return TC_ACT_OK;
    }
    st->peer = *peer_ptr;

    if (st->peer.addr_family != pkt_af) {
        if (m)
            m->pass_cross_af += 1;
        return TC_ACT_OK;
    }

    __u32 target_ifindex = st->peer.tx_ifindex != 0 ? st->peer.tx_ifindex : skb->ifindex;
    if ((l3_off != sizeof(struct ethhdr) || skb->vlan_present) && target_ifindex != skb->ifindex)
        return TC_ACT_OK;

    if (!bpf_map_lookup_elem(&PAIR_SEEN_MAP, &st->pk)) {
        if (m)
            m->pass_pair_miss += 1;
        return TC_ACT_OK;
    }

    /* Step 7: Build rewritten ports & 40B relay header (with inbound IP CE merge into relay[2]). */
    st->new_blob.sport = cfg->listen_port_be;
    st->new_blob.dport = st->peer.port_be;
    __builtin_memcpy(st->new_blob.relay, st->old_blob.relay, 4);
    __u8 relay_ecn = st->old_blob.relay[2] & 0x03;
    __u8 in_ecn = in_tos & 0x03;
    __u8 merged_ecn = relay_ecn;
    if (in_ecn == 0x03 && (relay_ecn == 0x01 || relay_ecn == 0x02))
        merged_ecn = 0x03;
    st->new_blob.relay[2] = (st->old_blob.relay[2] & 0xFC) | merged_ecn;
    __builtin_memcpy(&st->new_blob.relay[4], &st->peer.session_id_be, 4);
    __builtin_memcpy(&st->new_blob.relay[8], st->src_ep, 32);

    __s64 port_relay_diff = bpf_csum_diff(
        (__be32 *)&st->old_blob, sizeof(st->old_blob),
        (__be32 *)&st->new_blob, sizeof(st->new_blob), 0);
    if (port_relay_diff < 0) {
        if (m)
            m->drop_redirect_err += 1;
        return TC_ACT_SHOT;
    }

    __u32 udp_csum_off = l4_off + offsetof(struct udphdr, check);
    __u8 has_udp_csum = (udp_in.check != 0);

    if (pkt_af == ADDR_FAMILY_V4) {
        st->ip_out.v4 = st->ip_in.v4;
        __builtin_memcpy(&st->ip_out.v4.saddr, st->peer.relay_ip, 4);
        __builtin_memcpy(&st->ip_out.v4.daddr, st->peer.ip, 4);
        st->ip_out.v4.tos = (st->ip_in.v4.tos & 0xFC) | merged_ecn;
        st->ip_out.v4.ttl = 64;
        st->ip_out.v4.frag_off = bpf_htons(0x4000); /* DF = 1 */

        __s64 ip4_hdr_diff = bpf_csum_diff(
            (__be32 *)&st->ip_in.v4, sizeof(struct iphdr),
            (__be32 *)&st->ip_out.v4, sizeof(struct iphdr), 0);
        if (ip4_hdr_diff < 0) {
            if (m)
                m->drop_redirect_err += 1;
            return TC_ACT_SHOT;
        }

        __s64 ip4_addr_diff = 0;
        if (has_udp_csum) {
            st->old_addrs[0] = st->ip_in.v4.saddr;
            st->old_addrs[1] = st->ip_in.v4.daddr;
            st->new_addrs[0] = st->ip_out.v4.saddr;
            st->new_addrs[1] = st->ip_out.v4.daddr;
            ip4_addr_diff = bpf_csum_diff(st->old_addrs, 8, st->new_addrs, 8, 0);
            if (ip4_addr_diff < 0) {
                if (m)
                    m->drop_redirect_err += 1;
                return TC_ACT_SHOT;
            }
        }

        /* IPv4 l3_off store MUST use flags=0 because bpf_l3_csum_replace balances ip.check
         * so total IPv4 header checksum contribution remains unchanged in CHECKSUM_COMPLETE.
         * For L4/relay payload, pass BPF_F_RECOMPUTE_CSUM only when udp.check==0 (not replaced). */
        __u64 l4_store_flags = has_udp_csum ? 0 : BPF_F_RECOMPUTE_CSUM;
        if (bpf_skb_store_bytes(skb, l3_off, &st->ip_out.v4, sizeof(struct iphdr), 0) < 0) {
            if (m)
                m->drop_redirect_err += 1;
            return TC_ACT_SHOT;
        }
        if (bpf_skb_store_bytes(skb, l4_off, &st->new_blob, 4, l4_store_flags) < 0) {
            if (m)
                m->drop_redirect_err += 1;
            return TC_ACT_SHOT;
        }
        if (bpf_skb_store_bytes(skb, relay_off, st->new_blob.relay, DATA_HEADER_LEN, l4_store_flags) < 0) {
            if (m)
                m->drop_redirect_err += 1;
            return TC_ACT_SHOT;
        }

        if (bpf_l3_csum_replace(skb, l3_off + offsetof(struct iphdr, check), 0, ip4_hdr_diff, 0) < 0) {
            if (m)
                m->drop_redirect_err += 1;
            return TC_ACT_SHOT;
        }

        if (has_udp_csum) {
            if (bpf_l4_csum_replace(skb, udp_csum_off, 0, ip4_addr_diff,
                                    BPF_F_PSEUDO_HDR | BPF_F_MARK_MANGLED_0) < 0) {
                if (m)
                    m->drop_redirect_err += 1;
                return TC_ACT_SHOT;
            }
            if (bpf_l4_csum_replace(skb, udp_csum_off, 0, port_relay_diff,
                                    BPF_F_MARK_MANGLED_0) < 0) {
                if (m)
                    m->drop_redirect_err += 1;
                return TC_ACT_SHOT;
            }
        }
    } else {
        if (!has_udp_csum) {
            if (m)
                m->drop_malformed += 1;
            return TC_ACT_SHOT;
        }

        st->ip_out.v6 = st->ip_in.v6;
        __builtin_memcpy(&st->ip_out.v6.saddr, st->peer.relay_ip, 16);
        __builtin_memcpy(&st->ip_out.v6.daddr, st->peer.ip, 16);
        st->ip_out.v6.hop_limit = 64;
        st->ip_out.v6.flow_lbl[0] =
            (st->ip_in.v6.flow_lbl[0] & 0xCF) | ((merged_ecn & 0x03) << 4);

        __builtin_memcpy(st->old_addrs, &st->ip_in.v6.saddr, 16);
        __builtin_memcpy(st->old_addrs + 4, &st->ip_in.v6.daddr, 16);
        __builtin_memcpy(st->new_addrs, &st->ip_out.v6.saddr, 16);
        __builtin_memcpy(st->new_addrs + 4, &st->ip_out.v6.daddr, 16);

        __s64 ip6_addr_diff = bpf_csum_diff(st->old_addrs, 32, st->new_addrs, 32, 0);
        if (ip6_addr_diff < 0) {
            if (m)
                m->drop_redirect_err += 1;
            return TC_ACT_SHOT;
        }

        /* IPv6 l3_off uses BPF_F_RECOMPUTE_CSUM (offset by BPF_F_PSEUDO_HDR below for addrs,
         * keeping hop_limit/ECN net diff in skb->csum); l4/relay use 0 since udp.check absorbs them. */
        if (bpf_skb_store_bytes(skb, l3_off, &st->ip_out.v6, sizeof(struct ipv6hdr), BPF_F_RECOMPUTE_CSUM) < 0) {
            if (m)
                m->drop_redirect_err += 1;
            return TC_ACT_SHOT;
        }
        if (bpf_skb_store_bytes(skb, l4_off, &st->new_blob, 4, 0) < 0) {
            if (m)
                m->drop_redirect_err += 1;
            return TC_ACT_SHOT;
        }
        if (bpf_skb_store_bytes(skb, relay_off, st->new_blob.relay, DATA_HEADER_LEN, 0) < 0) {
            if (m)
                m->drop_redirect_err += 1;
            return TC_ACT_SHOT;
        }

        if (bpf_l4_csum_replace(skb, udp_csum_off, 0, ip6_addr_diff,
                                BPF_F_PSEUDO_HDR | BPF_F_MARK_MANGLED_0) < 0) {
            if (m)
                m->drop_redirect_err += 1;
            return TC_ACT_SHOT;
        }
        if (bpf_l4_csum_replace(skb, udp_csum_off, 0, port_relay_diff,
                                BPF_F_MARK_MANGLED_0) < 0) {
            if (m)
                m->drop_redirect_err += 1;
            return TC_ACT_SHOT;
        }
    }

    /* Step 8: Redirect via neighbor subsystem. */
    long rc = bpf_redirect_neigh(target_ifindex, NULL, 0, 0);
    if (rc != TC_ACT_REDIRECT) {
        if (m)
            m->drop_redirect_err += 1;
        return TC_ACT_SHOT;
    }

    if (m) {
        m->fastpath_tx_ok += 1;
        m->fastpath_tx_bytes += (__u64)udp_len;
    }
    return TC_ACT_REDIRECT;
}

char _license[] SEC("license") = "Dual MIT/GPL";
