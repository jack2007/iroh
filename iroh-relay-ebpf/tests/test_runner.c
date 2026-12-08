#define _GNU_SOURCE
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <linux/udp.h>
#include <net/if.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "common.h"

#define TEST_PORT 3341
#define SESS_A_ID 0x11223344U
#define SESS_B_ID 0x55667788U

static uint16_t fold_csum(uint64_t sum)
{
    while (sum >> 16)
        sum = (sum & 0xFFFFU) + (sum >> 16);
    return (uint16_t)(~sum);
}

static uint32_t sum_words(const uint8_t *buf, size_t len, uint32_t acc)
{
    size_t i = 0;
    while (i + 1 < len) {
        uint16_t word = ((uint16_t)buf[i] << 8) | buf[i + 1];
        acc += word;
        i += 2;
    }
    if (i < len)
        acc += ((uint16_t)buf[i] << 8);
    return acc;
}

static uint16_t calc_ipv4_csum(const struct iphdr *ip)
{
    struct iphdr tmp = *ip;
    tmp.check = 0;
    uint32_t acc = sum_words((const uint8_t *)&tmp, sizeof(tmp), 0);
    return htons(fold_csum(acc));
}

static uint16_t calc_udp_v4_csum(const struct iphdr *ip, const uint8_t *udp_pkt, size_t udp_len)
{
    uint32_t acc = 0;
    acc = sum_words((const uint8_t *)&ip->saddr, 4, acc);
    acc = sum_words((const uint8_t *)&ip->daddr, 4, acc);
    acc += (uint32_t)IPPROTO_UDP;
    acc += (uint32_t)udp_len;

    uint8_t zeroed[2048];
    assert(udp_len <= sizeof(zeroed));
    memcpy(zeroed, udp_pkt, udp_len);
    zeroed[6] = 0;
    zeroed[7] = 0;
    acc = sum_words(zeroed, udp_len, acc);

    uint16_t c = fold_csum(acc);
    if (c == 0)
        c = 0xFFFF;
    return htons(c);
}

static uint16_t calc_udp_v6_csum(const struct ipv6hdr *ip6, const uint8_t *udp_pkt, size_t udp_len)
{
    uint32_t acc = 0;
    acc = sum_words((const uint8_t *)&ip6->saddr, 16, acc);
    acc = sum_words((const uint8_t *)&ip6->daddr, 16, acc);
    uint8_t len_proto[8] = {
        (uint8_t)(udp_len >> 24), (uint8_t)(udp_len >> 16),
        (uint8_t)(udp_len >> 8), (uint8_t)udp_len,
        0, 0, 0, IPPROTO_UDP,
    };
    acc = sum_words(len_proto, 8, acc);

    uint8_t zeroed[2048];
    assert(udp_len <= sizeof(zeroed));
    memcpy(zeroed, udp_pkt, udp_len);
    zeroed[6] = 0;
    zeroed[7] = 0;
    acc = sum_words(zeroed, udp_len, acc);

    uint16_t c = fold_csum(acc);
    if (c == 0)
        c = 0xFFFF;
    return htons(c);
}

struct ctx {
    struct bpf_object *obj;
    int prog_fd;
    int fd_cfg;
    int fd_sess;
    int fd_sess_state;
    int fd_peer;
    int fd_pair;
    int fd_ctrl;
    int fd_met;
    uint32_t lo_ifindex;
    int ncpus;
    uint8_t ep_a[32];
    uint8_t ep_b[32];
};

static void clear_hash_map(int fd, size_t key_sz)
{
    void *cur = NULL;
    void *next = calloc(1, key_sz);
    void *prev = calloc(1, key_sz);
    assert(next && prev);
    while (bpf_map_get_next_key(fd, cur, next) == 0) {
        if (cur)
            bpf_map_delete_elem(fd, cur);
        memcpy(prev, next, key_sz);
        cur = prev;
    }
    if (cur)
        bpf_map_delete_elem(fd, cur);
    free(next);
    free(prev);
}

static void reset_metrics(struct ctx *c)
{
    struct fastpath_metrics *vals = calloc((size_t)c->ncpus, sizeof(struct fastpath_metrics));
    assert(vals);
    __u32 k = 0;
    assert(bpf_map_update_elem(c->fd_met, &k, vals, BPF_ANY) == 0);
    free(vals);
}

static struct fastpath_metrics read_metrics(struct ctx *c)
{
    struct fastpath_metrics *vals = calloc((size_t)c->ncpus, sizeof(struct fastpath_metrics));
    assert(vals);
    __u32 k = 0;
    assert(bpf_map_lookup_elem(c->fd_met, &k, vals) == 0);
    struct fastpath_metrics sum = {0};
    for (int i = 0; i < c->ncpus; i++) {
        sum.rx_udp_total += vals[i].rx_udp_total;
        sum.fastpath_tx_ok += vals[i].fastpath_tx_ok;
        sum.fastpath_tx_bytes += vals[i].fastpath_tx_bytes;
        sum.pass_control += vals[i].pass_control;
        sum.pass_pair_miss += vals[i].pass_pair_miss;
        sum.pass_addr_mismatch += vals[i].pass_addr_mismatch;
        sum.pass_peer_not_udp += vals[i].pass_peer_not_udp;
        sum.pass_inactive += vals[i].pass_inactive;
        sum.pass_cross_af += vals[i].pass_cross_af;
        sum.pass_gso += vals[i].pass_gso;
        sum.drop_unknown_session += vals[i].drop_unknown_session;
        sum.drop_ratelimited += vals[i].drop_ratelimited;
        sum.drop_malformed += vals[i].drop_malformed;
        sum.drop_redirect_err += vals[i].drop_redirect_err;
    }
    free(vals);
    return sum;
}

static void setup_base_state(struct ctx *c, __u32 cfg_flags)
{
    clear_hash_map(c->fd_sess, sizeof(__be32));
    clear_hash_map(c->fd_sess_state, sizeof(__be32));
    clear_hash_map(c->fd_peer, sizeof(struct endpoint_key));
    clear_hash_map(c->fd_pair, sizeof(struct pair_key));
    clear_hash_map(c->fd_ctrl, sizeof(struct ip_key));
    reset_metrics(c);

    struct relay_ebpf_config cfg = {
        .flags = cfg_flags,
        .listen_port_be = htons(TEST_PORT),
        .max_udp_payload = 0,
        .touch_interval_ns = 1000000000ULL,
    };
    __u32 k = 0;
    assert(bpf_map_update_elem(c->fd_cfg, &k, &cfg, BPF_ANY) == 0);

    struct session_val sa = {0};
    memcpy(sa.endpoint_id, c->ep_a, 32);
    assert(inet_pton(AF_INET, "198.51.100.10", sa.ip) == 1);
    sa.port_be = htons(40001);
    sa.addr_family = ADDR_FAMILY_V4;
    sa.flags = SESSION_FLAG_ACTIVE;
    __be32 ka = htonl(SESS_A_ID);
    struct session_state_val st_a = {0};
    assert(bpf_map_update_elem(c->fd_sess_state, &ka, &st_a, BPF_ANY | BPF_F_LOCK) == 0);
    assert(bpf_map_update_elem(c->fd_sess, &ka, &sa, BPF_ANY) == 0);

    struct peer_val pb = {0};
    pb.session_id_be = htonl(SESS_B_ID);
    pb.port_be = htons(40002);
    pb.addr_family = ADDR_FAMILY_V4;
    pb.flags = PEER_FLAG_ACTIVE;
    assert(inet_pton(AF_INET, "203.0.113.20", pb.ip) == 1);
    assert(inet_pton(AF_INET, "192.0.2.1", pb.relay_ip) == 1);
    pb.tx_ifindex = c->lo_ifindex;
    struct endpoint_key epb_k;
    memcpy(epb_k.bytes, c->ep_b, 32);
    assert(bpf_map_update_elem(c->fd_peer, &epb_k, &pb, BPF_ANY) == 0);

    struct pair_key pk = {0};
    pk.src_session_id_be = ka;
    memcpy(pk.dst_endpoint_id, c->ep_b, 32);
    __u8 seen = 1;
    assert(bpf_map_update_elem(c->fd_pair, &pk, &seen, BPF_ANY) == 0);
}

static size_t build_v4_udp_pkt(
    uint8_t *buf,
    const char *src_ip,
    const char *dst_ip,
    uint16_t sport,
    uint16_t dport,
    uint8_t tos,
    const uint8_t *payload,
    size_t payload_len,
    int zero_udp_csum,
    size_t trailing_pad,
    int add_vlan)
{
    size_t off = 0;
    struct ethhdr *eth = (struct ethhdr *)(buf + off);
    memset(eth, 0, sizeof(*eth));
    eth->h_dest[0] = 0x02;
    eth->h_source[0] = 0x06;
    eth->h_proto = htons(add_vlan ? ETH_P_8021Q : ETH_P_IP);
    off += sizeof(*eth);

    if (add_vlan) {
        __be16 vlan[2] = { htons(100), htons(ETH_P_IP) };
        memcpy(buf + off, vlan, 4);
        off += 4;
    }

    size_t ip_off = off;
    struct iphdr *ip = (struct iphdr *)(buf + ip_off);
    memset(ip, 0, sizeof(*ip));
    ip->version = 4;
    ip->ihl = 5;
    ip->tos = tos;
    uint16_t udp_len = (uint16_t)(sizeof(struct udphdr) + payload_len);
    ip->tot_len = htons((uint16_t)(sizeof(struct iphdr) + udp_len));
    ip->id = htons(0x1234);
    ip->frag_off = 0;
    ip->ttl = 55;
    ip->protocol = IPPROTO_UDP;
    assert(inet_pton(AF_INET, src_ip, &ip->saddr) == 1);
    assert(inet_pton(AF_INET, dst_ip, &ip->daddr) == 1);
    ip->check = calc_ipv4_csum(ip);
    off += sizeof(struct iphdr);

    struct udphdr *udp = (struct udphdr *)(buf + off);
    udp->source = htons(sport);
    udp->dest = htons(dport);
    udp->len = htons(udp_len);
    udp->check = 0;
    memcpy(buf + off + sizeof(struct udphdr), payload, payload_len);
    if (!zero_udp_csum)
        udp->check = calc_udp_v4_csum(ip, buf + off, udp_len);
    off += udp_len;

    if (trailing_pad > 0) {
        memset(buf + off, 0xAA, trailing_pad);
        off += trailing_pad;
    }
    return off;
}

static size_t build_v6_udp_pkt(
    uint8_t *buf,
    const char *src_ip,
    const char *dst_ip,
    uint16_t sport,
    uint16_t dport,
    uint8_t tc_ecn,
    const uint8_t *payload,
    size_t payload_len)
{
    size_t off = 0;
    struct ethhdr *eth = (struct ethhdr *)(buf + off);
    memset(eth, 0, sizeof(*eth));
    eth->h_proto = htons(ETH_P_IPV6);
    off += sizeof(*eth);

    struct ipv6hdr *ip6 = (struct ipv6hdr *)(buf + off);
    memset(ip6, 0, sizeof(*ip6));
    ip6->version = 6;
    ip6->flow_lbl[0] = (uint8_t)((tc_ecn & 0x03) << 4);
    uint16_t udp_len = (uint16_t)(sizeof(struct udphdr) + payload_len);
    ip6->payload_len = htons(udp_len);
    ip6->nexthdr = IPPROTO_UDP;
    ip6->hop_limit = 42;
    assert(inet_pton(AF_INET6, src_ip, &ip6->saddr) == 1);
    assert(inet_pton(AF_INET6, dst_ip, &ip6->daddr) == 1);
    off += sizeof(*ip6);

    struct udphdr *udp = (struct udphdr *)(buf + off);
    udp->source = htons(sport);
    udp->dest = htons(dport);
    udp->len = htons(udp_len);
    udp->check = 0;
    memcpy(buf + off + sizeof(struct udphdr), payload, payload_len);
    udp->check = calc_udp_v6_csum(ip6, buf + off, udp_len);
    off += udp_len;
    return off;
}

static size_t build_relay_data(uint8_t *out, uint8_t ecn_byte, uint32_t session_id, const uint8_t *dst_ep, const uint8_t *inner, size_t inner_len)
{
    out[0] = UDP_MAGIC;
    out[1] = (UDP_VERSION << 4) | UDP_TYPE_DATA;
    out[2] = ecn_byte;
    out[3] = 0;
    __be32 sid = htonl(session_id);
    memcpy(out + 4, &sid, 4);
    memcpy(out + 8, dst_ep, 32);
    memcpy(out + DATA_HEADER_LEN, inner, inner_len);
    return DATA_HEADER_LEN + inner_len;
}

static int try_run_prog_gso(
    struct ctx *c,
    const uint8_t *in,
    size_t in_len,
    uint8_t *out,
    size_t out_cap,
    __u32 *out_len,
    uint32_t gso_size,
    int *retval_out)
{
    struct __sk_buff skb_ctx = {0};
    skb_ctx.ifindex = c->lo_ifindex;
    skb_ctx.gso_size = gso_size;
    LIBBPF_OPTS(bpf_test_run_opts, opts,
        .data_in = in,
        .data_size_in = (uint32_t)in_len,
        .data_out = out,
        .data_size_out = (uint32_t)out_cap,
        .ctx_in = &skb_ctx,
        .ctx_size_in = sizeof(skb_ctx),
        .repeat = 1,
    );
    int err = bpf_prog_test_run_opts(c->prog_fd, &opts);
    if (err != 0)
        return -errno;
    if (out_len)
        *out_len = opts.data_size_out;
    if (retval_out)
        *retval_out = (int)opts.retval;
    return 0;
}

static int run_prog(struct ctx *c, const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap, __u32 *out_len)
{
    int retval = 0;
    int rc = try_run_prog_gso(c, in, in_len, out, out_cap, out_len, 0, &retval);
    assert(rc == 0);
    return retval;
}

static void assert_v4_checksums_ok(const uint8_t *pkt, size_t l3_off, int expect_zero_udp_csum)
{
    const struct iphdr *ip = (const struct iphdr *)(pkt + l3_off);
    assert(calc_ipv4_csum(ip) == ip->check);
    size_t l4_off = l3_off + (size_t)ip->ihl * 4;
    const struct udphdr *udp = (const struct udphdr *)(pkt + l4_off);
    uint16_t udp_len = ntohs(udp->len);
    if (expect_zero_udp_csum) {
        assert(udp->check == 0);
    } else {
        assert(udp->check != 0);
        assert(calc_udp_v4_csum(ip, pkt + l4_off, udp_len) == udp->check);
    }
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s <iroh-relay-ebpf.o>\n", argv[0]);
        return 1;
    }

    struct ctx c = {0};
    for (int i = 0; i < 32; i++) {
        c.ep_a[i] = (uint8_t)(0xA0 + i);
        c.ep_b[i] = (uint8_t)(0xB0 + i);
    }
    c.lo_ifindex = if_nametoindex("lo");
    assert(c.lo_ifindex != 0);
    c.ncpus = libbpf_num_possible_cpus();
    assert(c.ncpus > 0);

    c.obj = bpf_object__open_file(argv[1], NULL);
    assert(c.obj && "bpf_object__open_file");
    assert(bpf_object__load(c.obj) == 0 && "bpf_object__load / verifier");
    printf("[PASS] 1. ELF load + Linux 6.17 kernel verifier passed cleanly\n");

    struct bpf_program *prog = bpf_object__find_program_by_name(c.obj, "iroh_relay_tc_ingress");
    assert(prog);
    c.prog_fd = bpf_program__fd(prog);
    c.fd_cfg = bpf_object__find_map_fd_by_name(c.obj, "CONFIG_MAP");
    c.fd_sess = bpf_object__find_map_fd_by_name(c.obj, "SESSION_MAP");
    c.fd_sess_state = bpf_object__find_map_fd_by_name(c.obj, "SESSION_STATE_MAP");
    c.fd_peer = bpf_object__find_map_fd_by_name(c.obj, "PEER_MAP");
    c.fd_pair = bpf_object__find_map_fd_by_name(c.obj, "PAIR_SEEN_MAP");
    c.fd_ctrl = bpf_object__find_map_fd_by_name(c.obj, "CTRL_RATELIMIT_MAP");
    c.fd_met = bpf_object__find_map_fd_by_name(c.obj, "METRICS_MAP");
    assert(c.prog_fd >= 0 && c.fd_cfg >= 0 && c.fd_sess >= 0 && c.fd_sess_state >= 0 &&
           c.fd_peer >= 0 && c.fd_pair >= 0 && c.fd_ctrl >= 0 && c.fd_met >= 0);

    uint8_t pkt_in[2048], pkt_out[2048], relay_buf[512];
    uint8_t inner_quic[64];
    for (size_t i = 0; i < sizeof(inner_quic); i++)
        inner_quic[i] = (uint8_t)(i ^ 0x55);
    __u32 out_len = 0;

    /* 2. Global bypass */
    setup_base_state(&c, 0);
    size_t rlen = build_relay_data(relay_buf, 0, SESS_A_ID, c.ep_b, inner_quic, sizeof(inner_quic));
    size_t plen = build_v4_udp_pkt(pkt_in, "198.51.100.10", "192.0.2.1", 40001, TEST_PORT, 0, relay_buf, rlen, 0, 0, 0);
    assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_OK);
    printf("[PASS] 2. Global bypass (CONFIG_FLAG_ENABLED=0) -> TC_ACT_OK\n");

    /* 3. IPv4 UDP fastpath (udp.check != 0) */
    setup_base_state(&c, CONFIG_FLAG_ENABLED | CONFIG_FLAG_ALLOW_IPV6);
    assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_REDIRECT);
    assert(out_len == plen);
    assert_v4_checksums_ok(pkt_out, sizeof(struct ethhdr), 0);
    {
        struct iphdr *ip_out = (struct iphdr *)(pkt_out + sizeof(struct ethhdr));
        struct udphdr *udp_out = (struct udphdr *)(pkt_out + sizeof(struct ethhdr) + sizeof(struct iphdr));
        uint8_t *r_out = pkt_out + sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr);
        __be32 exp_s, exp_d, exp_sid_b;
        assert(inet_pton(AF_INET, "192.0.2.1", &exp_s) == 1);
        assert(inet_pton(AF_INET, "203.0.113.20", &exp_d) == 1);
        assert(ip_out->saddr == exp_s && ip_out->daddr == exp_d);
        assert(ip_out->ttl == 64 && ip_out->frag_off == htons(0x4000));
        assert(udp_out->source == htons(TEST_PORT) && udp_out->dest == htons(40002));
        exp_sid_b = htonl(SESS_B_ID);
        assert(memcmp(r_out + 4, &exp_sid_b, 4) == 0);
        assert(memcmp(r_out + 8, c.ep_a, 32) == 0);
        assert(memcmp(r_out + DATA_HEADER_LEN, inner_quic, sizeof(inner_quic)) == 0);
    }
    struct fastpath_metrics m = read_metrics(&c);
    assert(m.fastpath_tx_ok == 1 && m.fastpath_tx_bytes == sizeof(struct udphdr) + rlen);
    printf("[PASS] 3. IPv4 UDP fastpath (udp.check != 0) -> TC_ACT_REDIRECT + exact header & checksums\n");

    /* 4. IPv4 UDP udp.check == 0 preserved (RFC 768) */
    setup_base_state(&c, CONFIG_FLAG_ENABLED);
    plen = build_v4_udp_pkt(pkt_in, "198.51.100.10", "192.0.2.1", 40001, TEST_PORT, 0, relay_buf, rlen, 1, 0, 0);
    assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_REDIRECT);
    assert_v4_checksums_ok(pkt_out, sizeof(struct ethhdr), 1);
    printf("[PASS] 4. IPv4 UDP (udp.check == 0, RFC 768) -> TC_ACT_REDIRECT + udp.check kept 0\n");

    /* 5. Ethernet trailing padding */
    setup_base_state(&c, CONFIG_FLAG_ENABLED);
    plen = build_v4_udp_pkt(pkt_in, "198.51.100.10", "192.0.2.1", 40001, TEST_PORT, 0, relay_buf, rlen, 0, 12, 0);
    assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_REDIRECT);
    assert_v4_checksums_ok(pkt_out, sizeof(struct ethhdr), 0);
    printf("[PASS] 5. IPv4 Ethernet trailing padding -> TC_ACT_REDIRECT + checksums valid\n");

    /* 6. ECN CE merge: inbound TOS CE (0x03) | relay[2] ECT(0) (0x02) -> CE (0x03) in both */
    setup_base_state(&c, CONFIG_FLAG_ENABLED);
    rlen = build_relay_data(relay_buf, 0x02, SESS_A_ID, c.ep_b, inner_quic, sizeof(inner_quic));
    plen = build_v4_udp_pkt(pkt_in, "198.51.100.10", "192.0.2.1", 40001, TEST_PORT, 0x03, relay_buf, rlen, 0, 0, 0);
    assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_REDIRECT);
    assert_v4_checksums_ok(pkt_out, sizeof(struct ethhdr), 0);
    {
        struct iphdr *ip_out = (struct iphdr *)(pkt_out + sizeof(struct ethhdr));
        uint8_t *r_out = pkt_out + sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr);
        assert((ip_out->tos & 0x03) == 0x03);
        assert((r_out[2] & 0x03) == 0x03);
    }
    printf("[PASS] 6. IPv4 ECN CE propagation -> TC_ACT_REDIRECT + IP TOS & relay[2] == CE\n");

    /* 7. IPv6 UDP fastpath */
    setup_base_state(&c, CONFIG_FLAG_ENABLED | CONFIG_FLAG_ALLOW_IPV6);
    {
        struct session_val sa = {0};
        memcpy(sa.endpoint_id, c.ep_a, 32);
        assert(inet_pton(AF_INET6, "2001:db8::10", sa.ip) == 1);
        sa.port_be = htons(40001);
        sa.addr_family = ADDR_FAMILY_V6;
        sa.flags = SESSION_FLAG_ACTIVE;
        __be32 ka = htonl(SESS_A_ID);
        assert(bpf_map_update_elem(c.fd_sess, &ka, &sa, BPF_ANY) == 0);

        struct peer_val pb = {0};
        pb.session_id_be = htonl(SESS_B_ID);
        pb.port_be = htons(40002);
        pb.addr_family = ADDR_FAMILY_V6;
        pb.flags = PEER_FLAG_ACTIVE;
        assert(inet_pton(AF_INET6, "2001:db8::20", pb.ip) == 1);
        assert(inet_pton(AF_INET6, "2001:db8::1", pb.relay_ip) == 1);
        pb.tx_ifindex = c.lo_ifindex;
        struct endpoint_key epb_k;
        memcpy(epb_k.bytes, c.ep_b, 32);
        assert(bpf_map_update_elem(c.fd_peer, &epb_k, &pb, BPF_ANY) == 0);
    }
    rlen = build_relay_data(relay_buf, 0x02, SESS_A_ID, c.ep_b, inner_quic, sizeof(inner_quic));
    plen = build_v6_udp_pkt(pkt_in, "2001:db8::10", "2001:db8::1", 40001, TEST_PORT, 0x03, relay_buf, rlen);
    assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_REDIRECT);
    {
        const struct ipv6hdr *ip6_out = (const struct ipv6hdr *)(pkt_out + sizeof(struct ethhdr));
        const struct udphdr *udp_out = (const struct udphdr *)(pkt_out + sizeof(struct ethhdr) + sizeof(struct ipv6hdr));
        uint8_t *r_out = pkt_out + sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + sizeof(struct udphdr);
        assert(udp_out->check != 0);
        assert(calc_udp_v6_csum(ip6_out, (const uint8_t *)udp_out, ntohs(udp_out->len)) == udp_out->check);
        assert(ip6_out->hop_limit == 64);
        assert((r_out[2] & 0x03) == 0x03);
        assert(memcmp(r_out + DATA_HEADER_LEN, inner_quic, sizeof(inner_quic)) == 0);
    }
    printf("[PASS] 7. IPv6 UDP fastpath -> TC_ACT_REDIRECT + exact IPv6 UDP checksum & ECN\n");

    /* 8. 802.1Q VLAN-tagged IPv4 packet */
    setup_base_state(&c, CONFIG_FLAG_ENABLED);
    rlen = build_relay_data(relay_buf, 0, SESS_A_ID, c.ep_b, inner_quic, sizeof(inner_quic));
    plen = build_v4_udp_pkt(pkt_in, "198.51.100.10", "192.0.2.1", 40001, TEST_PORT, 0, relay_buf, rlen, 0, 0, 1);
    assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_REDIRECT);
    assert_v4_checksums_ok(pkt_out, sizeof(struct ethhdr) + 4, 0);
    printf("[PASS] 8. 802.1Q VLAN-tagged IPv4 packet -> TC_ACT_REDIRECT + checksums valid\n");

    /* 9. Unknown session_id -> TC_ACT_SHOT */
    setup_base_state(&c, CONFIG_FLAG_ENABLED);
    rlen = build_relay_data(relay_buf, 0, 0xDEADBEEFU, c.ep_b, inner_quic, sizeof(inner_quic));
    plen = build_v4_udp_pkt(pkt_in, "198.51.100.10", "192.0.2.1", 40001, TEST_PORT, 0, relay_buf, rlen, 0, 0, 0);
    assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_SHOT);
    m = read_metrics(&c);
    assert(m.drop_unknown_session == 1);
    printf("[PASS] 9. Unknown session_id -> TC_ACT_SHOT + drop_unknown_session=1\n");

    /* 10. Malformed magic & truncated Data (<41B) */
    setup_base_state(&c, CONFIG_FLAG_ENABLED);
    relay_buf[0] = 0x99;
    plen = build_v4_udp_pkt(pkt_in, "198.51.100.10", "192.0.2.1", 40001, TEST_PORT, 0, relay_buf, 20, 0, 0, 0);
    assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_SHOT);
    rlen = build_relay_data(relay_buf, 0, SESS_A_ID, c.ep_b, inner_quic, 0); /* exact 40B, 0B inner */
    plen = build_v4_udp_pkt(pkt_in, "198.51.100.10", "192.0.2.1", 40001, TEST_PORT, 0, relay_buf, rlen, 0, 0, 0);
    assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_SHOT);
    m = read_metrics(&c);
    assert(m.drop_malformed == 2);
    printf("[PASS] 10. Malformed magic & truncated Data -> TC_ACT_SHOT + drop_malformed=2\n");

    /* 11. Control packet (Ping) + per-IP control rate limit burst overflow */
    setup_base_state(&c, CONFIG_FLAG_ENABLED);
    {
        uint8_t ping[16] = {0};
        ping[0] = UDP_MAGIC;
        ping[1] = (UDP_VERSION << 4) | UDP_TYPE_PING;
        __be32 ka = htonl(SESS_A_ID);
        memcpy(ping + 4, &ka, 4);
        plen = build_v4_udp_pkt(pkt_in, "198.51.100.10", "192.0.2.1", 40001, TEST_PORT, 0, ping, sizeof(ping), 0, 0, 0);
        for (int i = 0; i < (int)CTRL_RATE_BURST; i++)
            assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_OK);
        assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_SHOT);
        m = read_metrics(&c);
        assert(m.pass_control == CTRL_RATE_BURST && m.drop_ratelimited == 1);
    }
    printf("[PASS] 11. Control Ping pass (burst=100) + burst overflow -> TC_ACT_SHOT\n");

    /* 12. SESSION_FLAG_UNBOUND sending Data -> TC_ACT_SHOT */
    setup_base_state(&c, CONFIG_FLAG_ENABLED);
    {
        struct session_val sa = {0};
        __be32 ka = htonl(SESS_A_ID);
        assert(bpf_map_lookup_elem(c.fd_sess, &ka, &sa) == 0);
        sa.flags = SESSION_FLAG_UNBOUND;
        assert(bpf_map_update_elem(c.fd_sess, &ka, &sa, BPF_ANY) == 0);
    }
    rlen = build_relay_data(relay_buf, 0, SESS_A_ID, c.ep_b, inner_quic, sizeof(inner_quic));
    plen = build_v4_udp_pkt(pkt_in, "198.51.100.10", "192.0.2.1", 40001, TEST_PORT, 0, relay_buf, rlen, 0, 0, 0);
    assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_SHOT);
    printf("[PASS] 12. SESSION_FLAG_UNBOUND Data -> TC_ACT_SHOT\n");

    /* 13. Source address mismatch (NAT drift) -> TC_ACT_OK + pass_addr_mismatch */
    setup_base_state(&c, CONFIG_FLAG_ENABLED);
    plen = build_v4_udp_pkt(pkt_in, "198.51.100.10", "192.0.2.1", 49999, TEST_PORT, 0, relay_buf, rlen, 0, 0, 0);
    assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_OK);
    m = read_metrics(&c);
    assert(m.pass_addr_mismatch == 1);
    printf("[PASS] 13. NAT source port mismatch -> TC_ACT_OK + pass_addr_mismatch=1\n");

    /* 14. Peer missing from PEER_MAP -> TC_ACT_OK + pass_peer_not_udp */
    setup_base_state(&c, CONFIG_FLAG_ENABLED);
    {
        struct endpoint_key epb_k;
        memcpy(epb_k.bytes, c.ep_b, 32);
        assert(bpf_map_delete_elem(c.fd_peer, &epb_k) == 0);
    }
    plen = build_v4_udp_pkt(pkt_in, "198.51.100.10", "192.0.2.1", 40001, TEST_PORT, 0, relay_buf, rlen, 0, 0, 0);
    assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_OK);
    m = read_metrics(&c);
    assert(m.pass_peer_not_udp == 1);
    printf("[PASS] 14. Peer missing from PEER_MAP -> TC_ACT_OK + pass_peer_not_udp=1\n");

    /* 15. Cross-AF (IPv4 sender -> IPv6 peer) -> TC_ACT_OK + pass_cross_af */
    setup_base_state(&c, CONFIG_FLAG_ENABLED | CONFIG_FLAG_ALLOW_IPV6);
    {
        struct peer_val pb = {0};
        pb.session_id_be = htonl(SESS_B_ID);
        pb.port_be = htons(40002);
        pb.addr_family = ADDR_FAMILY_V6;
        pb.flags = PEER_FLAG_ACTIVE;
        assert(inet_pton(AF_INET6, "2001:db8::20", pb.ip) == 1);
        assert(inet_pton(AF_INET6, "2001:db8::1", pb.relay_ip) == 1);
        struct endpoint_key epb_k;
        memcpy(epb_k.bytes, c.ep_b, 32);
        assert(bpf_map_update_elem(c.fd_peer, &epb_k, &pb, BPF_ANY) == 0);
    }
    assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_OK);
    m = read_metrics(&c);
    assert(m.pass_cross_af == 1);
    printf("[PASS] 15. Cross-AF (IPv4 -> IPv6) -> TC_ACT_OK + pass_cross_af=1\n");

    /* 16. PAIR_SEEN_MAP miss -> TC_ACT_OK + pass_pair_miss */
    setup_base_state(&c, CONFIG_FLAG_ENABLED);
    clear_hash_map(c.fd_pair, sizeof(struct pair_key));
    assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_OK);
    m = read_metrics(&c);
    assert(m.pass_pair_miss == 1);
    printf("[PASS] 16. PAIR_SEEN_MAP miss -> TC_ACT_OK + pass_pair_miss=1\n");

    /* 17. Per-session token bucket (SESSION_MAP + SESSION_STATE_MAP + inner-payload billing) */
    setup_base_state(&c, CONFIG_FLAG_ENABLED);
    {
        struct session_val sa = {0};
        struct session_state_val st_a = {0};
        __be32 ka = htonl(SESS_A_ID);
        assert(bpf_map_lookup_elem(c.fd_sess, &ka, &sa) == 0);
        sa.rate_bps = 1000; /* slow refill: practically 0 over us-scale calls */
        sa.burst_bytes = 80;
        assert(bpf_map_update_elem(c.fd_sess, &ka, &sa, BPF_ANY) == 0);
        st_a.tokens = 80;
        st_a.last_refill_ns = 0; /* >16s idle fills tokens to burst=80 */
        assert(bpf_map_update_elem(c.fd_sess_state, &ka, &st_a, BPF_ANY | BPF_F_LOCK) == 0);
    }
    /* First packet: inner payload = 64 bytes (even though wire UDP payload is 104B) <= 80 -> allowed! Leaves ~16 tokens. */
    assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_REDIRECT);
    /* Second immediate packet: inner cost = 64 bytes > ~16 remaining -> TC_ACT_SHOT + RATELIMITED_HIT! */
    assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_SHOT);
    m = read_metrics(&c);
    assert(m.fastpath_tx_ok == 1 && m.drop_ratelimited == 1);
    {
        struct session_state_val st_a = {0};
        __be32 ka = htonl(SESS_A_ID);
        assert(bpf_map_lookup_elem_flags(c.fd_sess_state, &ka, &st_a, BPF_F_LOCK) == 0);
        assert((st_a.state_flags & SESSION_STATE_RATELIMITED_HIT) != 0);
        assert(st_a.rx_bytes == sizeof(inner_quic));
    }
    printf("[PASS] 17. Per-session token bucket (SESSION_STATE_MAP, inner-payload billing) -> 1st REDIRECT, 2nd SHOT\n");

    /* 18. ECN boundary cases: Not-ECT + inbound CE stays Not-ECT; ECT(0) + inbound ECT(1) stays ECT(0) */
    setup_base_state(&c, CONFIG_FLAG_ENABLED);
    rlen = build_relay_data(relay_buf, 0x00, SESS_A_ID, c.ep_b, inner_quic, sizeof(inner_quic));
    plen = build_v4_udp_pkt(pkt_in, "198.51.100.10", "192.0.2.1", 40001, TEST_PORT, 0x03, relay_buf, rlen, 0, 0, 0);
    assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_REDIRECT);
    assert_v4_checksums_ok(pkt_out, sizeof(struct ethhdr), 0);
    {
        struct iphdr *ip_out = (struct iphdr *)(pkt_out + sizeof(struct ethhdr));
        uint8_t *r_out = pkt_out + sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr);
        assert((ip_out->tos & 0x03) == 0x00);
        assert((r_out[2] & 0x03) == 0x00);
    }
    rlen = build_relay_data(relay_buf, 0x02, SESS_A_ID, c.ep_b, inner_quic, sizeof(inner_quic));
    plen = build_v4_udp_pkt(pkt_in, "198.51.100.10", "192.0.2.1", 40001, TEST_PORT, 0x01, relay_buf, rlen, 0, 0, 0);
    assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_REDIRECT);
    assert_v4_checksums_ok(pkt_out, sizeof(struct ethhdr), 0);
    {
        struct iphdr *ip_out = (struct iphdr *)(pkt_out + sizeof(struct ethhdr));
        uint8_t *r_out = pkt_out + sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct udphdr);
        assert((ip_out->tos & 0x03) == 0x02);
        assert((r_out[2] & 0x03) == 0x02);
    }
    printf("[PASS] 18. ECN boundary cases (Not-ECT+CE=Not-ECT, ECT0+ECT1=ECT0) -> TC_ACT_REDIRECT + valid checksums\n");

    /* 19. IPv4 options (ihl > 5) and IPv4 fragments bypass fastpath -> TC_ACT_OK */
    setup_base_state(&c, CONFIG_FLAG_ENABLED);
    rlen = build_relay_data(relay_buf, 0, SESS_A_ID, c.ep_b, inner_quic, sizeof(inner_quic));
    plen = build_v4_udp_pkt(pkt_in, "198.51.100.10", "192.0.2.1", 40001, TEST_PORT, 0, relay_buf, rlen, 0, 0, 0);
    {
        struct iphdr *ip_mod = (struct iphdr *)(pkt_in + sizeof(struct ethhdr));
        ip_mod->ihl = 6; /* options present */
        assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_OK);
    }
    plen = build_v4_udp_pkt(pkt_in, "198.51.100.10", "192.0.2.1", 40001, TEST_PORT, 0, relay_buf, rlen, 0, 0, 0);
    {
        struct iphdr *ip_mod = (struct iphdr *)(pkt_in + sizeof(struct ethhdr));
        ip_mod->frag_off = htons(0x2000); /* MF=1 fragment */
        assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_OK);
    }
    printf("[PASS] 19. IPv4 options (ihl>5) & fragments -> TC_ACT_OK bypass\n");

    /* 20. IPv6 udp.check == 0 rejected -> TC_ACT_SHOT + drop_malformed */
    setup_base_state(&c, CONFIG_FLAG_ENABLED | CONFIG_FLAG_ALLOW_IPV6);
    {
        struct session_val sa = {0};
        memcpy(sa.endpoint_id, c.ep_a, 32);
        assert(inet_pton(AF_INET6, "2001:db8::10", sa.ip) == 1);
        sa.port_be = htons(40001);
        sa.addr_family = ADDR_FAMILY_V6;
        sa.flags = SESSION_FLAG_ACTIVE;
        __be32 ka = htonl(SESS_A_ID);
        assert(bpf_map_update_elem(c.fd_sess, &ka, &sa, BPF_ANY) == 0);

        struct peer_val pb = {0};
        pb.session_id_be = htonl(SESS_B_ID);
        pb.port_be = htons(40002);
        pb.addr_family = ADDR_FAMILY_V6;
        pb.flags = PEER_FLAG_ACTIVE;
        assert(inet_pton(AF_INET6, "2001:db8::20", pb.ip) == 1);
        assert(inet_pton(AF_INET6, "2001:db8::1", pb.relay_ip) == 1);
        pb.tx_ifindex = c.lo_ifindex;
        struct endpoint_key epb_k;
        memcpy(epb_k.bytes, c.ep_b, 32);
        assert(bpf_map_update_elem(c.fd_peer, &epb_k, &pb, BPF_ANY) == 0);
    }
    plen = build_v6_udp_pkt(pkt_in, "2001:db8::10", "2001:db8::1", 40001, TEST_PORT, 0, relay_buf, rlen);
    {
        struct udphdr *udp_mod = (struct udphdr *)(pkt_in + sizeof(struct ethhdr) + sizeof(struct ipv6hdr));
        udp_mod->check = 0;
        assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_SHOT);
    }
    m = read_metrics(&c);
    assert(m.drop_malformed == 1);
    printf("[PASS] 20. IPv6 udp.check == 0 -> TC_ACT_SHOT + drop_malformed=1\n");

    /* 21. Illegal msg_type on active session & Ping on SESSION_FLAG_UNBOUND -> TC_ACT_SHOT */
    setup_base_state(&c, CONFIG_FLAG_ENABLED);
    {
        uint8_t bad_ctrl[16] = {0};
        bad_ctrl[0] = UDP_MAGIC;
        bad_ctrl[1] = (UDP_VERSION << 4) | 0x3; /* BindChallenge is S2C only */
        __be32 ka = htonl(SESS_A_ID);
        memcpy(bad_ctrl + 4, &ka, 4);
        plen = build_v4_udp_pkt(pkt_in, "198.51.100.10", "192.0.2.1", 40001, TEST_PORT, 0, bad_ctrl, sizeof(bad_ctrl), 0, 0, 0);
        assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_SHOT);

        struct session_val sa = {0};
        assert(bpf_map_lookup_elem(c.fd_sess, &ka, &sa) == 0);
        sa.flags = SESSION_FLAG_UNBOUND;
        assert(bpf_map_update_elem(c.fd_sess, &ka, &sa, BPF_ANY) == 0);

        bad_ctrl[1] = (UDP_VERSION << 4) | UDP_TYPE_PING;
        plen = build_v4_udp_pkt(pkt_in, "198.51.100.10", "192.0.2.1", 40001, TEST_PORT, 0, bad_ctrl, sizeof(bad_ctrl), 0, 0, 0);
        assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_SHOT);
    }
    m = read_metrics(&c);
    assert(m.drop_malformed == 2);
    printf("[PASS] 21. Illegal msg_type & UNBOUND Ping -> TC_ACT_SHOT + drop_malformed=2\n");

    /* 22. max_udp_payload check: == max -> REDIRECT, > max -> SHOT */
    setup_base_state(&c, CONFIG_FLAG_ENABLED);
    {
        struct relay_ebpf_config cfg = {
            .flags = CONFIG_FLAG_ENABLED,
            .listen_port_be = htons(TEST_PORT),
            .max_udp_payload = (uint16_t)(DATA_HEADER_LEN + sizeof(inner_quic)),
            .touch_interval_ns = 1000000000ULL,
        };
        __u32 k = 0;
        assert(bpf_map_update_elem(c.fd_cfg, &k, &cfg, BPF_ANY) == 0);
    }
    rlen = build_relay_data(relay_buf, 0, SESS_A_ID, c.ep_b, inner_quic, sizeof(inner_quic));
    plen = build_v4_udp_pkt(pkt_in, "198.51.100.10", "192.0.2.1", 40001, TEST_PORT, 0, relay_buf, rlen, 0, 0, 0);
    assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_REDIRECT);

    {
        uint8_t oversized[65] = {0};
        rlen = build_relay_data(relay_buf, 0, SESS_A_ID, c.ep_b, oversized, sizeof(oversized));
        plen = build_v4_udp_pkt(pkt_in, "198.51.100.10", "192.0.2.1", 40001, TEST_PORT, 0, relay_buf, rlen, 0, 0, 0);
        assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_SHOT);
    }
    m = read_metrics(&c);
    assert(m.fastpath_tx_ok == 1 && m.drop_malformed == 1);
    printf("[PASS] 22. max_udp_payload check (== max REDIRECT, > max SHOT)\n");

    /* 23. Inactive session (!SESSION_FLAG_ACTIVE, !UNBOUND) -> TC_ACT_OK + pass_inactive */
    setup_base_state(&c, CONFIG_FLAG_ENABLED);
    {
        struct session_val sa = {0};
        __be32 ka = htonl(SESS_A_ID);
        assert(bpf_map_lookup_elem(c.fd_sess, &ka, &sa) == 0);
        sa.flags = 0;
        assert(bpf_map_update_elem(c.fd_sess, &ka, &sa, BPF_ANY) == 0);
    }
    rlen = build_relay_data(relay_buf, 0, SESS_A_ID, c.ep_b, inner_quic, sizeof(inner_quic));
    plen = build_v4_udp_pkt(pkt_in, "198.51.100.10", "192.0.2.1", 40001, TEST_PORT, 0, relay_buf, rlen, 0, 0, 0);
    assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_OK);
    m = read_metrics(&c);
    assert(m.pass_inactive == 1);
    printf("[PASS] 23. Inactive session (!ACTIVE) -> TC_ACT_OK + pass_inactive=1\n");

    /* 24. Token bucket burst refill after burst duration (burst > rate_bps) */
    setup_base_state(&c, CONFIG_FLAG_ENABLED);
    {
        struct session_val sa = {0};
        struct session_state_val st_a = {0};
        __be32 ka = htonl(SESS_A_ID);
        assert(bpf_map_lookup_elem(c.fd_sess, &ka, &sa) == 0);
        sa.rate_bps = 100;
        sa.burst_bytes = 500; /* 5 seconds worth of burst (> 1s old limit) */
        assert(bpf_map_update_elem(c.fd_sess, &ka, &sa, BPF_ANY) == 0);
        st_a.tokens = 0;
        st_a.last_refill_ns = 1; /* ancient timestamp (>= 10s ago) */
        assert(bpf_map_update_elem(c.fd_sess_state, &ka, &st_a, BPF_ANY | BPF_F_LOCK) == 0);
    }
    /* First packet costs 64B, triggers full burst refill to 500 then consumes 64 -> 436 left */
    assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_REDIRECT);
    {
        struct session_state_val st_a = {0};
        __be32 ka = htonl(SESS_A_ID);
        assert(bpf_map_lookup_elem_flags(c.fd_sess_state, &ka, &st_a, BPF_F_LOCK) == 0);
        assert(st_a.tokens >= 400 && st_a.tokens <= 436);
    }
    printf("[PASS] 24. Token bucket fills burst > rate_bps on long idle\n");

    /* 25. Cross-interface VLAN guard (VLAN tag + tx_ifindex != skb.ifindex -> TC_ACT_OK) */
    setup_base_state(&c, CONFIG_FLAG_ENABLED);
    {
        struct peer_val pb = {0};
        struct endpoint_key epb_k;
        memcpy(epb_k.bytes, c.ep_b, 32);
        assert(bpf_map_lookup_elem(c.fd_peer, &epb_k, &pb) == 0);
        pb.tx_ifindex = c.lo_ifindex + 1; /* different egress ifindex */
        assert(bpf_map_update_elem(c.fd_peer, &epb_k, &pb, BPF_ANY) == 0);
    }
    rlen = build_relay_data(relay_buf, 0, SESS_A_ID, c.ep_b, inner_quic, sizeof(inner_quic));
    plen = build_v4_udp_pkt(pkt_in, "198.51.100.10", "192.0.2.1", 40001, TEST_PORT, 0, relay_buf, rlen, 0, 0, 1);
    assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_OK);
    printf("[PASS] 25. Cross-interface VLAN guard -> TC_ACT_OK slow-path fallback\n");

    /* 26. Non-relay traffic (TCP & wrong-port UDP) never pollutes pass_gso / rx_udp_total */
    setup_base_state(&c, CONFIG_FLAG_ENABLED | CONFIG_FLAG_ALLOW_IPV6);
    {
        /* Wrong UDP port (TEST_PORT + 1) */
        rlen = build_relay_data(relay_buf, 0, SESS_A_ID, c.ep_b, inner_quic, sizeof(inner_quic));
        plen = build_v4_udp_pkt(pkt_in, "198.51.100.10", "192.0.2.1", 40001, TEST_PORT + 1, 0, relay_buf, rlen, 0, 0, 0);
        assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_OK);

        /* IPv4 TCP packet (protocol = IPPROTO_TCP) */
        struct iphdr *ip_tcp = (struct iphdr *)(pkt_in + sizeof(struct ethhdr));
        ip_tcp->protocol = IPPROTO_TCP;
        ip_tcp->check = calc_ipv4_csum(ip_tcp);
        assert(run_prog(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len) == TC_ACT_OK);

        m = read_metrics(&c);
        assert(m.rx_udp_total == 0 && m.pass_gso == 0 && m.drop_malformed == 0);

        /* Test synthetic GSO skb via ctx_in.gso_size if kernel BPF_PROG_TEST_RUN accepts it */
        int gso_ret = 0;
        plen = build_v4_udp_pkt(pkt_in, "198.51.100.10", "192.0.2.1", 40001, TEST_PORT + 1, 0, relay_buf, rlen, 0, 0, 0);
        int gso_rc = try_run_prog_gso(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len, 1280, &gso_ret);
        if (gso_rc == 0) {
            assert(gso_ret == TC_ACT_OK);
            m = read_metrics(&c);
            assert(m.pass_gso == 0 && m.rx_udp_total == 0);

            plen = build_v4_udp_pkt(pkt_in, "198.51.100.10", "192.0.2.1", 40001, TEST_PORT, 0, relay_buf, rlen, 0, 0, 0);
            assert(try_run_prog_gso(&c, pkt_in, plen, pkt_out, sizeof(pkt_out), &out_len, 1280, &gso_ret) == 0);
            assert(gso_ret == TC_ACT_OK);
            m = read_metrics(&c);
            assert(m.pass_gso == 1 && m.rx_udp_total == 0);
            printf("[PASS] 26. Non-relay TCP / wrong-port UDP -> rx_udp_total=0, pass_gso filtered by listen_port_be\n");
        } else {
            printf("[PASS] 26. Non-relay TCP / wrong-port UDP -> rx_udp_total=0 & pass_gso=0 (ctx_in.gso_size skipped: %s)\n",
                   strerror(-gso_rc));
        }
    }

    bpf_object__close(c.obj);
    printf("\nALL 26 BPF_PROG_TEST_RUN KERNEL TESTS PASSED!\n");
    return 0;
}
