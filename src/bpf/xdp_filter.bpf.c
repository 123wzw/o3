#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "events.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, XDP_DROP_LIST_MAX);
    __type(key, struct network_tuple);
    __type(value, struct xdp_drop_entry);
} xdp_drop_list SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct xdp_stats_event);
} xdp_stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} xdp_enabled SEC(".maps");

static __always_inline void inc_xdp_stat(__u64 *counter) {
    if (counter) {
        *counter += 1;
    }
}

static __always_inline bool is_drop_listed(__u32 ip, __u16 port, __u8 protocol) {
    struct network_tuple key = {};
    key.ip = ip;
    key.port = port;
    key.protocol = protocol;

    struct xdp_drop_entry *entry = bpf_map_lookup_elem(&xdp_drop_list, &key);
    if (entry && entry->active) {
        __sync_fetch_and_add(&entry->hit_count, 1);
        return true;
    }
    return false;
}

SEC("xdp")
int xdp_filter(struct xdp_md *ctx) {
    __u32 key = 0;
    __u32 *enabled = bpf_map_lookup_elem(&xdp_enabled, &key);
    if (!enabled || !*enabled) {
        return XDP_PASS;
    }

    struct xdp_stats_event *stats = bpf_map_lookup_elem(&xdp_stats, &key);
    if (stats) {
        stats->base.type = EVENT_TYPE_XDP;
        inc_xdp_stat(&stats->xdp_rx_count);
    }

    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        if (stats) inc_xdp_stat(&stats->xdp_pass_count);
        return XDP_PASS;
    }

    __u16 eth_proto = bpf_htons(eth->h_proto);
    if (eth_proto != ETH_P_IP) {
        if (stats) inc_xdp_stat(&stats->xdp_pass_count);
        return XDP_PASS;
    }

    struct iphdr *ip = data + sizeof(struct ethhdr);
    if ((void *)(ip + 1) > data_end) {
        if (stats) inc_xdp_stat(&stats->xdp_pass_count);
        return XDP_PASS;
    }

    __u8 protocol = ip->protocol;
    if (protocol != IPPROTO_TCP && protocol != IPPROTO_UDP) {
        if (stats) inc_xdp_stat(&stats->xdp_pass_count);
        return XDP_PASS;
    }

    __u32 saddr = bpf_ntohl(ip->saddr);
    __u32 daddr = bpf_ntohl(ip->daddr);

    void *trans_hdr = data + sizeof(struct ethhdr) + (ip->ihl * 4);
    if (trans_hdr + sizeof(struct tcphdr) > data_end) {
        if (stats) inc_xdp_stat(&stats->xdp_pass_count);
        return XDP_PASS;
    }

    __u16 sport = 0;
    __u16 dport = 0;

    if (protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = trans_hdr;
        sport = bpf_ntohs(tcp->source);
        dport = bpf_ntohs(tcp->dest);
    } else if (protocol == IPPROTO_UDP) {
        struct udphdr *udp = trans_hdr;
        sport = bpf_ntohs(udp->source);
        dport = bpf_ntohs(udp->dest);
    }

    if (is_drop_listed(saddr, sport, protocol) ||
        is_drop_listed(saddr, dport, protocol) ||
        is_drop_listed(daddr, dport, protocol) ||
        is_drop_listed(daddr, sport, protocol)) {
        if (stats) inc_xdp_stat(&stats->xdp_drop_count);
        return XDP_DROP;
    }

    if (stats) inc_xdp_stat(&stats->xdp_pass_count);
    return XDP_PASS;
}

SEC("tc")
int tc_egress_filter(struct __sk_buff *skb) {
    __u32 key = 0;
    __u32 *enabled = bpf_map_lookup_elem(&xdp_enabled, &key);
    if (!enabled || !*enabled) {
        return TC_ACT_OK;
    }

    void *data_end = (void *)(long)skb->data_end;
    void *data = (void *)(long)skb->data;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        return TC_ACT_OK;
    }

    __u16 eth_proto = bpf_htons(eth->h_proto);
    if (eth_proto != ETH_P_IP) {
        return TC_ACT_OK;
    }

    struct iphdr *ip = data + sizeof(struct ethhdr);
    if ((void *)(ip + 1) > data_end) {
        return TC_ACT_OK;
    }

    __u8 protocol = ip->protocol;
    if (protocol != IPPROTO_TCP && protocol != IPPROTO_UDP) {
        return TC_ACT_OK;
    }

    __u32 saddr = bpf_ntohl(ip->saddr);
    __u32 daddr = bpf_ntohl(ip->daddr);

    void *trans_hdr = data + sizeof(struct ethhdr) + (ip->ihl * 4);
    if (trans_hdr + sizeof(struct tcphdr) > data_end) {
        return TC_ACT_OK;
    }

    __u16 sport = 0;
    __u16 dport = 0;

    if (protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = trans_hdr;
        sport = bpf_ntohs(tcp->source);
        dport = bpf_ntohs(tcp->dest);
    } else if (protocol == IPPROTO_UDP) {
        struct udphdr *udp = trans_hdr;
        sport = bpf_ntohs(udp->source);
        dport = bpf_ntohs(udp->dest);
    }

    if (is_drop_listed(saddr, sport, protocol) ||
        is_drop_listed(saddr, dport, protocol) ||
        is_drop_listed(daddr, dport, protocol) ||
        is_drop_listed(daddr, sport, protocol)) {
        return TC_ACT_SHOT;
    }

    return TC_ACT_OK;
}
