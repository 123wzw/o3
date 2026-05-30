#ifndef EVENTS_H
#define EVENTS_H

#include <linux/types.h>

#define EVENT_TYPE_EXECVE  1
#define EVENT_TYPE_CONNECT 2
#define EVENT_TYPE_STATS   3
#define EVENT_TYPE_XDP     4

#define XDP_DROP_LIST_MAX  65536

#define TASK_COMM_LEN 16
#define MAX_PATH_LEN  128
#define MAX_ARGS_LEN  256
#define BLOOM_BITS    1024
#define BLOOM_HASHES  4

struct event_base {
    __u32 type;
    __u32 pid;
    __u32 tgid;
    __u32 uid;
    __u64 timestamp;
    char comm[TASK_COMM_LEN];
};

struct execve_event {
    struct event_base base;
    char filename[MAX_PATH_LEN];
    char argv[MAX_ARGS_LEN];
    __u32 argc;
};

struct connect_event {
    struct event_base base;
    __u32 daddr;
    __u32 saddr;
    __u16 dport;
    __u16 sport;
    __u8  protocol;
};

struct stats_event {
    struct event_base base;
    __u64 execve_count;
    __u64 connect_count;
    __u64 execve_dropped;
    __u64 connect_dropped;
    __u64 blocked_count;
    __u64 ringbuf_dropped;
};

union event_data {
    struct event_base    base;
    struct execve_event  execve;
    struct connect_event connect;
    struct stats_event   stats;
};

struct filter_config {
    __u32 enable_sampling;
    __u32 execve_sample_rate;
    __u32 connect_sample_rate;
    __u32 filter_loopback;
    __u32 filter_private_ip;
};

struct bloom_filter {
    __u8 bits[BLOOM_BITS / 8];
};

struct network_tuple {
    __u32 ip;
    __u16 port;
    __u8  protocol;
    __u8  reserved;
};

struct xdp_stats_event {
    struct event_base base;
    __u64 xdp_rx_count;
    __u64 xdp_drop_count;
    __u64 xdp_pass_count;
    __u64 xdp_tx_count;
    __u64 xdp_redirect_count;
};

struct xdp_drop_entry {
    __u64 add_timestamp;
    __u64 hit_count;
    __u8  active;
    __u8  reserved[7];
};

#endif
