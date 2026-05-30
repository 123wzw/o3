#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "events.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 8 * 1024 * 1024);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, __u32);
} blocked_pids SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct stats_event);
} stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct filter_config);
} filter_config SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} block_signal SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct bloom_filter);
} bloom_filter SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} last_report SEC(".maps");

static __always_inline __u32 bloom_hash(__u32 val, __u32 seed) {
    val += seed * 0x9e3779b9;
    val ^= val >> 16;
    val *= 0x85ebca6b;
    val ^= val >> 13;
    val *= 0xc2b2ae35;
    val ^= val >> 16;
    return val;
}

static __always_inline bool bloom_test(__u32 pid) {
    __u32 key = 0;
    struct bloom_filter *bloom = bpf_map_lookup_elem(&bloom_filter, &key);
    if (!bloom)
        return false;

    for (__u32 i = 0; i < BLOOM_HASHES; i++) {
        __u32 h = bloom_hash(pid, i) % BLOOM_BITS;
        if (!(bloom->bits[h / 8] & (1 << (h % 8))))
            return false;
    }
    return true;
}

static __always_inline void inc_stats_field(__u32 type, bool dropped) {
    __u32 key = 0;
    struct stats_event *s = bpf_map_lookup_elem(&stats, &key);
    if (!s)
        return;

    if (type == EVENT_TYPE_EXECVE) {
        if (dropped)
            s->execve_dropped++;
        else
            s->execve_count++;
    } else if (type == EVENT_TYPE_CONNECT) {
        if (dropped)
            s->connect_dropped++;
        else
            s->connect_count++;
    }
}

static __always_inline void inc_ringbuf_dropped() {
    __u32 key = 0;
    struct stats_event *s = bpf_map_lookup_elem(&stats, &key);
    if (s)
        s->ringbuf_dropped++;
}

static __always_inline void inc_blocked() {
    __u32 key = 0;
    struct stats_event *s = bpf_map_lookup_elem(&stats, &key);
    if (s)
        s->blocked_count++;
}

static __always_inline bool check_sample(__u32 type, const struct filter_config *cfg) {
    if (!cfg || !cfg->enable_sampling)
        return true;

    __u32 rate = (type == EVENT_TYPE_EXECVE) ?
        cfg->execve_sample_rate : cfg->connect_sample_rate;

    if (rate <= 1)
        return true;

    return (bpf_get_prandom_u32() % rate) == 0;
}

static __always_inline bool filter_connect(__be32 daddr, const struct filter_config *cfg) {
    if (!cfg)
        return false;

    if (cfg->filter_loopback) {
        __u32 ip = __builtin_bswap32(daddr);
        if ((ip & 0xff000000) == 0x7f000000)
            return true;
    }

    if (cfg->filter_private_ip) {
        __u32 ip = __builtin_bswap32(daddr);
        __u8 b1 = (ip >> 24) & 0xff;
        __u8 b2 = (ip >> 16) & 0xff;
        if (b1 == 10) return true;
        if (b1 == 172 && b2 >= 16 && b2 <= 31) return true;
        if (b1 == 192 && b2 == 168) return true;
    }

    return false;
}

SEC("tracepoint/syscalls/sys_enter_execve")
int tracepoint_sys_enter_execve(struct trace_event_raw_sys_enter *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 pid = pid_tgid;
    __u32 tgid = pid_tgid >> 32;

    if (bloom_test(pid)) {
        __u32 *blocked = bpf_map_lookup_elem(&blocked_pids, &pid);
        if (blocked && *blocked) {
            inc_blocked();
            bpf_send_signal(9);
            return 0;
        }
    }

    __u32 cfg_key = 0;
    struct filter_config *cfg = bpf_map_lookup_elem(&filter_config, &cfg_key);

    if (!check_sample(EVENT_TYPE_EXECVE, cfg)) {
        inc_stats_field(EVENT_TYPE_EXECVE, true);
        return 0;
    }

    struct execve_event *event;
    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        inc_stats_field(EVENT_TYPE_EXECVE, true);
        inc_ringbuf_dropped();
        return 0;
    }

    event->base.type = EVENT_TYPE_EXECVE;
    event->base.pid = pid;
    event->base.tgid = tgid;
    event->base.uid = bpf_get_current_uid_gid();
    event->base.timestamp = bpf_ktime_get_ns();
    bpf_get_current_comm(&event->base.comm, sizeof(event->base.comm));

    const char *filename = (const char *)ctx->args[0];
    const char *const *argv = (const char *const *)ctx->args[1];

    if (bpf_probe_read_user_str(event->filename, sizeof(event->filename), filename) < 0)
        event->filename[0] = '\0';

    char *buf_ptr = event->argv;
    event->argc = 0;

    for (int i = 0; i < 8; i++) {
        const char *arg;
        if (bpf_probe_read_user(&arg, sizeof(arg), &argv[i]) != 0)
            break;
        if (!arg)
            break;

        int ret = bpf_probe_read_user_str(buf_ptr,
            event->argv + sizeof(event->argv) - buf_ptr, arg);
        if (ret < 0)
            break;

        buf_ptr += ret;
        if (buf_ptr < event->argv + sizeof(event->argv) - 1)
            *buf_ptr++ = ' ';
        event->argc++;
    }

    if (buf_ptr > event->argv)
        *(buf_ptr - 1) = '\0';
    else
        event->argv[0] = '\0';

    bpf_ringbuf_submit(event, 0);
    inc_stats_field(EVENT_TYPE_EXECVE, false);
    return 0;
}

SEC("kprobe/tcp_connect")
int BPF_KPROBE(tcp_connect_entry, struct sock *sk)
{
    __be32 daddr, saddr;
    __be16 dport;

    bpf_probe_read_kernel(&daddr, sizeof(daddr), &sk->__sk_common.skc_daddr);
    bpf_probe_read_kernel(&dport, sizeof(dport), &sk->__sk_common.skc_dport);

    __u32 cfg_key = 0;
    struct filter_config *cfg = bpf_map_lookup_elem(&filter_config, &cfg_key);

    if (filter_connect(daddr, cfg)) {
        inc_stats_field(EVENT_TYPE_CONNECT, true);
        return 0;
    }

    if (!check_sample(EVENT_TYPE_CONNECT, cfg)) {
        inc_stats_field(EVENT_TYPE_CONNECT, true);
        return 0;
    }

    struct connect_event *event;
    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        inc_stats_field(EVENT_TYPE_CONNECT, true);
        inc_ringbuf_dropped();
        return 0;
    }

    struct inet_sock *inet = (struct inet_sock *)sk;
    bpf_probe_read_kernel(&saddr, sizeof(saddr), &sk->__sk_common.skc_rcv_saddr);

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    event->base.type = EVENT_TYPE_CONNECT;
    event->base.pid = pid_tgid;
    event->base.tgid = pid_tgid >> 32;
    event->base.uid = bpf_get_current_uid_gid();
    event->base.timestamp = bpf_ktime_get_ns();
    bpf_get_current_comm(&event->base.comm, sizeof(event->base.comm));

    event->daddr = __builtin_bswap32(daddr);
    event->saddr = __builtin_bswap32(saddr);
    event->dport = __builtin_bswap16(dport);
    event->sport = __builtin_bswap16(BPF_CORE_READ(inet, inet_sport));
    event->protocol = 6;

    bpf_ringbuf_submit(event, 0);
    inc_stats_field(EVENT_TYPE_CONNECT, false);
    return 0;
}

SEC("kprobe/udp_sendmsg")
int BPF_KPROBE(udp_sendmsg_entry, struct sock *sk)
{
    __be32 daddr, saddr;
    __be16 dport;

    bpf_probe_read_kernel(&daddr, sizeof(daddr), &sk->__sk_common.skc_daddr);
    bpf_probe_read_kernel(&dport, sizeof(dport), &sk->__sk_common.skc_dport);

    __u32 cfg_key = 0;
    struct filter_config *cfg = bpf_map_lookup_elem(&filter_config, &cfg_key);

    if (filter_connect(daddr, cfg)) {
        inc_stats_field(EVENT_TYPE_CONNECT, true);
        return 0;
    }

    if (!check_sample(EVENT_TYPE_CONNECT, cfg)) {
        inc_stats_field(EVENT_TYPE_CONNECT, true);
        return 0;
    }

    struct connect_event *event;
    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        inc_stats_field(EVENT_TYPE_CONNECT, true);
        inc_ringbuf_dropped();
        return 0;
    }

    struct inet_sock *inet = (struct inet_sock *)sk;
    bpf_probe_read_kernel(&saddr, sizeof(saddr), &sk->__sk_common.skc_rcv_saddr);

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    event->base.type = EVENT_TYPE_CONNECT;
    event->base.pid = pid_tgid;
    event->base.tgid = pid_tgid >> 32;
    event->base.uid = bpf_get_current_uid_gid();
    event->base.timestamp = bpf_ktime_get_ns();
    bpf_get_current_comm(&event->base.comm, sizeof(event->base.comm));

    event->daddr = __builtin_bswap32(daddr);
    event->saddr = __builtin_bswap32(saddr);
    event->dport = __builtin_bswap16(dport);
    event->sport = __builtin_bswap16(BPF_CORE_READ(inet, inet_sport));
    event->protocol = 17;

    bpf_ringbuf_submit(event, 0);
    inc_stats_field(EVENT_TYPE_CONNECT, false);
    return 0;
}

SEC("syscall")
int block_process(struct bpf_syscall_args *ctx)
{
    __u32 key = 0;
    __u32 *pid_ptr = bpf_map_lookup_elem(&block_signal, &key);
    if (!pid_ptr)
        return -1;

    __u32 pid = *pid_ptr;
    __u32 block_flag = 1;

    struct bloom_filter *bloom = bpf_map_lookup_elem(&bloom_filter, &key);
    if (bloom) {
        for (__u32 i = 0; i < BLOOM_HASHES; i++) {
            __u32 h = bloom_hash(pid, i) % BLOOM_BITS;
            bloom->bits[h / 8] |= (1 << (h % 8));
        }
    }

    bpf_map_update_elem(&blocked_pids, &pid, &block_flag, BPF_ANY);

    return 0;
}

SEC("tracepoint/syscalls/sys_exit_execve")
int tracepoint_sys_exit_execve(struct trace_event_raw_sys_exit *ctx)
{
    __u32 key = 0;
    __u64 *last = bpf_map_lookup_elem(&last_report, &key);
    if (!last)
        return 0;

    __u64 now = bpf_ktime_get_ns();
    if (now - *last < 1000000000ULL)
        return 0;
    *last = now;

    struct stats_event *event;
    event = bpf_ringbuf_reserve(&events, sizeof(*event), BPF_RB_FORCE_WAKEUP);
    if (!event)
        return 0;

    struct stats_event *s = bpf_map_lookup_elem(&stats, &key);
    if (s) {
        __builtin_memcpy(event, s, sizeof(*event));
    } else {
        __builtin_memset(event, 0, sizeof(*event));
    }

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    event->base.type = EVENT_TYPE_STATS;
    event->base.pid = pid_tgid;
    event->base.tgid = pid_tgid >> 32;
    event->base.uid = bpf_get_current_uid_gid();
    event->base.timestamp = now;
    bpf_get_current_comm(&event->base.comm, sizeof(event->base.comm));

    bpf_ringbuf_submit(event, BPF_RB_FORCE_WAKEUP);
    return 0;
}
