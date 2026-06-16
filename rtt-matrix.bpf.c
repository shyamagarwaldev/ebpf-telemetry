#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 64);
    __type(key, u32);
    __type(value, u64);
} tcp_rtt_microseconds SEC(".maps");

// Lockless inline helper replaces external macro dependencies entirely
static __always_inline u32 calculate_log2(u32 v) {
    u32 r = 0;
    while (v >>= 1) {
        r++;
    }
    return r;
}

SEC("fentry/tcp_ack")
int BPF_PROG(trace_tcp_ack, struct sock *sk, struct sk_buff *skb, int flags) {
    if (!sk) return 0;
    
    struct tcp_sock *tp = (struct tcp_sock *)sk;
    
    // Extract smoothed RTT (Shift right by 3 handles standard internal kernel scaling)
    u32 srtt_us = BPF_CORE_READ(tp, srtt_us) >> 3;

    if (srtt_us == 0) return 0;

    // Use our native inline mathematical logic
    u32 bucket = calculate_log2(srtt_us);
    if (bucket >= 64) bucket = 63; // Boundary fence guard

    u64 *val = bpf_map_lookup_elem(&tcp_rtt_microseconds, &bucket);
    if (val) {
        (*val)++;
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
