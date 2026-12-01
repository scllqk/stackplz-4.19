// SPDX-License-Identifier: GPL-2.0
/*
 * task_struct offset scanner.
 *
 * For kernels whose build config we cannot reproduce exactly, this finds the
 * real offsets on the running kernel: it walks the first 2.5 KB of the current
 * task_struct and records every offset where
 *   - a u32 equals this task's tid
 *   - a u32 equals this task's tgid
 *   - 8 bytes equal the first 8 bytes of the task comm
 *
 * Everything is bpf_probe_read (fault-safe), no writes outside our map.
 */
#include "vmlinux_419.h"

#include "bpf_helpers.h"

#define SCAN_BYTES 2560
#define SCAN_STEP  4
#define MAX_HITS   16

struct scan_result {
    u32 tid;
    u32 tgid;
    u32 np;
    u32 nt;
    u32 nc;
    u32 done;
    u32 pid_hits[MAX_HITS];
    u32 tgid_hits[MAX_HITS];
    u32 comm_hits[MAX_HITS];
    char comm[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, u32);
} scan_target SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, struct scan_result);
} scan_map SEC(".maps");

SEC("raw_tracepoint/sys_enter")
int offsetscan_sys_enter(struct bpf_raw_tracepoint_args *ctx)
{
    u32 key = 0;
    u32 *target = bpf_map_lookup_elem(&scan_target, &key);
    if (!target)
        return 0;

    u64 pid_tgid = bpf_get_current_pid_tgid();
    if ((u32)(pid_tgid >> 32) != *target)
        return 0;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (!task)
        return 0;

    struct scan_result *r = bpf_map_lookup_elem(&scan_map, &key);
    if (!r || r->done)
        return 0;

    u32 tid = (u32)pid_tgid;
    u32 tgid = pid_tgid >> 32;
    r->tid = tid;
    r->tgid = tgid;
    bpf_get_current_comm(&r->comm, sizeof(r->comm));

#pragma unroll
    for (int i = 0; i < SCAN_BYTES / SCAN_STEP; i++) {
        u32 off = i * SCAN_STEP;
        u32 v = 0;
        char buf[8];

        bpf_probe_read(&v, sizeof(v), (void *)task + off);
        if (v == tid && r->np < MAX_HITS) {
            r->pid_hits[r->np] = off;
            r->np += 1;
        }
        if (v == tgid && r->nt < MAX_HITS) {
            r->tgid_hits[r->nt] = off;
            r->nt += 1;
        }
        bpf_probe_read(buf, sizeof(buf), (void *)task + off);
        if (buf[0] == r->comm[0] && buf[1] == r->comm[1] &&
            buf[2] == r->comm[2] && buf[3] == r->comm[3] &&
            buf[4] == r->comm[4] && buf[5] == r->comm[5] &&
            buf[6] == r->comm[6] && buf[7] == r->comm[7] && r->nc < MAX_HITS) {
            r->comm_hits[r->nc] = off;
            r->nc += 1;
        }
    }

    r->done = 1;
    return 0;
}

char _license[] SEC("license") = "GPL";
