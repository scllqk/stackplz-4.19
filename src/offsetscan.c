// SPDX-License-Identifier: GPL-2.0
/*
 * task_struct offset scanner.
 *
 * Copies the first SCAN_BYTES of the current task_struct into a map value;
 * the actual scanning happens in userspace (no loops, no verifier pain).
 * bpf_probe_read is fault-safe, so reading past the object is harmless.
 */
#include "vmlinux_419.h"

#include "bpf_helpers.h"

#define SCAN_BYTES 2560

struct scan_result {
    u32 tid;
    u32 tgid;
    u32 done;
    u32 pad;
    char comm[16];
    char raw[SCAN_BYTES];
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

    r->tid = (u32)pid_tgid;
    r->tgid = pid_tgid >> 32;
    bpf_get_current_comm(&r->comm, sizeof(r->comm));
    bpf_probe_read_kernel(r->raw, sizeof(r->raw), (void *)task);
    r->done = 1;
    return 0;
}

char _license[] SEC("license") = "GPL";
