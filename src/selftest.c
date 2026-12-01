// SPDX-License-Identifier: GPL-2.0
/*
 * Layout self-test.
 *
 * Loads on the *running* kernel and proves that the static struct offsets in
 * mystic_layout.h match reality: the values read through task_struct are
 * compared (in userspace) against bpf_get_current_comm()/bpf_get_current_pid_tgid()
 * and /proc -- both of which are offset-independent.
 *
 * Program only records the task whose tgid equals config_map[0], so it never
 * emits events and never touches other processes.
 */
#include "vmlinux_419.h"

#include "bpf_helpers.h"

struct selftest_result {
    u32 host_tgid;
    u32 host_tid;
    s32 task_pid;
    s32 task_tgid;
    u32 mm_nonzero;
    u32 matched;
    u32 pid_level;
    s32 thread_pid_nr;
    s32 leader_pid;
    char task_comm[16];
    char helper_comm[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, u32);
} selftest_target SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, struct selftest_result);
} selftest_map SEC(".maps");

SEC("raw_tracepoint/sys_enter")
int selftest_sys_enter(struct bpf_raw_tracepoint_args *ctx)
{
    u32 key = 0;
    u32 *target = bpf_map_lookup_elem(&selftest_target, &key);
    if (!target)
        return 0;

    u64 pid_tgid = bpf_get_current_pid_tgid();
    if ((u32)(pid_tgid >> 32) != *target)
        return 0;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (!task)
        return 0;

    struct selftest_result *r = bpf_map_lookup_elem(&selftest_map, &key);
    if (!r)
        return 0;

    r->host_tgid = pid_tgid >> 32;
    r->host_tid = (u32)pid_tgid;

    /* These three reads are the ones a wrong layout would corrupt. */
    bpf_probe_read(&r->task_pid, sizeof(r->task_pid), &task->pid);
    bpf_probe_read(&r->task_tgid, sizeof(r->task_tgid), &task->tgid);
    bpf_probe_read(&r->task_comm, sizeof(r->task_comm), &task->comm);

    struct mm_struct *mm = NULL;
    bpf_probe_read(&mm, sizeof(mm), &task->mm);
    r->mm_nonzero = mm != NULL;

    /* thread_pid -> level / numbers[0].nr is what namespace pid resolution
     * uses; validating it catches a wrong pid/thread_pid offset. */
    struct pid *pidp = NULL;
    bpf_probe_read(&pidp, sizeof(pidp), &task->thread_pid);
    if (pidp) {
        u32 lvl = 0;
        s32 nr = 0;
        bpf_probe_read(&lvl, sizeof(lvl), &pidp->level);
        bpf_probe_read(&nr, sizeof(nr), &pidp->numbers[0].nr);
        r->pid_level = lvl;
        r->thread_pid_nr = nr;
    }

    /* group_leader is what tgid resolution walks: leader->pid == process pid */
    struct task_struct *gl = NULL;
    bpf_probe_read(&gl, sizeof(gl), &task->group_leader);
    if (gl) {
        s32 gpid = 0;
        bpf_probe_read(&gpid, sizeof(gpid), &gl->pid);
        r->leader_pid = gpid;
    }

    /* Offset-independent reference values. */
    bpf_get_current_comm(&r->helper_comm, sizeof(r->helper_comm));

    r->matched = 1;
    return 0;
}

char _license[] SEC("license") = "GPL";
