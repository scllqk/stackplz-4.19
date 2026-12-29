// SPDX-License-Identifier: GPL-2.0
/*
 * Layout self-test.
 *
 * 校验的是 layout_map 里那份运行时偏移（也就是真正跑起来时每个程序用的
 * 那份），而不是编译期某份头文件 —— 自检通过就等于程序读得对。
 *
 * 读到的 task_struct 字段在用户态和 bpf_get_current_comm() /
 * bpf_get_current_pid_tgid() / /proc 对比，后者都和偏移无关。
 */
#include "vmlinux_419.h"

#include "bpf_core_read.h"
#include "bpf_helpers.h"
#include "maps.h"
#include "common/layout.h"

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
#ifdef MYSTIC_CORE
    /* detached BTF 用户态 CO-RE 重定位的交叉校验结果（不替代 layout_map） */
    s32 core_pid;
    s32 core_tgid;
    char core_comm[16];
    s32 core_thread_pid_nr;
    u32 core_matched;
#endif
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

    u64 task = bpf_get_current_task();
    if (!task)
        return 0;

    struct mystic_offsets *L = mystic_layout();
    if (!L || !L->valid)
        return 0;

    struct selftest_result *r = bpf_map_lookup_elem(&selftest_map, &key);
    if (!r)
        return 0;

    r->host_tgid = pid_tgid >> 32;
    r->host_tid = (u32)pid_tgid;

    r->task_pid = kread_s32(task, L->pid);
    r->task_tgid = kread_s32(task, L->tgid);
    bpf_probe_read(&r->task_comm, sizeof(r->task_comm), (void *)(task + L->comm));

    r->mm_nonzero = kread_u64(task, L->mm) != 0;

    /* thread_pid -> level / numbers[level].nr 是命名空间 pid 解析走的路 */
    u64 pidp = kread_u64(task, L->thread_pid);
    if (pidp) {
        u32 lvl = kread_u32(pidp, L->pid_level);
        r->pid_level = lvl;
        if (lvl <= 7)
            r->thread_pid_nr = kread_s32(pidp, L->pid_numbers + lvl * L->upid_size);
    }

    /* group_leader->pid 就是进程 pid */
    u64 gl = kread_u64(task, L->group_leader);
    if (gl)
        r->leader_pid = kread_s32(gl, L->pid);

    /* 与偏移无关的参考值 */
    bpf_get_current_comm(&r->helper_comm, sizeof(r->helper_comm));

#ifdef MYSTIC_CORE
    /* CO-RE 重定位（由加载器注入 detached BTF 的 KernelTypes 完成），
     * 与 layout_map 的结果互证；不替代 layout_map 作为运行期真值。
     * 只取 __builtin_preserve_field_info 的偏移立即数，读内存仍走
     * bpf_probe_read_kernel：4.19 无内嵌 BTF 时 task 是标量，禁止直接解引用。 */
    struct task_struct *t = (struct task_struct *)task;
#define CORE_OFF(field) __builtin_preserve_field_info(field, BPF_FIELD_BYTE_OFFSET)
    r->core_pid = kread_s32((u64)task, CORE_OFF(t->pid));
    r->core_tgid = kread_s32((u64)task, CORE_OFF(t->tgid));
    bpf_probe_read_kernel(&r->core_comm, sizeof(r->core_comm),
                          (void *)((u64)task + CORE_OFF(t->comm)));
    u64 core_pidp = kread_u64((u64)task, CORE_OFF(t->thread_pid));
    if (core_pidp)
        r->core_thread_pid_nr = kread_s32(core_pidp, CORE_OFF(((struct pid *)core_pidp)->numbers[0].nr));
#undef CORE_OFF
    r->core_matched = 1;
#endif

    r->matched = 1;
    return 0;
}

char _license[] SEC("license") = "GPL";
