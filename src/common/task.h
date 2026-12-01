#ifndef __STACKPLZ_TASK_H__
#define __STACKPLZ_TASK_H__

#include "vmlinux_419.h"

#include "bpf_core_read.h"
#include "bpf_helpers.h"
#include "common/common.h"
#include "common/layout.h"

/*
 * 所有 task_struct 字段都从 layout_map 取偏移，不再写死在指令里。
 *
 * 4.19 的 pid 链是 4.14 风格：task->thread_pid 直接就是 struct pid *，
 * 没有 task->pids[] 数组。
 */

static __always_inline u32 get_task_pid_vnr(struct task_struct *task)
{
    struct mystic_offsets *L = mystic_layout();
    if (!L || !L->valid)
        return 0;

    u64 pidp = kread_u64((u64)task, L->thread_pid);
    if (!pidp)
        return 0;

    u32 level = kread_u32(pidp, L->pid_level);
    if (level > 7)
        return 0;

    /* numbers[level].nr，upid 的 nr 是第一个字段 */
    return kread_u32(pidp, L->pid_numbers + level * L->upid_size);
}

static __always_inline u32 get_task_ns_pid(struct task_struct *task)
{
    return get_task_pid_vnr(task);
}

static __always_inline u32 get_task_ns_tgid(struct task_struct *task)
{
    struct mystic_offsets *L = mystic_layout();
    if (!L || !L->valid)
        return 0;

    u64 leader = kread_u64((u64)task, L->group_leader);
    if (!leader)
        return 0;
    return get_task_pid_vnr((struct task_struct *)leader);
}

#endif
