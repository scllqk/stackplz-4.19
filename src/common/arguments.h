#ifndef __STACKPLZ_EVENTS_ARGS_H__
#define __STACKPLZ_EVENTS_ARGS_H__

#include "bpf/bpf_helpers.h"
#include "common/arch.h"
#include "maps.h"

static __always_inline int save_args(args_t *args, u32 event_id)
{
    u64 id = event_id;
    u32 tid = bpf_get_current_pid_tgid();
    id = id << 32 | tid;
    bpf_map_update_elem(&args_map, &id, args, BPF_ANY);

    return 0;
}

static __always_inline int load_args(args_t *args, u32 event_id)
{
    args_t *saved_args;
    u32 tid = bpf_get_current_pid_tgid();
    u64 id = event_id;
    id = id << 32 | tid;

    saved_args = bpf_map_lookup_elem(&args_map, &id);
    if (saved_args == 0) {
        // missed entry or not a container
        return -1;
    }

    args->args[0] = saved_args->args[0];
    args->args[1] = saved_args->args[1];
    args->args[2] = saved_args->args[2];
    args->args[3] = saved_args->args[3];
    args->args[4] = saved_args->args[4];
    args->args[5] = saved_args->args[5];
    args->flag = saved_args->flag;
    /* [nrfix] syscall 号必须一起恢复：sys_exit_body 用 saved_regs.nr
     * 查 sysexit_point_args[sysno] 找回 exit 侧参数方案(ret)。
     * 漏掉这一行会让 exit 侧拿到未初始化的 nr -> map 查不到 -> 直接 return 0,
     * 结果 exit 事件永远不提交, syscall 返回值拿不到。 */
    args->nr = saved_args->nr;

    return 0;
}

static __always_inline int del_args(u32 event_id)
{
    u32 tid = bpf_get_current_pid_tgid();
    u64 id = event_id;
    id = id << 32 | tid;

    bpf_map_delete_elem(&args_map, &id);

    return 0;
}

#endif