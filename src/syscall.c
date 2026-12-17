#include "utils.h"
#include <stdbool.h>

#include "types.h"
#include "common/arguments.h"
#include "common/common.h"
#include "common/consts.h"
#include "common/context.h"
#include "common/filtering.h"
#include "common/layout.h"

/* 两种挂载方式共用同一套解析逻辑，差别只在"真正的 syscall 寄存器帧从哪里来"：
 *   kprobe/__arm64_sys_<name> : 函数入口的 x0 就是 const struct pt_regs *
 *   raw_tracepoint/sys_enter  : ctx->args[0] 就是 const struct pt_regs *
 * 注意 kprobe 侧的 ctx 在部分内核（实测 Mystic 4.19.325 + KernelPatch）里
 * 拿不到可用寄存器，raw tracepoint 反而正常，所以两种方式都必须保留。
 */

/* 打点：trace_printk 只在总次数小于 CAP 时输出，避免刷屏。
 * 设备硬挂死时，trace_pipe 上最后一条 STAGE 就是死亡点。 */

static __always_inline int sys_enter_body(program_data_t *p, struct pt_regs *sys_regs, u64 syscallno_tp)
{
    /* 调用号以 tracepoint 的 id 为准（raw_tracepoint/sys_enter 的 args[1]），
     * 实测本内核 regs->syscallno 读出来是 0，改用不依赖 pt_regs 布局的来源。 */
    u64 syscallno = syscallno_tp;
    if (syscallno == (u64)-1)
        syscallno = READ_KERN(sys_regs->syscallno);   // kprobe 路径兜底
    u32 sysno = (u32)syscallno;

    u32 probe_key = 0;
    common_filter_t *probe_cf = bpf_map_lookup_elem(&common_filter, &probe_key);
    if (probe_cf && probe_cf->trace_mode == TRACE_FILTER_ONLY) return 0;

    {
        struct mystic_stats *dbg = bpf_map_lookup_elem(&stats_map, &probe_key);
        if (dbg) dbg->last_nr = sysno;
        /* 诊断：显式读一次 syscallno，把返回码和读到的值都记下来 */
        s32 cn = 0;
        long rrc = bpf_probe_read_kernel(&cn, sizeof(cn), &sys_regs->syscallno);
        if (dbg) {
            dbg->last_ksy = (u64)rrc;      /* 打印为 ksy= */
            dbg->last_nr8 = (u64)(u32)cn;  /* 打印为 x8=  */
        }
        if (sysno == 56) mystic_stat_inc(MYSTIC_STAT_ENTER_OPENAT);
    }

    // 先根据调用号确定有没有对应的参数获取方案 没有直接结束
    point_args_t *point_args = bpf_map_lookup_elem(&sysenter_point_args, &sysno);
    if (unlikely(point_args == NULL)) {
        mystic_stat_inc(MYSTIC_STAT_ENTER_NO_POINT);
        return 0;
    }
    mystic_stat_inc(MYSTIC_STAT_ENTER_POINT_HIT);
    diag_reset();
    STAGE(1);

    u32 filter_key = 0;
    common_filter_t *filter = bpf_map_lookup_elem(&common_filter, &filter_key);
    if (unlikely(filter == NULL)) {
        mystic_stat_inc(MYSTIC_STAT_ENTER_NO_CONF);
        return 0;
    }

    if (filter->trace_mode == TRACE_COMMON) {
        // 非 追踪全部syscall模式
        u32 sysno_whitelist_key = sysno + SYS_WHITELIST_START;
        u32 *sysno_whitelist_value = bpf_map_lookup_elem(&common_list, &sysno_whitelist_key);
        if (unlikely(sysno_whitelist_value == NULL)) {
            mystic_stat_inc(MYSTIC_STAT_ENTER_NOT_LISTED);
            return 0;
        }
    }

    // 黑名单同样对 追踪全部syscall模式 有效
    u32 sysno_blacklist_key = sysno + SYS_BLACKLIST_START;
    u32 *sysno_blacklist_value = bpf_map_lookup_elem(&common_list, &sysno_blacklist_key);
    if (unlikely(sysno_blacklist_value != NULL)) {
        mystic_stat_inc(MYSTIC_STAT_ENTER_BLACKLIST);
        return 0;
    }

    // 保存寄存器应该放到所有过滤完成之后
    args_t saved_regs = {};
    saved_regs.args[0] = READ_KERN(sys_regs->regs[0]);
    saved_regs.args[1] = READ_KERN(sys_regs->regs[1]);
    saved_regs.args[2] = READ_KERN(sys_regs->regs[2]);
    saved_regs.args[3] = READ_KERN(sys_regs->regs[3]);
    saved_regs.args[4] = READ_KERN(sys_regs->regs[4]);
    saved_regs.args[5] = READ_KERN(sys_regs->regs[5]);
    saved_regs.nr = sysno;
    STAGE(2);
    save_args(&saved_regs, SYSCALL_ENTER);
    STAGE(3);

    // event->context 已经有进程的信息了
    /* 用户态 SyscallFields.NR 是 uint32，ReadArg 读的是 1 字节 index + 4 字节值。
     * 这里写 8 字节会让后续所有参数整体错位 4 字节（实测表现为 dirfd/LR 值
     * 两半拼接、字符串参数丢失）。 */
    save_to_submit_buf(p->event, (void *)&sysno, sizeof(u32), 0);
    STAGE(4);

    // 先获取 lr sp pc 并发送 这样可以尽早计算调用来源情况
    u64 lr = 0;
    if (filter->is_32bit) {
        bpf_probe_read_kernel(&lr, sizeof(lr), &sys_regs->regs[14]);
        save_to_submit_buf(p->event, (void *)&lr, sizeof(u64), 1);
    } else {
        bpf_probe_read_kernel(&lr, sizeof(lr), &sys_regs->regs[30]);
        save_to_submit_buf(p->event, (void *)&lr, sizeof(u64), 1);
    }
    STAGE(5);
    u64 sp = 0;
    if (filter->is_32bit) {
        /* compat 进程的 sp 在 regs[13]（r13），pt_regs->sp 为 0 */
        bpf_probe_read_kernel(&sp, sizeof(sp), &sys_regs->regs[13]);
    } else {
        bpf_probe_read_kernel(&sp, sizeof(sp), &sys_regs->sp);
    }
    save_to_submit_buf(p->event, (void *)&sp, sizeof(u64), 2);
    u64 pc = 0;
    bpf_probe_read_kernel(&pc, sizeof(pc), &sys_regs->pc);
    save_to_submit_buf(p->event, (void *)&pc, sizeof(u64), 3);

    STAGE(6);
    if (filter->trace_mode == TRACE_NO_PARSE) {
        mystic_stat_inc(MYSTIC_STAT_ENTER_SKIP);
        return 0;
    }

    int ctx_index = 0;
    op_ctx_t *op_ctx = bpf_map_lookup_elem(&op_ctx_map, &ctx_index);
    if (unlikely(op_ctx == NULL)) {
        mystic_stat_inc(MYSTIC_STAT_ENTER_NO_OPCTX);
        return 0;
    }
    __builtin_memset((void *)op_ctx, 0, sizeof(op_ctx_t));

    op_ctx->reg_0 = saved_regs.args[0];
    op_ctx->save_index = 4;
    op_ctx->op_key_index = 0;
    op_ctx->is_32bit = filter->is_32bit;

    STAGE(7);
    STAGE(90);   // 切分点：N=7 在此返回（不调 read_args），N=8 才进子程序
    read_args(p, point_args, op_ctx, sys_regs);
    STAGE(8);
    /* 诊断：read_args 结束后走了多少个 op 键、写了多少条记录 */
    {
        u32 dk = 0;
        struct mystic_stats *dg = bpf_map_lookup_elem(&stats_map, &dk);
        if (dg) {
            dg->diag_opidx = op_ctx->op_key_index;
            dg->diag_saveidx = op_ctx->save_index;
        }
    }

    if (op_ctx->skip_flag) {
        op_ctx->skip_flag = 0;
        saved_regs.flag = 1;
        save_args(&saved_regs, SYSCALL_ENTER);
        mystic_stat_inc(MYSTIC_STAT_ENTER_SKIP);
        return 0;
    }

    if (p->event->context.argnum == 0) {
        mystic_stat_inc(MYSTIC_STAT_ENTER_ARGFAIL);
    }
    if (filter->trace_mode == TRACE_NO_SUBMIT) {
        mystic_stat_inc(MYSTIC_STAT_ENTER_SKIP);
        return 0;
    }
    {
        /* 诊断：把「实际写入的记录条数」和「用掉的 op 数」带出来
         *   打印为 stats-ctx 的 x8= 与 p0= */
        u32 dk = 0;
        struct mystic_stats *d = bpf_map_lookup_elem(&stats_map, &dk);
        if (d) {
            d->last_nr8 = (u64)p->event->context.argnum;
            d->last_p0  = (u64)op_ctx->op_key_index;
        }
    }
    STAGE(9);
    mystic_stat_inc(MYSTIC_STAT_ENTER_SUBMITTED);
    events_perf_submit(p, SYSCALL_ENTER);
    return 0;
}

static __always_inline int sys_exit_body(program_data_t *p, struct pt_regs *sys_regs)
{
    // syscall 号在 exit 侧拿不到（x0 已经被返回值占用），用 enter 存下的
    args_t saved_regs;
    if (load_args(&saved_regs, SYSCALL_ENTER) != 0) {
        return 0;
    }
    del_args(SYSCALL_ENTER);
    if (saved_regs.flag == 1) {
        return 0;
    }
    u32 sysno = saved_regs.nr;

    point_args_t *point_args = bpf_map_lookup_elem(&sysexit_point_args, &sysno);
    if (unlikely(point_args == NULL)) return 0;

    u32 filter_key = 0;
    common_filter_t *filter = bpf_map_lookup_elem(&common_filter, &filter_key);
    if (unlikely(filter == NULL)) return 0;

    if (filter->trace_mode == TRACE_COMMON) {
        u32 sysno_whitelist_key = sysno + SYS_WHITELIST_START;
        u32 *sysno_whitelist_value = bpf_map_lookup_elem(&common_list, &sysno_whitelist_key);
        if (unlikely(sysno_whitelist_value == NULL)) return 0;
    }

    u32 sysno_blacklist_key = sysno + SYS_BLACKLIST_START;
    u32 *sysno_blacklist_value = bpf_map_lookup_elem(&common_list, &sysno_blacklist_key);
    if (unlikely(sysno_blacklist_value != NULL)) return 0;

    save_to_submit_buf(p->event, (void *)&sysno, sizeof(u32), 0);

    int ctx_index = 1;
    op_ctx_t *op_ctx = bpf_map_lookup_elem(&op_ctx_map, &ctx_index);
    if (unlikely(op_ctx == NULL)) return 0;
    __builtin_memset((void *)op_ctx, 0, sizeof(op_ctx_t));

    op_ctx->reg_0 = saved_regs.args[0];
    op_ctx->save_index = 1;
    op_ctx->op_key_index = 0;
    op_ctx->is_32bit = filter->is_32bit;

    read_args(p, point_args, op_ctx, sys_regs);

    if (op_ctx->skip_flag) {
        op_ctx->skip_flag = 0;
        return 0;
    }

    // 读取返回值
    u64 ret = READ_KERN(sys_regs->regs[0]);
    save_to_submit_buf(p->event, (void *)&ret, sizeof(ret), op_ctx->save_index);

    mystic_stat_inc(MYSTIC_STAT_EXIT_SUBMITTED);
    events_perf_submit(p, SYSCALL_EXIT);
    return 0;
}

/* ---- kprobe：按调用号精确挂载，触发量最小 ---- */

SEC("kprobe/__arm64_sys_openat")
int kprobe_sys_enter(struct pt_regs *regs)
{
    mystic_stat_inc(MYSTIC_STAT_ENTER_RUN);
    {
        u32 fk = 0;
        common_filter_t *cf = bpf_map_lookup_elem(&common_filter, &fk);
        if (cf && cf->trace_mode == TRACE_NONE) return 0;
    }
    program_data_t p = {};
    if (!init_program_data(&p, regs)) {
        mystic_stat_inc(MYSTIC_STAT_ENTER_INIT_FAIL);
        return 0;
    }
    if (!should_trace(&p)) {
        mystic_stat_inc(MYSTIC_STAT_ENTER_FILTERED);
        return 0;
    }

    // 函数入口的 x0 是 const struct pt_regs *
    struct pt_regs *sys_regs = (struct pt_regs *)READ_KERN(regs->regs[0]);
    if (unlikely(sys_regs == NULL)) {
        mystic_stat_inc(MYSTIC_STAT_ENTER_INIT_FAIL);
        return 0;
    }
    /* kprobe 路径拿不到 tracepoint 的 id，交给内部按 pt_regs 兜底 */
    return sys_enter_body(&p, sys_regs, (u64)-1);
}

SEC("kretprobe/__arm64_sys_openat")
int kretprobe_sys_exit(struct pt_regs *regs)
{
    mystic_stat_inc(MYSTIC_STAT_EXIT_RUN);
    program_data_t p = {};
    if (!init_program_data(&p, regs)) return 0;
    if (!should_trace(&p)) return 0;
    // kretprobe 的 regs 就是返回时刻的帧，regs[0] 即返回值
    return sys_exit_body(&p, regs);
}

/* ---- raw tracepoint：全系统 sys_enter/exit，ctx->args[0] 即 pt_regs ---- */

SEC("raw_tracepoint/sys_enter")
int raw_sys_enter(struct bpf_raw_tracepoint_args *ctx)
{
    mystic_stat_inc(MYSTIC_STAT_ENTER_RUN);
    {
        u32 fk = 0;
        common_filter_t *cf = bpf_map_lookup_elem(&common_filter, &fk);
        if (cf && cf->trace_mode == TRACE_NONE) return 0;
    }
    program_data_t p = {};
    if (!init_program_data(&p, ctx)) {
        mystic_stat_inc(MYSTIC_STAT_ENTER_INIT_FAIL);
        return 0;
    }
    if (!should_trace(&p)) {
        mystic_stat_inc(MYSTIC_STAT_ENTER_FILTERED);
        return 0;
    }

    struct pt_regs *sys_regs = (struct pt_regs *)(ctx->args[0]);
    {
        /* 诊断：记录 args[0] 指针与 args[1]（tracepoint 的 id=调用号） */
        u32 fk = 0;
        struct mystic_stats *d = bpf_map_lookup_elem(&stats_map, &fk);
        if (d) {
            d->last_p0 = (u64)(unsigned long)sys_regs;
            d->last_p1 = (u64)ctx->args[1];
        }
    }
    if (unlikely(sys_regs == NULL)) {
        mystic_stat_inc(MYSTIC_STAT_ENTER_INIT_FAIL);
        return 0;
    }
    return sys_enter_body(&p, sys_regs, (u64)ctx->args[1]);
}

SEC("raw_tracepoint/sys_exit")
int raw_sys_exit(struct bpf_raw_tracepoint_args *ctx)
{
    mystic_stat_inc(MYSTIC_STAT_EXIT_RUN);
    program_data_t p = {};
    if (!init_program_data(&p, ctx)) return 0;
    if (!should_trace(&p)) return 0;

    struct pt_regs *sys_regs = (struct pt_regs *)(ctx->args[0]);
    if (unlikely(sys_regs == NULL)) return 0;
    return sys_exit_body(&p, sys_regs);
}

/* ---- follow-child：fork 时把命中白名单的父进程的后代登记进 child_parent_map ----
 * 场景：加固壳的反检测服务（如爱加密 com.ijm.detect.drisk.IsolatedService）从主进程
 * fork 出来，但跑在动态分配的 isolated uid（90000-99999）上，-u <主uid> 追不到。
 * fork 事件在父进程上下文触发：args[0]=parent task_struct, args[1]=child task_struct。
 * 命中判定与 should_trace 的白名单/组口径一致；写入 child_parent_map[child_tgid]=parent_tgid
 * 后，filtering.h 里对 context->pid 的查表会让这个后代（无论 uid 怎么变）通过过滤。
 * 默认 follow_child=0，整个 handler 第一行就返回，零副作用。 */
SEC("raw_tracepoint/sched_process_fork")
int tracepoint__sched__sched_process_fork(struct bpf_raw_tracepoint_args *ctx)
{
    u32 fk = 0;
    common_filter_t *cf = bpf_map_lookup_elem(&common_filter, &fk);
    if (!cf || !cf->follow_child) return 0;

    // verifier-safe：ctx->args 用 u64 标量接收（4.19 上等同 bpf_get_current_task 的标量语义），
    // tgid 用编译期常量偏移 offsetof + bpf_probe_read_kernel 读取。
    // 不声明 struct task_struct* 指针、不调用 mystic_layout 动态偏移（那会触发
    // verifier "r0 |= r8: pointer |= pointer prohibited"，导致整个 syscall.o 加载失败）。
    u64 parent_addr = (u64)ctx->args[0];
    u64 child_addr = (u64)ctx->args[1];
    if (!parent_addr || !child_addr) return 0;

    u32 parent_tgid = 0;
    u32 child_tgid = 0;
    const u32 tgid_off = (u32)__builtin_offsetof(struct task_struct, tgid);
    bpf_probe_read_kernel(&child_tgid, sizeof(child_tgid), (void *)(child_addr + tgid_off));
    // fork 在父进程上下文触发，当前 pid 即父 tgid（host pid；单 namespace 设备 == ns pid）
    parent_tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    if (!parent_tgid || !child_tgid || parent_tgid == child_tgid) return 0;

    u32 parent_uid = bpf_get_current_uid_gid() & 0xffffffff;

    // 黑名单优先：与 should_trace 一致
    u32 ubk = UID_BLACKLIST_START + parent_uid;
    if (bpf_map_lookup_elem(&common_list, &ubk) != NULL) return 0;
    u32 pbk = PID_BLACKLIST_START + parent_tgid;
    if (bpf_map_lookup_elem(&common_list, &pbk) != NULL) return 0;

    // 命中判定：每个 lookup 结果立即比较并登记返回。
    // 不能把多个 bpf_map_lookup_elem 的指针结果汇总到 tracked |= ... —— LLVM 会
    // 生成 "r0 |= r9 (pointer |= pointer)"，verifier 在加载阶段就拒绝整个程序。
    u32 child_key = child_tgid;
    if (bpf_map_lookup_elem(&child_parent_map, &parent_tgid) != NULL) goto register_child;
    u32 uk = UID_WHITELIST_START + parent_uid;
    if (bpf_map_lookup_elem(&common_list, &uk) != NULL) goto register_child;
    u32 pk = PID_WHITELIST_START + parent_tgid;
    if (bpf_map_lookup_elem(&common_list, &pk) != NULL) goto register_child;
    if (cf->trace_uid_group) {
        if ((cf->trace_uid_group & GROUP_ROOT) && parent_uid == 0) goto register_child;
        if ((cf->trace_uid_group & GROUP_SYSTEM) && parent_uid == 1000) goto register_child;
        if ((cf->trace_uid_group & GROUP_SHELL) && parent_uid == 2000) goto register_child;
        if ((cf->trace_uid_group & GROUP_APP) && parent_uid >= 10000 && parent_uid <= 19999) goto register_child;
        if ((cf->trace_uid_group & GROUP_ISO) && parent_uid >= 99000 && parent_uid <= 99999) goto register_child;
    }
    return 0;

register_child:
    bpf_map_update_elem(&child_parent_map, &child_key, &parent_tgid, BPF_ANY);
    return 0;
}
