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
#define DBG_CAP 24
static __always_inline void dbg_stage(u32 n)
{
    u32 k = 0;
    u64 *c = bpf_map_lookup_elem(&dbg_marks, &k);
    if (c == NULL) return;
    if (*c >= DBG_CAP) return;
    *c += 1;
    bpf_printk("STAGE %d", n);
}

static __always_inline int sys_enter_body(program_data_t *p, struct pt_regs *sys_regs)
{
    u64 syscallno = READ_KERN(sys_regs->syscallno);
    u32 sysno = (u32)syscallno;

    u32 probe_key = 0;
    common_filter_t *probe_cf = bpf_map_lookup_elem(&common_filter, &probe_key);
    if (probe_cf && probe_cf->trace_mode == TRACE_FILTER_ONLY) return 0;

    {
        struct mystic_stats *dbg = bpf_map_lookup_elem(&stats_map, &probe_key);
        if (dbg) dbg->last_nr = sysno;
        if (sysno == 56) mystic_stat_inc(MYSTIC_STAT_ENTER_OPENAT);
    }

    // 先根据调用号确定有没有对应的参数获取方案 没有直接结束
    point_args_t *point_args = bpf_map_lookup_elem(&sysenter_point_args, &sysno);
    if (unlikely(point_args == NULL)) {
        mystic_stat_inc(MYSTIC_STAT_ENTER_NO_POINT);
        return 0;
    }
    mystic_stat_inc(MYSTIC_STAT_ENTER_POINT_HIT);
    dbg_stage(1);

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
    dbg_stage(2);
    save_args(&saved_regs, SYSCALL_ENTER);
    dbg_stage(3);

    // event->context 已经有进程的信息了
    // 临时：把 save_to_submit_buf 就地展开并逐行打点，定位内核挂死的确切语句
    {
        dbg_stage(50);
        if (!(p->event->buf_off > ARGS_BUF_SIZE - 1)) {
            dbg_stage(51);
            p->event->args[p->event->buf_off] = 0;
            dbg_stage(52);
            if (!(p->event->buf_off > ARGS_BUF_SIZE - (MAX_ELEMENT_SIZE + 1))) {
                dbg_stage(53);
                if (bpf_probe_read(&(p->event->args[p->event->buf_off + 1]), sizeof(u32), (void *)&sysno) == 0) {
                    dbg_stage(54);
                    p->event->buf_off += sizeof(u32) + 1;
                    p->event->context.argnum++;
                } else {
                    dbg_stage(55);
                }
            }
        }
        dbg_stage(56);
    }
    dbg_stage(4);

    // 先获取 lr sp pc 并发送 这样可以尽早计算调用来源情况
    u64 lr = 0;
    if (filter->is_32bit) {
        bpf_probe_read(&lr, sizeof(lr), &sys_regs->regs[14]);
        save_to_submit_buf(p->event, (void *)&lr, sizeof(u64), 1);
    } else {
        bpf_probe_read(&lr, sizeof(lr), &sys_regs->regs[30]);
        save_to_submit_buf(p->event, (void *)&lr, sizeof(u64), 1);
    }
    dbg_stage(5);
    u64 sp = 0;
    bpf_probe_read(&sp, sizeof(sp), &sys_regs->sp);
    save_to_submit_buf(p->event, (void *)&sp, sizeof(u64), 2);
    u64 pc = 0;
    bpf_probe_read(&pc, sizeof(pc), &sys_regs->pc);
    save_to_submit_buf(p->event, (void *)&pc, sizeof(u64), 3);

    dbg_stage(6);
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

    dbg_stage(7);
    read_args(p, point_args, op_ctx, sys_regs);
    dbg_stage(8);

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
    dbg_stage(9);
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
    return sys_enter_body(&p, sys_regs);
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
    if (unlikely(sys_regs == NULL)) {
        mystic_stat_inc(MYSTIC_STAT_ENTER_INIT_FAIL);
        return 0;
    }
    return sys_enter_body(&p, sys_regs);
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
