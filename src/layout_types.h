#ifndef __MYSTIC_LAYOUT_TYPES_H__
#define __MYSTIC_LAYOUT_TYPES_H__

#include "vmlinux_419.h"

/*
 * 运行期布局表。
 *
 * 4.19 内核没有 BTF，结构体偏移只能在编译期算出来；但"编译期算出来的"
 * 和"真正在跑的内核"可能是两套东西（配置差异、厂商补丁、编译选项都会让
 * task_struct 漂移几十到几百字节）。所以偏移不再编进指令里，而是作为
 * 数据放在 layout_map 里，由用户态在启动时写入，BPF 侧每次读取都查表。
 *
 * 好处：
 *   - 换内核/改配置不需要重编 BPF，改 map 就行
 *   - 启动自检校验的就是程序真正在用的那份偏移，不会"自检通过但程序读错"
 */
struct mystic_offsets {
    u32 valid;         /* 1 = 已写入有效偏移 */
    u32 pid;           /* task_struct.pid */
    u32 tgid;          /* task_struct.tgid */
    u32 comm;          /* task_struct.comm */
    u32 mm;            /* task_struct.mm */
    u32 thread_pid;    /* task_struct.thread_pid (struct pid *) */
    u32 group_leader;  /* task_struct.group_leader (struct task_struct *) */
    u32 pid_level;     /* struct pid.level */
    u32 pid_numbers;   /* struct pid.numbers[0] */
    u32 upid_size;     /* sizeof(struct upid) */
};

/*
 * 事件计数。syscall 程序在每个提前 return 的分支上加一，用来区分
 * "程序没挂上" 和 "程序挂了但被过滤掉了" —— 这两种在日志里表现一样。
 */
#define MYSTIC_STAT_SLOTS 24

struct mystic_stats {
    u64 c[MYSTIC_STAT_SLOTS];
    /* 程序里实际看到的上下文，用于对齐用户态写入的过滤键 */
    u64 last_uid;
    u64 last_pid;
    u64 last_tid;
    u64 last_nr;    /* regs->syscallno */
    u64 last_nr8;   /* regs->regs[8] (arm64 里 x8 也是调用号) */
    u64 last_p0;    /* kprobe regs->regs[0] 原值 */
    u64 last_p1;    /* kprobe regs->regs[1] 原值 */
    u64 last_ksy;   /* kprobe regs->syscallno 原值 */
    u64 last_comm;
    /* 诊断专用：read_args 结束时走到第几个 op、写了多少条记录。
     * 只由 read_args 之后的探针写入，避免被其它事件的诊断覆盖。 */
    u64 diag_opidx;
    u64 diag_saveidx;
};

/* stat slots */
#define MYSTIC_STAT_ENTER_RUN        0  /* sys_enter 程序被执行 */
#define MYSTIC_STAT_ENTER_INIT_FAIL  1  /* init_program_data 失败 */
#define MYSTIC_STAT_ENTER_FILTERED   2  /* should_trace 拒绝 */
#define MYSTIC_STAT_ENTER_NO_POINT   3  /* 没有该调用号的参数方案 */
#define MYSTIC_STAT_ENTER_NO_CONF    4  /* common_filter 读取失败 */
#define MYSTIC_STAT_ENTER_NOT_LISTED 5  /* TRACE_COMMON 但不在白名单 */
#define MYSTIC_STAT_ENTER_BLACKLIST  6  /* 命中黑名单 */
#define MYSTIC_STAT_ENTER_SUBMITTED  7  /* 已提交事件 */
#define MYSTIC_STAT_EXIT_RUN         8
#define MYSTIC_STAT_EXIT_SUBMITTED   9
#define MYSTIC_STAT_SELFTEST_RUN    10
/* should_trace 各分支：定位"为什么全被过滤" */
#define MYSTIC_STAT_REJ_SELF        11  /* 命中 stackplz_pid */
#define MYSTIC_STAT_PASS_TID        12
#define MYSTIC_STAT_PASS_PID        13
#define MYSTIC_STAT_PASS_UID        14
#define MYSTIC_STAT_REJ_FINAL       15  /* 所有分支都没命中 */
#define MYSTIC_STAT_ENTER_NO_OPCTX  16  /* op_ctx_map 取不到 */
#define MYSTIC_STAT_ENTER_SKIP      17  /* 参数过滤器要求跳过 */
#define MYSTIC_STAT_ENTER_SAVE_FAIL 18  /* save_args 失败 */
#define MYSTIC_STAT_ENTER_ARGFAIL   19  /* read_args 之后 argnum 为 0 */
#define MYSTIC_STAT_ENTER_OPENAT    20  /* 到达程序且 sysno==56 */
#define MYSTIC_STAT_ENTER_POINT_HIT 21  /* point_args 命中 */
#define MYSTIC_STAT_STAGE            22  /* 最后到达的解析阶段（值，不是计数） */
#define MYSTIC_STAT_STAGE_SEQ        23  /* 阶段推进次数，用来判断是否前进 */

#endif /* __MYSTIC_LAYOUT_TYPES_H__ */
