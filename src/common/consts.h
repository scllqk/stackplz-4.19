#ifndef __STACKPLZ_CONSTS_H__
#define __STACKPLZ_CONSTS_H__

#define TASK_COMM_LEN 16
#define MAX_COUNT 20
#define MAX_FILTER_COUNT 6
#define MAX_PATH_COMPONENTS   48
#define MAX_LOOP_COUNT 32
#define MAX_STRCMP_LEN 256

/* 本内核支持有界循环（verifier 的 loop_ok && bpf_capable），read_args 用真循环
 * 而不是全展开，程序体不再随 MAX_OP_COUNT 膨胀，因此直接对齐上游档位。 */
#if defined(__MODULE_STACK)
    #define MAX_OP_COUNT 64
#elif defined(__MODULE_SYSCALL)
    /* 真循环下程序体积不是问题，但验证器要模拟循环，256 次迭代会让退出侧程序
     * 撞上 BPF_COMPLEXITY_LIMIT_INSNS(1M) 处理预算；128 实测可加载且覆盖
     * execve 的 argv+envp（约 40 次迭代）。 */
    #define MAX_OP_COUNT 128
#else
    /* uprobe 等模块：参数很少，512 在真循环下会让验证器模拟到卡死，64 足够。 */
    #define MAX_OP_COUNT 64
#endif

// clang-format off
#define MAX_PERCPU_BUFSIZE (1 << 15)  // set by the kernel as an upper bound
#define PATH_MAX    4096
#define MAX_STRING_SIZE    16384      // 与上游一致
#define MAX_BYTES_ARR_SIZE    4096       // same as PATH_MAX
#define MAX_BUF_READ_SIZE    4096
#define ARGS_BUF_SIZE       32000

// 配合 common_list 使用的 它们的间隔范围都是 0x400
// 意味着它们每个选项有 1024 大小的范围 用于过滤完全足够了
// 不过要注意 common_list 的总大小上限设置的是 1024
#define SYS_WHITELIST_START 0x400
#define SYS_BLACKLIST_START SYS_WHITELIST_START + 0x400
#define UID_WHITELIST_START SYS_BLACKLIST_START + 0x400
#define UID_BLACKLIST_START UID_WHITELIST_START + 0x400
#define PID_WHITELIST_START UID_BLACKLIST_START + 0x400
#define PID_BLACKLIST_START PID_WHITELIST_START + 0x400
#define TID_WHITELIST_START PID_BLACKLIST_START + 0x400
#define TID_BLACKLIST_START TID_WHITELIST_START + 0x400

#define THREAD_NAME_WHITELIST 1
#define THREAD_NAME_BLACKLIST 2

#define TRACE_COMMON 0
#define TRACE_ALL 1
/* 只计数、不做任何解析/提交：用于判断"挂 BPF 到 syscall 路径"本身是否会让内核挂死 */
#define TRACE_NONE 9
/* 逐级隔离：只做过滤（不解析参数） / 解析参数但不提交事件 */
#define TRACE_FILTER_ONLY 10
#define TRACE_NO_SUBMIT 11
/* 只做 point 命中 + 保存寄存器（读 pt_regs），不进参数解析 */
#define TRACE_NO_PARSE 12

enum buf_idx_e
{
    STRING_BUF_IDX,
    ZERO_BUF_IDX,
    MAX_BUFFERS
};


#endif // __STACKPLZ_CONSTS_H__