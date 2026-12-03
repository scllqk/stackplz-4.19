#include "bpf/bpf_helpers.h"

#include "maps.h"
#include "types.h"

#define barrier()		asm volatile("" ::: "memory")

#ifndef DBG_CAP
#define DBG_CAP 64
#endif
/* 调试打点：用 dbg_marks 计数限制总量，配合 tracing_on + trace_pipe 定位挂死点 */
/* 诊断闸：max_stage>0 时，只允许每个事件的前 max_stage 次 STAGE 调用。
 * 计数器是 per-CPU 的，sys_enter_body 入口清零。
 * STAGE(n) 先记录再判断，所以 stats 里的 stage 值 = 被闸掉的那一处。 */
static __always_inline void diag_reset(void)
{
    u32 key = 0;
    u64 *c = bpf_map_lookup_elem(&diag_step, &key);
    if (c)
        *c = 0;
}

static __always_inline int stage_gate(void)
{
    u32 key = 0;
    u64 *c = bpf_map_lookup_elem(&diag_step, &key);
    if (c == NULL)
        return 0;
    common_filter_t *f = bpf_map_lookup_elem(&common_filter, &key);
    if (f == NULL)
        return 0;
    if (f->max_stage != 0 && *c >= (u64)f->max_stage)
        return 1;
    *c += 1;
    return 0;
}

static __always_inline void dbg_stage(u32 n)
{
    /* 只写 stats_map：工具每 250ms 刷进日志和 /dev/kmsg，
       硬挂死时 dmesg 已经流到本机，比 ftrace 尾部丢失可靠得多 */
    u32 key = 0;
    struct mystic_stats *s = bpf_map_lookup_elem(&stats_map, &key);
    if (s == NULL)
        return;
    s->c[MYSTIC_STAT_STAGE] = n;
    s->c[MYSTIC_STAT_STAGE_SEQ] += 1;
}

#define STAGE(n) do {                        \
    dbg_stage(n);                            \
    if (stage_gate()) return 0;              \
} while (0)

/* 阻止 clang 把 "map_value + 变量偏移" 的指针计算提到判界之前。
 * 被 hoist 的指针寄存器里保留的是判界前的 umax=0xffffffff，
 * 而本内核 check_mem_region_access() 要求 umax < BPF_MAX_VAR_OFF(1<<29)，
 * 于是报 "R1 unbounded memory access"。让被检查的标量流经一次空的内联
 * 汇编，编译器就必须在判界之后重新计算任何依赖它的指针。 */
#define launder_bounds(x)	asm volatile("" : "+r"(x))

static __always_inline buf_t *get_buf(int idx)
{
    return bpf_map_lookup_elem(&bufs, &idx);
}

// The biggest element that can be saved with this function should be defined here
#define MAX_ELEMENT_SIZE sizeof(struct sockaddr_un)

/* 全内联后 clang 会复用/合并各 save_* 的判界，导致某个 save_* 用另一档更宽
 * 的上界（例如 save_to_submit_buf 的 31889）算出的 off 去做 4096 字节字符串
 * 读，验证器实测报 "off=31959 size=4096 value_size=32072 越界"。
 * 因此所有写入口统一用最严的一档上界：预留 MAX_STRING_SIZE + 64 字节。 */
#define ARGS_SAFE_MAX (ARGS_BUF_SIZE - MAX_STRING_SIZE - 64)

/* 本内核上验证器的两个硬约束：
 *  1. 早前一度认为本内核不支持 bpf-to-bpf 子程序调用，故把所有函数强制内联；
 *     实测推翻：kernel/bpf/verifier.c:11396 有 jit_subprogs()，它会把
 *     BPF_PSEUDO_CALL 的 imm 改写成 func[n]->bpf_func - __bpf_call_base，
 *     再重跑一次 JIT，子程序调用是通的。全内联反而把 read_args 撑到验证器
 *     无法完成状态推导，所以这里改回 __always_inline，让验证器按子程序分别验；
 *  2. 内联后对 event->buf_off 的重复读取会让验证器丢掉边界信息，
 *     表现为 "unbounded memory access"。因此统一做法是：
 *     先把偏移取进局部变量、对局部值做一次判界，之后所有访问都用局部值，
 *     最后再写回 event->buf_off。
 */

#ifndef DIAG_TRIVIAL_CALLEE
#define DIAG_TRIVIAL_CALLEE 0
#endif

static __always_inline int save_to_submit_buf(event_data_t *event, void *ptr, u32 size, u8 index)
{
#if DIAG_TRIVIAL_CALLEE == 1
    /* 1：只验证调用本身，不碰栈、不碰 map */
    (void)event; (void)ptr; (void)size; (void)index;
    return 0;
#elif DIAG_TRIVIAL_CALLEE == 4
    /* 4：子程序里只调用一个「不需要栈参数」的 helper，完全不碰 map。
     *   存活 → helper 调用发射正常，问题在 map 查表的栈键指针(FP)
     *   挂死 → 子程序里的 helper 调用本身就是坏的 */
    (void)event; (void)ptr; (void)size; (void)index;
    {
        u64 pid = bpf_get_current_pid_tgid();
        return (int)(pid & 1);
    }
#elif DIAG_TRIVIAL_CALLEE == 3
    /* 3：用 stage 闸切开「子程序里的 map 操作」与「110 字节栈写入」
     *   --max-stage 60 → 只执行 map 操作（dbg_stage+gate），栈写入不执行
     *   --max-stage 61 → 再执行 __builtin_memset 的 110 字节栈写入 */
    (void)event; (void)ptr;
    STAGE(60);
    {
        u8 dtmp[MAX_ELEMENT_SIZE];
        __builtin_memset(dtmp, (int)size, sizeof(dtmp));
        (void)dtmp[0];
    }
    STAGE(61);
    (void)index;
    return 0;
#endif
    // 来源是调用方的栈变量（sysno/lr/sp/pc 等内核地址），必须走内核读
    if (size == 0 || size > MAX_ELEMENT_SIZE)
        return 0;

    // 先读到栈上：dst 是 fp 相对地址，验证器毫无压力
    u8 tmp[MAX_ELEMENT_SIZE] = {};
    STAGE(60);
    if (bpf_probe_read_kernel(tmp, size, ptr) != 0)
        return 0;
    STAGE(61);

    u32 off = event->buf_off;
    if (off > ARGS_SAFE_MAX)
        return 0;
    launder_bounds(off);

    event->args[off] = index;
    // 常量上界拷贝，避免 "map_value + 变量偏移" 直接进 helper
#pragma unroll
    for (int i = 0; i < MAX_ELEMENT_SIZE; i++) {
        if (i < (int)size)
            event->args[off + 1 + i] = tmp[i];
    }

    event->buf_off = off + size + 1;
    event->context.argnum++;
    return 1;
}

static __always_inline int save_utf16_to_buf(event_data_t *event, void *ptr, u8 index)
{
    // UTF16 最大字节数（必须是偶数）
    int max_bytes = 512;
    return save_bytes_to_buf(event, ptr, max_bytes, index);
}

static __always_inline int save_bytes_to_buf(event_data_t *event, void *ptr, u32 size, u8 index)
{
    // Data saved to submit buf: [index][size][ ... bytes ... ]

    u32 off = event->buf_off;
    if (off > ARGS_SAFE_MAX)
        return 0;
    launder_bounds(off);

    event->args[off] = index;

    u32 len = size;
    if (len > MAX_BYTES_ARR_SIZE - 1)
        len = MAX_BYTES_ARR_SIZE - 1;

    if (off > ARGS_SAFE_MAX)
        return 0;
    /* 不能把 &len 交给 helper：验证器会把该栈槽标成"可能被写"，
     * 之后再读 len 就成了未知标量，下一行 probe_read_user 的 size 参数
     * 会报 "R2 unbounded memory access"。这里按字节直接写进 map。 */
    event->args[off + 1] = len & 0xff;
    event->args[off + 2] = (len >> 8) & 0xff;
    event->args[off + 3] = (len >> 16) & 0xff;
    event->args[off + 4] = (len >> 24) & 0xff;

    if (len > 0) {
        if (off > ARGS_SAFE_MAX)
            return 0;
        // ptr 是目标进程的用户缓冲区，必须走 helper 112
        if (bpf_probe_read_user(&(event->args[off + 1 + sizeof(int)]), len, ptr) != 0)
            return 0;
    }

    event->buf_off = off + len + 1 + sizeof(int);
    event->context.argnum++;
    return 1;
}

// #define MAX_STR_ARR_ELEM      38
#define MAX_STR_ARR_ELEM      128
#define __user

static __always_inline int save_str_arr_to_buf(event_data_t *event, const char __user *const __user *ptr, u8 index)
{
    // Data saved to submit buf: [index][string count][str1 size][str1]...

    u8 elem_num = 0;
    u32 off = event->buf_off;

    if (off > ARGS_SAFE_MAX)
        return 0;

    event->args[off] = index;
    u32 orig_off = off + 1;
    off += 2;

#pragma unroll
    for (int i = 0; i < MAX_STR_ARR_ELEM; i++) {
        const char *argp = NULL;
        if (bpf_probe_read_user(&argp, sizeof(argp), &ptr[i]) != 0 || !argp)
            goto out;

        if (off > ARGS_SAFE_MAX)
            goto out;
        launder_bounds(off);

        int sz = bpf_probe_read_user_str(&(event->args[off + sizeof(int)]), MAX_STRING_SIZE, argp);
        if (sz <= 0)
            goto out;

        __builtin_memcpy(&(event->args[off]), &sz, sizeof(int));
        off += sz + sizeof(int);
        elem_num++;
    }
    {
        // handle truncated argument list
        char ellipsis[] = "...";
        if (off > ARGS_SAFE_MAX)
            goto out;
        launder_bounds(off);
        int sz = bpf_probe_read_kernel_str(&(event->args[off + sizeof(int)]), MAX_STRING_SIZE, ellipsis);
        if (sz > 0) {
            __builtin_memcpy(&(event->args[off]), &sz, sizeof(int));
            off += sz + sizeof(int);
            elem_num++;
        }
    }
out:
    event->args[orig_off] = elem_num;
    event->buf_off = off;
    event->context.argnum++;
    return 1;
}

static __always_inline int save_str_to_buf(event_data_t *event, void *ptr, u8 index)
{
    // Data saved to submit buf: [index][size][ ... string ... ]

    u32 off = event->buf_off;
    if (off > ARGS_SAFE_MAX)
        return 0;
    launder_bounds(off);

    event->args[off] = index;

    if (off > ARGS_SAFE_MAX)
        return 0;
    /* 用户地址必须用 helper 113（probe_read_user_str）。老的 helper 45 在这棵
     * 4.19.325 内核上按 `unsafe_ptr < TASK_SIZE` 猜地址空间，猜错会走
     * set_fs(KERNEL_DS) 的内核读路径，实测直接让整机静默挂死。 */
    int sz = bpf_probe_read_user_str(&(event->args[off + 1 + sizeof(int)]), MAX_STRING_SIZE, ptr);
    if (sz <= 0)
        return 0;

    barrier();
    __builtin_memcpy(&(event->args[off + 1]), &sz, sizeof(int));
    event->buf_off = off + sz + sizeof(int) + 1;
    event->context.argnum++;
    return 1;
}

static __always_inline int events_perf_submit(program_data_t *p, u32 id)
{
    p->event->context.eventid = id;

    u32 size = sizeof(event_context_t) + p->event->buf_off;

    // inline bounds check to force compiler to use the register of size
    asm volatile("if %[size] < %[max_size] goto +1;\n"
                 "%[size] = %[max_size];\n"
                 :
                 : [size] "r"(size), [max_size] "i"(MAX_EVENT_SIZE));

    return bpf_perf_event_output(p->ctx, &events, BPF_F_CURRENT_CPU, p->event, size);
}

static __always_inline str_buf_t *make_str_buf() {
    u32 zero = 0;
    struct str_buf_t *gen_key = bpf_map_lookup_elem(&str_buf_gen, &zero);
    if (gen_key == NULL) return NULL;
    u64 id = bpf_get_current_pid_tgid();
    bpf_map_update_elem(&str_buf_map, &id, gen_key, BPF_ANY);
    return bpf_map_lookup_elem(&str_buf_map, &id);
}

static __always_inline u32 strcmp_by_map(op_ctx_t* op_ctx, arg_filter_t *filter) {
    str_buf_t* str_value = make_str_buf();
    if (unlikely(str_value == NULL)) return 0;
    __builtin_memset(str_value->str_val, 0, sizeof(str_value->str_val));
    // 读取的字符串长度小于过滤规则预设的字符串长度 那就没有比较的必要了
    if (op_ctx->str_len < filter->str_len) {
        return 0;
    }
    // 进入这里说明读取的字符串长度大于或者等于预设规则的字符串长度
    // 那么只要从字符串的地址再次读取预设规则的长度即可
    u32 read_str_len = filter->str_len;
    // 过验证器用 更新预设规则的 map 前会确保长度小于 MAX_STRCMP_LEN
    if (read_str_len > MAX_STRCMP_LEN) {
        read_str_len = MAX_STRCMP_LEN;
    }
    bpf_probe_read_user(str_value->str_val, read_str_len, (void*) op_ctx->read_addr);
    // map的key最好是一个不变的内容 否则会引起一些奇怪的冲突
    bpf_map_update_elem(&str_buf, filter->str_val, &read_str_len, BPF_ANY);
    // 将字符串读取结果作为 key 从 map 中取值
    // 取到了那就是匹配了 没取到则不匹配
    if (bpf_map_lookup_elem(&str_buf, str_value) == NULL) {
        bpf_map_delete_elem(&str_buf, filter->str_val);
        return 0;
    }
    bpf_map_delete_elem(&str_buf, filter->str_val);
    return 1;
}
