#ifndef STACKPLZ_UTILS_H
#define STACKPLZ_UTILS_H

#include "vmlinux_419.h"

#include "bpf_helpers.h"
#include "bpf_core_read.h"
#include "bpf_tracing.h"

#include "common/common.h"
#include "common/consts.h"
#include "common/buffer.h"

typedef struct point_arg_t {
    u32 point_flag;
    u32 filter_idx[MAX_FILTER_COUNT];
    u32 read_index;
	u32 read_offset;
    u32 base_type;
    u32 alias_type;
    u32 read_count;
	u32 item_persize;
	u32 item_countindex;
	u32 tmp_index;
} point_arg;

/* 本内核不能有 bpf-to-bpf 子程序调用：arch/arm64/net/bpf_jit_comp.c 的
 * BPF_CALL 分支直接用 __bpf_call_base + imm 当 helper 地址，没有
 * bpf_jit_get_func_addr() 处理 BPF_PSEUDO_CALL，子程序调用会 BLR 进内核
 * 代码中间执行 —— 表现为整机静默挂死。所以全部强制内联。
 * 4.19 verifier: 4096 insn per function. Fat op cases were __always_inline
 * subprograms (own budget each); logic identical to inlined version.
 * Return 0 = continue, -1 = abort read_args. */
static __always_inline int op_read_reg(op_config_t *op, op_ctx_t *op_ctx, struct pt_regs *regs)
{
    if (op->pre_code == OP_SET_REG_INDEX) {
        op_ctx->reg_index = op->value;
    }
    // make ebpf verifier happy
    if (op_ctx->reg_index >= REG_ARM64_MAX) {
        return -1;
    }
    if (op_ctx->reg_index == 0) {
        op_ctx->reg_value = op_ctx->reg_0;
    } else {
        STAGE(50);
        op_ctx->reg_value = READ_KERN(regs->regs[op_ctx->reg_index]);
        STAGE(51);
    }
    return 0;
}

// user_read_blocked 返回 1 表示当前配置禁止读用户内存。
// 本内核（Mystic 4.19.325 + KernelPatch）上 bpf_probe_read*/read_str 读用户地址
// 会让整个内核静默挂死，只能留空占位。
static __always_inline int user_read_blocked(void)
{
    u32 k = 0;
    common_filter_t *cf = bpf_map_lookup_elem(&common_filter, &k);
    return (cf != NULL && cf->no_user_read == 1) ? 1 : 0;
}

static __always_inline int op_read_pointer(op_config_t *op, op_ctx_t *op_ctx)
{
    if (user_read_blocked()) {
        op_ctx->pointer_value = 0;
        return 0;
    }
    if (op->pre_code == OP_ADD_OFFSET) {
        bpf_probe_read_user(&op_ctx->pointer_value, sizeof(op_ctx->pointer_value), (void*)(op_ctx->read_addr + op->value));
    } else if (op->pre_code == OP_SUB_OFFSET) {
        bpf_probe_read_user(&op_ctx->pointer_value, sizeof(op_ctx->pointer_value), (void*)(op_ctx->read_addr - op->value));
    } else {
        bpf_probe_read_user(&op_ctx->pointer_value, sizeof(op_ctx->pointer_value), (void*)op_ctx->read_addr);
    }
    return 0;
}

static __always_inline int op_save_struct(program_data_t *p, op_config_t *op, op_ctx_t *op_ctx)
{
    if (user_read_blocked()) {
        save_bytes_to_buf(p->event, 0, 0, op_ctx->save_index);
        op_ctx->save_index += 1;
        return 0;
    }
    // fix memory tag
    op_ctx->read_addr = op_ctx->read_addr & 0xffffffffffff;
    if (op->pre_code == OP_SET_READ_COUNT) {
        op_ctx->read_len *= op->value;
    }
    if (op_ctx->read_len > MAX_BYTES_ARR_SIZE) {
        op_ctx->read_len = MAX_BYTES_ARR_SIZE;
    }
    int save_struct_status = save_bytes_to_buf(p->event, (void *)(op_ctx->read_addr), op_ctx->read_len, op_ctx->save_index);
    if (save_struct_status == 0) {
        // 保存失败的情况 比如是一个非法的地址 那么只会保存 save_index 和 size
        save_bytes_to_buf(p->event, 0, 0, op_ctx->save_index);
    }
    op_ctx->save_index += 1;
    return 0;
}

static __always_inline int op_filter_value(op_config_t *op, op_ctx_t *op_ctx)
{
    // 配合 OP_READ_REG 比较寄存器的值是否匹配
    arg_filter_t* filter = bpf_map_lookup_elem(&arg_filter, &op->value);
    if (unlikely(filter == NULL)) return -1;
    if (filter->filter_type == EQUAL_FILTER) {
        if (filter->num_val != op_ctx->reg_value) {
            op_ctx->match_blacklist = 1;
        }
    } else if (filter->filter_type == GREATER_FILTER) {
        /* gt:X 保留 reg_value > X；命中条件反过来会把语义倒置（历史 bug） */
        if (op_ctx->reg_value <= filter->num_val) {
            op_ctx->match_blacklist = 1;
        }
    } else if (filter->filter_type == LESS_FILTER) {
        /* lt:X 保留 reg_value < X */
        if (op_ctx->reg_value >= filter->num_val) {
            op_ctx->match_blacklist = 1;
        }
    }
    return 0;
}

static __always_inline int op_filter_string(op_config_t *op, op_ctx_t *op_ctx)
{
    arg_filter_t* filter = bpf_map_lookup_elem(&arg_filter, &op->value);
    if (unlikely(filter == NULL)) return -1;
    bool is_match = strcmp_by_map(op_ctx, filter);
    if (filter->filter_type == WHITELIST_FILTER) {
        op_ctx->apply_filter = 1;
        if (is_match) {
            op_ctx->match_whitelist = 1;
        }
    } else if (filter->filter_type == BLACKLIST_FILTER && is_match) {
        op_ctx->match_blacklist = 1;
    }
    return 0;
}

static __always_inline int op_save_string(program_data_t *p, op_ctx_t *op_ctx)
{
    STAGE(150);
    if (user_read_blocked()) {
        save_bytes_to_buf(p->event, 0, 0, op_ctx->save_index);
        op_ctx->save_index += 1;
        return 0;
    }
    // fix memory tag
    op_ctx->read_addr = op_ctx->read_addr & 0xffffffffffff;
    u32 old_off = p->event->buf_off;
    STAGE(151);
    int save_string_status = save_str_to_buf(p->event, (void*) op_ctx->read_addr, op_ctx->save_index);
    STAGE(152);
    if (save_string_status == 0) {
        // 失败的情况存一个空数据 暂时没有遇到 有待测试
        save_bytes_to_buf(p->event, 0, 0, op_ctx->save_index);
    } else {
       op_ctx->str_len = p->event->buf_off - (old_off + sizeof(int) + 1);
    }
    op_ctx->save_index += 1;
    return 0;
}

static __always_inline int op_save_ptr_string(program_data_t *p, op_ctx_t *op_ctx)
{
    if (user_read_blocked()) {
        save_bytes_to_buf(p->event, 0, 0, op_ctx->save_index);
        op_ctx->save_index += 1;
        save_bytes_to_buf(p->event, 0, 0, op_ctx->save_index);
        op_ctx->save_index += 1;
        return 0;
    }
    u64 ptr = op_ctx->read_addr & 0xffffffffffff;
    bpf_probe_read_user(&ptr, sizeof(ptr), (void*) ptr);
    save_to_submit_buf(p->event, (void *)&ptr, sizeof(ptr), op_ctx->save_index);
    op_ctx->save_index += 1;
    // 每次取出后使用前都要 fix 很坑
    ptr = ptr & 0xffffffffffff;
    int status = save_str_to_buf(p->event, (void*) ptr, op_ctx->save_index);
    if (status == 0) {
        save_bytes_to_buf(p->event, 0, 0, op_ctx->save_index);
        // 为读取字符串数组设计的
        op_ctx->loop_count = op_ctx->break_count;
    }
    op_ctx->save_index += 1;
    return 0;
}

static __always_inline int op_save_string16(program_data_t *p, op_ctx_t *op_ctx)
{
    STAGE(160);
    if (user_read_blocked()) {
        save_bytes_to_buf(p->event, 0, 0, op_ctx->save_index);
        op_ctx->save_index += 1;
        return 0;
    }
    op_ctx->read_addr = op_ctx->read_addr & 0xffffffffffff;
    u32 old_off = p->event->buf_off;
    int save_string_status = save_utf16_to_buf(p->event, (void*) op_ctx->read_addr, op_ctx->save_index);
    if (save_string_status == 0) {
        save_bytes_to_buf(p->event, 0, 0, op_ctx->save_index);
    } else {
        op_ctx->str_len = p->event->buf_off - (old_off + sizeof(int) + 1);
    }
    op_ctx->save_index += 1;
    return 0;
}

static __always_inline int op_save_ptr_string16(program_data_t *p, op_ctx_t *op_ctx)
{
    STAGE(161);
    if (user_read_blocked()) {
        save_bytes_to_buf(p->event, 0, 0, op_ctx->save_index);
        op_ctx->save_index += 1;
        save_bytes_to_buf(p->event, 0, 0, op_ctx->save_index);
        op_ctx->save_index += 1;
        return 0;
    }
    u64 ptr = op_ctx->read_addr & 0xffffffffffff;
    bpf_probe_read_user(&ptr, sizeof(ptr), (void*) ptr);
    save_to_submit_buf(p->event, (void *)&ptr, sizeof(ptr), op_ctx->save_index);
    op_ctx->save_index += 1;
    ptr = ptr & 0xffffffffffff;
    int status = save_utf16_to_buf(p->event, (void*) ptr, op_ctx->save_index);
    if (status == 0) {
        save_bytes_to_buf(p->event, 0, 0, op_ctx->save_index);
        op_ctx->loop_count = op_ctx->break_count;
    }
    op_ctx->save_index += 1;
    return 0;
}

static __always_inline int op_read_il2cpp_string(op_ctx_t *op_ctx)
{
    if (user_read_blocked()) {
        return 0;
    }
    // IL2CPP String 布局：Il2CppObject(klass+monitor) + length + UTF16 chars
    // 64 位：klass/monitor 各 8B → length@0x10, chars@0x14
    // 32 位：klass/monitor 各 4B → length@0x08, chars@0x0C
    u64 base = op_ctx->read_addr & 0xffffffffffff;
    if (op_ctx->is_32bit) {
        op_ctx->read_addr = base + 0xC;
    } else {
        op_ctx->read_addr = base + 0x14;
    }
    return 0;
}

static __always_inline int op_read_std_string(op_ctx_t *op_ctx)
{
    if (user_read_blocked()) {
        return 0;
    }
    // 搭配 OP_SAVE_STRING 使用 这里仅计算实际的字符串地址
    u64 ptr = op_ctx->read_addr & 0xffffffffffff;
    u8 value;
    bpf_probe_read_user(&value, sizeof(value), (void*) ptr);
    if ((value & 1) == 0) {
        ptr += 1;
    } else {
        ptr += 8 * 2;
        bpf_probe_read_user(&ptr, sizeof(ptr), (void*) ptr);
    }
    op_ctx->read_addr = ptr;
    return 0;
}

// 使用 __always_inline 一定程度上可以提升循环次数
// 不过增加循环次数的时候 验证器耗时也会增加
// 使用 __always_inline 一定程度上可以提升循环次数
// 不过增加循环次数的时候 验证器耗时也会增加
static __always_inline int dispatch_op(program_data_t *p, op_config_t *op, op_ctx_t *op_ctx, struct pt_regs *regs)
{
    dbg_stage(100 + (op_ctx->op_code & 31));   // 100+code：进入该 op 的处理
    if (op_ctx->op_code == OP_SKIP) return 1;
    switch (op_ctx->op_code) {
                    case OP_RESET_CTX:
                        op_ctx->break_count = 0;
                        op_ctx->reg_index = 0;
                        op_ctx->read_addr = 0;
                        op_ctx->read_len = 0;
                        op_ctx->reg_value = 0;
                        op_ctx->pointer_value = 0;
                        break;
                    case OP_SET_REG_INDEX:
                        op_ctx->reg_index = op->value;
                        break;
                    case OP_SET_READ_LEN:
                        op_ctx->read_len = op->value;
                        break;
                    case OP_SET_READ_LEN_REG_VALUE:
                        if (op_ctx->read_len > op_ctx->reg_value) {
                            op_ctx->read_len = op_ctx->reg_value;
                        }
                        break;
                    case OP_SET_READ_LEN_POINTER_VALUE:
                        if (op_ctx->read_len > op_ctx->pointer_value) {
                            op_ctx->read_len = op_ctx->pointer_value;
                        }
                        break;
                    case OP_SET_READ_COUNT:
                        op_ctx->read_len *= op->value;
                        break;
                    case OP_ADD_OFFSET:
                        op_ctx->read_addr += op->value;
                        break;
                    case OP_SUB_OFFSET:
                        op_ctx->read_addr -= op->value;
                        break;
                    case OP_MOVE_REG_VALUE:
                        op_ctx->read_addr = op_ctx->reg_value;
                        break;
                    case OP_MOVE_POINTER_VALUE:
                        op_ctx->read_addr = op_ctx->pointer_value;
                        break;
                    case OP_MOVE_TMP_VALUE:
                        op_ctx->read_addr = op_ctx->tmp_value;
                        break;
                    case OP_SET_TMP_VALUE:
                        op_ctx->tmp_value = op_ctx->read_addr;
                        break;
                    case OP_FOR_BREAK:
                        if (op_ctx->loop_count == 0) {
                            op_ctx->loop_index = op_ctx->op_key_index;
                        }
                        if (op_ctx->loop_count >= op_ctx->break_count) {
                            op_ctx->loop_count = 0;
                            op_ctx->break_count = 0;
                            op_ctx->loop_index = 0;
                        } else {
                            op_ctx->loop_count += 1;
                            op_ctx->op_key_index = op_ctx->loop_index;
                        }
                        break;
                    case OP_SET_BREAK_COUNT:
                        op_ctx->break_count = MAX_LOOP_COUNT;
                        if (op_ctx->break_count > op->value) {
                            op_ctx->break_count = op->value;
                        }
                        break;
                    case OP_SET_BREAK_COUNT_REG_VALUE:
                        op_ctx->break_count = MAX_LOOP_COUNT;
                        if (op_ctx->break_count > op_ctx->reg_value) {
                            op_ctx->break_count = op_ctx->reg_value;
                        }
                        break;
                    case OP_SET_BREAK_COUNT_POINTER_VALUE:
                        op_ctx->break_count = MAX_LOOP_COUNT;
                        if (op_ctx->break_count > op_ctx->pointer_value) {
                            op_ctx->break_count = op_ctx->pointer_value;
                        }
                        break;
                    case OP_SAVE_ADDR:
                        save_to_submit_buf(p->event, (void *)&op_ctx->read_addr, sizeof(op_ctx->read_addr), op_ctx->save_index);
                        op_ctx->save_index += 1;
                        break;
                    case OP_ADD_REG:
                        op_ctx->read_addr += op_ctx->reg_value;
                        break;
                    case OP_SUB_REG:
                        op_ctx->read_addr -= op_ctx->reg_value;
                        break;
                    case OP_READ_REG:
        
                        if (op_read_reg(op, op_ctx, regs) < 0) return -1;
                        break;
                    case OP_SAVE_REG:
                        save_to_submit_buf(p->event, (void *)&op_ctx->reg_value, sizeof(op_ctx->reg_value), op_ctx->save_index);
                        op_ctx->save_index += 1;
                        break;
                    case OP_READ_POINTER:
        
                        op_read_pointer(op, op_ctx);
                        break;
                    case OP_SAVE_POINTER:
                        save_to_submit_buf(p->event, (void *)&op_ctx->pointer_value, sizeof(op_ctx->pointer_value), op_ctx->save_index);
                        op_ctx->save_index += 1;
                        break;
                    case OP_SAVE_STRUCT:
        
                        op_save_struct(p, op, op_ctx);
                        break;
                    case OP_FILTER_VALUE: {
        
                        if (op_filter_value(op, op_ctx) < 0) return -1;
                        break;
                    case OP_FILTER_STRING: {
        
                        if (op_filter_string(op, op_ctx) < 0) return -1;
                        break;
                    case OP_SAVE_STRING:
        
                        op_save_string(p, op_ctx);
                        break;
                    case OP_SAVE_PTR_STRING:
        
                        op_save_ptr_string(p, op_ctx);
                        break;
                    }
                    case OP_READ_STD_STRING:
        
                        op_read_std_string(op_ctx);
                        break;
                    }
                    case OP_READ_IL2CPP_STRING:
        
                        op_read_il2cpp_string(op_ctx);
                        break;
                    case OP_SAVE_STRING16:
        
                        op_save_string16(p, op_ctx);
                        break;
                    case OP_SAVE_PTR_STRING16:
        
                        op_save_ptr_string16(p, op_ctx);
                        break;
                    default:
                        break;
                }
    STAGE(140);   // switch 处理完毕
    // 黑名单不用读完 直接结束
    if (op_ctx->match_blacklist == 1) return 1;
    return 0;
}

static __always_inline u32 read_args(program_data_t* p, point_args_t* point_args, op_ctx_t* op_ctx, struct pt_regs* regs) {
    STAGE(30);
    int zero = 0;
    STAGE(35);   // 切分点：N=8 到此为止（不碰 op_list），N=9 才执行下面的查表
    // op_config_t* op = NULL;
    op_config_t* op = bpf_map_lookup_elem(&op_list, &zero);
    STAGE(31);   // 首次 op_list 查表完成
    u32 maxop = MAX_OP_COUNT;
    // u32 maxop = point_args->max_op_count;
    // if (maxop > MAX_OP_COUNT) {
    //     maxop = MAX_OP_COUNT;
    // }
    // 本内核 backport 了 5.3 的有界循环（verifier 里 loop_ok && bpf_capable），
    // root 下允许反向跳转，所以这里用真循环而不是 #pragma unroll：
    // 展开会让程序体随 MAX_OP_COUNT 线性膨胀（256 时验证器处理预算 1M 直接爆掉）。
    for (int i = 0; i < MAX_OP_COUNT; i++) {
        if (op != NULL && op_ctx->post_code != OP_SKIP) {
            op_ctx->op_code = op_ctx->post_code;
            op_ctx->post_code = OP_SKIP;
        } else {
            if (op_ctx->op_key_index >= MAX_OP_COUNT) return 0;
            u32 op_key = point_args->op_key_list[op_ctx->op_key_index];
            STAGE(32);   // 取到 op_key
            op = bpf_map_lookup_elem(&op_list, &op_key);
            if (unlikely(op == NULL)) return 0;
            STAGE(33);   // 按 key 查到 op 配置
            op_ctx->op_code = op->code;
            op_ctx->post_code = op->post_code;
            op_ctx->op_key_index += 1;
        }
        STAGE(34);   // 即将 dispatch_op
        int dr = dispatch_op(p, op, op_ctx, regs);
        STAGE(36);   // dispatch_op 已返回
        if (dr < 0) return 0;
        if (dr > 0) break;
    }

    // 跳过逻辑：
    // 1. 与任意黑名单规则之一匹配，跳过
    // 2. 不与任何白名单规则匹配，跳过
    if (op_ctx->match_blacklist == 1) {
        op_ctx->skip_flag = 1;
        return 0;
    }
    if (op_ctx->apply_filter == 1 && op_ctx->match_whitelist == 0) {
        op_ctx->skip_flag = 1;
    }
    STAGE(37);   // read_args 正常结束
    return 0;
}

char __license[] SEC("license") = "GPL";
__u32 _version SEC("version") = 0xFFFFFFFE;

#endif
