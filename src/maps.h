#ifndef __MAPS_H__
#define __MAPS_H__

#include "vmlinux_419.h"
#include "bpf/bpf_helpers.h"
#include "types.h"
#include "layout_types.h"

#define BPF_MAP(_name, _type, _key_type, _value_type, _max_entries)                                \
    struct {                                                                                       \
        __uint(type, _type);                                                                       \
        __uint(max_entries, _max_entries);                                                         \
        __type(key, _key_type);                                                                    \
        __type(value, _value_type);                                                                \
    } _name SEC(".maps");

#define BPF_HASH(_name, _key_type, _value_type, _max_entries)                                      \
    BPF_MAP(_name, BPF_MAP_TYPE_HASH, _key_type, _value_type, _max_entries)

#define BPF_LRU_HASH(_name, _key_type, _value_type, _max_entries)                                  \
    BPF_MAP(_name, BPF_MAP_TYPE_LRU_HASH, _key_type, _value_type, _max_entries)

#define BPF_PERCPU_ARRAY(_name, _value_type, _max_entries)                                         \
    BPF_MAP(_name, BPF_MAP_TYPE_PERCPU_ARRAY, u32, _value_type, _max_entries)

#define BPF_PERF_OUTPUT(_name, _max_entries)                                                       \
    BPF_MAP(_name, BPF_MAP_TYPE_PERF_EVENT_ARRAY, int, __u32, _max_entries)

#define BPF_ARRAY(_name, _value_type, _max_entries)                                                \
    BPF_MAP(_name, BPF_MAP_TYPE_ARRAY, u32, _value_type, _max_entries)

BPF_PERCPU_ARRAY(bufs, buf_t, MAX_BUFFERS);                        // percpu global buffer variables
BPF_PERF_OUTPUT(events, 1024);      // events submission
BPF_HASH(args_map, u64, args_t, 1024);                             // persist args between function entry and return
BPF_HASH(child_parent_map, u32, u32, 512);
BPF_HASH(common_filter, u32, common_filter_t, 1);

// 对于这同一类的map 即key和value都是u32 可以给它们分配一个偏移
// 这样它们会在不同范围而不会干扰 那么好几个map就可以简化到一个了
BPF_HASH(common_list, u32, u32, 1024);

BPF_HASH(thread_filter, thread_name_t, u32, 40);
BPF_HASH(arg_filter, u64, arg_filter_t, 40);
BPF_HASH(str_buf, str_buf_t, u32, 256);
BPF_ARRAY(str_buf_gen, str_buf_t, 1);
BPF_LRU_HASH(str_buf_map, u64, str_buf_t, 256);
BPF_PERCPU_ARRAY(event_data_map, event_data_t, 1);
BPF_PERCPU_ARRAY(op_ctx_map, op_ctx_t, 2);
BPF_ARRAY(dbg_marks, u64, 1);
BPF_PERCPU_ARRAY(diag_step, u64, 1);   // 诊断闸计数器：每事件从 0 开始数 STAGE 调用次数   // 调试打点计数器，限制 printk 总量
BPF_HASH(op_list, u32, op_config_t, 256);
BPF_HASH(uprobe_point_args, u32, point_args_t, 6);
BPF_HASH(sysenter_point_args, u32, point_args_t, 512);
BPF_HASH(sysexit_point_args, u32, point_args_t, 512);
BPF_ARRAY(base_config, config_entry_t, 1);

// 运行期布局表：偏移由用户态下发，BPF 侧查表读取（4.19 无 BTF 的方案）
BPF_ARRAY(layout_map, struct mystic_offsets, 1);
// 事件计数：区分"程序没挂上"和"被过滤器拒了"
BPF_ARRAY(stats_map, struct mystic_stats, 1);

#endif /* __MAPS_H__ */