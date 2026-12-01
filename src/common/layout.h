#ifndef __MYSTIC_LAYOUT_H__
#define __MYSTIC_LAYOUT_H__

#include "layout_types.h"
#include "maps.h"

/*
 * 布局表访问层。
 *
 * task 指针来自 bpf_get_current_task()，在 4.19 上是个 u64 标量，
 * 所以 "基址 + 运行期偏移" 对验证器来说仍然是标量，可以直接交给
 * bpf_probe_read —— 这正是能用运行期偏移的前提。
 */

static __always_inline struct mystic_offsets *mystic_layout(void)
{
    u32 key = 0;
    return bpf_map_lookup_elem(&layout_map, &key);
}

static __always_inline void mystic_stat_inc(u32 slot)
{
    if (slot >= MYSTIC_STAT_SLOTS)
        return;
    u32 key = 0;
    struct mystic_stats *s = bpf_map_lookup_elem(&stats_map, &key);
    if (s)
        s->c[slot] += 1;   // 4.19 上用普通读改写，避免生成新版本才有的 atomic 指令
}

static __always_inline u32 kread_u32(u64 base, u32 off)
{
    u32 v = 0;
    bpf_probe_read_kernel(&v, sizeof(v), (void *)(base + off));
    return v;
}

static __always_inline s32 kread_s32(u64 base, u32 off)
{
    return (s32)kread_u32(base, off);
}

static __always_inline u64 kread_u64(u64 base, u32 off)
{
    u64 v = 0;
    bpf_probe_read_kernel(&v, sizeof(v), (void *)(base + off));
    return v;
}

#endif /* __MYSTIC_LAYOUT_H__ */
