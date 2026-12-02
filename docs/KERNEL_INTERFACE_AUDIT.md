# 内核接口审计（逐条对照 Mystic-Kernel-main 源码）

> 目的：杜绝"没看内核源码就盲目使用接口"。每条都标注内核实现位置与实测结果。

| # | 接口 | 我们的用法 | 内核实现/校验点 | 结论 |
|---|---|---|---|---|
| 1 | `raw_tracepoint/sys_enter,sys_exit` | `--syscall-mode raw`（已验证） | `kernel/trace/bpf_trace.c` raw tp 注册；`CONFIG_HAVE_SYSCALL_TRACEPOINTS=y` | ✅ 实测 4175 事件/零错误 |
| 2 | `perf_uprobe`（uprobe） | `--stack -l <lib>` | `kernel/trace/trace_event_perf.c:302` `perf_uprobe_init()`：**`attr.uprobe_path` 为空直接 -EINVAL**；`create_local_trace_uprobe()` 还要求 `d_is_reg()` | ✅ 已修并实测：裸库名 `-l libc.so` → 21 事件；`-u 10335` 冷启动 → 17 事件（修复前为 `can not find libc.so` / `invalid argument`） |
| 3 | `perf_kprobe`（kprobe） | 可选 `--syscall-mode kprobe`（默认已改 raw） | `trace_event_perf.c:248` `perf_kprobe_init()`：`kprobe_func`（=config1）非空即可，空则回退 addr | ⚠️ 内核接口本身可用，但**我们的 BPF 程序让验证器爆炸**（close 150s 未收敛、openat 35s 才加载）。**上游 stackplz 没有 kprobe 模式**（`src/syscall.c` 只有 `raw_tracepoint/sys_enter|sys_exit`，也没有 `--syscall-mode` 开关）——kprobe 是本仓库额外实现，已降级为显式 opt-in + 告警 |
| 4 | `bpf_probe_read_user` / `_kernel` | 取用户态字符串/结构 | `kernel/bpf/helpers.c:748` 返回 `bpf_probe_read_kernel_proto`（4.19 背移植） | ✅ uapi+实现均存在 |
| 5 | `bpf_send_signal` / `_thread` | `--kill` 信号 | uapi `FN(send_signal)` 存在（4.18+） | ✅ 存在（未单独实测） |
| 6 | `BPF_MAP_TYPE_PERF_EVENT_ARRAY` | 事件输出 | `kernel/bpf/bpf_types.h` 注册 | ✅ 实测出事件 |
| 7 | `BPF_MAP_TYPE_RINGBUF` | 未使用 | `kernel/bpf/ringbuf.c` + `bpf_types.h:125` | ✅ 可选升级项 |
| 8 | 硬件断点 `--brk` | **死代码**（`src/perf_mmap.c` 的 `SEC("perf_event")` 与 brk.go 的 Probe 均被注释） | `CONFIG_HAVE_HW_BREAKPOINT=y` | ⚠️ 未接线，不构成假设 |
| 9 | 结构体偏移 | `src/mystic_layout.h` | 由本内核源码推导；运行时 `layout check ok` 自检 | ✅ 运行时校验通过 |
| 10 | BTF / CO-RE | 运行时探测后禁用 | `CONFIG_DEBUG_INFO_BTF` 未开 | ✅ 已降级为静态偏移 |

## 待办

1. ~~kprobe 模式默认值~~：已改 `raw` 并对显式 kprobe 告警。
2. 若要支持 kprobe，需要把 syscall 程序的 op 数降到 ~32 再测（验证器开销随 op×迭代增长）。
3. `bpf_send_signal` 需要一次实测（配合 `--kill`）。

## 结论：上游怎么做的

上游 `SeeFlowerX/stackplz` 的系统调用追踪**只有 raw_tracepoint**：

```c
// upstream/src/syscall.c
SEC("raw_tracepoint/sched_process_fork")
SEC("raw_tracepoint/sys_enter")
SEC("raw_tracepoint/sys_exit")
```

全仓没有 `--syscall-mode` 开关；`grep -r kprobe src/*.c` 只命中 `PROBE_TYPE_KPROBE`（uprobe 模块的类型常量）。
所以"kprobe 挂 syscall"是本移植仓库额外引入的，未经过上游验证 —— 这正是它会在本内核上验证器爆炸的原因。
上游 `read_args()` 里也留了注释："增加循环次数的时候 验证器耗时也会增加"。

---

## 已结案：nr 34/35（mkdirat/unlinkat）"无事件"是启动竞态

**一度以为的 bug**：`--syscall mkdirat,unlinkat,openat` 只出 openat，另两个 0 条。

**排查过程（逐步排除）**：
1. `--syscall` 是单值 flag，重复传只保留最后一个 → 改用逗号形式，无效，排除
2. Go 侧回读 `sysenter_point_args`：`nr=34/35/56 found=true` → map 里有，排除写入失败
3. BPF 侧临时把 `openat_seen` 改成只统计 34/35 → 前 10 次、20 次流量都是 0
4. 放大到 100 次 → 出 **33 条**，且事件里的文件名从 `xd_67` 开始 → **前 67 次全丢**

**根因**：工具从启动到真正开始抓事件需要 **~5.25s**（程序加载+验证+attach+map 写入）。
就绪标记是 `SyscallMod  module started successfully`，而更早出现的 `hook syscall count:1`
**不代表已 attach**（它在 programs loaded 阶段就打出来了，误导性很强）。

**修正后的实测**（等 `module started successfully` 再放流量）：
- `mkdirat=40`、`unlinkat=20`，`point_hit=60 / enter_submitted=60` → 两个 syscall 均正常
- 其中 `unlinkat(..., flags=512)` 正是 `rmdir` 的 `AT_REMOVEDIR`，语义正确

**给使用者的结论**：压测脚本必须以 `module started successfully` 为同步点；以固定 sleep 3s 起步会漏事件。
