# 内核接口审计（逐条对照 Mystic-Kernel-main 源码）

> 目的：杜绝"没看内核源码就盲目使用接口"。每条都标注内核实现位置与实测结果。

| # | 接口 | 我们的用法 | 内核实现/校验点 | 结论 |
|---|---|---|---|---|
| 1 | `raw_tracepoint/sys_enter,sys_exit` | `--syscall-mode raw`（已验证） | `kernel/trace/bpf_trace.c` raw tp 注册；`CONFIG_HAVE_SYSCALL_TRACEPOINTS=y` | ✅ 实测 4175 事件/零错误 |
| 2 | `perf_uprobe`（uprobe） | `--stack -l <lib>` | `kernel/trace/trace_event_perf.c:302` `perf_uprobe_init()`：**`attr.uprobe_path` 为空直接 -EINVAL**；`create_local_trace_uprobe()` 还要求 `d_is_reg()` | ✅ 已修：RealFilePath 必须非空（曾因提前 return 漏赋值 → EINVAL） |
| 3 | `perf_kprobe`（kprobe） | **默认** `--syscall-mode kprobe` | `trace_event_perf.c:248` `perf_kprobe_init()`：`kprobe_func`（=config1）非空即可，空则回退 addr；`create_local_trace_kprobe()` | ❌ **BPF_PROG_LOAD 卡在验证器**（goroutine 栈：`sys.ProgLoad` → `NewCollectionWithOptions` → `MSyscall.start`），默认模式不可用 |
| 4 | `bpf_probe_read_user` / `_kernel` | 取用户态字符串/结构 | `kernel/bpf/helpers.c:748` 返回 `bpf_probe_read_kernel_proto`（4.19 背移植） | ✅ uapi+实现均存在 |
| 5 | `bpf_send_signal` / `_thread` | `--kill` 信号 | uapi `FN(send_signal)` 存在（4.18+） | ✅ 存在（未单独实测） |
| 6 | `BPF_MAP_TYPE_PERF_EVENT_ARRAY` | 事件输出 | `kernel/bpf/bpf_types.h` 注册 | ✅ 实测出事件 |
| 7 | `BPF_MAP_TYPE_RINGBUF` | 未使用 | `kernel/bpf/ringbuf.c` + `bpf_types.h:125` | ✅ 可选升级项 |
| 8 | 硬件断点 `--brk` | **死代码**（`src/perf_mmap.c` 的 `SEC("perf_event")` 与 brk.go 的 Probe 均被注释） | `CONFIG_HAVE_HW_BREAKPOINT=y` | ⚠️ 未接线，不构成假设 |
| 9 | 结构体偏移 | `src/mystic_layout.h` | 由本内核源码推导；运行时 `layout check ok` 自检 | ✅ 运行时校验通过 |
| 10 | BTF / CO-RE | 运行时探测后禁用 | `CONFIG_DEBUG_INFO_BTF` 未开 | ✅ 已降级为静态偏移 |

## 待办

1. **kprobe 模式**：默认值必须改成 `raw`（或修掉验证器爆炸），否则默认命令直接卡死。
2. kprobe 修好后需实测 kretprobe（exit 侧）。
3. `bpf_send_signal` 需要一次实测（配合 `--kill`）。
