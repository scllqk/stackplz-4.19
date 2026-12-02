# Mystic 内核（4.19.325 / SM8250）BPF 能力与性能清单

> 目的：列出这块内核里**可用但当前未用**的 BPF 设施，按「能力提升 / 性能提升」分类，
> 以及**明确不可用**的项和绕行方案。所有结论均来自内核源码 + 设备 `/proc/config.gz` 实测。
>
> 设备：OnePlus 8T，`4.19.325-perf-Mystic-Kona-myzanori-OOS-v1.0.65.7+`

## 0. 设备实测配置（/proc/config.gz）

| 配置 | 值 | 含义 |
|---|---|---|
| `CONFIG_BPF_SYSCALL` | y | BPF 可用 |
| `CONFIG_BPF_JIT` / `CONFIG_BPF_JIT_ALWAYS_ON` | y / y | 全程 JIT，无需干预 |
| `CONFIG_BPF_EVENTS` | y | perf/raw_tp 事件 |
| `CONFIG_KPROBE_EVENTS` | y | kprobe/kretprobe |
| `CONFIG_UPROBES` | y | uprobe |
| `CONFIG_CGROUP_BPF` | y | cgroup 挂载点 |
| `CONFIG_BPF_KPROBE_OVERRIDE` | **未设置** | `bpf_override_return` 不可用 |
| `CONFIG_DEBUG_INFO_BTF` | **未设置** | 无 vmlinux BTF，只能静态偏移（当前方案） |
| `CONFIG_FUNCTION_TRACER` | **未设置** | 无 fentry/fexit |
| `unprivileged_bpf_disabled` | 0 | （root 场景无关） |

验证器相关（源码实测）：
- 有界循环 **支持**：`kernel/bpf/verifier.c` 的 `push_insn(..., loop_ok)`，
  `if (loop_ok && env->bpf_capable) return 0;`，条件跳转两条边均 `loop_ok=true`；
  配合 `states_maybe_looping()`。→ 可以写真 `for` 循环，不必 `#pragma unroll`。
- `BPF_COMPLEXITY_LIMIT_INSNS = 1,000,000`（root 的验证处理预算），
  `BPF_MAXINSNS = 4096` 只管非特权；报错文案统一是
  `BPF program is too large. Processed %d insn`。
- `MAX_TAIL_CALL_CNT = 32`。

---

## 1. 性能类（按收益排序）

### P0 — ring buffer 替代 perf buffer
| 项 | 说明 |
|---|---|
| 证据 | `kernel/bpf/ringbuf.c`（14KB 实现）；`include/linux/bpf_types.h:125` 注册 `BPF_MAP_TYPE_RINGBUF`；`kernel/bpf/helpers.c:707-715` 注册 `ringbuf_output/reserve/submit/discard/query` |
| 现状 | 事件走 `PERF_EVENT_ARRAY` + Go 侧 perf reader，每 CPU 一份 ring，采样开销大 |
| 收益 | 单条共享环形、无 perf 采样/中断开销、支持 reserve/submit 零拷贝；本机实测负载 `enter_run≈90 万/14s`，是当前最大单点开销 |
| 落地 | BPF 侧换 `bpf_ringbuf_reserve/submit`；Go 侧用 cilium/ebpf 的 `ringbuf.NewReader`（需确认仓库里 fork 的版本支持） |
| 风险 | 中（事件通道整体替换，需回归全部 14 项用例） |

### P1 — `bpf_probe_read_user_str` / `bpf_probe_read_kernel_str`
| 项 | 说明 |
|---|---|
| 证据 | `kernel/trace/bpf_trace.c:1320,1322` 在 `bpf_tracing_func_proto` 注册（kprobe/tracepoint/raw_tp/uprobe 通用） |
| 现状 | 字符串是「读指针 → 再手动循环读 NUL 结尾」两步，占 op 与迭代 |
| 收益 | 一次 helper 调用读完整串；减少 op 数和循环迭代，间接降低 `MAX_OP_COUNT` 压力 |
| 落地 | `OP_SAVE_STRING` / `OP_SAVE_PTR_STRING` 内部改用它 |
| 风险 | 低 |

### P2 — `bpf_tail_call` 拆分 op dispatch
| 项 | 说明 |
|---|---|
| 证据 | `MAX_TAIL_CALL_CNT 32`；`BPF_FUNC_tail_call` 已注册 |
| 现状 | `dispatch_op` 全内联，程序体随 op 数膨胀（128 已是验证预算上限） |
| 收益 | 每个 op 处理器独立成程序，长度不受主程序预算限制；链长 32 足够（execve 才 17 个 op） |
| 落地 | 建 `prog_array` map；`read_args` 每个 op 一次 tail call；用 per-CPU map 传 op_ctx |
| 风险 | 高（架构改动，需重做 op_ctx 传递与返回路径） |

### P3 — 其它
- `BPF_F_FAST_STACK_CMP`：若做栈聚合（stackid），可加速比较。
- `BPF_MAP_TYPE_QUEUE/STACK`（5.2 backport）：可做无锁事件队列，但 ringbuf 更合适。
- `bpf_get_ns_current_pid_tgid`（5.7）：容器/命名空间内 pid 换算。

---

## 2. 能力类（当前完全没用到）

### A. `bpf_send_signal` / `bpf_send_signal_thread`
- 证据：`bpf_trace.c:1334,1336` 已注册。
- 价值：在 **hook 点直接**给目标线程发信号（如 SIGSTOP），不再依赖用户态 `tkill` 的时序——
  现在是事件回调里再杀，存在"已经跑过好几条 syscall"的窗口。
- 对工具：`--kill SIGSTOP` 精确到 syscall 入口；也可做"命中即冻结"的取证模式。
- 风险：低（新增可选参数即可）。

### B. `bpf_probe_write_user`
- 证据：`bpf_trace.c:1313` 已注册。
- 价值：syscall 入口**改写用户内存**——改路径、改 flag、改缓冲区内容。
- 对工具：从"观测"升级到"篡改"，可做参数 fuzz / 绕过校验类测试（比 Frida 更底层、更早）。
- 风险：中（需要 `--set` 类配置语法与白名单，避免误伤）。

### C. `bpf_d_path`
- 证据：`bpf_trace.c:1765` 已注册（需 BTF 白名单函数上下文；本内核无 BTF，需实测可用性）。
- 价值：`struct path*` → 绝对路径字符串，比从 `/proc/pid/maps`/fd 推断更准。
- 风险：中（无 BTF 时可能受限，需先写探针验证）。

### D. `bpf_get_stack` / `bpf_get_stackid`（`BPF_F_USER_STACK`）
- 证据：`bpf_trace.c:1375-1377` 等已注册；`stackmap.c` 有 `get_perf_callchain` 用户栈路径。
- 价值：内核侧直接抓用户栈，作为 libstackplz（用户态 DWARF 展开）的兜底/交叉验证。
- 局限：arm64 上 `get_perf_callchain` 走 FP 链，质量不如 DWARF；适合做"快速粗栈"。

### E. `bpf_get_task_stack`
- 证据：`bpf_trace.c:1354` 已注册。
- 价值：抓**任意 task** 的内核栈（不限于 current），可做卡死/死锁诊断。

---

## 3. 明确不可用（及绕行）

| 项 | 原因 | 绕行 |
|---|---|---|
| `bpf_override_return` | 无 `CONFIG_BPF_KPROBE_OVERRIDE` | kretprobe + 用户态决策；或 Frida 改返回值 |
| fentry / fexit（BPF trampoline） | 无 `CONFIG_FUNCTION_TRACER` | 继续 kprobe/raw_tp/uprobe |
| vmlinux BTF / CO-RE | 无 `CONFIG_DEBUG_INFO_BTF` | 静态偏移（当前 `mystic_layout.h` 方案，已可用） |
| BPF LSM | 未开 | — |
| `bpf_loop()` (5.17) | 太新 | 有界循环已支持，够用 |

---

## 4. 建议落地顺序

1. **ringbuf**（性能，最大收益）
2. **`bpf_send_signal`**（能力，改动小、立竿见影）
3. **`bpf_probe_read_user_str`**（简化 + 提速）
4. **`bpf_probe_write_user` / `bpf_d_path`**（新能力，需设计配置语法）
5. **tail_call 重构**（架构级，最后做）

---

## 5. 复现命令

```bash
# 设备侧内核配置
adb shell 'su -c "zcat /proc/config.gz | grep -E \"CONFIG_BPF|CONFIG_KPROBE|CONFIG_UPROBES|CONFIG_DEBUG_INFO_BTF|CONFIG_FUNCTION_TRACER\""'

# 源码侧验证有界循环与预算
grep -n "loop_ok && env->bpf_capable" kernel/bpf/verifier.c
grep -n "BPF_COMPLEXITY_LIMIT_INSNS" include/linux/bpf.h
grep -n "ringbuf_map_ops" kernel/bpf/ringbuf.c include/linux/bpf_types.h
grep -n "BPF_FUNC_probe_read_user_str\|BPF_FUNC_send_signal\|BPF_FUNC_probe_write_user" kernel/trace/bpf_trace.c
```

---

## 6. 非 eBPF 手段（同样能提升能力/性能，且部分更强）

> 结论先行：**不依赖 eBPF 的观测通道这块内核基本都开着**，可以直接用；
> eBPF 只是其中一条路，不是唯一路。

### 6.1 tracefs 动态事件（kprobe/uprobe）— ✅ 现在就能用（已实测）

| 项 | 实测结果 |
|---|---|
| 挂载 | `tracefs on /sys/kernel/tracing` ✓ |
| 文件 | `kprobe_events` / `uprobe_events` 均存在且可写 ✓ |
| 实测 | 注册 `p:sp_demo __arm64_sys_openat ...` 后 5 秒抓到 **7538 行** |
| 注意 1 | `tracing_on` 默认 **0**，必须先 `echo 1 > tracing_on` |
| 注意 2 | arm64 的 `__arm64_sys_*` 入参是 `struct pt_regs *`，`%x0` 是内核指针不是 dfd；要用 `$argN`（新内核）或 `+8(%x0)`/`+16(%x0)` 按 pt_regs 布局取真参数；或改挂内层 `do_sys_*` |
| 价值 | 无需验证器/JIT，内核受限环境可用；支持 `%reg`、`+offs(%reg)`、`:string`、`:ustring`、`:x64` 等修饰符 |
| 局限 | ftrace 环形缓冲吞吐低于 perf/ringbuf；每事件一次格式化的开销大 |

### 6.2 perf_event_open（tracepoint/采样 + 用户寄存器/栈）
- `CONFIG_PERF_EVENTS=y`、`CONFIG_HAVE_PERF_REGS=y`、`CONFIG_HAVE_SYSCALL_TRACEPOINTS=y` ✓
- `PERF_SAMPLE_REGS_USER | PERF_SAMPLE_STACK_USER` 可以让**内核**在事件点直接把用户寄存器与用户栈拷出来，
  不需要 BPF 也不需要用户态 maps 解析。
- 采样模式（`sample_period=N`）可把高频 syscall 的观测开销降到 1/N，是"只看趋势"场景的最佳性价比。
- 局限：arm64 的内核侧用户栈展开走 FP 链，质量不如 libunwindstack 的 DWARF/CFI。

### 6.3 audit 子系统 — ✅ 已开（`CONFIG_AUDIT=y`、`CONFIG_AUDITSYSCALL=y`）
- `auditctl -a always,exit -F arch=b64 -S openat` 可做**内核态系统调用审计**，带参数与路径过滤，开销远低于 ptrace。
- 适合做"合规/取证"型采集，或与 BPF 结果交叉验证。

### 6.4 ptrace — ✅ 可用（无需配置）
- `PTRACE_SYSCALL` / `PTRACE_GET_SYSCALL_INFO`(5.3) 通用但每次 syscall 停两次，开销最大，只作兜底。

### 6.5 fanotify — ❌ 未开（需重编，配置级）
- 只想监控"文件被谁打开"时，fanotify 比 syscall 追踪便宜一个数量级。

### 6.6 seccomp 用户态通知 — ❌ 不可用
- `SECCOMP_RET_USER_NOTIF` 是 5.0 特性，本内核 uapi 里没有；需 backport。

---

## 7. 内核配置项：现状 + 按"开启难度"排序

> 设备实际值取自 `/proc/config.gz`（6705 行）。

### 7.1 现状一览

| 配置 | 现状 | 影响 |
|---|---|---|
| `CONFIG_KPROBE_EVENTS` | ✅ y | tracefs kprobe 可用 |
| `CONFIG_UPROBE_EVENTS` | ✅ y | tracefs uprobe 可用 |
| `CONFIG_PERF_EVENTS` / `HAVE_PERF_REGS` / `HAVE_SYSCALL_TRACEPOINTS` | ✅ y | perf 采样/寄存器 |
| `CONFIG_AUDIT` / `AUDITSYSCALL` | ✅ y | 内核审计 |
| `CONFIG_KALLSYMS_ALL` | ✅ y | 全内核符号 |
| `CONFIG_SECCOMP` / `SECCOMP_FILTER` | ✅ y | seccomp（无 user_notif） |
| `CONFIG_FTRACE` | ✅ y | ftrace 框架（但无 tracer） |
| `CONFIG_FUNCTION_TRACER` / `FUNCTION_GRAPH_TRACER` / `DYNAMIC_FTRACE` | ❌ 未设置 | 设备上 `available_tracers` 只有 `nop` |
| `CONFIG_FTRACE_SYSCALLS` | ❌ 未设置 | 无 `syscalls:sys_enter_*` 事件 |
| `CONFIG_BPF_KPROBE_OVERRIDE` | ❌ 未设置 | 无 `bpf_override_return` |
| `CONFIG_DEBUG_INFO_BTF` | ❌ 未设置 | 无 BTF/CO-RE |
| `CONFIG_HW_BREAKPOINT` | ❌ 未设置 | 无 perf 硬件断点/内存 watchpoint |
| `CONFIG_FANOTIFY` | ❌ 未设置 | 无文件事件 |
| `CONFIG_BPF_LSM` | ❌ 不存在 | 4.19 无此特性（5.7 才有） |

### 7.2 开启难度：低 → 高

**★☆☆ 纯 defconfig 一行（编译即得，零代码风险）**
1. `CONFIG_BPF_KPROBE_OVERRIDE=y` → `bpf_override_return` 可用 → **能在 BPF 里改 syscall 返回值**（做"拒绝调用/伪造成功"）
2. `CONFIG_FTRACE_SYSCALLS=y` → 每个 syscall 独立的 `sys_enter_*`/`sys_exit_*` 事件 → tracefs/perf 都能按 syscall 名订阅，不用 raw 后再自己判号
3. `CONFIG_FUNCTION_TRACER=y` + `CONFIG_DYNAMIC_FTRACE=y` + `CONFIG_FUNCTION_GRAPH_TRACER=y` → ftrace 函数级/调用图追踪（非 BPF），做延迟分析很直接
4. `CONFIG_FANOTIFY=y` → 文件访问事件（open/close/access），比 syscall 追踪便宜
5. `CONFIG_HW_BREAKPOINT=y` → perf 硬件断点/内存 watchpoint（监视某个地址被谁读写）
6. `CONFIG_DEBUG_INFO_BTF=y` → BTF/CO-RE；4.18+ 支持，但编译需要 `pahole`，构建链要补一步（比前 5 项多一件事）

**★★☆ 改 config + 小补丁/背移植**
7. `SECCOMP_RET_USER_NOTIF`（5.0 backport）→ 用户态 seccomp 拦截，可做无 BPF 的 syscall 拦截器
8. `PTRACE_GET_SYSCALL_INFO`（5.3）→ 更完整的 ptrace 系统调用信息

**★★★ 大工程（不建议）**
9. BPF trampoline / fentry-fexit（5.5）→ 需要 trampoline 子系统整体移植
10. BPF LSM（5.7）→ 需要 LSM 框架改动

### 7.3 建议优先级

| 顺序 | 项 | 收益 | 成本 |
|---|---|---|---|
| 1 | `CONFIG_BPF_KPROBE_OVERRIDE` | 能力质变（可改返回值） | 一行 |
| 2 | `CONFIG_FTRACE_SYSCALLS` | 观测面扩大、tracefs 更易用 | 一行 |
| 3 | `CONFIG_HW_BREAKPOINT` | 能力新增（内存 watchpoint） | 一行 |
| 4 | `CONFIG_FUNCTION_TRACER` 三件套 | 性能分析（调用图） | 一行起 |
| 5 | `CONFIG_DEBUG_INFO_BTF` | 可移植性/CO-RE | 一行 + pahole |
