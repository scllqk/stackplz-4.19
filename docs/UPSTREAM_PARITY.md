# 与上游 stackplz 的逐项对比（v3.0.3 vs 本移植）

对比方式：**源码级逐项比对 + 真机实测**。上游发布二进制不在本内核运行（见 §5），
因此性能对比只能给出本移植的绝对指标与结构性差异说明。

## 0. 结论摘要

| 维度 | 结论 |
|---|---|
| CLI 参数 | 上游 50 个 → 本移植 **60 个**，缺口 **0**（本轮补齐 `--sdk-int`），另增 10 项 |
| 系统调用表 | 306 / 306，名字集合完全一致；参数类型更细；flags 格式化 11/11 |
| 事件模块 | 文件级一致（12 个文件同名同结构） |
| 上游有而本移植无 | **无**（除 armv7 构建变体，见 §6） |
| 上游是空实现 | `--brk`（模块注册了但 `probes` 为空，0 事件）→ 本移植为真实实现 |
| 性能 | 上游无法在本内核运行，无法 A/B；本移植：≤2,000 事件/s 零丢失、上限 ≈2,400/s、RSS 4.6MB |

## 1. CLI 参数

- 上游 50 个持久化 flag，本移植 60 个。
- 差集（本轮修复前 → 后）：
  - `--sdk-int`：**本轮补齐**。SDK ≤ 29 时选 `libstackplz10.so`；
    该库不在包内时打印明确告警，不静默用错库。
  - `--out` 默认值：上游 `""`，本移植曾为 `stackplz_tmp.log`，**已对齐为空**。
- 本移植新增（上游没有的 10 项）：
  `--brk-limit`、`--max-stage`、`--no-exit`、`--no-user-read`、`--prepare`、
  `--probe-level`、`--probe-only`、`--proc`、`--scan-offsets`、`--syscall-mode`
- 其余 49 个共有 flag 的**默认值全部一致**（脚本按名称+默认值逐条比对）。

## 2. 系统调用表（aarch64）

- 条目数：**306 vs 306**，`name` 集合完全一致（`set` 差集为空）。
- 参数个数：仅 `ioctl` 不同 —— 本移植 6 个（`fd, request, arg0..arg3`），上游 3 个（`fd, cmd, arg`）；
  本移植更细，Android 上 ioctl 的第 3 参常是值而非指针，按寄存器展开更实用。
- 参数类型：本移植普遍更细，例如
  `uint_arr → SIGSET`、`dirent → LINUX_DIRENT64`、`socklen_t → SOCKLEN_T`、
  `size_t → SIZE_T`、`epoll_event → EPOLLEVENT`、`perm_flags → INT16_PERM_FLAGS`。
- **flags 格式化补齐**（本轮）：
  | format | 用到的 syscall | 状态 |
  |---|---|---|
  | `access_flags` | faccessat / faccessat2 | 新增 `AccessFlags` 表 |
  | `inotify_flags` | inotify_init1 | 新增 `InotifyFlags` 表 |
  | `prot_flags` | mmap/mprotect/remap_file_pages/pkey_mprotect | 补注册 + 表项 |
  | `mmap_flags` | mmap | 修正配置名 `map → mmap` |
  | `mremap_flags` | mremap | 修正配置名 `mreap → mremap` |
  实测输出：`prot=0x3(PROT_READ|PROT_WRITE)`、`flags=0x22(MAP_PRIVATE|MAP_ANONYMOUS)`、
  `mode=0x1(F_OK|X_OK)`。
- **参数名对齐**（本轮）：
  - `clone` 原为 `fn, stack, flags, arg0..2`（把 x0=flags 显示成 `fn`），
    改为 arm64 ABI：`flags, stack, parent_tidptr, tls, child_tidptr`。
  - `add_key`/`request_key`/`fsopen`/`fsconfig` 的 `_type`/`_description`/`_key`/`_value`
    等前缀下划线去掉，与上游同名。

## 3. 运行时模块

- `user/event/`：12 个文件与上游**同名同结构**（`event_context.go`/`event_uprobe.go`/
  `event_raw_syscalls.go`/`event_brk.go`/`chelper.go`/`load_so.c` …）。
- 模块选择逻辑一致：uprobe / syscall / perf / brk 四个模块。
- `-c/--config`、`--libdirs`、`--dump`/`--parse`、`--rpc`、`--kill/--tkill` 均与上游同名同义。
- **`--brk` 差异**：上游 `user/module/brk.go` 里 `probes := []*manager.Probe{}`，
  `src/perf_mmap.c` 的 `SEC("perf_event")` 被注释 —— 模块能选、什么都不挂，0 事件。
  本移植改为原生 `perf_event_open(PERF_TYPE_BREAKPOINT)` 采样，实测 24 帧完整调用链。

## 4. 资源与自包含

- 两边 Makefile 的 `assets` 目标都把 `./preload_libs/*.so` 通过 go-bindata 内嵌 → 单文件自包含。
- 上游额外内嵌 `config_syscall_*.json`（运行时加载）；本移植用 Go 表替代，功能等价。
- 本移植的发布包额外附带 `preload_libs/` 目录（可直接替换库，无需重编）。

## 5. 性能（真机：OnePlus 8T / 4.19.325-perf-Mystic / SM8250）

> **上游二进制不可运行**：v3.0.3 在本内核实测启动即整机硬挂（`adb offline`），
> 原因是偏移/布局不匹配。故不存在可比的 A/B 数据，只能给本移植的绝对指标。

| 场景 | 数据 |
|---|---|
| `--syscall openat` 零丢失速率 | **≤ 2,000 事件/s**（500/s、2,000/s 两档实测丢 0） |
| 饱和吞吐上限 | **≈ 2,400 事件/s**（6,500/s 供给时捕获 361/1000） |
| `--syscall openat --stack` | **≈ 470 事件/s**（栈采样 + 解栈是主要成本） |
| 极端压测（20k 次 open / 300ms，≈66k/s 供给） | 墙钟 300ms → 590ms（**+96%**），捕获 1,732 条 |
| 常驻内存 | **4.6 MB**（RSS） |
| 启动到可抓事件 | ≈ 5.2 s（`module started successfully`） |

结构性差异（相对上游设计）：本移植每个字段读取的偏移来自 `layout_map` 运行时查表
（`bpf_probe_read(dst, size, base + off)`），上游是编译期常量。每次事件多几次 map 查表，
相对于 perf ring + 用户态解析的开销可忽略；换来的是**换内核镜像不用重编 BPF**。

## 6. 已知边界（不算缺失）

- **无 armv7 构建**：上游有 `build_arm.sh`，但 release 也只发一个 arm64 二进制；
  `Is32Bit` 是编译期按二进制架构决定，arm64 构建恒 false —— 与本移植一致。
- **`libstackplz10.so` 未随包**：`--sdk-int ≤ 29` 时给告警。目标设备为 Android 14，
  需要时可从 unwinddaemon 的 api29 产物补入 `preload_libs/`。
- **kprobe 模式停用**：上游没有该模式；本移植曾实现，实测验证器 35–150 s 且
  无 raw_tracepoint 不具备的能力，现传非 `raw` 自动回退并告警。
