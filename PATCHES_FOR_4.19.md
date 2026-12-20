# stackplz 4.19 (OnePlus 8T / kebab) 适配记录

> Mystic Kernel 4.19.325（自定义内核）另见 [`docs/MYSTIC_4.19.325.md`](docs/MYSTIC_4.19.325.md)：
> 偏移由内核树编译期算出（`make MYSTIC=1` + `src/mystic_layout.h`），不再手写 pad。

目标：Linux/arm64 4.19.157-perf+，配置取自真机 `/proc/config.gz`。
状态：**全功能验证通过**（syscall enter/exit、uprobe、32 ops、字符串解码）。

## 构建

```bash
export PATH=/home/qk/android-ndk-r27c/toolchains/llvm/prebuilt/linux-x86_64/bin:$PATH
make ebpf_stack ebpf_syscall ebpf_perf_mmap   # K419DEFS 自动带上
go run github.com/shuLhan/go-bindata/cmd/go-bindata -pkg assets \
  -o assets/ebpf_probe.go ./user/assets/*.o ./user/assets/*_min.btf ./preload_libs/*.so
GOARCH=arm64 GOOS=android CGO_ENABLED=1 CC=aarch64-linux-android29-clang \
  go build -ldflags "-w -s -extldflags '-Wl,--hash-style=sysv'" -o bin/stackplz-419 .
```

- Go 1.22.5（`~/go/bin`），NDK r27c，无系统 clang。
- go.mod：`replace cilium/ebpf => /home/qk/ebpf`（SeeFlowerX fork，定在
  `61cbc4a` 2024-01，同 ebpfmanager master 时代）；
  `replace ehids/ebpfmanager => /home/qk/ebpfmanager`（本地 master）。
- `/home/qk/ebpf` 唯一增量：`link.TracepointPerfEvent`（PerfEvent 程序
  挂 tracepoint，`link/perf_event.go`，因本地 ebpfmanager 的 probe.go
  未提交改动引用它；目前走 raw_tracepoint，该函数是后备）。

## BPF 改动（相对上游 SeeFlowerX/stackplz）

1. `vmlinux_510.h` → 自写 `src/vmlinux_419.h`（types.h/utils.h/maps.h/
   task.h/filtering.h/context.h/perf_mmap.c 切换引用）。
2. `bpf_probe_read_{user,user_str,kernel}` → `bpf_probe_read`
   （_user/_kernel 变体 5.5+ 才有）。
3. **task.h 取 pid 用 `task->thread_pid`**（不是 `pids[]`！OnePlus 这棵
   4.19 是 4.14 风格 pid 链接，没有 `pids[]` 数组）。
4. `context.h` 用 `bpf_get_current_task()` 取 task（不要用
   pid_tgid 强转，那是错的）。
5. `bpf_send_signal[_thread]`：旧结论“4.19 无此 helper”已过时——实测该内核
   `bpf_trace.c` 已注册（见 docs/KERNEL_CAPABILITIES.md A 节），源码当前启用，
   `--kill/--tkill` 生效（README 同口径）。
6. `utils.h`：`read_args` 循环改常量界 `#pragma unroll 32`；8 个胖
   case 拆成 `__noinline` 子函数（`op_read_reg` 等），`buffer.h` 的
   save 系列同样 `__noinline`——4.19 验证器：单函数 4096 条，无变量界
   循环。功能与上游 32 ops 一致。
7. `MAX_OP_COUNT=32`、`MAX_STR_ARR_ELEM=128` 保持上游值（别砍）。
8. `syscall.go` LogSize 用 8MB——**内核上限 `UINT_MAX>>8`（16MB-1），
   传 16MB 会空日志 EINVAL**，曾浪费数小时。
9. `helper.go Get_PackageInfos` 失败改 warning（SELinux 偶发拒读，
   调用方本就有 not-found 处理）。

## vmlinux_419.h：真机逐字节验算过

方法：真机 config 配内核树，`kernel/bounds.c` 临时探针吐真偏移；
小 BPF 程序 + map 回传在真机上实测（pid/tgid/task/mm/pid 内部）。
结论：**OnePlus 源码树 ≠ 运行内核**，有两个漂移（头里已用 pad 标明）：

| 字段 | 头（运行真值） | 源码推算 |
|---|---|---|
| task->mm | 1408 | 1376（+32，pad `_mm_gap`） |
| task->group_leader | 1648 | 1616 |
| task->thread_pid | 1688 | 1656 |
| task->pid/tgid | 1584/1588 | 头里原来没有 |
| task->comm | 2024 | 1992 |
| pid->level | 4 | 4 |
| pid->numbers | 80 | 56（+24，pad `_pad[72]`） |
| pt_regs regs/sp/pc/syscallno | 0/248/256/280 | 一致 |

- task_struct 前缀（thread_info 88、se 448、dl 216 等）用 bounds.h
  逐个对过；`sched_avg` 自带 64 对齐、`util_est` 8 字节版、
  WALT 块 168 字节、`thread_pid` 非 `pids[]` 都是坑。
- `K419DEFS`（Makefile）：`BPF_NO_PRESERVE_ACCESS_INDEX` + 13 个
  CONFIG 开关——**编 .o 时必须带，否则 ifdef 错位**（曾因此读错偏移）。
  静态偏移路线（无 CO-RE、BTFHub 无 Android 包）。

## 真机验证（Permissive + 满 caps，见下）

- `--syscall openat`：1549 事件，参数全解码
  （`dirfd/pathname/flags(O_CLOEXEC)/mode`）、LR/PC/SP、真实 pid/tgid
  （`[16724|16724|sh]`），`ret=31`（exit 关联正常）。
- uprobe：`-l libc.so -w "open[str,int]"`，符号解析、字符串参数、
  273 事件无报错。`probe_stack_warp` 完整恢复（之前被砍成空壳）。
- `start 2 modules` 零报错，TotalLost 0（以实际跑为准）。

## 环境坑（血泪）

1. **SELinux 必须是 Permissive**：Enforcing 下 magisk 域 bpf() 被静默
   拒绝（EACCES，无 audit）。`setenforce 0` 才能跑。
2. **APatch su 按次开奖**：有的 `su` 会话满 caps，有的空 caps。
   同一个 su session 内稳定。方法：所有设备操作包进单个 session，
   先跑 `/data/local/tmp/rawload`（2 指令 socket 程序）探针，
   `fd=3` 才继续，当天 Permissive+满 caps 才有 BPF。
3. **RLIMIT_MEMLOCK 必须调高**（tool 自己调，需要 caps；root 默认 64K
   不够，percpu 大 map 直接 EPERM）。
4. `LogSize` 上限 16MB-1（见上）。
5. `pkill -9 -f` 会杀掉自己的 adb shell（pattern 自匹配），用
   `pkill -f 'name[0]$'` 这类写法。
6. `syscall.c` 的 `SEC("perf_event")` 在 4.19 挂不上 tracepoint
   （内核要求 TRACEPOINT 类型 prog），上游本来就是 raw_tracepoint，
   别改。
