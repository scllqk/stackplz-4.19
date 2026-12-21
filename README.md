# stackplz · OnePlus 8T（SM8250 / 4.19）适配版

基于 [SeeFlowerX/stackplz](https://github.com/SeeFlowerX/stackplz) 的 eBPF 堆栈追踪工具，
针对 **OnePlus 8T（SM8250 / kona）上的 `4.19.325-perf-kebab-scllqk+` 内核**
（基于 Mystic Kernel，BakaSU 35299 / SUSFS 2.4.0）完成偏移适配与功能补齐，
在 Android 14（API 34）上真机验证。

- 当前 main：**v1.5.0 已发布**（[release](https://github.com/scllqk/stackplz-4.19/releases/tag/v1.5.0)，资产 `stackplz`，sha256 `b5f49950d7bfcd563ad8296c03358f7477a59dd19555ba441e6b6323400696c4`；单实例 flock、`-n/-u` 32 位自动识别 + `--iso` isolated ELF 自动切表（混合架构报错）、`-s all` 修复、`--maps-out` 快照/匿名符号化、`--summary-maps`、`--summary` 深化 + `--summary-json`/`--summary-bucket`、`--summary-export-config` 轻量导出、`--mem-stats` 内存诊断、`--brk` 多架构基址修复、`--jstack` 冻结流程对齐上游）
- 最新发布：**v1.5.0**（2026-12-21）
- 发布页：[Releases · v1.5.0](https://github.com/scllqk/stackplz-4.19/releases/tag/v1.5.0)
  - 资产：`stackplz`（arm64 可执行，~9.8 MB）+ `SHA256SUMS`；`stackplz` SHA256 `b5f49950d7bfcd563ad8296c03358f7477a59dd19555ba441e6b6323400696c4`
- 发布产物：单个 arm64 可执行文件（约 9.8 MB），BPF 对象与解栈库全部内嵌
- 目标设备：OnePlus 8T / KB2003 / API 34 / `4.19.325-perf-kebab-scllqk+`（其他 4.19 arm64 内核需重新取偏移）

## 能力与实测状态

以下全部为真机实测结果，不是"代码写了"：

| 能力 | 实测结果 |
|---|---|
| syscall 参数 / 返回值 / 结构体展开 | `openat` 2,084 条；`execve` 的 argv/envp 完整展开 |
| 32 位（compat）进程 syscall 追踪 | 真实 32 位 Unity App：12,877 条 `openat/write`，`SP/LR/PC` 均为合法 32 位地址 |
| uprobe 函数 hook | libc `open[str,int]`、`write` 等；真实 Unity 游戏 `il2cpp_string_chars` 4,708 次命中 |
| IL2CPP 字符串解码 | 解出 `Submit` / `Cancel`；`string16` 解出 `Hi!` |
| 原生栈 / Java 栈 | 237 帧原生栈；v1.5.0 冻结流程修复后，`--jstack` 在 zzbank 命中 `boot.oat`/`libart`，Files App 命中 `.jar` Java 方法帧；最终二进制 zzbank 9/9 enter 停态命中、Files 16/16，超时 0 |
| 硬件断点 `--brk` | 命中 3 次、24 帧栈；达到 `--brk-limit` 自动关闭 |
| 离线回放 | `--dump` 落盘后 `--parse` 回放 19,649 条事件 |
| 寄存器输出 | `--regs` 输出完整寄存器 JSON（7,113 行） |
| RPC | 客户端 0.05~5s 拿到 `{"status":"ok"}`，断点继承 `--brk-limit` |
| 全量回归（v1.0/v1.1） | **16 项验收全 PASS / 0 FAIL** |
| 离线聚合 `--summary` | 文本日志（`zz_w2_trace.log`，enter=41,099）与 JSON 日志均正确；不加载 BPF/不需 root |
| 就绪文件 `--ready-file` | `start N modules` 后原子写 `{"ready":true,...}`；实测 ready=15s，替代等日志 |
| 反调试预设 `%antidebug` | `hook syscall count:38`；32 位目标自动别名后同样 hook 38 条 |
| 窗口标记 `--marker` | 命中 2 行（`[MARK] ... comm=sh` / `comm=cat`），`--summary` 不计入 enter/exit |
| 无 FP 栈回退 `--stack-fallback` | 强制追加实测 83 事件：`libdrisk.so+0xbe840 [sp+0x458]`；正常有帧时不触发 |
| v1.4.0 稳定性回归 | 30s soak：exit=0、close_err=0、panic=0（TotalLost 随负载/缓冲区而定）；低负载 SIGTERM enter=11/exit=11/dropped=0；`--jstack` system_server 命中 `boot.oat` 帧；uprobe 212 事件 exit=0 |
| 单实例互斥 `--lock-file` | 第二实例 1s 退出 exit=1，打印 holder pid/argv；第一实例退出后可正常重启（实测 ready=15s） |
| 32 位自动识别（`-n/-u`） | `-n com.google.android.webview` / `-u 10161` 自动识别 `arch auto: 32-bit target detected (...)`；`%antidebug` hook 38；64 位 `-p` 不触发 |
| maps 快照 + 匿名符号化 | `--getoff` 匿名段输出 `anon@0x...(<perms>) + 0x...`；实测 notfound=0、anon=233；`--maps-out` 写 start/close 两阶段快照（~7.8k 段）；无 `--getoff` 旧日志经 `--summary-maps` 也可解析 top LR/PC |
| `--summary` 深化（v1.5.0） | `f1.log`（enter=183/exit=180）：frames/stacks、ret/errno、配对 latency（paired=179）、comm/pid/tid 分布全部输出；`--summary-json` 可解析；synthetic bad log：`bad_lines=2/skipped_lines=3`；文本日志（tx2.log，enter=78/exit=78）帧/栈/耗时/ret 均解析 |
| 日志反推轻量导出（v1.5.0） | `f1.log --summary-export-config` → `-s read,rt_sigprocmask,newfstatat,...`（按 count 排序全量）+ 文件段 `--brk` 候选（`libc.so+0xf0edc:x` hits=20 等，带 `--brk-pid` 才可用）；`--summary-json` 同步输出 `export` 对象 |
| `--mem-stats` + RSS 诊断（v1.5.0） | 60s soak（`--stack`）默认 RSS T60=148.9MB / memstats rss=134MB@60；`GODEBUG=madvdontneed=1` 同场景 RSS T60=101.1MB（Δ~48MB）；稳态 Go HeapAlloc 20–32MB、HeapIdle~114MB、HeapReleased~101–109MB，归因 Go 堆高水位/惰性回收而非 unwindstack 主导 |

## 快速开始

```bash
# 1. 推送并赋权（Release 下载的文件名是 stackplz-mystic）
adb push stackplz-mystic /data/local/tmp/stackplz
adb shell su -c 'chmod 755 /data/local/tmp/stackplz'

# 2. 首次运行或升级后释放内嵌库（libstackplz.so + libstackplz10.so）
adb shell su -c 'cd /data/local/tmp && ./stackplz --prepare'

# 3. 最小示例：跟踪指定进程的 openat
adb shell su -c 'cd /data/local/tmp && ./stackplz -p <pid> -s openat'
```

> 设备息屏休眠会让 BPF 加载和安装操作长时间无响应（表现为"卡死"）。
> 测试前先执行：`input keyevent KEYCODE_WAKEUP; svc power stayon true`。

## 常用用法

```bash
# 按进程 / 包名 / uid / 线程名
./stackplz -p 1234 -s openat,write
./stackplz -p 1234 -s openat --stack        # syscall 事件附带用户态调用栈
./stackplz -n com.example.app -s openat
./stackplz -u 0 -s openat --stack
./stackplz -t 1234 -s openat

# uprobe：库 + 符号/偏移 + 参数类型
./stackplz -p 1234 -l libc.so -w 'open[str,int]'
./stackplz -p 1234 -l libc.so -w 'write[int,buf:32,int]' --dumphex --color
./stackplz -p 1234 -l libc.so -w 'read[int,buf:x2,int]'      # 以寄存器值作为读取长度

# 自定义 syscall 参数（配置文件）
./stackplz -p 1234 -c /data/local/tmp/cfg.json

# 原始记录 + 离线回放
./stackplz -p <pid> -s openat -o a.bin
./stackplz --parse a.bin

# 硬件断点：用户地址按 pid，内核地址全系统
./stackplz --brk-pid <pid> --brk 0xf3a4:x --brk-lib libnative-lib.so --stack
./stackplz --brk '0xf079c:x' --brk-lib libc.so --brk-pid <pid> --brk-limit 3 --stack

# RPC（设备端起服务，本机 tools/rpc_client.py 调用）
./stackplz --rpc --rpc-path 127.0.0.1:41718 --brk-limit 3
python3 tools/rpc_client.py --pid 1234 --addr 0x70ddfd63f0 --type x

# v1.4.0：反调试预设 + JSON 偏移 + 就绪文件 + 栈回退
./stackplz -u 10075 -s %antidebug --stack --getoff -j --ready-file /data/local/tmp/ready.json -o trace.log

# 离线聚合（不加载 BPF / 不需要 root / 目标进程）
./stackplz --summary trace.log --summary-diff baseline.log --summary-top 30

# 断点表达式（自动解析 lib 映射起点，off=so vaddr）
./stackplz --brk-pid <pid> --brk 'libc.so+0xf079c:x' --stack

# 事件窗口标记：事件参数含子串时前置一行 [MARK]
./stackplz -p <pid> -s openat,read --marker /data/local/tmp/MK_ENTER

# isolated service（等价 -n iso）
./stackplz --iso -s %antidebug --stack

# v1.5.0：maps 快照（配合 --getoff / 离线 --summary 还原匿名/VMP 地址）
./stackplz -p <pid> -s %antidebug --stack --getoff -j -o trace.log --maps-out trace.log.maps.json
./stackplz --summary trace.log                 # 自动加载 trace.log.maps.json
./stackplz --summary old.log --summary-maps old.maps.json --summary-top 30
```

完整选项见 `./stackplz --help`（共 73 项）。


## v1.5.0 新增（2026-12-21 已发布）：单实例锁 / 32 位自动识别 / maps 快照

### 单实例互斥 `--lock-file`

两个 stackplz 实例同时挂 raw tracepoint 会分流事件（两边都表现为丢事件）。现在加载 BPF 前先对锁文件加独占 `flock`（默认 `/data/local/tmp/.stackplz.lock`；空字符串禁用）：

- 第二实例约 1s 内退出（exit=1），错误包含锁路径和当前 holder 的 `pid/start/argv`，例如：
  `Error: another stackplz instance is already running (lock=/data/local/tmp/.stackplz.lock; holder: pid=21465 ...)`
- 进程退出（含 SIGKILL）内核自动释放锁，无需手动清理；锁文件内容仅用于诊断。

### `-n` / `-u` 的 32 位自动识别

v1.4.0 只有 `-p` 会读 `/proc/<pid>/exe` ELF class 切 aarch32 表；现在：

- `-p`、已运行的 `-n` 包进程：按 ELF class 判断；
- `-u`（及尚未运行的包）：扫描运行中进程的 uid（`-u 10161` 命中 32 位进程即切换）或回退 `dumpsys package <pkg>` 的 `primaryCpuAbi=armeabi*`；
- 命中时日志打印 `arch auto: 32-bit target detected (<reason>) -> aarch32 syscall table`；
- `--iso` / `-n iso` / `-u 90000-99999`：扫描运行中的 isolated 进程 `/proc/<pid>/exe` ELF class；全 32 位自动切 aarch32、全 64 位保持 aarch64；**混合 32/64 isolated 进程时报错要求 `--force-arch32`**（单个实例共用一张全局表/寄存器布局）。`--force-arch32` 覆盖时日志打印 `arch force: --force-arch32 -> aarch32 syscall table`。

### maps 快照 + 匿名/VMP 符号化

- `--getoff` 的 maps 解析修复：支持无路径匿名段（5 字段）与含空格路径；匿名段输出 `anon@0x<start>(<perms>) + 0x<offset>`、`[anon:...]` 输出 `<label>(<perms>) + 0x<offset>`（offset 相对映射起点，便于按 dump 换算）；文件段仍 `lib.so + <file offset>`。
- `NOTFOUND` 时（JIT/VMP 启动后新 mmap）以 300ms 节流刷新 `/proc/<pid>/maps` 重试，不再一缓存到底。
- `--maps-out <path>` 在 `start N modules` 后写 `phase=start` 快照、SIGTERM 关闭时写 `phase=close` 快照（JSON：pid + 原始 maps 行，最多 64 个 pid）。
- `--summary` 支持 `--summary-maps <path>`（缺省自动探测 `<log>.maps.json`）：当日志偏移为空或 `NOTFOUND`/`UNKNOWN` 时，用快照补出 `[maps: libc.so + 0x...]` / `[maps: anon@0x... + 0x...]`；已有 `--getoff` 偏移时不重复打印。

实测（设备 8T，v1.5.0 `1c3db8f`）：zzbank `-p 29912 -s %antidebug --stack --getoff -j --maps-out ...` → enter=183、栈非空 183、NOTFOUND=0、anon=233；无 `--getoff` 的日志配快照后 top LR 全部解析（如 `0x78d7ad1524 [maps: anon@0x78d7ab0000(r-xp) + 0x21524]`）。

### `--summary` 深化：frames / ret / 耗时 / 分组 / 时间桶 / JSON

- **栈帧与调用栈热点**：解析 JSON `stack_str`（以及文本 `Backtrace` 续行）中的 `#NN pc ...` 行，按 `lib.so (symbol+off)` 聚合 top frames，并按前 3 帧聚合调用栈签名 `leaf <- caller <- ...`（支持 `--stack-fallback` 的 `lib+0x...` 帧）。
- **ret / errno 分布**：读取 `sys_exit.point_value` 里的 `ret`（文本行解析 `ret=`），归一化为 `-2 (ENOENT)` 等；输出 `-- ret (top N)` 与 `-- errno totals`。
- **enter→exit 耗时**：按 `host_tid`（文本用 tid）配对同名 syscall 的 enter/exit `ts`，JSON 日志输出 count/sum/avg/p50/p95/p99/max（ns）；文本日志需 `--showtime`；未配对计数 `unpaired_enters`/`unpaired_exits`/`duration_pairs_no_ts`。
- **分组**：按 `comm`、`pid`、`tid` 统计 enter 分布（top N）；**时间桶**：`--summary-bucket <ms>` 输出每桶 enter/exit（相对首个事件 `offset_ms`）。
- **`--summary-json`**：输出纯 JSON（不混文本）：包含 `file/enter/exit/ts_min/ts_max/skipped_lines/bad_lines/markers/maps_snapshot/maps_segments/syscalls/lr/pc/paths/frames/stacks/rets/errnos/duration_paired/duration_pairs_no_ts/unpaired_enters/unpaired_exits/durations/by_pid/by_tid/by_comm/bucket_size_ms/buckets`；配 `--summary-diff` 时增加 `diff`（baseline/enter_delta/按 |delta| 的 syscalls/lr/pc 前 N）；`--summary-top` 作用于所有排行榜列表（JSON 同）。
- **坏行计数**：`bad_lines` = 以 `{`/`[` 开头但解析失败的事件行；`skipped_lines` = 所有未被识别为非空行（含加载日志等包装行和坏行）；`markers` = 标记行数。文本日志的 `ret` 直接来自 `ret=` 字段；耗时/时间桶依赖 `--showtime` 的 ts。
- 实测（设备 8T，`8ec1201`）：`f1.log` enter=183/exit=180 → paired=179、read 119 条 avg=18,615ns/p95=127,188ns、ret top `read 1`、ENOENT 4；`tx2.log` 文本 enter=78/exit=78、read avg=90,533ns、frames/stacks/分组全有；`--summary-bucket 20` 文本 12+ 桶、`--summary-bucket 10 --summary-json` buckets 4 且 Σenter=183/Σexit=180；synthetic bad log：`enter=1 exit=1 skipped_lines=3 bad_lines=2 markers=1 ret=-2 (ENOENT) duration=500ns`。

### 日志反推配置：`--summary-export-config`（轻量建议，不生成完整 `-c`）

日志只能可靠反推「用了哪些 syscall」与「哪些文件段地址是热点」，无法反推 `-c` 里的参数类型/buffer 长度/过滤语义，因此只做建议导出：
- **`-s` 清单**：观察到的 syscall 名（排除 `?`），按 count 降序，完整不截断；输出可直接 `-s read,rt_sigprocmask,newfstatat,...`。
- **`--brk` 候选**：从 `LR`/`PC` 的文件段偏移（优先日志 `lr_off/pc_off`，缺失时用 `--summary-maps` 快照解析）生成 `lib+0xoff:x`，聚合 LR/PC 命中数，`--summary-top` 截断；匿名段/未知/`NOTFOUND` 自动跳过；注意 `--brk` 单次只接受一个表达式且要 `--brk-pid`。文本日志无 `--getoff` 且无 maps 快照时为空。
- **JSON**：`--summary-json --summary-export-config` 在报告里增加 `export: {note, syscalls[], s_args, brk_candidates[{expr,count,source}]}`。
- 实测（`851d187`）：`f1.log` → `-s read,rt_sigprocmask,newfstatat,close,openat,...`（17 种）；brk top `libc.so+0xf0edc:x` hits=20 source=pc、`libc.so+0xacf9c:x` hits=15 source=lr、`libc.so+0xf021c:x` hits=10；`tx2.log` 文本 → `libc.so+0xf021c:x` (78, pc) / `libutils.so+0x189b8:x` (78, lr)；synthetic `badtest.log` JSON `export`：`s_args=openat`、`brk_candidates=[libc.so+0x10:x count=2 source=lr+pc]`。

### `--mem-stats`：Go/native 内存诊断

- `--mem-stats <duration>`（默认 0 关，如 `5s`）：每间隔往 **stderr** 打一行 `memstats t=..s pid=.. rss_kb=.. pss_kb=.. anon_kb=.. priv_clean_kb=.. priv_dirty_kb=.. shared_clean_kb=.. shared_dirty_kb=.. lazyfree_kb=.. pss_anon_kb=.. pss_file_kb=.. swap_kb=.. heap_alloc_kb=.. heap_sys_kb=.. heap_idle_kb=.. heap_inuse_kb=.. heap_released_kb=.. stack_sys_kb=.. go_sys_kb=.. heap_objects=.. num_gc=..`（rss/smaps 来自 `/proc/self/smaps_rollup`，缺失字段显示 0；无 smaps 回退 `/proc/self/statm`）。
- 60s `--stack` soak 诊断（设备 8T，`-u 10075 -s %antidebug --stack --getoff -j`）：
  - 默认：RSS T0/T15/T30/T45/T60 = 35.1/87.9/123.2/133.3/148.9 MB；memstats t10 heap_alloc=67.6MB→t35 峰值 128.0MB（HeapInuse 131.2MB，num_gc=10，GC 滞后）→t40 GC 后 heap_alloc 23.9MB、HeapIdle 114.8MB、HeapReleased 8.1MB；t45 HeapReleased 109.6MB 但 RSS 仍升（惰性释放页未归还 RSS），t60/t75 heap_alloc 24.4/25.0MB、HeapSys 142.7MB、HeapIdle 114.9/113.2MB、HeapReleased 105.4/100.4MB、RSS 134.1/146.0MB。
  - `GODEBUG=madvdontneed=1`：RSS T0/T15/T30/T45/T60 = 46.4/61.0/80.6/96.7/101.1 MB（t60 RSS 97.8MB，t70 102.1MB），比默认低 ~44–48MB；稳态仍增长（Go live heap ~20–32MB + 其它 ~50MB 常驻）。
  - 结论：`--stack` RSS 高水位主要是 **Go 堆峰值与惰性回收页**（以及 --stack 的分配 churn），不是 unwindstack/bionic 原生泄漏主导；暂不改 unwinddaemon。可用 `GODEBUG=madvdontneed=1` 作为低成本运行缓解（或后续在构建/运行时默认化 + 降低 GOGC/队列峰值的调优）；`--mem-stats` 开启本身只加一行 stderr，不影响离线 `--summary`。
- `pss_anon_kb/pss_file_kb` 在该 4.19 设备 `smaps_rollup` 无此字段时恒 0；`lazyfree_kb` 实测 t20–40 ≈ 8.5–9.1MB。

### 32 位 `-s all` 修复 + `--iso` 自动识别 + 覆盖补测（v1.5.0）

- **`-s all` 修复**：`Parse_SysWhitelist` 在 `TraceMode==TRACE_ALL` 时不再因 `len(PointArgs)==0` 把 `Enable=false`；module 对 `TRACE_ALL` 本来就走 `GetAllPoints()`（active arch 表）。启动日志改为 `hook syscall count:all (397)`（aarch32）/`all (306)`（aarch64），不再误导为 0。
  - 实测（`e179a92`）：`-p 13222 -s all`（32 位）ready=16s、`hook syscall count:all (397)`、start 1 modules、exit=0；`-p 1547 -s all`（32 位 audioserver）与 `-p 29912 -s all`（64 位）均 ready/exit=0；zzbank 2s 抓到 6,998 行/2.8MB 事件，确认 TRACE_ALL 实际出事件。
- **`--iso` 自动识别**：`detect32BitTarget` 新增 isolated 扫描（`util.ScanIsolatedProcesses`：遍历 `/proc/*/status` 的 Uid 90000–99999，读 `/proc/<pid>/exe` ELF class）；`-u 90000-99999` 也走同一扫描；混合 32/64 时 `Arch32Err` 由 root 直接报错退出；`--force-arch32` 添加 `arch force` 日志。
  - 实测：`--iso -s %antidebug` → `arch auto: 32-bit target detected (isolated uid=99000 pid=13190 ELF32)`、hook 38、ready=15s、exit=0；`-u 99000` 同样；`--iso --force-arch32` → `arch force: --force-arch32 -> aarch32 syscall table`、hook 38、exit=0；临时起 `su 99002 sleep`（ELF64）模拟混合 → exit=1 `Error: mixed 32/64-bit isolated processes detected (32-bit pid=13190 uid=99000, 64-bit pid=22423 uid=99002); ... use --force-arch32 or narrow with -u/-p`。
- **覆盖补测**：`-c tests/config_syscall_test.json` 目标 zzbank → `hook syscall count:3`、ready=15s、recvfrom 等事件、exit=0；uprobe 配置 `libc.so __openat` + `str x1` + `filter w:/proc` 对 `sh` 循环进程 → ready=4s、5,291 条 `__openat(path=/proc/stat)`、exit=0；`--brk '0x<sp-16>:w' --brk-len 8` 写监视点 → `type=2 len=8`、`hits=1 lost=0`、exit=0。

### `--brk <lib>+0x<off>` 多架构 lib 基址修复（v1.5.0）

- 问题：`resolveLibBase` 只按 basename 取最低映射地址；`system_server` 的 maps 同时含 32 位 `/apex/com.android.runtime/lib/bionic/libc.so`（base `0x7817d59000`）和 64 位 `/lib64/bionic/libc.so`（base `0x79fa830000`），会把 `libc.so+0xf079c` 解析成 32 位地址 `0x7817e4979c`（应为 `0x79fa92079c`），断点安装成功但 `hits=0`。
- 修复：`resolveLibBase` 读取目标 `/proc/<pid>/exe` 的 ELF class，并读候选映射路径的 ELF 头；优先选择与目标 class 一致的候选，类不可读时回退旧的“最低地址”逻辑；路径字段改 `strings.Join(fields[5:], " ")` 以兼容带空格路径。
- 实测（`70d2584`，CI `50635137883` success）：`system_server` `--brk 'libc.so+0xf079c:x'` → `0x79fa92079c`（原 `0x7817e4979c`）；32 位 pid 13222 解析 `libc.so+0x0` → `0xf0370000`（匹配 maps）；受控 shell 循环命中 `hits=2` 自动关闭、exit=0。

## v1.4.0 新功能详解（2026-12-20）

### `--summary`：日志聚合（不加载 BPF，主机或设备都能跑）

```bash
# 推荐先用 -j 保存 JSON 日志
./stackplz ... -j -o t.log
./stackplz --summary t.log                                  # 默认 top 15
./stackplz --summary t.log --summary-top 30
./stackplz --summary t.log --summary-diff baseline.log      # B - A 增量（syscall / lr）
```
- 输出：总 enter/exit、时间窗、syscall 计数、top LR/PC（有 `--getoff` 时带偏移列）、top 路径参数（pathname/filename/path）。
- 也兼容文本日志（`[ts|pid|tid|comm] name(...) LR:0x.. PC:0x..`；带 `--showtime` 才有时间窗）。
- 不加载任何模块，不需要 root / 目标进程。
- `--getoff` 在 JSON 日志里也会输出 `lr_off` / `pc_off` 字段。

### `--ready-file <path>`

在 `start N modules` 之后原子写 `{"ready":true,"ts":...,"modules":N,"pid":...}`（tmp + rename）。
脚本可以轮询这个文件出现再 spawn 目标，替代读日志等 `start 1 modules`（实测 13~273s）。

### `%antidebug` syscall 预设

`-s %antidebug` = 反调试/反注入检测常用 syscall 合集：
`openat/openat2/faccessat/faccessat2/readlinkat/newfstatat/close/read/pread64/gettid/getpid/getppid/prctl/`
`kill/tkill/tgkill/exit/exit_group/rt_sigaction/rt_sigprocmask/sigaltstack/`
`clone/clone3/execve/execveat/wait4/waitid/memfd_create/mmap/munmap/mprotect/ftruncate/`
`getsockopt/socket/connect/ptrace/process_vm_readv/process_vm_writev`
可与其它类别组合：`-s %antidebug,%net`。

### `--brk <lib>+0x<off>[:type]` 表达式

```bash
# 运行时地址 = 该 pid /proc/<pid>/maps 里 lib 的最低映射起点 + off（off 是 so 的 vaddr 偏移，等同 IDA vaddr）
./stackplz --brk-pid <pid> --brk 'libexec.so+0xc4190:w' --brk-len 4   # 写监视点
./stackplz --brk-pid <pid> --brk 'libexec.so+0x60384:x' --stack
```
等价于 `--brk-lib libexec.so --brk 0xc4190:w`，但自动解析 base，支持 basename。

### `--marker <substr>`：事件窗口标记

事件输出（文本/JSON）里包含该子串时，在该事件之前插一行标记：
- 文本：`[MARK] <substr> ts=<ns> pid=<pid> tid=<tid> comm=<comm>`
- JSON：`{"event":"marker","marker":"<substr>","ts":...,"pid":...,"tid":...,"comm":"..."}`
- 例：`--marker /data/local/tmp/MK_ENTER`（事件本身仍会输出）。`--summary` 忽略 marker 行（enter/exit 不计数）。

### `--stack-fallback`（默认开）：无 FP unwinder 回退

`--stack` 时 unwinder（libunwindstack/StackPlzV2）依赖 frame pointer，VMP 匿名段等无 FP 代码会返回 0 帧。
此时对内核采回的 `[sp, sp+stack_size)` 原始栈做保守扫描：可执行映射里的 8 字节值视为候选返回地址
（剥 arm64 PAC/TBI、剔除 pc/lr、去重、最多 12 条、最多扫 4KB），输出：

```
fallback(no-fp stack scan, 2 candidates):
#00 0x79fa8d9040 libc.so+0xf079c [sp+0x40]
#01 0x79fa90779c libexec.so+0xc4190 [sp+0x58]
```
匿名段写 `anon+0x...`。正常 unwind 有帧时不触发；`--stack-fallback=false` 可关闭。

调试对照：`--stack-fallback-force` 即使正常 unwind 有帧也追加 fallback 段。实测（hfbank uid 10075，openat）：
`Backtrace: #00 libdrisk.so 0x9e3e8` 同时得到 `fallback(no-fp stack scan, 1 candidates): #00 0x7873cee840 libdrisk.so+0xbe840 [sp+0x458]`。

### `--iso` 说明

`--iso`（等价 `-n iso`）的 kernel `GROUP_ISO` 覆盖 uid 99000-99999（zygote fork 的 isolated service 每次 uid 变化也能覆盖），无需再手写 `-u 99000-99999`；只是没有包名可解析 maps 路径（root.go 已对 90000-99999 跳过包解析）。v1.5.0 起 `--iso` 会扫描运行中 isolated 进程 ELF class：全 32 位自动用 aarch32 表（如 webview uid 99000 pid 13190 日志 `arch auto: 32-bit target detected (isolated uid=99000 pid=13190 ELF32)`），全 64 位保持；若同时存在 32/64 位 isolated 进程则明确报错要求 `--force-arch32` 或用 `-u/-p` 收窄（单轮只能一套表）。

### v1.4.0 稳定性与正确性修复

- **SIGTERM 有界排空**：`EventProcessor.Close()` 先给 2s 排空窗口（等 `incoming` 清空且 `inflight=0`，期间正常分发），再停止分发并统计 `dropped`，等 worker 自然空闲退出（≤6s）；关闭阶段错误改为日志记录，不再 `Fatal`/非零退出。低负载不再丢在途事件（zzbank `-s openat --stack` 实测 enter=11/exit=11、dropped=0）；高负载窗口外积压会丢弃并打印 `dropped N queued event(s) at shutdown`。旧的 `workerQueue is not empty` 错误消除。
- **截断 `--stack` 记录不再 panic**：遇到 EOF 时日志 `UnwindStack ParseContext failed, err:EOF ... skip stack` 并跳过该条栈/寄存器解析（30s 高负载 soak panic=0）。
- **32 位未知 syscall 名干净报错**：`-p <32位pid> -s mmap` → `Error: unknown syscall name "mmap" for aarch32 (use ARM32 syscall name, e.g. mmap -> mmap2) table`（1s 退出，exit=1，无 panic）。`%antidebug` 在 aarch32 自动别名 `mmap→mmap2`、`newfstatat→fstatat64`（预设缺失项跳过；只有显式写错才报错）。
- **`--stack` 内存修复**：`libstackplz.so` 的 `StackPlz`/`StackPlzV2` 每次解栈 `malloc` 返回字符串，Go 侧 `C.GoString` 拷贝后未释放；`C.CString(LibPath)`/`C.CString(map_buffer)` 也逐次泄漏。已新增 `stackplz_free` 释放返回串与 C 缓冲，并在解栈后释放 `UnwindBuffer.Data` 与 `rec.RawSample`/`buf`。实测 60s `--stack` RSS 43→104→126→136→145 MB（增速递减；残余为 libunwindstack/bionic 原生分配高水位）；无 `--stack` 对照 33→50 MB 且 9,569 事件保持 50 MB。
- **`--jstack` Java/ART 帧验证（v1.4.0 历史样本）**：`system_server` 上 `-s openat --stack --jstack` 10 条事件，命中 `boot.oat (art_jni_trampoline+116)`，exit=0。当时 syscall 路径尚未恢复 BPF SIGSTOP，三方 App 的 native-only 结果不能判定为 ROM 拦截；v1.5.0 已按上游补冻结流程并复测三方 App（见 v1.5.0 章节）。


## 32 位进程

64 位内核上的 ARM32 应用走 compat 路径，调用号与 arm64 不同（`write=4`、`openat=322`）。
`-p` 指向 32 位进程时会**自动切换**到内置 aarch32 表（397 条），`sp` 从 `regs[13]` 读取。

- 已实测：真实 32 位 Unity 包（仅 `armeabi-v7a`）syscall 追踪正常。
- **限制**：该内核不支持在 32 位进程上创建 uprobe
  （`perf_uprobe ... operation not supported`，64 位正常），因此 32 位 App 只能做
  syscall 级追踪，函数级 hook 不可用。
- 32 位自动识别（v1.5.0）：`-p`/`-n`/`-u` 目标若为运行中的 32 位进程，或目标包 `primaryCpuAbi=armeabi*`，自动切 aarch32 表并在日志打印 `arch auto: ...`；`--iso`/isolated uid 也会扫描运行中 isolated 进程 ELF class（全 32 自动切表，全 64 保持，混合报错要求 `--force-arch32`）；`--force-arch32` 可强制覆盖并打印 `arch force: ...`。
- `-s` 名字必须用 aarch32 表名：`mmap`→`mmap2`、`newfstatat`→`fstatat64`。v1.4.0 起显式写 `mmap` 会干净报错（不再 panic），`%antidebug` 自动别名并仍挂 38 条。
- `--force-arch32`：调试开关，在 64 位进程上强制走 32 位分支，用于验证
  ARM32 数据布局（例如 `il2cpp_string` 的 `+0xC`）。
- armv7（32 位内核）不提供：静态偏移表按本 arm64 内核生成。

## IL2CPP 字符串

`il2cpp_string` 按位宽取偏移：`Il2CppObject{klass,monitor}` 在 64 位各 8 字节
（length@0x10、chars@0x14），32 位各 4 字节（length@0x08、chars@0x0C）。

```bash
./stackplz -p <pid> -l libil2cpp.so -w 'il2cpp_string_chars[il2cpp_string]'
# [pid|tid|UnityMain] il2cpp_string_chars(arg_0=0x...(Submit))
```

## 参数类型

内置 syscall 表（aarch64 306 条 / aarch32 397 条）与上游逐条一致（名称、参数名、参数类型）。
`-w` 与 `-c` 均支持上游的 UTF-16 相关类型：

| 类型 | 说明 | 状态 |
|---|---|---|
| `str` / `std` | C 字符串 / `std::string` | 上游既有 |
| `str16` / `string16` | UTF-16LE 字符串 | 真机实测（`Hi!`） |
| `il2cpp_string` | IL2CPP `String*`（64 位 +0x14 / 32 位 +0xC） | 真实 Unity 游戏实测 |
| `string16_array` | UTF-16 字符串数组 | 已注册 |
| `iovec_<reg>` | 寄存器化 iovec 数组，如 `iovec_x2` | 已注册 |

## 解栈库与 `--sdk-int`

| 库 | 目标 | 说明 |
|---|---|---|
| `preload_libs/libstackplz.so` | Android 11+（API 30+） | 默认，NDK r25b + `android-30` |
| `preload_libs/libstackplz10.so` | Android 10 及以下（API ≤ 29） | 单独构建，ABI 不兼容，不能混用 |

- `--sdk-int` 为 0 时自动读取 `ro.build.version.sdk`；`<= 29` 时把 10 版本覆盖为 `libstackplz.so`。
- 换库是**覆盖式**的，且必须在 `--prepare` 之后执行（否则目标文件还不存在）。
- `--restore-libs` 只重放 `preload_libs/`，用于撤销换库，不必跑整套 `--prepare`。

## 硬件断点（内核地址）

`--brk` 的地址以 `0xffffff` 开头时按内核地址处理。arm64 内核禁止按进程挂内核断点
（`hw_breakpoint_arch_parse`: `EL1 && bp->hw.target -> -EINVAL`），因此本实现会遍历
`/sys/devices/system/cpu/online` 逐 CPU 以 `pid=-1` 安装，并在每个 CPU 的 ring 上消费。
此时 `--brk-pid` 被忽略（日志会说明）。

```bash
echo 0 > /proc/sys/kernel/kptr_restrict
grep -w '__arm64_sys_openat' /proc/kallsyms
./stackplz --brk 0xffffff98e870536c:x --brk-limit 1
```

```
BRK	kernel hw breakpoint installed: addr=0xffffff98e870536c type=4 len=4 cpus=8 limit=1
[16175|16175|cat] brk addr=0xffffff98e870536c pc=0x7d0e6f079c sp=0x7ff562c800 lr=0x7d0e6a9158
BRK	达到命中上限 1，已自动关闭断点
```

内核函数触发频率极高，务必配合 `--brk-limit`，优先选冷门 syscall 试点。

### v1.5.0：`--jstack` 冻结流程对齐上游

上游 `SeeFlowerX/stackplz` 的 `--jstack` 走 `StackPlzV2`：远程读目标进程内存，用 `AndroidUnwinder` + `JitDebug`/`DexFiles` 符号化 ART/JIT/DEX 帧；它要求 `--kill SIGSTOP` 把目标冻结后再解栈，否则寄存器/栈/ART 元数据已变化，容易得到没有 ART 帧的假栈。本 fork 之前 `src/syscall.c` 漏了 BPF 信号发送、`JavaStack` 字段未消费，所以没有冻结的那次三方 App 结果不能归因于 ROM。v1.5.0 补回：

- `src/syscall.c` 在 syscall enter 事件提交后调用 `bpf_send_signal`/`bpf_send_signal_thread`；
- `--jstack` 未显式给 `--kill`/`--tkill` 时自动设 `--kill SIGSTOP --auto`（日志 `jstack: no --kill/--tkill given, auto --kill SIGSTOP --auto per event`）；显式 `--kill SIGSTOP` 不带 `--auto` 则保留上游按 `c` 手动恢复；
- 用户态在 `ParseStackV2` 前轮询 `/proc/<pid>/stat`（或 task/tid）确认进入 `T`/`t` 停止态（上限 50ms），解析完成/出错都发 SIGCONT；只有事件起点（syscall/uprobe enter）等待与自动恢复，避免 exit 事件误恢复打断其他 worker 的冻结窗口。
- 最终版 `7e32e4a`/`17f6bce` 修复了一个**新发现的竞态**：同一进程多线程在 SIGSTOP 前已入队的 enter 事件，原先第一个 worker 解完栈就 SIGCONT，其他 worker 还在远程解栈（实测 zzbank 2/24、Files 5/151 次等待超时）。现在 `--jstack + SIGSTOP + --auto` 按目标做 200ms 合并恢复，一批事件全部在停止态解完栈后再 SIGCONT；非 jstack 的 `--kill SIGSTOP --auto` 仍逐事件立即恢复。

```bash
# 默认自动冻结（等价于 --jstack --kill SIGSTOP --auto）
./stackplz.new -p <pid> -s openat --jstack -j --getoff --ready-file /data/local/tmp/j.ready > trace.log 2> trace.err
# 手动冻结：命中后按 c 回车恢复
./stackplz.new -p <pid> -s openat --jstack --kill SIGSTOP --debug -j
```

真机验证（final `b5f49950d7bfcd563ad8296c03358f7477a59dd19555ba441e6b6323400696c4`，OnePlus 8T / 4.19.325）：

| 目标 | 结果 |
|---|---|
| zzbank `com.zzbank.pibp`（第三方） | `-s openat --jstack --debug -j --getoff`：enter=9，`wait stopped`=9、超时 0；有 `boot.oat`/`libart`/`art_jni_trampoline` 帧（样例 `libcore.io.BlockGuardOs.open` → `SharedPreferencesImpl`）。合并恢复前一轮 24 条中 8 条命中 ART，但 2 次等待超时，已修。 |
| `com.android.settings` | enter=1，等待停止 1 次、超时 0；栈含 `boot.oat (libcore.io.BlockGuardOs.open+1768)` / `android.app.ActivityThread$AndroidOs.open` |
| Files by Google（第三方） | 最终二进制 enter=16、等待停止=16、超时 0、15 条含 ART 帧；合并恢复前一轮 151 条中 36 条 ART/4 条 `.jar`，5 次等待超时，已修。样例 `oplus-framework.jar (android.app.OplusAppHeapManager.getMemInfoAvailKB+22)` |
| libstackplz stderr | 各轮 `trace.err` 均为 0 字节，无 `Failed to initialize DEX file support`；目标进程结束后均为 `S`/`R` 态，无残留 SIGSTOP |

边界：VMP/native-only 调用路径仍可能只有 `<anonymous>`/native 帧，那是栈形态，不是 ROM 拦截证据；本工具给的是 native 栈 + ART/JIT/Dex 符号，不是完整 `at com.xxx.Method(...)` managed Java 栈。

## 选项一览

共 77 项（`./stackplz --help` 查看完整列表），常用项：

| 选项 | 简写 | 默认 | 说明 |
| :- | :- | :- | :- |
| `--prepare` |  | `false` | 释放内嵌库 |
| `--restore-libs` |  | `false` | 只重放 `preload_libs/` |
| `--sdk-int` |  | `0` | 指定 Android SDK 版本（0=自动） |
| `--name` | `-n` | 空 | 包名或分组（root/system/shell/app/iso） |
| `--uid` / `--pid` / `--tid` | `-u`/`-p`/`-t` | 空 | 白名单 |
| `--no-uid` / `--no-pid` / `--no-tid` |  | 空 | 黑名单 |
| `--tname` / `--no-tname` |  | 空 | 线程名白/黑名单 |
| `--filter` | `-f` | 空 | 参数过滤规则（`w:`/`b:`/`eq:`/`gt:`/`lt:`） |
| `--kill` / `--tkill` |  | 空 | syscall/uprobe 命中时给进程/线程发信号（值用信号名，如 `SIGSTOP`） |
| `--auto` |  | `false` | 配合 `--kill SIGSTOP`：仅在触发信号的 syscall/uprobe enter 事件解析后自动 SIGCONT |
| `--stack` |  | `false` | 解析原生栈 |
| `--jstack` |  | `false` | `StackPlzV2` 远程解栈；未指定 `--kill`/`--tkill` 时默认 `--kill SIGSTOP --auto`，先冻结目标再解栈 |
| `--regs` |  | `false` | 输出寄存器 |
| `--dump` / `--parse` |  | 空 | 保存 / 回放 perf 原始记录 |
| `--dumphex` / `--color` |  | `false` | buffer 十六进制显示 / 日志着色 |
| `--brk` / `--brk-lib` / `--brk-pid` / `--brk-len` / `--brk-limit` |  | 空/空/-1/4/1000 | 硬件断点（`--brk` 支持 `lib+0xoff[:type]` 表达式） |
| `--rpc` / `--rpc-path` |  | `false` / `127.0.0.1:41718` | RPC 服务 |
| `--no-exit` |  | `false` | 不加载 exit 侧程序（无返回值） |
| `--no-user-read` |  | `false` | 不读用户内存（字符串/buffer 留空） |
| `--probe-only` / `--probe-level` / `--max-stage` |  | 0 | 稳定性诊断闸门 |
| `--syscall` | `-s` | 空 | 追踪的 syscall，逗号分隔；`all` 表示全部 |
| `--point` | `-w` | 空 | uprobe 点位，如 `strstr[str,str]`、`0x9542c[str,str]` |
| `--lib` | `-l` | `libc.so` | 目标库名或完整路径 |
| `--config` | `-c` | 空 | 配置文件 |
| `--out` | `-o` | 空 | 日志文件 |
| `--json` | `-j` | `false` | 事件按 JSON 行输出（`--summary` 首选） |
| `--summary` / `--summary-diff` / `--summary-top` |  | 空/空/15 | 离线聚合日志 / 对比基线 / top N |
| `--ready-file` |  | 空 | 模块启动后原子写 JSON 就绪文件（syscall/uprobe 模式） |
| `--marker` |  | 空 | 事件参数含子串时前置 `[MARK]` 行 |
| `--stack-fallback` / `--stack-fallback-force` |  | `true`/`false` | 无 FP 栈回退 / 调试强制追加 |
| `--getoff` |  | `false` | 计算 pc/lr 相对模块偏移（JSON 输出 `lr_off`/`pc_off`） |
| `--iso` |  | `false` | 追踪 isolated service（等价 `-n iso`） |
| `--lock-file` |  | `/data/local/tmp/.stackplz.lock` | 单实例 flock 锁路径（空字符串禁用） |
| `--maps-out` |  | 空 | 启动/关闭写 `/proc/<pid>/maps` 快照 JSON（配合 `--summary-maps`） |
| `--summary-maps` |  | 空 | 离线 summary 用的 maps 快照（缺省自动探测 `<log>.maps.json`） |
| `--summary-json` |  | `false` | 离线 summary 以纯 JSON 输出（frames/ret/耗时/分组/时间桶） |
| `--summary-bucket` |  | `0` | 离线 summary 时间桶大小（ms；0=关闭） |
| `--summary-export-config` |  | `false` | 离线 summary 输出轻量配置建议（`-s` 清单 + `--brk` 候选；不生成完整 `-c`） |
| `--mem-stats` |  | `0` | 每隔该时长向 stderr 打 Go heap + `/proc/self/smaps_rollup` 诊断行（如 `5s`；0=关） |

参数过滤规则作用于参数名（`f0`、`f1`…）：`w:/sbin/su` 字符串前缀白名单、`b:` 字符串前缀黑名单、
`eq:0x...` / `gt:0x...` / `lt:0x...` 数值比较（等于 / 大于 / 小于）。

- 字符串参数用 `-s "openat:f0"`（f0 = openat 的第一个字符串参数）选择，例如：
  `-s "openat:f0" -f w:/proc/self/maps`
- 数值参数（int/uint 等）在**没有字符串参数**的 syscall 上按顺序对应 `f0/f1/...`，
  例如只看长度在 (0x100000, 0x130000) 的 mprotect：
  `-s "mprotect:f0.f1" -f gt:0x100000 -f lt:0x130000`
- 也可以写在配置文件的参数上：`"filter": ["gt:0x100000","lt:0x130000"]`（适用于 `-c` 的任意数值参数）

## 与上游的差异

- 补齐上游的 `string16` / `il2cpp_string` / `string16_array` / `iovec_<reg>` 参数类型
  （BPF 侧 op + Go 侧解析）
- `-w` 命令行支持 `str16` / `string16` / `il2cpp` / `il2cpp_string`
- 新增 `--restore-libs`、`--force-arch32`
- 32 位进程自动切表；`sp` 按 compat 规则从 `regs[13]` 读取
- 修复 `-c` 配置中 `uint_arr + format:hex` 导致的 panic；白名单去重
- 数值参数支持 `eq:/gt:/lt:` 过滤（mprotect 的 length/prot 可直接筛区间）
- 修正 `gt:`/`lt:` 的语义（历史 C 实现与字面相反：gt 实际保留更小值；现已改为 gt=保留大于、lt=保留小于）
- RPC 断点注册改异步，并继承 `--brk-limit`（避免热点断点拖死设备）
- 4.19 适配：自写静态偏移布局、raw_tracepoint 取调用号、`bpf_probe_read_user/_kernel`
  按地址空间选择、`bpf_send_signal*` 可用（`--kill/--tkill` 生效）
- v1.4.0：`--summary` / `--summary-diff` 离线聚合、`--ready-file` 就绪文件、`-s %antidebug` 预设、`--brk <lib>+0x<off>` 表达式、`--getoff` 同步到 JSON（`lr_off`/`pc_off`）、`--marker` 窗口标记、`--stack-fallback`/`--stack-fallback-force` 无 FP 栈回退
- v1.4.0 稳定性修复：SIGTERM 有界排空（低负载不丢在途事件，高负载有界丢弃并计数 `dropped N queued event(s)`）、关闭阶段错误不再 Fatal、32 位未知 syscall 名清晰报错（`%antidebug` 预设自动别名 `mmap2`/`fstatat64`）、截断 `--stack` 记录不再 panic、释放 libstackplz 返回串与每事件栈样本缓冲修复 `--stack` RSS 泄漏

CLI flag 与上游逐项对比无缺失（上游有的全部具备），并新增上述 v1.4.0 选项。

## 构建

只在 GitHub Actions 上编译（本机与 Docker 均不编）：

| workflow | 作用 |
|---|---|
| `.github/workflows/build-mystic.yml` | 主构建：NDK 编 BPF 对象 → 生成资源 → 出 arm64 二进制 |
| `.github/workflows/build-unwinddaemon.yml` | 解栈库（导出 `StackPlzV2`） |
| `.github/workflows/kernel-offsets.yml` | 内核结构偏移探针 |

产物：artifact `stackplz-mystic-arm64`，单文件约 9.6 MB。

## 已知边界

1. 32 位进程 uprobe 内核不支持（只能 syscall 级追踪）；32 位 `-s` 名字用 aarch32 表名（`mmap2`/`fstatat64`，`%antidebug` 自动别名）。
2. armv7（32 位内核）需要另一套静态偏移表，本仓库不提供。
3. `--stack` 高负载长跑 RSS 高水位（60s ~145–149 MB，增速递减）；`--mem-stats` 诊断归因为 Go 堆峰值/惰性回收页为主（稳态 HeapAlloc 20–32MB、HeapReleased ~105MB；`GODEBUG=madvdontneed=1` 可将 60s RSS 降到 ~98–101MB），unwindstack/bionic 原生分配不是主导。长跑仍建议收窄 `-s`、控制窗口；暂不改 unwinddaemon。
4. SIGTERM 关闭为有界排空：低负载不丢在途事件；高负载 2s 窗口外积压会丢弃并打印 `dropped N queued event(s) at shutdown`（可据此判断是否需要延长抓取或重跑）。
5. `--jstack` 默认 `--kill SIGSTOP --auto`：BPF 在 syscall/uprobe enter 冻结目标，用户态等目标进入停止态后再远程解栈；同一批 enter 事件用 200ms 合并窗口全部解完再 SIGCONT（解析出错也恢复）；显式 `--kill SIGSTOP`（不带 `--auto`）保留上游按 `c` 手动恢复（实测 2 enter、`LetItRun`/`Let 29912 run` 各 1 次）。冻结后第三方 App 也能出 `boot.oat`/`libart`/JIT/DEX 帧；VMP/native-only 调用路径仍可能只有 native/匿名帧，不能据此判定 ROM 拦截。注意它仍是 native 栈 + ART/JIT/Dex 符号化，不是完整 `at com.xxx(...)` Java 方法栈（那需要 ART managed unwind / LSPosed/Frida）。
6. `--maps-out` 只抓 `start` 与 `close` 两个时点（最多 64 个 pid）；SIGKILL 无 close 快照（仅 start），目标启动后新映射的进程需正常 SIGTERM 或被 `--getoff` 的 300ms 刷新捕获；快照用于离线解析地址，不是完整内存审计。
7. 32 位自动识别依赖目标当前正在运行或 `dumpsys package` 的 `primaryCpuAbi`；`--iso`/isolated uid 已自动扫描运行中 isolated 进程 ELF class，但同一轮同时存在 32/64 位 isolated 进程时会明确报错，需用 `--force-arch32` 或 `-u/-p` 收窄（单实例只能一套 syscall 表/寄存器布局）。
8. `--summary` 耗时/时间桶统计依赖 `ts`（文本日志需 `--showtime`）；文本日志不支持 `event_id` 级配对以外的回退，未配对按 `unpaired_*` 返回；JSON 日志信息最全（含 Stack_str/ret）。`--summary-json` 的排行榜受 `--summary-top` 限制。
9. `--summary-export-config` 只输出 `-s` 清单与 `--brk` 候选（不生成完整 `-c`，避免误导）；`--brk` 单次仅一个表达式且需要 `--brk-pid`；无 `lr_off/pc_off` 且无 maps 快照时 brk 候选为空。`--mem-stats` 仅在真实追踪模式生效（`--summary` 离线模式不启动），输出在 stderr。

## Q & A

1. **perf event ring buffer full, dropped N samples** — 用 `-b/--buffer` 增大每 CPU 缓冲
   （默认 8M）。一味增大可能 mmap 失败，先清理后台进程。
2. **符号 hook 确定被调用但无输出** — 某些符号是多实现（IFUNC），实际走
   `__strchr_aarch64` 之类，指定具体符号或直接用偏移。
3. **`-s a -s b` 只生效最后一个** — `-s` 是逗号分隔单值，写 `-s a,b`。
4. **零事件先看 attach** — 启动到真正 attach 约 5~11 秒；脚本优先用 `--ready-file` 等 ready JSON 出现再放流量/拉起目标，旧版可用日志里的 `start N modules` / `update sysenter` 或 `module started successfully` 作为同步点。

## 目录

```
cli/           命令行入口与参数解析
user/          配置、事件解析、模块、argtype、RPC
src/           BPF C 代码（含 4.19 静态偏移布局）
user/assets/   编好的 BPF 对象（内嵌进二进制）
preload_libs/  解栈库（内嵌，--prepare 释放）
tools/         rpc_client.py 等
docs/          配置文件与构建文档
```

## 版本历史

| 版本 | 内容 |
|---|---|
| v1.5.0（2026-12-21 已发布，[release](https://github.com/scllqk/stackplz-4.19/releases/tag/v1.5.0)） | `--lock-file` 单实例 flock；`-n/-u` 32 位自动识别；`--maps-out` maps 快照；匿名/VMP `--getoff` 符号化 + 300ms 刷新；`--summary-maps` 离线地址解析；`--summary` 深化（frames/stacks、ret/errno、enter→exit 耗时、pid/tid/comm、时间桶、坏行计数）与 `--summary-json`/`--summary-bucket`；`--summary-export-config` 轻量 `-s`/`--brk` 导出；`--mem-stats` 内存诊断（定位 `--stack` RSS 以 Go 堆高水位/惰性回收为主）；修复 system_server 等多架构 maps 下 `--brk <lib>+off` 按目标 ELF class 选基址；修复 `-s all` 被 `Enable=false` 禁用；`--iso`/isolated uid 32 位自动切表（混合报错）+ `--force-arch32` 日志；`--jstack` 对齐上游：恢复 syscall BPF SIGSTOP、自动冻结/等待/合并恢复（修多线程 SIGCONT 竞态） |
| v1.4.0（2026-12-20） | 离线 `--summary`/`--summary-diff`、`--ready-file`、`-s %antidebug`、`--brk lib+0xoff` 表达式、`--getoff` JSON 偏移、`--marker`、`--stack-fallback`；修复 SIGTERM 排空/截断栈 panic/32 位未知 syscall 报错/`--stack` 内存泄漏；`--jstack` ART 帧复验 |
| v1.3.2（2026-12-17） | uid-range isolated tracing（`-u <uid>,99000-99099` / `--iso`）；移除无效的 `--follow-child` |
| v1.2.0（2026-12-17） | isolated-uid tracing & id ranges |
| v1.1.1（2026-12-17） | `sys_exit` ret 修复 |
| v1.1.0（2026-12-03） | 数值参数过滤（`eq:/gt:/lt:`）+ 修正 gt/lt 语义；16 项真机回归全 PASS |
| v1.0.0（2026-12-03） | 首个发布版；syscall/栈/uprobe/32 位/IL2CPP/断点/RPC 全量验证 |

> 产物名与 artifact 名（`stackplz-mystic`）是 stackplz 自身的构建命名，与内核改名无关。

## 致谢

- 上游：[SeeFlowerX/stackplz](https://github.com/SeeFlowerX/stackplz)
- 解栈库：[SeeFlowerX/unwinddaemon](https://github.com/SeeFlowerX/unwinddaemon)
- 内核：[scllqk/Mystic-Kernel](https://github.com/scllqk/Mystic-Kernel)（基于 myzanori/Mystic-Kernel 的分支，
  uname 为 `4.19.325-perf-kebab-scllqk+`）
- 参考：eCapture、Simpleperf、Tracee、bpftrace
