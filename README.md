# stackplz v1.5.0（私有仓库 · OnePlus 8T / 4.19 适配版）

基于 [SeeFlowerX/stackplz](https://github.com/SeeFlowerX/stackplz) 的 eBPF syscall / uprobe / 调用栈追踪工具。本仓库是面向 **OnePlus 8T（SM8250 / kona）、Android 14、`4.19.325-perf-kebab-scllqk+`** 的私有适配版（BakaSU 35299 / SUSFS 2.4.0），只描述 **v1.5.0** 的功能与使用。

- Release：[v1.5.0](https://github.com/scllqk/stackplz-4.19/releases/tag/v1.5.0)（私有仓库，仅协作者可见）
- 资产：`stackplz`（arm64 单文件，内嵌 BPF 对象与解栈库），sha256 `b5f49950d7bfcd563ad8296c03358f7477a59dd19555ba441e6b6323400696c4`
- 校验文件：`SHA256SUMS`
- 目标内核：4.19 arm64 静态偏移布局；其他 4.19 内核需重新取偏移

---

## 1. 部署与准备

```bash
# 设备保持唤醒（休眠会让 BPF 加载卡住）
adb shell input keyevent KEYCODE_WAKEUP
adb shell svc power stayon true

# 推送 release 资产（资产名就是 stackplz）
adb push stackplz /data/local/tmp/stackplz
adb shell su -c 'chmod 755 /data/local/tmp/stackplz'

# 首次运行或升级后释放内嵌解栈库
adb shell su -c 'cd /data/local/tmp && ./stackplz --prepare'
```

`--restore-libs` 只重放 `preload_libs/`，用于撤销 `--sdk-int` 的换库覆盖。

---

## 2. v1.5.0 功能总览

| 功能 | 说明 |
|---|---|
| syscall 追踪 | aarch64 306 条 / aarch32 397 条 syscall 表；参数、返回值、结构体展开；`-s all` 全量追踪 |
| uprobe | 按库名/符号/偏移挂函数 hook，支持字符串、UTF-16、IL2CPP、iovec、buffer 等参数类型 |
| 32 位自动识别 | `-p`/`-n`/`-u` 依据 ELF class 或 `primaryCpuAbi` 自动切 aarch32 表；`--iso` 扫描 isolated 进程；混合架构明确报错 |
| 反调试预设 | `-s %antidebug` 一次挂常用反调试/反注入 syscall（38 条），可与 `-s %net` 等组合 |
| 参数过滤 | `w:`/`b:` 字符串前缀白/黑名单，`eq:`/`gt:`/`lt:` 数值比较，作用于 `f0/f1/...` |
| 原生栈 `--stack` | StackPlzV2 远程解栈；`--getoff` 给 pc/lr 算模块偏移；无 FP 代码自动走 `--stack-fallback` 栈扫描 |
| `--jstack` | 对齐上游：SIGSTOP 冻结目标后远程解栈，输出 native 栈 + ART/JIT/Dex 帧；200ms 合并 SIGCONT 避免多线程抢跑 |
| 硬件断点 `--brk` | 用户地址（`--brk-pid`）或内核地址（全 CPU）；支持 `lib.so+0xoff[:type]` 表达式、`w` 写监视点 |
| 离线聚合 `--summary` | frames/stacks、ret/errno、enter→exit 耗时、pid/tid/comm 分组、时间桶、JSON 输出、基线 diff |
| 配置反推 `--summary-export-config` | 从日志导出观察到的 `-s` 清单与文件段 `--brk` 候选（仅建议，不生成完整 `-c`） |
| maps 快照 | `--maps-out` 写 start/close 两阶段 `/proc/<pid>/maps`；`--summary-maps` 离线还原匿名/VMP 地址 |
| `--mem-stats` | 周期性输出 Go heap + smaps_rollup 诊断到 stderr，定位 `--stack` RSS 高水位 |
| 单实例锁 | `--lock-file` 默认 `/data/local/tmp/.stackplz.lock`，flock 防两个 tracer 抢 raw tracepoint |
| 就绪文件 | `--ready-file` 在模块启动后原子写 ready JSON，脚本用它同步拉起目标 |
| RPC | `--rpc` 设备端服务，配套 `tools/rpc_client.py` 注册/查询断点 |

---

## 3. 快速开始

```bash
# 跟踪指定 pid 的 openat
adb shell su -c 'cd /data/local/tmp && ./stackplz -p 1234 -s openat'

# 按包名 / uid / 线程名
adb shell su -c 'cd /data/local/tmp && ./stackplz -n com.example.app -s openat,write'
adb shell su -c 'cd /data/local/tmp && ./stackplz -u 10161 -s %antidebug'
adb shell su -c 'cd /data/local/tmp && ./stackplz -t 1234 -s openat'

# JSON 日志（离线 --summary 首选）
adb shell su -c 'cd /data/local/tmp && ./stackplz -p 1234 -s openat --stack --getoff -j -o trace.log'
```

启动到真正 attach 需要约 5–15s。脚本应先轮询 `--ready-file`，出现 JSON 后再放流量或拉起目标：

```bash
./stackplz -p <pid> -s openat --ready-file /data/local/tmp/ready.json -j -o trace.log &
while [ ! -s /data/local/tmp/ready.json ]; do sleep 0.2; done
```

---

## 4. syscall / uprobe / 配置

```bash
# syscall（逗号分隔；all 表示全部）
./stackplz -p <pid> -s openat,read,write
./stackplz -p <pid> -s %antidebug,%net
./stackplz -p <pid> -s all

# uprobe：库 + 符号/偏移 + 参数类型
./stackplz -p <pid> -l libc.so -w 'open[str,int]'
./stackplz -p <pid> -l libc.so -w 'write[int,buf:32,int]' --dumphex --color
./stackplz -p <pid> -l libc.so -w 'read[int,buf:x2,int]'   # 寄存器值作为长度
./stackplz -p <pid> -l libil2cpp.so -w 'il2cpp_string_chars[il2cpp_string]'

# 自定义配置
./stackplz -p <pid> -c /data/local/tmp/cfg.json
```

参数过滤写在 syscall 名后，作用于参数索引 `f0/f1/...`：

```bash
./stackplz -p <pid> -s 'openat:f0' -f w:/proc/self/maps
./stackplz -p <pid> -s 'mprotect:f0.f1' -f gt:0x100000 -f lt:0x130000
```

`-s` 是单值逗号分隔，`-s a -s b` 只生效最后一个。32 位 syscall 名用 aarch32 表名（`mmap2`、`fstatat64`）；显式写 `mmap` 会干净报错，`%antidebug` 会自动别名。

---

## 5. 32 位与 isolated

```bash
# 32 位目标自动切表（日志：arch auto: 32-bit target detected (...) -> aarch32 syscall table）
./stackplz -p <32位pid> -s %antidebug
./stackplz -n com.google.android.webview -s openat
./stackplz -u 10161 -s openat

# isolated service（uid 90000-99999）
./stackplz --iso -s %antidebug --stack
./stackplz -u 99000-99099 -s openat

# 调试：强制 aarch32 表
./stackplz -p <pid> -s openat --force-arch32
```

`--iso` 会扫描运行中 isolated 进程的 ELF class：全 32 自动切表、全 64 保持；同一轮若同时存在 32/64 isolated 进程会报错，要求 `--force-arch32` 或用 `-u/-p` 收窄（`Error: mixed 32/64-bit isolated processes detected ...`）。

**边界**：本内核不支持对 32 位进程创建 uprobe（`perf_uprobe ... operation not supported`），32 位 App 只能做 syscall 级追踪；armv7（32 位内核）不提供。

---

## 6. 原生栈与 `--jstack`

```bash
# 原生栈 + pc/lr 模块偏移
./stackplz -p <pid> -s openat --stack --getoff -j -o trace.log

# jstack：默认自动 --kill SIGSTOP --auto（冻结后解栈）
./stackplz -p <pid> -s openat --jstack -j --getoff --ready-file /data/local/tmp/j.ready

# 上游手动模式：命中后按 c 回车恢复
./stackplz -p <pid> -s openat --jstack --kill SIGSTOP --debug -j
```

`--jstack` 走 `StackPlzV2` → AndroidRemoteUnwinder，从目标 `libart.so` 的 `__jit_debug_descriptor` / `__dex_debug_descriptor` 创建 JitDebug / DexFiles，对 JIT/AOT/DEX 帧做符号化。v1.5.0 在 syscall enter 调用 `bpf_send_signal(SIGSTOP)`，用户态等目标进入停止态后再远程解栈；同一批事件用 200ms 合并窗口统一 SIGCONT，避免多线程 worker 抢跑。显式 `--kill SIGSTOP` 不带 `--auto` 时保留按 `c` 手动恢复。

第三方 App 已实测可得到 `boot.oat (art_jni_trampoline+...)`、`libart.so (nterp_helper+...)`、`.jar (java.method+...)` 帧；VMP/native-only 路径仍可能只有 `<anonymous>` / native 帧。它不是完整 `at com.xxx.Method(...)` managed Java 栈（那需要 ART managed unwind / LSPosed / Frida）。

`--stack-fallback` 默认开启：unwinder 对无 FP 的 VMP 代码返回 0 帧时，保守扫描 `[sp, sp+stack_size)` 找可执行段返回地址，输出 `fallback(no-fp stack scan, N candidates): #00 0x... lib.so+0x... [sp+0x...]`；`--stack-fallback-force` 可强制追加用于对照。

---

## 7. 硬件断点

```bash
# 用户地址（按 pid 自动解析 lib base）
./stackplz --brk-pid <pid> --brk 'libc.so+0xf079c:x' --stack
./stackplz --brk-pid <pid> --brk 'libexec.so+0xc4190:w' --brk-len 4 --brk-limit 1

# 绝对地址 / 内核地址
./stackplz --brk-pid <pid> --brk '0x7fe4a64500:w' --brk-len 8 --brk-limit 1
echo 0 > /proc/sys/kernel/kptr_restrict
grep -w '__arm64_sys_openat' /proc/kallsyms
./stackplz --brk 0xffffff98e870536c:x --brk-limit 1
```

`off` 是 so 的 vaddr 偏移；`:x` 执行断点、`:w` 写监视点。`--brk <lib>+0x<off>` 会按目标 `/proc/<pid>/exe` 的 ELF class 在同 basename 候选中选正确基址（解决 system_server 同时有 32/64 位 libc.so 的歧义）。内核地址断点按 CPU 逐核安装，`--brk-pid` 被忽略；热点函数务必配 `--brk-limit`。

---

## 8. 离线 `--summary` 与配置导出

```bash
# 推荐先产出 JSON 日志
./stackplz -p <pid> -s openat --stack --getoff -j -o trace.log --maps-out trace.log.maps.json

# 文本/JSON 聚合；--summary-maps 缺省自动探测 <log>.maps.json
./stackplz --summary trace.log
./stackplz --summary trace.log --summary-top 30
./stackplz --summary trace.log --summary-diff baseline.log
./stackplz --summary trace.log --summary-bucket 10
./stackplz --summary trace.log --summary-json --summary-export-config
```

`--summary` 输出：

- 总 enter/exit、时间窗、`skipped_lines` / `bad_lines` / `markers`
- syscall、LR、PC、路径参数热点；`--getoff` 时带模块偏移
- `frames`：`lib.so (symbol+off)` 聚合；`stacks`：前 3 帧签名 `leaf <- caller <- ...`
- `rets` / `errnos`：返回值与错误码分布（负值归一如 `-2 (ENOENT)`）
- `durations`：按 tid 配对 enter/exit 的 ts，count/sum/avg/p50/p95/p99/max（ns）
- `by_pid` / `by_tid` / `by_comm` 分组；`buckets` 时间桶（`offset_ms` 相对首个事件）
- `maps_snapshot` / `maps_segments`：快照补出的匿名/VMP 地址

`--summary-json` 输出纯 JSON（不混文本），包含 `diff`（基线对比）与 `export`（配置建议）。`--summary-export-config` 只导出完整 `-s` 清单（按 count 降序）与文件段 `--brk` 候选（含 source=lr/pc/hits）；匿名/未知段跳过，不生成完整 `-c`。耗时与时间桶依赖 `ts`（文本日志需 `--showtime`）。

离线模式不加载 BPF、不需要 root 或目标进程。

---

## 9. 同步、锁、maps、内存诊断

```bash
# 单实例锁（默认路径；空字符串禁用）
./stackplz -p <pid> -s openat --lock-file /data/local/tmp/.stackplz.lock

# 事件窗口标记（参数含子串时插 [MARK] 行）
./stackplz -p <pid> -s openat,read --marker /data/local/tmp/MK_ENTER

# maps 快照（start/close 两阶段）
./stackplz -p <pid> -s %antidebug --stack --getoff -j \
  -o trace.log --maps-out trace.log.maps.json

# 内存诊断（stderr）
./stackplz -u 10075 -s %antidebug --stack --mem-stats 5s
```

第二实例会在 1s 内 exit=1 并打印 holder 的 `pid/start/argv`；进程退出（含 SIGKILL）内核自动释放锁。`--maps-out` 最多记录 64 个 pid，SIGKILL 无 close 快照。`--mem-stats` 输出 `rss_kb / pss_kb / heap_alloc_kb / heap_idle_kb / heap_released_kb / lazyfree_kb / num_gc` 等字段，仅在真实追踪模式生效。

---

## 10. 常用选项（77 项，完整见 `--help`）

| 选项 | 简写 | 默认 | 说明 |
|---|---|---|---|
| `--prepare` / `--restore-libs` |  | `false` | 释放 / 重放内嵌解栈库 |
| `--sdk-int` |  | `0` | Android SDK 版本（0=自动；<=29 切 libstackplz10.so） |
| `--name` / `--uid` / `--pid` / `--tid` | `-n`/`-u`/`-p`/`-t` | 空 | 目标白名单 |
| `--no-uid` / `--no-pid` / `--no-tid` |  | 空 | 目标黑名单 |
| `--tname` / `--no-tname` |  | 空 | 线程名白/黑名单 |
| `--syscall` | `-s` | 空 | syscall 列表；`all` / `%antidebug` |
| `--point` / `--lib` | `-w`/`-l` | 空 / `libc.so` | uprobe 点位 / 目标库 |
| `--config` | `-c` | 空 | 自定义参数配置 |
| `--filter` | `-f` | 空 | `w:`/`b:`/`eq:`/`gt:`/`lt:` 参数过滤 |
| `--stack` / `--jstack` |  | `false` | 原生栈 / SIGSTOP 冻结后的 ART/JIT/Dex 栈 |
| `--regs` / `--dumphex` / `--color` |  | `false` | 寄存器 / 十六进制 / 着色 |
| `--dump` / `--parse` |  | 空 | 保存 / 回放 perf 原始记录 |
| `--json` | `-j` | `false` | JSON 行输出 |
| `--out` | `-o` | 空 | 日志文件 |
| `--ready-file` |  | 空 | 模块就绪 JSON 文件 |
| `--marker` |  | 空 | 事件窗口标记子串 |
| `--getoff` |  | `false` | pc/lr 相对模块偏移（JSON `lr_off`/`pc_off`） |
| `--stack-fallback` / `--stack-fallback-force` |  | `true`/`false` | 无 FP 栈回退 / 强制追加 |
| `--brk` / `--brk-lib` / `--brk-pid` / `--brk-len` / `--brk-limit` |  | 空/空/-1/4/1000 | 硬件断点 |
| `--kill` / `--tkill` / `--auto` |  | 空/`false` | 命中时发信号 / 自动 SIGCONT |
| `--iso` / `--force-arch32` |  | `false` | isolated 追踪 / 强制 aarch32 表 |
| `--lock-file` |  | `/data/local/tmp/.stackplz.lock` | 单实例 flock 锁 |
| `--maps-out` / `--summary-maps` |  | 空 | maps 快照写出 / 离线读取 |
| `--summary` / `--summary-diff` / `--summary-top` |  | 空/空/15 | 离线聚合 / 基线对比 / 排行榜条数 |
| `--summary-json` / `--summary-bucket` |  | `false`/`0` | JSON 报告 / 时间桶(ms) |
| `--summary-export-config` |  | `false` | 导出 `-s` 清单与 `--brk` 候选 |
| `--mem-stats` |  | `0` | Go/native 周期诊断间隔（如 `5s`） |
| `--rpc` / `--rpc-path` |  | `false`/`127.0.0.1:41718` | RPC 服务 |
| `--no-exit` / `--no-user-read` |  | `false` | 不加载 exit 程序 / 不读用户内存 |
| `--probe-only` / `--probe-level` / `--max-stage` |  | `0` | 稳定性诊断闸门 |

---

## 11. 已知边界

1. 32 位进程不支持 uprobe（内核限制）；32 位 `-s` 用 aarch32 表名。
2. `--stack` 高负载长跑 RSS 高水位（60s ~130–150MB），`--mem-stats` 归因 Go 堆峰值 + 惰性回收页；`GODEBUG=madvdontneed=1` 可降到 ~100MB。
3. SIGTERM 关闭为有界排空：低负载不丢在途事件；高负载 2s 窗口外积压会丢弃并打印 `dropped N queued event(s) at shutdown`。
4. `--jstack` 是 native 栈 + ART/JIT/Dex 符号化，不是完整 managed Java 方法栈；冻结目标逐事件解栈有开销，应配合低频过滤使用。
5. `--maps-out` 只抓 start/close 两个时点，不做完整内存审计。
6. `--summary` 耗时/时间桶依赖 ts；文本日志需 `--showtime`，JSON 信息最全。
7. `--summary-export-config` 仅给建议，`--brk` 单次只接受一个表达式且需 `--brk-pid`。
8. perf ring 满时增大 `-b/--buffer`（默认 8M）；IFUNC 符号无输出时指定具体符号或偏移。

---

## 12. 构建

只在 GitHub Actions 编译（本机与 Docker 均不编）：

| workflow | 作用 |
|---|---|
| `.github/workflows/build-mystic.yml` | 主构建：BPF 对象 → 资源生成 → arm64 二进制 |
| `.github/workflows/build-unwinddaemon.yml` | 解栈库 `libstackplz.so`（导出 `StackPlzV2`） |
| `.github/workflows/kernel-offsets.yml` | 内核结构偏移探针 |

产物 artifact：`stackplz-mystic-arm64`；release 资产统一命名为 `stackplz`。

---

## 鸣谢

- 原项目：[SeeFlowerX/stackplz](https://github.com/SeeFlowerX/stackplz) —— 本工具基于其 eBPF 架构与 syscall/uprobe/栈追踪设计。
- 解栈库：[SeeFlowerX/unwinddaemon](https://github.com/SeeFlowerX/unwinddaemon) —— `StackPlzV2` / AndroidUnwinder 链路来源。
- 上游内核解栈：AOSP `system/unwinding` / libunwindstack（JitDebug、DexFiles）。
- 内核基线：[scllqk/Mystic-Kernel](https://github.com/scllqk/Mystic-Kernel)（基于 myzanori/Mystic-Kernel 分支，uname `4.19.325-perf-kebab-scllqk+`）。
- 参考实现：eCapture、Simpleperf、Tracee、bpftrace。
