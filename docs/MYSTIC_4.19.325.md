# Mystic Kernel 4.19.325 适配（OnePlus 8T / kebab）

目标内核：`scllqk/Mystic-Kernel@main`（Linux 4.19.325，CAF sm8250 kona + OPLUS），
配置取自该树的 `vendor/kona-perf_defconfig` + `build-oos16.sh` 的改动序列。
**全部编译在 GitHub Actions 完成，本地不需要内核树/交叉工具链。**

## 结构体偏移不是猜的：由内核树自己算出来

`tools/kernel_offsets/mystic_offsets_probe.c` 作为 `obj-y` 编进目标内核树，
数组落在 `.mystic_offsets` 段，`dump_offsets.py` 直接解析 ELF 读回。
因为用的是同一棵树、同一份 `.config`、同一套 `OPLUS_*` KBUILD 宏，
得到的就是运行内核的编译期布局 —— 不依赖真机、不依赖 BTF。

流程：`.github/workflows/kernel-offsets.yml` → artifact `mystic-offsets`
→ `python3 tools/kernel_offsets/gen_layout.py offsets.json > src/mystic_layout.h`

### 实测值（Mystic 4.19.325）

| 字段 | 值 | 对比：OnePlus 原厂 4.19.157 |
|---|---|---|
| `task_struct.mm` | **1528** | 1408 (+120) |
| `task_struct.group_leader` | **1768** | 1648 (+120) |
| `task_struct.thread_pid` | **1808** | 1688 (+120) |
| `task_struct.pid / tgid` | 1704 / 1708 | — |
| `task_struct.comm` | 2144 | 2024 (+120) |
| `pid.level` | 4 | 4 |
| `pid.numbers` | 80 | 80 |
| `pt_regs` regs/sp/pc/pstate/syscallno | 0/248/256/264/280 | 一致 |
| `sizeof(task_struct)` / `sizeof(pid)` | 4864 / 96 | — |

`task_struct` 整体 +120 是 OPLUS 私有字段（`OPLUS_FEATURE_TASK_CPUSTATS`、
`HEALTHINFO`、`PROCESS_RECLAIM` 等）撑出来的。这正是原手写头文件
（按 4.19.157 逐个 pad 试出来的）在 Mystic 上必然失效的原因：它把
`task->mm` 读在 1408，实际在 1528，取到的是别的字段。

`src/mystic_layout.h` 是**生成文件**，只声明 BPF 真正读的字段，每个字段
用显式 pad 钉在真实偏移上，所以任何 `CONFIG_*` / `OPLUS_*` 开关变化都不影响它 ——
内核换配置只需重跑工作流重生成。

## 内核配置核对（生成的 .config，已上传为 artifact `kernel.config`）

| 项 | 值 | 影响 |
|---|---|---|
| `CONFIG_BPF_SYSCALL` / `BPF_JIT` | y | 必需 |
| `CONFIG_BPF_EVENTS` | y | raw_tracepoint syscall trace |
| `CONFIG_KPROBES` / `KPROBE_EVENTS` | y | 内核态 probe |
| `CONFIG_UPROBE_EVENTS` | y | uprobe hook |
| `CONFIG_FRAME_POINTER` | y | 调用栈可回溯 |
| `CONFIG_DEBUG_INFO_BTF` | **n** | 无 BTF → 静态偏移路线；`ExternalBTF` 必须留空 |
| `CONFIG_GCC_PLUGIN_RANDSTRUCT` | n | 布局稳定，偏移可复现 |

## 构建

`.github/workflows/build-mystic.yml`（workflow_dispatch）：

1. 克隆 `SeeFlowerX/ebpf`、`SeeFlowerX/ebpfmanager` 并改写 go.mod 的本地 replace
2. NDK r27c 编 BPF 对象：`make MYSTIC=1 ebpf_stack ebpf_syscall ebpf_perf_mmap`
3. `make MYSTIC=1 assets`（go-bindata 打包 .o 与 preload_libs）
4. `GOARCH=arm64 GOOS=android CC=aarch64-linux-android29-clang go build`

产物：artifact `stackplz-mystic-arm64`（`bin/stackplz-mystic`）。

`MYSTIC=1` 只影响编译宏：`-DBPF_NO_PRESERVE_ACCESS_INDEX -DMYSTIC_LAYOUT`
（不再需要复刻 `K419DEFS` 里那串 CONFIG 开关）。

## 真机使用

```bash
adb push stackplz-mystic /data/local/tmp/stackplz
adb shell su -c 'chmod +x /data/local/tmp/stackplz && cd /data/local/tmp && ./stackplz --prepare'

# 4.19 无 bpf_send_signal，--kill/--signal 不可用（内核限制）
adb shell su -c 'cd /data/local/tmp && setenforce 0 && \
  ./stackplz -n com.android.settings --syscall openat -o /data/local/tmp/t.log'
```

- **SELinux 必须 Permissive**：Enforcing 下 magisk 域 `bpf()` 被静默拒绝（EACCES）。
- `LogSize` 上限 `UINT_MAX>>8`（≈16MB-1），传 16MB 直接 EINVAL 空日志。
- 配置文件里 `ExternalBTF` 保持空字符串；本内核无 BTF，填了反而加载失败。
- root 会话的 caps 要完整（APatch/KSU 按次开奖时先跑一次探针确认）。

## 内核换了怎么办

1. Actions → `kernel-offsets` → Run workflow（改 `kernel_ref`/`defconfig` 亦可）
2. 下载 `mystic-offsets`，`gen_layout.py offsets.json > src/mystic_layout.h`
3. 提交后跑 `build-mystic`

旧原厂 4.19.157 那条路线（`K419DEFS` + 手写 pad）保持不动，`make` 不带
`MYSTIC=1` 时行为不变。
