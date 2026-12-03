# stackplz

stackplz是一款基于eBPF的堆栈追踪工具，仅适用于Android平台（开发板+Docker也支持）

特性：

- 支持arm64 syscall trace，可以打印参数、调用栈、寄存器
    - 参数结果包括详细的结构体信息，类似于strace
- 支持对64位用户态动态库进行uprobe hook，可以打印参数、调用栈、寄存器
- 支持硬件断点功能，可以打印调用栈、寄存器
- 支持按线程名黑名单、白名单过滤
- 支持pid和tid的黑名单、白名单过滤
- 支持追踪fork产生的进程

要求：

- root权限，系统内核版本5.10+（可在设置中查看或执行`uname -r`查看）

常有人问什么设备适合，推荐如下（偏贵的设备就不推荐了）：

| 型号 | 代号 | 版本 | 说明 | 推荐度 |
| :- | :- | :- | :- | :- |
| Pixel 6 | oriole | 5.10 | 官方出品 | ** |
| Redmi Note 11T Pro | xaga | 5.10 | 略过时 | ** |
| Redmi Note 12R | sky | 5.10 | 性价比 | *** |
| Redmi Note 12 | topaz | 5.15 | 4G海外版 | * |
| Redmi Note 12 Turbo | marble | 5.10 | 略贵 | * |
| Redmi Note 13 | gold | 5.10 | 新出不贵 | ** |

其他环境方案：

- arm开发板刷安卓，5.10+内核
- arm开发板 + Docker + ReDroid，5.10+内核
- M1/M2 + 安卓官方arm64模拟器，5.10+内核

# 使用

从Releases或者Github Action下载最新预编译好的二进制文件即可

1. 推送到手机的`/data/local/tmp`目录下，添加可执行权限即可

```bash
adb push stackplz /data/local/tmp
adb shell
su
chmod +x /data/local/tmp/stackplz
```

2. 每次使用新版本时需要释放库文件（会同时释放 `libstackplz.so` 和 `libstackplz10.so`），请使用下面的命令

```bash
cd /data/local/tmp && ./stackplz --prepare
```

## 2. 选项说明

共 59 个选项（`./stackplz --help` 可查看完整列表）：

| 选项 | 简写 | 默认 | 说明 |
| :- | :- | :- | :- |
| `--prepare` |  | `false` | prepare libs |
| `--sdk-int` |  | `0` | android os sdk int, optional |
| `--name` | `-n` | 空 | must set uid or package name |
| `--uid` | `-u` | 空 | uid white list |
| `--pid` | `-p` | 空 | pid white list |
| `--tid` | `-t` | 空 | tid white list |
| `--no-uid` |  | 空 | uid black list |
| `--no-pid` |  | 空 | pid black list |
| `--no-tid` |  | 空 | tid black list |
| `--tname` |  | 空 | thread name white list |
| `--no-tname` |  | 空 | thread name black list |
| `--filter` | `-f` | 空 | arg filter rule |
| `--kill` |  | 空 | send signal when hit uprobe hook, e.g. SIGSTOP/SIGABRT/SIGTRAP/... |
| `--tkill` |  | 空 | send signal to thread when hit uprobe hook, e.g. SIGSTOP/SIGABRT/SIGTRAP/... |
| `--auto` |  | `false` | auto resume when use --kill SIGSTOP |
| `--full-tname` |  | `false` | disable default thread name black list |
| `--libdirs` |  | 空 | lib dirs, library directory path or apk path |
| `--jstack` |  | `false` | parse java stack via StackPlzV2 (ART frames) |
| `--rpc` |  | `false` | enable rpc |
| `--rpc-path` |  | `127.0.0.1:41718` | rpc path, default 127.0.0.1:41718 |
| `--brk` |  | 空 | set hardware breakpoint address |
| `--brk-pid` |  | `-1` | set hardware breakpoint pid |
| `--brk-lib` |  | 空 | as library base address |
| `--brk-len` |  | `4` | hardware breakpoint length, default 4, support [1, 8] |
| `--brk-limit` |  | `1000` | auto disable breakpoint after N hits (0 = unlimited) |
| `--buffer` | `-b` | `8` | perf cache buffer size, default 8M |
| `--maxop` |  | `64` | max operation count for uprobe, at least 192 for string array |
| `--mstack` |  | `false` | manual parse stack |
| `--stack` |  | `false` | enable unwindstack |
| `--stack-size` |  | `8192` | stack dump size, default 8192 bytes, max 65528 bytes |
| `--regs` |  | `false` | show regs |
| `--getoff` |  | `false` | try get pc and lr offset |
| `--debug` | `-d` | `false` | enable debug logging |
| `--quiet` | `-q` | `false` | wont logging to terminal when used |
| `--proc` |  | `false` | track process events (fork/mmap/exit) for every process; heavy, can wedge old kernels |
| `--no-exit` |  | `false` | do not load/attach syscall exit programs (return values unavailable) |
| `--no-user-read` |  | `false` | do not read user memory (strings/buffers left empty); required on kernels where bpf_probe_read on user addresses wedges the system |
| `--max-stage` |  | `0` | diagnostic gate: BPF returns early past this stage number (0 = unlimited); used to bisect the path that wedges the kernel |
| `--probe-level` |  | `0` | bisect level: 1=filter only, 2=parse args but no submit |
| `--probe-only` |  | `false` | attach BPF but only count calls (no parsing, no events); for isolating kernel stability |
| `--syscall-mode` |  | `raw` | how to hook syscalls: raw (raw_tracepoint, default; fast) or kprobe (per-syscall; VERY slow to load on this kernel) |
| `--color` |  | `false` | enable color for log file |
| `--json` | `-j` | `false` | log event as json format |
| `--out` | `-o` | 空 | save the log to file |
| `--dump` |  | 空 | save perf data to file |
| `--parse` |  | 空 | parse perf data as json or readable format |
| `--lib` | `-l` | `libc.so` | lib name or lib full path, default is libc.so |
| `--point` | `-w` | 空 | hook point config, e.g. strstr+0x0[str,str] write[int,buf:128,int] |
| `--reg` |  | 空 | get the offset of reg |
| `--dumpret` |  | `false` | dump ret offset for symbol |
| `--dumphex` |  | `false` | dump buffer as hex |
| `--showpc` |  | `false` | show origin pc register value |
| `--showtime` |  | `false` | show event boot time info |
| `--showuid` |  | `false` | show process uid info |
| `--nocheck` |  | `false` | disable check for bpf |
| `--btf` |  | `false` | declare BTF enabled |
| `--syscall` | `-s` | 空 | filter syscalls |
| `--no-syscall` |  | 空 | syscall black list, max 20 |
| `--config` | `-c` | 空 | hook config file |

### 2.1 参数过滤规则（`-f/--filter`）

过滤规则作用于**参数名**：即 `-w` 表达式里以 `f0`、`f1` 命名的参数（与上游一致），
未按此命名的参数不受 `-f` 影响。

| 规则 | 示例 | 说明 |
| :- | :- | :- |
| w/white | w:/sbin/su | 字符串白名单，过滤以 `/sbin/su` 开头的内容，最多 256 字节 |
| b/black | b:/sbin/su | 字符串黑名单，过滤以 `/sbin/su` 开头的内容，最多 256 字节 |
| bx/bufhex | bx:73ea68 | buffer 数据白名单，过滤 16 进制以 `73ea68` 开头的内容，最多比较 8 字节 |
| eq/equal | eq:0x748a484d2c | 寄存器值白名单，过滤寄存器值等于 `0x748a484d2c` 的内容 |

### 2.2 解栈库与 `--sdk-int`

包内自带两份解栈库：

| 库 | 目标 | 说明 |
| :- | :- | :- |
| `preload_libs/libstackplz.so` | Android 11+（API 30+） | 默认使用，NDK r25b + `ANDROID_PLATFORM=android-30` 构建 |
| `preload_libs/libstackplz10.so` | Android 10 及以下（API ≤ 29） | 以 `ANDROID_PLATFORM=android-29` 单独构建，ABI 与上面不兼容，不能混用 |

`--sdk-int` 为 0 时自动读取 `ro.build.version.sdk`；启动时若 `sdk-int <= 29`，
会自动把 `libstackplz10.so` 覆盖为 `libstackplz.so` 再注入（`pickLibForSdk`）。
包里缺少对应库时打印明确告警，不会静默用错库。

> 注意：切换是**覆盖式**的——跑过一次 `--sdk-int<=29` 后，目录里的
> `libstackplz.so` 已变成 10 版本；切回高版本设备前重新 `--prepare` 即可恢复。

本仓库只提供 **arm64** 构建（与上游 Release 一致）。armv7 目标需要另行移植
aarch32 的 syscall 表与结构体布局，且必须有 32 位设备验证，当前不提供。

参数类型方面，内置 syscall 表（aarch64 306 条 / aarch32 397 条）与上游逐条一致
（名称、参数名、参数类型均无差异），并已补齐上游的 UTF-16 相关类型：

| 类型 | 用法 | 状态 |
|---|---|---|
| `string16` / `str16` | `-c` 配置或 `-w` 里声明为 UTF-16LE 字符串 | 真机实测（`write` 的 buf 解出 `Hi!`） |
| `il2cpp_string` | IL2CPP `String*`（64 位 +0x14 / 32 位 +0xC） | 真实 Unity 游戏实测（`il2cpp_string_chars` 解出 `Submit`，4,984 次命中） |
| `string16_array` | UTF-16 字符串数组 | 已注册，未单测 |
| `iovec_<reg>` | 寄存器化 iovec 数组（如 `iovec_x2`） | 已注册，未单测 |

`--restore-libs` 可把 `preload_libs/` 恢复成包内版本（撤销 `--sdk-int` 的覆盖式换库）。

32 位进程：已实测可用。这台机器的内核是 64 位，ARM32 应用走 compat 路径、
调用号与 arm64 不同（`write=4`、`openat=322`）；`-p` 指向 32 位进程时自动切到
内置 aarch32 表，`sp` 从 `regs[13]` 读取。

- 实测样本：Unity IL2CPP 游戏 `io.backtrace.asterax`（仅 armeabi-v7a）
  → 12,877 条 `openat/write` 事件，`SP/LR/PC` 均为合法 32 位地址。
- **限制**：该内核不支持在 32 位进程上创建 uprobe
  （`perf_uprobe ... operation not supported`），32 位 App 的函数级 hook 不可用，
  只能做 syscall 级追踪；64 位进程的 uprobe 正常。
- `--force-arch32` 为调试开关：在 64 位进程上强制走 32 位分支，用于验证
  ARM32 数据布局（因为 32 位 uprobe 被内核禁用）。
- 32 位**内核**（armv7 设备）需要另一份静态偏移表，本仓库不提供。

### 2.3 内核地址硬件断点

`--brk` 的地址以 `0xffffff` 开头时按内核地址处理（`mconfig.BrkKernel`）。

arm64 内核明确禁止**按进程**挂内核断点（`hw_breakpoint_arch_parse`：
`EL1 && bp->hw.target -> -EINVAL`），所以内核断点必须全系统安装：
本实现会遍历 `/sys/devices/system/cpu/online`，逐 CPU 用 `pid=-1`
打开 perf event，并在每个 CPU 的 ring buffer 上消费记录。
此时 `--brk-pid` 会被忽略（日志里会说明）。

读取内核符号地址需要先 `echo 0 > /proc/sys/kernel/kptr_restrict`
（`kptr_restrict=2` 时连 root 也只能看到 0）：

```bash
echo 0 > /proc/sys/kernel/kptr_restrict
grep -w '__arm64_sys_openat' /proc/kallsyms
./stackplz --brk 0xffffff98e870536c:x --brk-limit 1
```

示例输出：

```
BRK	kernel hw breakpoint installed: addr=0xffffff98e870536c type=4 len=4 cpus=8 limit=1
[16175|16175|cat] brk addr=0xffffff98e870536c pc=0x7d0e6f079c sp=0x7ff562c800 lr=0x7d0e6a9158
BRK	达到命中上限 1，已自动关闭断点
```

内核函数触发频率通常极高，请务必配合 `--brk-limit`，并优先选 cold syscall 试点。

## 3. 命令示意

3.1 **追踪syscall**

```bash
./stackplz -n com.starbucks.cn --syscall connect,sendto,recvfrom -o tmp.log --dumphex
```

![](./images/Snipaste_2023-07-22_21-17-17.png)

> 自定义syscall参数类型

受限于代码结构，暂时采取了一种迂回的方法

即，在uprobe的写法下，末尾加上`s/ss`，即可转为hook syscall，两个s表示syscall退出时也同样读取结构体的详细数据

常规类型末尾的x表示输出为hex

```bash
./stackplz -n com.termux -w writev[int,ptr,intx]s
./stackplz -n com.termux -w writev[ptrx,buf,ptrx]ss --dumphex --color
```

关于syscall名，请查阅[Linux kernel syscall tables](https://syscalls.mebeim.net/?table=arm64/64/aarch64/v6.2)

3.2 **追踪libc的open**

注：默认设定的库是`/apex/com.android.runtime/lib64/bionic/libc.so`，要自定义请使用`--lib`指定

```bash
./stackplz -n com.starbucks.cn --point strstr[str,str] --point open[str,int] -o tmp.log
```

![](./images/Snipaste_2023-07-22_21-21-33.png)

3.3 通过**指定包名**，对`libnative-lib.so`的`_Z5func1v`符号处下执行断点，并打印堆栈

```bash
./stackplz --brk-pid `pidof com.sfx.ebpf` --brk 0xf3a4:x --brk-lib libnative-lib.so --stack
```

![](./images/Snipaste_2023-09-08_17-08-42.png)

3.4 在命中uprobe hook时发送信号

有时候希望在经过特定点位的时候停止进程，以便于dump内存，那么可以使用`--kill`来发送信号，示例：

```bash
./stackplz -n com.sfx.ebpf --lib libnative-lib.so -w _Z5func1v --stack --kill SIGSTOP
./stackplz -n com.starbucks.cn --syscall exit --kill SIGSTOP --stack
```

如果要恢复进程运行，可以用下面这样的命令（另起一个shell，root下执行）：

```bash
kill -SIGCONT 4326
```

3.5 **硬件断点**示例如下，支持的断点类型：`r,w,rw,x`

pid + 绝对地址

```bash
./stackplz --brk-pid `pidof com.sfx.ebpf` --brk 0x70ddfd63f0:x --stack
```

pid + 偏移 + 库文件

```bash
./stackplz --brk-pid `pidof com.sfx.ebpf` --brk 0xf3a4:x --brk-lib libnative-lib.so --stack
```

对内核中的函数下硬件断点：

**！！！注意，内核函数通常触发非常频繁，该操作可能导致设备重启，请谨慎使用，原因不明**

```bash
echo 1 > /proc/sys/kernel/kptr_restrict
cat /proc/kallsyms  | grep "T sys_"
./stackplz --brk 0xffffff93c5beb634:x --brk-pid `pidof com.sfx.ebpf` --stack
./stackplz --brk 0xffffffc0003654dc:x --brk-pid `pidof com.sfx.ebpf` --regs
```

某些时候确信数据被访问了，但是上面的命令还是没有输出，请尝试省略`--brk-pid`选项，即使用默认值`-1`

3.6 以寄存器的值作为大小读取数据、或者指定大小

```bash
./stackplz --name com.sfx.ebpf -w write[int,buf:x2,int]
./stackplz --name com.sfx.ebpf -w write[int,buf:32,int]
./stackplz --name com.sfx.ebpf -w write[int,buf:0x10,int]
```

进阶用法：

在`libc.so+0xA94E8`处下断，读取`x1`为`int`，读取`sp+0x30-0x2c`为`ptr`

```bash
./stackplz --name com.sfx.ebpf -w 0xA94E8[int:x1,ptr:sp+0x30-0x2c]
```

在`libc.so+0xA94E8`处下断，读取`x1`为`int`，读取`sp+0x30-0x2c`为`buf`，长度为`8`

```bash
./stackplz --name com.sfx.ebpf -w 0xA94E8[int:x1,buf:8:sp+0x30-0x2c]
```

```bash
.text:00000000000A94E4                 LDR             W1, [SP,#0x30+var_2C]
.text:00000000000A94E8                 MOV             W20, W0
```

按默认顺序读取，以及按指定寄存器读取，下面的示例中两个方式输出结果相反：

```bash
./stackplz --name com.sfx.ebpf -w 0xA94E8[int,int]
./stackplz --name com.sfx.ebpf -w 0xA94E8[int:x1,int:x0]
```

在`call_constructors`处获取`soinfo`内容

```bash
# 打印名称和完整路径
./stackplz -n com.coolapk.market -l linker64 -w __dl__ZN6soinfo17call_constructorsEv[ptr,str.f0:x0+409,str:x0+448.] -f w:libjiagu
./stackplz -n com.coolapk.market -l linker64 -w __dl__ZN6soinfo17call_constructorsEv[ptr,std.f0:x0+408,std:x0+432] -f w:libjiagu
# 将 init_array_count_ 和 init_array_ 内容打印出来 
./stackplz -n com.coolapk.market -l linker64 -w __dl__ZN6soinfo17call_constructorsEv[ptr,std.f0:x0+408,*int:x0+160,ptr_arr:6:x0+152.] -f w:libjiagu --dumphex --color
```

偏移说明如下，这些偏移可以根据`call_constructors get_realpath get_soname`得到：

- 408 -> std::string soname_;
- 432 -> std::string realpath_;
- 152 -> linker_ctor_function_t* init_array_;
- 160 -> size_t init_array_count_;

3.8 按分组批量追踪进程

追踪全部APP类型的进程，但是排除一个特定的uid：

```bash
./stackplz -n app --no-uid 10084 --point open[str,int] -o tmp.log
```

同时追踪一个APP和（所有）isolated进程：

```bash
./stackplz -n com.starbucks.cn,iso --syscall openat -o tmp.log
```

可选的进程分组如下：

- root
- system
- shell
- app
- iso

3.9 按分组批量追踪syscall

```bash
./stackplz -n com.xingin.xhs -s %file,%net --no-syscall openat,recvfrom
```

可选的syscall分组如下：

- all
    - trace all syscall
- %attr
    - setxattr,lsetxattr,fsetxattr
    - getxattr,lgetxattr,fgetxattr
    - listxattr,llistxattr,flistxattr
    - removexattr,lremovexattr,fremovexattr
- %file
    - openat,openat2,faccessat,faccessat2,mknodat,mkdirat
    - unlinkat,symlinkat,linkat,renameat,renameat2,readlinkat
    - chdir,fchdir,chroot,fchmod,fchmodat,fchownat,fchown
- %exec
    - execve,execveat
- %clone
    - clone,clone3
- %process
    - clone,clone3
    - execve,execveat
    - wait4,waitid
    - exit,exit_group,rt_sigqueueinfo
    - pidfd_send_signal,pidfd_open,pidfd_getfd
- %net
    - socket,socketpair
    - bind,listen,accept,connect
    - getsockname,getpeername,setsockopt,getsockopt
    - sendto,recvfrom,sendmsg,recvmsg
    - shutdown,recvmmsg,sendmmsg,accept4
- %signal
    - sigaltstack
    - rt_sigsuspend,rt_sigaction,rt_sigprocmask,rt_sigpending
    - rt_sigtimedwait,rt_sigqueueinfo,rt_sigreturn,rt_tgsigqueueinfo
- %kill
    - kill,tkill,tgkill
- %exit
    - exit,exit_group
- %dup
    - dup,dup3
- %epoll
    - epoll_create1,epoll_ctl,epoll_pwait,epoll_pwait2
- %stat
    - statfs,fstatfs,newfstatat,fstat,statx

3.10 应用过滤规则

黑白名单：

```bash
./stackplz -n com.starbucks.cn -s openat:f0.f1.f2 -f w:/system -f w:/dev -f b:/system/lib64 -o tmp.log
```

LR比较，需要提前计算用于比较的值：

```bash
./stackplz -n com.chinarainbow.tft -w memcpy[ptr,ptr,int,ptr.f0:lr] -f eq:0x748a484d2c --stack --kill SIGSTOP
```

3.11 支持远程硬件断点，frida联动

- server 监听命令 `./stackplz --rpc --stack`
- client frida脚本参考 [frida_hw_brk.js](./frida_hw_brk.js)
- 端口可以通过`--rpc-path`修改，默认`127.0.0.1:41718`

协议（TCP）：请求/响应均为 **4 字节小端长度 + JSON**，连接可复用。

请求字段：

| 字段 | 类型 | 说明 |
| :- | :- | :- |
| `brk_pid` | int | 目标 pid |
| `brk_addr` | string | 断点地址，支持 `0x` 前缀；`0xffffff...` 自动按内核地址处理 |
| `brk_type` | string | `r` / `w` / `rw` / `x` |
| `brk_len` | int | 执行断点必须 4；`r`/`w`/`rw` 取 1/2/4/8 |
| `brk_kernel` | bool | 可选，显式声明内核地址（不传时按地址前缀自动判断） |

响应：`{"status":"ok","msg":"register breakpoint success"}` 或 `{"status":"error","msg":"..."}`。

仓库自带一个只依赖标准库的客户端：

```bash
python3 tools/rpc_client.py --pid 1234 --addr 0x70ddfd63f0 --type x
python3 tools/rpc_client.py --pid 1234 --addr 0xffffff93c5beb634 --type x --kernel
```

用其他方式发 socket 也可以，按上面的协议自行实现。

3.12 `-c/--config`配置文件

配置文件具体使用方式请查看[配置文件文档](./docs/CONFIG.md)：

---

使用提示：

- `--showtime` 输出事件发生的时间
    - 因为日志中的顺序和实际发生顺序不完全一致
    - 如果要精确发生顺序，请使用该选项
- `--showuid` 输出触发事件的进程的uid
    - 在大范围追踪的时候建议使用
- 可以用`--name`指定包名，用`--uid`指定进程所属uid，用`--pid`指定进程
- 默认hook的库是`/apex/com.android.runtime/lib64/bionic/libc.so`，可以只提供符号进行hook
- hook目标加载的库时，默认在对应的库目录搜索，所以可以直接指定库名而不需要完整路径
    - 例如 `/data/app/~~t-iSPdaqQLZBOa9bm4keLA==/com.sfx.ebpf-C_ceI-EXetM4Ma7GVPORow==/lib/arm64`
- 如果要hook的库无法被自动检索到，请提供在内存中加载的完整路径
    - 最准确的做法是当程序运行时，查看程序的`/proc/{pid}/maps`内容，这里的路径是啥就是啥
- hook动态库请使用`--point/-w`，可设置多个，语法是{符号/基址偏移}{+符号偏移}{[参数类型,参数类型...]}
    - --point _Z5func1v
    - --point strstr[str,str] --point open[str,int]
    - --point write[int,buf:64]
    - --point 0x9542c[str,str]
    - --point strstr+0x4[str,str]
- hook syscall需要指定`--syscall/-s`选项，多个syscall请使用`,`隔开
    - --syscall openat
- 特别的，指定为`all`表示追踪全部syscall
    - --syscall all
- **特别说明**，很多结果是`0xffffff9c`这样的结果，其实是`int`，但是目前没有专门转换
- 注意，本项目中syscall的返回值通常是**errno**，与libc的函数返回结果不一定一致
- `--dumphex`表示将数据打印为hexdump，否则将记录为`ascii + hex`的形式
- 输出到日志文件添加`-o/--out tmp.log`，只输出到日志，不输出到终端再加一个`--quiet`即可

**注意**，默认屏蔽下列线程，原因是它们属于渲染相关的线程，会触发大量的syscall调用

如果有需求追踪下列线程，请手动修改源码去除限制，重新编译使用

- RenderThread
- FinalizerDaemon
- RxCachedThreadS
- mali-cmar-backe
- mali-utility-wo
- mali-mem-purge
- mali-hist-dump
- mali-event-hand
- hwuiTask0
- hwuiTask1
- NDK MediaCodec_

更多用法，请通过`-h/--help`查看：

- `/data/local/tmp/stackplz -h`

# 编译

可参考[workflow](.github/workflows/build.yml)或查看[编译文档](./docs/BUILD.md)：

# Q & A

1. `preload_libs`里面的库怎么编译的？

参见：[unwinddaemon](https://github.com/SeeFlowerX/unwinddaemon)

2. perf event ring buffer full, dropped 9 samples

使用`-b/-buffer`设置每个CPU的缓冲区大小，默认为`8M`，如果出现数据丢失的情况，请适当增加这个值，直到不再出现数据丢失的情况

命令示意如下：

```bash
./stackplz -n com.starbucks.cn -b 32 --syscall all -o tmp.log
```

一味增大缓冲区大小也可能带来新的问题，比如分配失败，这个时候建议尽可能清理正在运行的进程

> failed to create perf ring for CPU 0: can't mmap: cannot allocate memory

3. 通过符号hook确定调用了但是不输出信息？

某些符号存在多种实现（或者重定位？），这个时候需要指定具体使用的符号或者偏移

例如`strchr`可能实际使用的是`__strchr_aarch64`，这个时候应该指定`__strchr_aarch64`而不是`strchr`

```bash
coral:/data/local/tmp # readelf -s /apex/com.android.runtime/lib64/bionic/libc.so | grep strchr
   868: 00000000000b9f00    32 GNU_IFUNC GLOBAL DEFAULT   14 strchrnul
   869: 00000000000b9ee0    32 GNU_IFUNC GLOBAL DEFAULT   14 strchr
  1349: 000000000007bcf8    68 FUNC    GLOBAL DEFAULT   14 __strchr_chk
   689: 000000000004a8c0   132 FUNC    LOCAL  HIDDEN    14 __strchrnul_aarch64_mte
   692: 000000000004a980   172 FUNC    LOCAL  HIDDEN    14 __strchrnul_aarch64
   695: 000000000004aa40   160 FUNC    LOCAL  HIDDEN    14 __strchr_aarch64_mte
   698: 000000000004ab00   204 FUNC    LOCAL  HIDDEN    14 __strchr_aarch64
  5143: 00000000000b9ee0    32 FUNC    LOCAL  HIDDEN    14 strchr_resolver
  5144: 00000000000b9f00    32 FUNC    LOCAL  HIDDEN    14 strchrnul_resolver
  5550: 00000000000b9ee0    32 GNU_IFUNC GLOBAL DEFAULT   14 strchr
  6253: 000000000007bcf8    68 FUNC    GLOBAL DEFAULT   14 __strchr_chk
  6853: 00000000000b9f00    32 GNU_IFUNC GLOBAL DEFAULT   14 strchrnul
```

如图，可以看到直接调用了`__strchr_aarch64`而不是经过`strchr`再去调用`__strchr_aarch64`

![](./images/Snipaste_2022-11-13_14-19-38.png)

# 文章

个人碎碎念太多，有关stackplz文章就不同步到本项目了，请移步博客查看：

- [eBPF on Android之stackplz从0到1](https://blog.seeflower.dev/archives/176/)
- [eBPF on Android之stackplz从0到1（补充）手机为何重启](https://blog.seeflower.dev/archives/177/)
- [基于eBPF的安卓逆向辅助工具——stackplz](https://blog.seeflower.dev/archives/269/)

之前针对syscall追踪并获取参数单独开了一个项目，整体结构更简单，没有interface，有兴趣请移步[estrace](https://github.com/SeeFlowerX/estrace)

不过目前`estrace`的全部功能已经在stackplz中实现，不日将存档

# 4.19 内核适配

在 `kernel414` 基础上完成了 Android 4.19 / arm64 的适配，走 `raw_tracepoint/sys_enter`，不依赖 `CONFIG_FTRACE_SYSCALLS`。

改动清单、验证方法和真机字段偏移见 [PATCHES_FOR_4.19.md](PATCHES_FOR_4.19.md)；内容包括：

- 自写 `src/vmlinux_419.h`（真机逐字节验算，含 OnePlus 源码树与运行内核的偏移漂移）
- `bpf_probe_read_user/_kernel` → `bpf_probe_read`
- 4.19 verifier 限制：单函数 4096 条指令、无变量界循环，`utils.h` 改为 `#pragma unroll` + `__noinline`
- `bpf_send_signal` 不可用（内核无此 helper），`--kill/--signal` 在 4.19 上不可用

# Ref

本项目参考了以下项目和文章：

- [eCapture(旁观者)](https://github.com/ehids/ecapture)
- [定制bcc/ebpf在android平台上实现基于dwarf的用户态栈回溯](https://bbs.pediy.com/thread-274546.htm)
- [Simpleperf](https://android.googlesource.com/platform/system/extras/+/master/simpleperf/doc/README.md)
- [Tracee](https://github.com/aquasecurity/tracee)
- [bpftrace](https://github.com/iovisor/bpftrace)