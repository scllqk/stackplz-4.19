/*
Copyright © 2022 NAME HERE <EMAIL ADDRESS>
*/
package cmd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/ioutil"
	"log"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"sort"
	"stackplz/assets"
	"stackplz/user/config"
	"stackplz/user/event"
	"stackplz/user/event_parser"
	"stackplz/user/module"
	"stackplz/user/rpc"
	"stackplz/user/util"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/exp/slices"
)

var Logger *log.Logger

// syncWriter 每次写入后 fsync，保证硬掉电/挂死时日志仍在磁盘上。
type syncWriter struct {
	f *os.File
}

func (w *syncWriter) Write(p []byte) (int, error) {
	n, err := w.f.Write(p)
	if err == nil {
		_ = w.f.Sync()
	}
	return n, err
}

func NewLogger(log_path string) *log.Logger {
	if Logger != nil {
		return Logger
	}
	// 首先根据全局设定设置日志输出
	Logger = log.New(os.Stdout, "", 0)
	if gconfig.LogFile != "" {
		_, err := os.Stat(log_path)
		if err != nil {
			if os.IsNotExist(err) {
				os.Remove(log_path)
			}
		}
		f, err := os.Create(log_path)
		if err != nil {
			Logger.Fatal(err)
			os.Exit(1)
		}
		// 每次写完立刻落盘：设备硬挂死时缓冲数据会连同目录项一起丢失，
		// 现场就再也拿不回来了（ext4 延迟分配）。诊断优先于性能。
		// 注意：fsync 文件不保证目录项持久，必须单独 fsync 父目录，
		// 否则复位后文件可能整个消失（实测踩过）。
		_ = f.Sync()
		if dir, derr := os.Open(filepath.Dir(log_path)); derr == nil {
			_ = dir.Sync()
			_ = dir.Close()
		}
		sw := &syncWriter{f: f}
		if gconfig.Quiet {
			// 直接设置 则不会输出到终端
			Logger.SetOutput(sw)
		} else {
			// 这样可以同时输出到终端
			mw := io.MultiWriter(os.Stdout, sw)
			Logger.SetOutput(mw)
		}
	}

	return Logger
}

var gconfig = config.NewGlobalConfig()
var mconfig = config.NewModuleConfig()
var jstackAutoStop bool

func init() {
	// 命令行开关必须在 mconfig 初始化后再同步，模块只能看到 mconfig
	// 默认 raw：本内核 kprobe 模式的 BPF 程序会让验证器爆炸（close 150s 未收敛，
	// openat 35s 才加载完），raw_tracepoint 1~2s 且功能等价。
	mconfig.SyscallMode = "raw"
}

// 只在 --scan-offsets 时使用：在运行内核上扫描 task_struct 真实偏移
var scanOffsets bool

var rootCmd = &cobra.Command{
	Use:               "stackplz",
	Short:             "打印堆栈信息，目前仅支持5.10+内核，出现崩溃请升级系统版本",
	Long:              "基于eBPF的堆栈追踪工具，指定目标程序的uid、库文件路径和符号即可\n\t./stackplz --name com.sfx.ebpf --syscall openat -o tmp.log --debug",
	PersistentPreRunE: persistentPreRunEFunc,
	Run:               runFunc,
}

// cobra.Command 中几个函数执行的顺序
// PersistentPreRun
// PreRun
// Run
// PostRun
// PersistentPostRun

func persistentPreRunEFunc(command *cobra.Command, args []string) error {
	// --summary 是离线日志汇总模式：不需要 root / BPF，不加载任何模块
	if gconfig.SummaryFile != "" {
		if err := runSummaryCmd(gconfig.SummaryFile, gconfig.SummaryDiff, gconfig.SummaryTop, gconfig.SummaryMaps, gconfig.SummaryJSON, gconfig.SummaryBucket, gconfig.SummaryExportConfig); err != nil {
			fmt.Fprintf(os.Stderr, "summary: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	// 在执行子命令的时候 上级命令的 PersistentPreRun/PersistentPreRunE 会先执行

	var err error

	// --jstack 是栈解析的修饰开关，单独给 --jstack 时自动带上 --stack。
	// 对齐上游：--jstack 走 StackPlzV2 远程解栈，必须冻结目标才能读到一致的
	// 栈/ART 元数据；未显式指定 --kill/--tkill 时默认 --kill SIGSTOP + --auto。
	if gconfig.JavaStack {
		gconfig.UnwindStack = true
		if gconfig.KillSignal == "" && gconfig.TKillSignal == "" {
			gconfig.KillSignal = "SIGSTOP"
			gconfig.AutoResume = true
			jstackAutoStop = true
		}
	}

	// 首先根据全局设定设置日志输出
	dir, _ := os.Getwd()
	log_path := dir + "/" + gconfig.LogFile
	if gconfig.LogFile != "" {
		_, err := os.Stat(log_path)
		if err != nil {
			if os.IsNotExist(err) {
				os.Remove(log_path)
			} else {
				fmt.Printf("stat %s failed, error:%v", log_path, err)
				os.Exit(1)
			}
		} else {
			os.Remove(log_path)
		}
	}

	// 在 init 之后各个选项的 flag 还没有初始化 到这里才初始化 所以在这里最先设置好 logger
	logger := NewLogger(log_path)
	mconfig.SetLogger(logger)
	if jstackAutoStop {
		logger.Printf("jstack: no --kill/--tkill given, auto --kill SIGSTOP --auto per event")
	}
	if !gconfig.NoCheck {
		// 先检查必要的配置
		err = util.CheckKernelConfig()
		if err != nil {
			logger.Fatalf("CheckKernelConfig failed, error:%v", err)
		}
		// detached BTF 用于 CO-RE 自检交叉校验（与 layout_map 互证）
		util.SetExternalBTF(gconfig.ExternalBTF)
		// 静态偏移必须和运行内核一致。不一致时读到的 pid/comm 全是垃圾，
		// 继续跑只会浪费时间和产生误导性结果，所以直接拒绝启动。
		if scanOffsets {
			out, serr := util.ScanOffsets()
			if serr != nil {
				logger.Fatalf("offset scan failed: %v", serr)
			}
			fmt.Printf("%s\n", out)
			os.Exit(0)
		}
		if msg, serr := util.LayoutSelfTest(); serr != nil {
			logger.Fatalf("layout self-test failed, refusing to run: %v", serr)
		} else {
			logger.Printf("%s", msg)
		}
	}
	if gconfig.ExternalBTF != "" {
		// 显式 --external-btf：detached BTF 文件（绝对路径）或内嵌资产名，
		// 绕过 4.x 默认禁用逻辑，用于用户态 CO-RE 重定位。
		mconfig.ExternalBTF = gconfig.ExternalBTF
		Logger.Printf("external BTF: %s", mconfig.ExternalBTF)
	} else if gconfig.Btf {
		mconfig.ExternalBTF = ""
	} else {
		if !util.HasEnableBTF {
			// 检查平台 判断是不是开发板
			gconfig.ExternalBTF = findBTFAssets()
			mconfig.ExternalBTF = gconfig.ExternalBTF
		} else {
			mconfig.ExternalBTF = ""
		}
	}
	// 这个操作有点耗时 内核版本符合要求的用不着检查 先不要这个操作
	// 检查符号情况 用于判断部分选项是否能启用
	// has_bpf_probe_read_user, err := findKallsymsSymbol("bpf_probe_read_user")
	// if err != nil {
	//     logger.Printf("bpf_probe_read_user err:%v", err)
	//     return err
	// }
	// if !has_bpf_probe_read_user {
	//     logger.Printf("!!! may not support for this machine, has no bpf_probe_read_user")
	// }

	// 第一步先释放用于获取堆栈信息的外部库
	exec_path, err := os.Executable()
	if err != nil {
		return fmt.Errorf("please build as executable binary, %v", err)
	}
	if gconfig.Debug {
		logger.Printf("Executable:%s", exec_path)
	}
	// 获取一次 后面用得到 免去重复获取
	exec_path = path.Dir(exec_path)
	gconfig.ExecPath = exec_path
	if gconfig.SdkInt == 0 {
		gconfig.SdkInt = GetSdkInt()
	}
	_, err = os.Stat(exec_path + "/" + "preload_libs")
	var has_restore bool = false
	if err != nil {
		if os.IsNotExist(err) {
			// 路径不存在就自动释放
			err = assets.RestoreAssets(exec_path, "preload_libs")
			if err != nil {
				return fmt.Errorf("RestoreAssets preload_libs failed, %v", err)
			}
			has_restore = true
		} else {
			// 未知异常 比如权限问题 那么直接结束
			return err
		}
	}
	if gconfig.Prepare || gconfig.RestoreLibs {
		// 认为是需要重新释放一次
		if !has_restore {
			err = assets.RestoreAssets(exec_path, "preload_libs")
			if err != nil {
				return fmt.Errorf("RestoreAssets preload_libs failed, %v", err)
			}
		}
		fmt.Println("RestoreAssets preload_libs success")
		os.Exit(0)
	}

	// Android 10 及以下用独立编译的 libstackplz10.so（与 android14 版本 ABI 不兼容）。
	// 必须放在 RestoreAssets/--prepare 之后：首次运行时库还没释放到磁盘，
	// 提前调用会 stat 不到 10 版本而静默跳过换库。
	pickLibForSdk(exec_path, logger)

	if gconfig.Rpc {
		fmt.Printf("rpc mode, listen path:%s\n", gconfig.RpcPath)
		return nil
	}

	mconfig.Parse_Idlist("UidWhitelist", gconfig.Uid)
	mconfig.Parse_Idlist("UidBlacklist", gconfig.NoUid)
	mconfig.Parse_Idlist("PidWhitelist", gconfig.Pid)
	mconfig.Parse_Idlist("PidBlacklist", gconfig.NoPid)
	mconfig.Parse_Idlist("TidWhitelist", gconfig.Tid)
	mconfig.Parse_Idlist("TidBlacklist", gconfig.NoTid)
	mconfig.Parse_Namelist("TNameWhitelist", gconfig.TName)
	mconfig.Parse_Namelist("TNameBlacklist", gconfig.NoTName)

	mconfig.Parse_ArgFilter(gconfig.ArgFilter)

	pis := util.Get_PackageInfos()
	// 根据 pid 解析进程架构、获取库文件搜索路径
	for _, process_pid := range mconfig.PidWhitelist {
		process_uid := pis.FindUidByPid(process_pid)
		is_find, info := pis.FindPackageByUid(process_uid)
		if !is_find {
			logger.Printf("can not find package for process_pid=%d", process_pid)
			continue
		}
		addLibPath(info.Name)
		// 解析maps 将maps中的路径加入搜索路径中
		search_paths, err := event.FindLibPaths(process_pid)
		if err != nil {
			return err
		}
		for _, search_path := range search_paths {
			if !slices.Contains(gconfig.LibraryDirs, search_path) {
				gconfig.LibraryDirs = append(gconfig.LibraryDirs, search_path)
			}
		}
	}
	// 根据 uid 解析进程架构、获取库文件搜索路径
	for _, pkg_uid := range mconfig.UidWhitelist {
		if pkg_uid == 0 || pkg_uid == 1000 || pkg_uid == 2000 {
			continue
		}
		// Android isolated 进程 uid 在 90000-99999（如加固壳的 IsolatedService），
		// 每次 fork 动态分配、没有对应的安装包，不能按包名解析架构。
		// 这里跳过 FindPackageByUid，避免 "can not find pkg_uid" 直接拒绝整个追踪。
		if pkg_uid >= 90000 && pkg_uid <= 99999 {
			Logger.Printf("uid=%d is an isolated uid, skip package lookup", pkg_uid)
			continue
		}
		is_find, info := pis.FindPackageByUid(pkg_uid)
		if !is_find {
			return fmt.Errorf("can not find pkg_uid=%d", pkg_uid)
		}
		addLibPath(info.Name)
		// 该 uid 已有进程在跑时，把它们的 maps 路径也加入搜索路径
		// （与 -p 分支一致；否则 uprobe 找不到 /apex 下的系统库）
		for _, pid := range FindPidsByUid(pkg_uid) {
			search_paths, err := event.FindLibPaths(pid)
			if err != nil {
				continue
			}
			for _, search_path := range search_paths {
				if !slices.Contains(gconfig.LibraryDirs, search_path) {
					gconfig.LibraryDirs = append(gconfig.LibraryDirs, search_path)
				}
			}
		}
	}
	// --iso 显式追踪 isolated uid（等价 -n iso），注入到 Name 解析流
	if gconfig.Iso && !strings.Contains(gconfig.Name, "iso") {
		if gconfig.Name == "" {
			gconfig.Name = "iso"
		} else {
			gconfig.Name = gconfig.Name + ",iso"
		}
	}
	// 根据 pkg_name 解析进程架构、获取库文件搜索路径
	pkg_names := strings.Split(gconfig.Name, ",")
	for _, pkg_name := range pkg_names {
		switch pkg_name {
		case "":
		case "root":
			mconfig.TraceGroup |= util.GROUP_ROOT
		case "system":
			mconfig.TraceGroup |= util.GROUP_SYSTEM
		case "shell":
			mconfig.TraceGroup |= util.GROUP_SHELL
		case "app":
			mconfig.TraceGroup |= util.GROUP_APP
		case "iso":
			mconfig.TraceGroup |= util.GROUP_ISO
		default:
			is_find, info := pis.FindPackageByName(pkg_name)
			if !is_find {
				return fmt.Errorf("can not find pkg_name=%s", pkg_name)
			}
			// 根据包名查找进程名 再获取库搜索路径
			pid_list := FindPidByName(pkg_name)
			for _, pkg_pid := range pid_list {
				// 解析maps 将maps中的路径加入搜索路径中
				search_paths, err := event.FindLibPaths(pkg_pid)
				if err != nil {
					return err
				}
				for _, search_path := range search_paths {
					if !slices.Contains(gconfig.LibraryDirs, search_path) {
						gconfig.LibraryDirs = append(gconfig.LibraryDirs, search_path)
					}
				}
			}
			// 对于system进程不添加uid
			mconfig.PidWhitelist = append(mconfig.PidWhitelist, pid_list...)
			if info.Uid != 1000 {
				mconfig.UidWhitelist = append(mconfig.UidWhitelist, info.Uid)
			}
			addLibPath(pkg_name)
			mconfig.PkgNamelist = append(mconfig.PkgNamelist, pkg_name)
		}
	}
	// 后面更新map的时候不影响 列表不去重也行

	mconfig.InitCommonConfig(gconfig)
	if mconfig.Arch32Err != "" {
		return fmt.Errorf("%s", mconfig.Arch32Err)
	}
	if mconfig.Arch32Forced {
		Logger.Printf("arch force: --force-arch32 -> aarch32 syscall table")
	}
	if mconfig.Arch32Reason != "" {
		Logger.Printf("arch auto: 32-bit target detected (%s) -> aarch32 syscall table", mconfig.Arch32Reason)
	}

	// 1. hook uprobe
	if len(gconfig.HookPoint) > 0 {
		err = gconfig.Parse_Libinfo(gconfig.Library, mconfig.StackUprobeConf)
		if err != nil {
			return err
		}
		err = mconfig.StackUprobeConf.Parse_HookPoint(gconfig.HookPoint)
		if err != nil {
			return err
		}
		u_syscall := mconfig.StackUprobeConf.GetSyscall()
		if u_syscall != "" {
			gconfig.SysCall = u_syscall
		}
	}

	// 3. hook config
	if len(gconfig.ConfigFiles) > 0 {
		mconfig.LoadConfig(gconfig)
	}

	// 2. hook syscall
	if err := mconfig.SysCallConf.Parse_SysWhitelist(gconfig); err != nil {
		return err
	}
	if err := mconfig.SysCallConf.Parse_SysBlacklist(gconfig.NoSysCall); err != nil {
		return err
	}

	// 4. watch breakpoint
	var brk_base uint64 = 0x0
	if gconfig.BrkLib != "" {
		if gconfig.BrkPid <= 0 {
			return errors.New("must set --brk-pid when use --brk-lib option")
		}
		lib_info, err := event.FindLibInMaps(uint32(gconfig.BrkPid), gconfig.BrkLib)
		if err != nil {
			return err
		}
		brk_base = lib_info.BaseAddr
	}

	// --brk 支持 <lib>+0x<off>[:type] 表达式（pid 取 --brk-pid；off 为 so 的 vaddr 偏移）：
	// 例：--brk-pid 1234 --brk libexec.so+0xc4190:w  （= maps 里该 so 最低映射 base + off）
	if gconfig.BrkAddr != "" && !strings.HasPrefix(gconfig.BrkAddr, "0x") && strings.Contains(gconfig.BrkAddr, "+") {
		spec := gconfig.BrkAddr
		typ := ""
		if i := strings.LastIndex(spec, ":"); i > strings.LastIndex(spec, "+") {
			typ = spec[i:]
			spec = spec[:i]
		}
		if plus := strings.LastIndex(spec, "+"); plus > 0 {
			lib := spec[:plus]
			off, perr := strconv.ParseUint(strings.TrimPrefix(spec[plus+1:], "0x"), 16, 64)
			if perr != nil {
				return fmt.Errorf("parse --brk offset %q failed: %v", spec[plus+1:], perr)
			}
			if gconfig.BrkPid <= 0 {
				return errors.New("must set --brk-pid when --brk uses <lib>+0x<off>")
			}
			lib_base, lerr := resolveLibBase(uint32(gconfig.BrkPid), lib)
			if lerr != nil {
				return fmt.Errorf("resolve --brk %s in pid %d failed: %v", lib, gconfig.BrkPid, lerr)
			}
			gconfig.BrkAddr = fmt.Sprintf("0x%x%s", lib_base+off, typ)
			Logger.Printf("brk: %s+0x%x -> 0x%x%s", lib, off, lib_base+off, typ)
		}
	}

	if gconfig.BrkAddr != "" && strings.HasPrefix(gconfig.BrkAddr, "0x") {
		if gconfig.BrkLen <= 0 || gconfig.BrkLen > 8 {
			return errors.New(fmt.Sprintf("BrkLen %d invaild, support [1, 8]", gconfig.BrkLen))
		}
		mconfig.BrkLen = gconfig.BrkLen
		mconfig.BrkPid = gconfig.BrkPid
		mconfig.BrkLimit = gconfig.BrkLimit
		infos := strings.Split(gconfig.BrkAddr, ":")
		if len(infos) > 2 {
			return errors.New(fmt.Sprintf("parse for %s failed, format invaild", gconfig.BrkAddr))
		}
		if len(infos) == 2 {
			if infos[1] == "r" {
				mconfig.BrkType = util.HW_BREAKPOINT_R
			} else if infos[1] == "w" {
				mconfig.BrkType = util.HW_BREAKPOINT_W
			} else if infos[1] == "x" {
				mconfig.BrkType = util.HW_BREAKPOINT_X
			} else if infos[1] == "rw" {
				mconfig.BrkType = util.HW_BREAKPOINT_RW
			} else {
				return errors.New(fmt.Sprintf("parse BrkType for %s failed, choose:r,w,x,rw", infos[1]))
			}
		} else {
			mconfig.BrkType = util.HW_BREAKPOINT_X
		}
		addr, err := strconv.ParseUint(strings.TrimPrefix(infos[0], "0x"), 16, 64)
		if err != nil {
			return errors.New(fmt.Sprintf("parse for %s failed, err:%v", gconfig.BrkAddr, err))
		}
		mconfig.BrkAddr = brk_base + addr
	}

	// 检查hook设定
	enable_hook := false
	if len(mconfig.StackUprobeConf.Points) > 0 {
		if gconfig.DumpRet {
			DumpSymbolRet()
		}
		enable_hook = true
		logger.Printf("hook uprobe, count:%d", len(mconfig.StackUprobeConf.Points))
	}
	if mconfig.SysCallConf.Enable {
		enable_hook = true
		if mconfig.SysCallConf.TraceMode == config.TRACE_ALL {
			logger.Printf("hook syscall count:all (%d)", len(config.GetAllPoints()))
		} else {
			logger.Printf("hook syscall count:%d", len(mconfig.SysCallConf.SysWhitelist))
		}
	}
	if mconfig.BrkAddr > 0 {
		enable_hook = true
		if mconfig.BrkAddr&0xffffff0000000000 > 0 {
			mconfig.BrkKernel = true
		} else {
			mconfig.BrkKernel = false
		}
		logger.Printf("set breakpoint at kernel:%t, addr:0x%x", mconfig.BrkKernel, mconfig.BrkAddr)
	}
	// --parse 是离线回放：不需要任何 hook，先处理并直接返回，
	// 否则会被下面的 "hook nothing" 校验挡掉（历史 bug）。
	if gconfig.ParseFile != "" {
		parser := event_parser.NewEventParser()
		parser.SetLogger(logger)
		parser.SetConf(mconfig)
		parser.ParseDump(gconfig.ParseFile)
		return nil
	}
	if !enable_hook {
		logger.Fatal("hook nothing, plz set -w/--point or -s/--syscall or --brk")
	}
	mconfig.DumpOpen(gconfig.DumpFile)
	return nil
}

func runFunc(command *cobra.Command, args []string) {
	stopper := make(chan os.Signal, 1)
	signal.Notify(stopper, os.Interrupt, syscall.SIGTERM)
	ctx, cancelFun := context.WithCancel(context.TODO())
	// 收到中断就立刻取消 ctx：模块的 Run 可能阻塞在自己的循环里，
	// 主流程等不到下面的 <-stopper（历史 bug：--brk 模块 timeout 杀不掉）。
	go func() {
		<-stopper
		Logger.Printf("收到退出信号，正在停止模块")
		cancelFun()
	}()
	if gconfig.Rpc {
		rpc.SetupRpc(ctx, Logger, gconfig)
		rpc.StartRpcServer(ctx, gconfig.RpcPath)
		os.Exit(0)
	}
	mconfig.SyscallMode = gconfig.SyscallMode
	// kprobe 模式已停用：它没有任何 raw_tracepoint 不具备的能力
	// （六个参数、exit 侧 raw 都有），却会让 BPF 验证器爆炸
	// （实测 close 150s 未收敛、openat 35s 才加载完）。
	// 上游 stackplz 本身也只有 raw_tracepoint（src/syscall.c 无 kprobe section）。
	// 为兼容旧脚本，显式传 kprobe 时自动退回 raw 并告警。
	if mconfig.SyscallMode != "raw" {
		if mconfig.SyscallMode == "kprobe" {
			mconfig.GetLogger().Printf("WARN: kprobe 模式已停用（无独有能力且验证器开销爆炸），自动改用 raw_tracepoint")
		} else {
			mconfig.GetLogger().Printf("WARN: 未知 syscall-mode=%q，回退到 raw_tracepoint", mconfig.SyscallMode)
		}
		mconfig.SyscallMode = "raw"
	}
	mconfig.ProbeOnly = gconfig.ProbeOnly
	mconfig.NoUserRead = gconfig.NoUserRead
	mconfig.MaxStage = gconfig.MaxStage
	mconfig.NoExit = gconfig.NoExit
	// 逐级隔离：1=只过滤 2=解析但不提交 3(或 --probe-only)=只计数
	switch gconfig.ProbeLevel {
	case 1:
		mconfig.SysCallConf.TraceMode = config.TRACE_FILTER_ONLY
	case 2:
		mconfig.SysCallConf.TraceMode = config.TRACE_NO_SUBMIT
	case 3:
		mconfig.SysCallConf.TraceMode = config.TRACE_NO_PARSE
	}
	if gconfig.ProbeOnly {
		mconfig.SysCallConf.TraceMode = config.TRACE_NONE
	}

	// 单实例互斥：先拿 flock，再加载 BPF；避免第二个实例共享/分流同一 raw tracepoint
	if gconfig.LockFile != "" {
		if err := acquireInstanceLock(gconfig.LockFile); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	}
	stopMemStats := startMemStats(gconfig.MemStatsInterval)
	defer stopMemStats()

	var runMods uint8
	var runModules = make(map[string]module.IModule)
	var wg sync.WaitGroup

	var modNames []string
	if mconfig.BrkAddr != 0 {
		modNames = append(modNames, module.MODULE_NAME_BRK)
	} else if mconfig.SysCallConf.Enable {
		if gconfig.Proc {
			modNames = append(modNames, module.MODULE_NAME_PERF)
		}
		modNames = append(modNames, module.MODULE_NAME_SYSCALL)
	} else if len(mconfig.StackUprobeConf.Points) > 0 {
		if gconfig.Proc {
			modNames = append(modNames, module.MODULE_NAME_PERF)
		}
		modNames = append(modNames, module.MODULE_NAME_STACK)
	} else {
		Logger.Fatal("hook nothing, plz set -w/--point or -s/--syscall or --brk")
	}
	for _, modName := range modNames {
		// 现在合并成只有一个模块了 所以直接通过名字获取
		mod := module.GetModuleByName(modName)

		mod.Init(ctx, Logger, mconfig)
		err := mod.Run()
		if err != nil {
			Logger.Printf("%s\tmodule Run failed, [skip it]. error:%+v", mod.Name(), err)
			os.Exit(1)
		}
		runModules[mod.Name()] = mod
		if gconfig.Debug {
			Logger.Printf("%s\tmodule started successfully", mod.Name())
		}
		wg.Add(1)
		runMods++

	}
	if runMods > 0 {
		Logger.Printf("start %d modules", runMods)
		if gconfig.ReadyFile != "" {
			writeReadyFile(gconfig.ReadyFile, int(runMods))
		}
		if gconfig.MapsOut != "" {
			pids := collectSnapshotPids()
			if n, err := event.WriteMapsSnapshot(gconfig.MapsOut, "start", pids); err != nil {
				Logger.Printf("maps snapshot start failed: %v", err)
			} else {
				Logger.Printf("maps snapshot saved -> %s (phase=start pids=%d)", gconfig.MapsOut, n)
			}
		}
		go func() {
			scanner := bufio.NewScanner(os.Stdin)
			for {
				scanner.Scan()
				err := scanner.Err()
				if err != nil {
					Logger.Printf("get input from console failed, err:%v", err)
					syscall.Kill(syscall.Getpid(), syscall.SIGTERM)
				}
				input_text := scanner.Text()
				if input_text == "c" {
					event.LetItRun()
				}
			}
		}()

		<-ctx.Done()
	} else {
		Logger.Println("No runnable modules, Exit(1)")
		os.Exit(1)
	}
	cancelFun()

	for _, mod := range runModules {
		err := mod.Close()
		Logger.Println("mod Close")
		wg.Done()
		if err != nil {
			// 关闭阶段不再 Fatal（避免 shutdown 非零退出）；只记录诊断
			Logger.Printf("%s:module close failed. error:%+v", mod.Name(), err)
		}
	}
	wg.Wait()
	if gconfig.MapsOut != "" {
		if n, err := event.WriteMapsSnapshot(gconfig.MapsOut, "close", event.KnownPids()); err != nil {
			Logger.Printf("maps snapshot close failed: %v", err)
		} else if n > 0 {
			Logger.Printf("maps snapshot saved -> %s (phase=close pids=%d)", gconfig.MapsOut, n)
		}
	}
	// 关闭打开的dump文件
	mconfig.DumpClose()
	os.Exit(0)
}

func addLibPath(name string) {
	content, err := util.RunCommand("pm", "path", name)
	if err != nil {
		panic(err)
	}
	for _, line := range strings.Split(content, "\n") {
		parts := strings.Split(line, ":")
		if len(parts) == 2 {
			// 将 apk 文件也作为搜索路径
			apk_path := parts[1]
			_, err := os.Stat(apk_path)
			if err == nil {
				if !slices.Contains(gconfig.LibraryDirs, apk_path) {
					if gconfig.Debug {
						mconfig.GetLogger().Printf("add lib_search_path => [%s]", apk_path)
					}
					gconfig.LibraryDirs = append(gconfig.LibraryDirs, apk_path)
				}
			}
			// 将 apk + /lib/arm64 作为搜索路径
			items := strings.Split(parts[1], "/")
			lib_search_path := strings.Join(items[:len(items)-1], "/") + "/lib/arm64"
			_, err = os.Stat(lib_search_path)
			if err == nil {
				if !slices.Contains(gconfig.LibraryDirs, lib_search_path) {
					if gconfig.Debug {
						mconfig.GetLogger().Printf("add lib_search_path => [%s]", lib_search_path)
					}
					gconfig.LibraryDirs = append(gconfig.LibraryDirs, lib_search_path)
				}
			}
		}
	}
}

func findBTFAssets() string {
	var utsname syscall.Utsname
	err := syscall.Uname(&utsname)
	if err != nil {
		fmt.Println("Error:", err)
		os.Exit(1)
	}
	release := util.B2S(utsname.Release[:])

	// 4.x 内核（本 fork 的目标）一律走 mystic_layout.h 的静态偏移，
	// 没有可用的外部 BTF。挑 p4_min.btf（5.10 Pixel 的布局）只会让加载失败。
	if strings.HasPrefix(release, "4.") {
		Logger.Printf("findBTFAssets: kernel %s is 4.x, static offsets in use, external BTF disabled", release)
		return ""
	}

	btf_file := "p4_min.btf"
	if strings.Contains(release, "rockchip") {
		btf_file = "rock5b-5.10-arm64_min.btf"
	}
	// 资产不存在时同样回退为空，别让"找不到文件"变成启动失败
	if _, aerr := assets.Asset("user/assets/" + btf_file); aerr != nil {
		Logger.Printf("findBTFAssets: asset %s missing, external BTF disabled", btf_file)
		return ""
	}
	Logger.Printf("findBTFAssets btf_file=%s", btf_file)
	return btf_file
}

func findKallsymsSymbol(symbol string) (bool, error) {
	find := false
	content, err := ioutil.ReadFile("/proc/kallsyms")
	if err != nil {
		return find, fmt.Errorf("Error when opening file:%v", err)
	}
	lines := string(content)
	for _, line := range strings.Split(lines, "\n") {
		parts := strings.SplitN(line, " ", 3)
		if len(parts) != 3 {
			continue
		}
		if parts[2] == symbol {
			find = true
			break
		}
	}
	return find, nil
}

func DumpSymbolRet() {
	for _, point := range mconfig.StackUprobeConf.Points {
		if point.Symbol == "" {
			continue
		}
		content, err := util.RunCommand("sh", "-c", fmt.Sprintf("readelf -s %s | grep %s", point.LibPath, point.Symbol))
		if err != nil {
			Logger.Printf("warn, readelf parse for %s failed, lib:%s", point.Symbol, point.LibPath)
			continue
		}
		var (
			sym_num   uint32
			sym_value int64
			sym_size  int64
			sym_type  string
			sym_bind  string
			sym_vis   string
			sym_ndx   string
			sym_name  string
		)
		lines := strings.Split(content, "\n")
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			reader := strings.NewReader(line)
			n, err := fmt.Fscanf(reader, "%d: %x %d %s %s %s %s %s", &sym_num, &sym_value, &sym_size, &sym_type, &sym_bind, &sym_vis, &sym_ndx, &sym_name)
			if err == nil && n == 8 {
				ret_info, err := util.FindRet(point.LibPath, sym_value, sym_size)
				if err != nil || ret_info == "" {
					Logger.Printf("FindRet for %s failed, sym:%s offset:0x%x", point.Symbol, sym_name, sym_value)
					continue
				} else {
					Logger.Printf("FindRet for %s -> [%s] sym:%s offset:0x%x", point.Symbol, ret_info, sym_name, sym_value)
				}
			}
		}
	}
	os.Exit(0)
}

func FindPidByName(name string) []uint32 {
	var pid_list []uint32
	content, err := util.RunCommand("sh", "-c", "ps -ef -o name,pid,ppid | grep ^"+name)
	if err != nil {
		Logger.Printf("warn, no running process of %s", name)
		return pid_list
	}
	lines := strings.Split(content, "\n")
	for _, line := range lines {
		parts := strings.Fields(line)
		value, err := strconv.ParseUint(parts[1], 10, 32)
		if err != nil {
			panic(err)
		}
		pid_list = append(pid_list, uint32(value))
	}
	return pid_list
}

// Execute adds all child commands to the root command and sets flags appropriately.
// This is called by main.main(). It only needs to happen once to the rootCmd.
func Execute() {
	// 异常时不显示帮助信息 只提示异常 因为帮助信息占据的版面太多
	rootCmd.SilenceUsage = true
	rootCmd.CompletionOptions.DisableDefaultCmd = true
	err := rootCmd.Execute()
	if err != nil {
		os.Exit(1)
	}
}

func init() {
	cobra.EnablePrefixMatching = false
	// 考虑到外部库更新 每个版本首次运行前 都应该执行一次
	rootCmd.PersistentFlags().BoolVar(&gconfig.Prepare, "prepare", false, "prepare libs")
	rootCmd.PersistentFlags().BoolVar(&gconfig.ForceArch32, "force-arch32", false, "force ARM32 syscall table/register layout (override; auto-detected for -p/-n/-u running 32-bit targets)")
	rootCmd.PersistentFlags().BoolVar(&gconfig.RestoreLibs, "restore-libs", false, "restore preload libs from the package (undo --sdk-int switching)")
	rootCmd.PersistentFlags().Uint32Var(&gconfig.SdkInt, "sdk-int", 0, "android os sdk int, optional")
	rootCmd.PersistentFlags().BoolVar(&scanOffsets, "scan-offsets", false, "scan task_struct offsets on the running kernel and exit")
	// 过滤设定
	rootCmd.PersistentFlags().StringVarP(&gconfig.Name, "name", "n", "", "must set uid or package name")
	rootCmd.PersistentFlags().BoolVar(&gconfig.Iso, "iso", false, "trace Android isolated processes (uid 90000-99999, e.g. packed-app IsolatedService); same as -n iso")

	rootCmd.PersistentFlags().StringVarP(&gconfig.Uid, "uid", "u", "", "uid white list")
	rootCmd.PersistentFlags().StringVarP(&gconfig.Pid, "pid", "p", "", "pid white list")
	rootCmd.PersistentFlags().StringVarP(&gconfig.Tid, "tid", "t", "", "tid white list")
	rootCmd.PersistentFlags().StringVar(&gconfig.NoUid, "no-uid", "", "uid black list")
	rootCmd.PersistentFlags().StringVar(&gconfig.NoPid, "no-pid", "", "pid black list")
	rootCmd.PersistentFlags().StringVar(&gconfig.NoTid, "no-tid", "", "tid black list")

	rootCmd.PersistentFlags().StringVar(&gconfig.TName, "tname", "", "thread name white list")
	rootCmd.PersistentFlags().StringVar(&gconfig.NoTName, "no-tname", "", "thread name black list")
	rootCmd.PersistentFlags().StringArrayVarP(&gconfig.ArgFilter, "filter", "f", []string{}, "arg filter rule")

	rootCmd.PersistentFlags().StringVar(&gconfig.KillSignal, "kill", "", "send signal when hit syscall/uprobe hook, e.g. SIGSTOP/SIGABRT/SIGTRAP/...")
	rootCmd.PersistentFlags().StringVar(&gconfig.TKillSignal, "tkill", "", "send signal to thread when hit syscall/uprobe hook, e.g. SIGSTOP/SIGABRT/SIGTRAP/...")
	// 与上游对齐：--kill SIGSTOP 后自动恢复、关闭默认线程黑名单、额外库搜索目录
	rootCmd.PersistentFlags().BoolVar(&gconfig.AutoResume, "auto", false, "auto resume when use --kill SIGSTOP")
	rootCmd.PersistentFlags().BoolVar(&gconfig.FullTName, "full-tname", false, "disable default thread name black list")
	rootCmd.PersistentFlags().StringArrayVar(&gconfig.LibraryDirs, "libdirs", []string{}, "lib dirs, library directory path or apk path")
	rootCmd.PersistentFlags().BoolVar(&gconfig.JavaStack, "jstack", false, "parse java stack via StackPlzV2 (auto SIGSTOP/SIGCONT freeze, ART/JIT frames)")
	rootCmd.PersistentFlags().BoolVar(&gconfig.Rpc, "rpc", false, "enable rpc")
	rootCmd.PersistentFlags().StringVar(&gconfig.RpcPath, "rpc-path", "127.0.0.1:41718", "rpc path, default 127.0.0.1:41718")
	// 硬件断点设定
	rootCmd.PersistentFlags().StringVar(&gconfig.BrkAddr, "brk", "", "set hardware breakpoint address")
	rootCmd.PersistentFlags().IntVar(&gconfig.BrkPid, "brk-pid", -1, "set hardware breakpoint pid")
	rootCmd.PersistentFlags().StringVar(&gconfig.BrkLib, "brk-lib", "", "as library base address")
	rootCmd.PersistentFlags().Uint64Var(&gconfig.BrkLen, "brk-len", 4, "hardware breakpoint length, default 4, support [1, 8]")
	rootCmd.PersistentFlags().Uint64Var(&gconfig.BrkLimit, "brk-limit", 1000, "auto disable breakpoint after N hits (0 = unlimited)")
	// 缓冲区大小设定 单位M
	rootCmd.PersistentFlags().Uint32VarP(&gconfig.Buffer, "buffer", "b", 8, "perf cache buffer size, default 8M")
	rootCmd.PersistentFlags().Uint32Var(&gconfig.MaxOp, "maxop", 64, "max operation count for uprobe, at least 192 for string array")
	// 堆栈输出设定
	rootCmd.PersistentFlags().BoolVar(&gconfig.ManualStack, "mstack", false, "manual parse stack")
	rootCmd.PersistentFlags().BoolVar(&gconfig.UnwindStack, "stack", false, "enable unwindstack")
	rootCmd.PersistentFlags().BoolVar(&gconfig.StackFallback, "stack-fallback", true, "when unwind yields no frames (no-FP/VMP code), conservative stack scan for return addresses")
	rootCmd.PersistentFlags().BoolVar(&gconfig.StackFallbackForce, "stack-fallback-force", false, "append fallback stack scan even when unwinder produced frames (debug)")
	rootCmd.PersistentFlags().StringVar(&gconfig.Marker, "marker", "", "prepend a MARK line before events whose args contain this substring")
	rootCmd.PersistentFlags().Uint32VarP(&gconfig.StackSize, "stack-size", "", 8192, "stack dump size, default 8192 bytes, max 65528 bytes")
	rootCmd.PersistentFlags().BoolVar(&gconfig.ShowRegs, "regs", false, "show regs")
	rootCmd.PersistentFlags().BoolVar(&gconfig.GetOff, "getoff", false, "try get pc and lr offset")
	// 日志设定
	rootCmd.PersistentFlags().BoolVarP(&gconfig.Debug, "debug", "d", false, "enable debug logging")
	rootCmd.PersistentFlags().BoolVarP(&gconfig.Quiet, "quiet", "q", false, "wont logging to terminal when used")
	rootCmd.PersistentFlags().BoolVar(&gconfig.Proc, "proc", false, "track process events (fork/mmap/exit) for every process; heavy, can wedge old kernels")
	rootCmd.PersistentFlags().BoolVar(&gconfig.NoExit, "no-exit", false, "do not load/attach syscall exit programs (return values unavailable)")
	rootCmd.PersistentFlags().BoolVar(&gconfig.NoUserRead, "no-user-read", false, "do not read user memory (strings/buffers left empty); required on kernels where bpf_probe_read on user addresses wedges the system")
	rootCmd.PersistentFlags().IntVar(&gconfig.MaxStage, "max-stage", 0, "diagnostic gate: BPF returns early past this stage number (0 = unlimited); used to bisect the path that wedges the kernel")
	rootCmd.PersistentFlags().IntVar(&gconfig.ProbeLevel, "probe-level", 0, "bisect level: 1=filter only, 2=parse args but no submit")
	rootCmd.PersistentFlags().BoolVar(&gconfig.ProbeOnly, "probe-only", false, "attach BPF but only count calls (no parsing, no events); for isolating kernel stability")
	rootCmd.PersistentFlags().StringVar(&gconfig.SyscallMode, "syscall-mode", "raw", "how to hook syscalls: raw (raw_tracepoint, default; fast) or kprobe (per-syscall; VERY slow to load on this kernel)")
	rootCmd.PersistentFlags().BoolVar(&gconfig.Color, "color", false, "enable color for log file")
	rootCmd.PersistentFlags().BoolVarP(&gconfig.FmtJson, "json", "j", false, "log event as json format")
	rootCmd.PersistentFlags().StringVarP(&gconfig.LogFile, "out", "o", "", "save the log to file")
	// 适合收集大量数据 减少数据丢失
	rootCmd.PersistentFlags().StringVar(&gconfig.DumpFile, "dump", "", "save perf data to file")
	rootCmd.PersistentFlags().StringVar(&gconfig.ParseFile, "parse", "", "parse perf data as json or readable format")
	// 常规ELF库hook设定
	rootCmd.PersistentFlags().StringVarP(&gconfig.Library, "lib", "l", "libc.so", "lib name or lib full path, default is libc.so")
	rootCmd.PersistentFlags().StringArrayVarP(&gconfig.HookPoint, "point", "w", []string{}, "hook point config, e.g. strstr+0x0[str,str] write[int,buf:128,int]")
	rootCmd.PersistentFlags().StringVar(&gconfig.RegName, "reg", "", "get the offset of reg")
	rootCmd.PersistentFlags().BoolVarP(&gconfig.DumpRet, "dumpret", "", false, "dump ret offset for symbol")
	rootCmd.PersistentFlags().BoolVarP(&gconfig.DumpHex, "dumphex", "", false, "dump buffer as hex")
	rootCmd.PersistentFlags().BoolVarP(&gconfig.ShowPC, "showpc", "", false, "show origin pc register value")
	rootCmd.PersistentFlags().BoolVarP(&gconfig.ShowTime, "showtime", "", false, "show event boot time info")
	rootCmd.PersistentFlags().BoolVarP(&gconfig.ShowUid, "showuid", "", false, "show process uid info")
	rootCmd.PersistentFlags().BoolVarP(&gconfig.NoCheck, "nocheck", "", false, "disable check for bpf")
	rootCmd.PersistentFlags().BoolVarP(&gconfig.Btf, "btf", "", false, "declare BTF enabled")
	rootCmd.PersistentFlags().StringVar(&gconfig.ExternalBTF, "external-btf", "", "detached BTF file path (absolute) or embedded asset name for userspace CO-RE on 4.x kernels")
	// syscall hook
	rootCmd.PersistentFlags().StringVarP(&gconfig.SysCall, "syscall", "s", "", "filter syscalls")
	rootCmd.PersistentFlags().StringVar(&gconfig.NoSysCall, "no-syscall", "", "syscall black list, max 20")
	// config hook
	rootCmd.PersistentFlags().StringArrayVarP(&gconfig.ConfigFiles, "config", "c", []string{}, "hook config file")
	// 离线汇总 / 就绪文件（不加载 BPF）
	rootCmd.PersistentFlags().StringVar(&gconfig.SummaryFile, "summary", "", "offline: summarize a -j json (or text) log and exit")
	rootCmd.PersistentFlags().StringVar(&gconfig.SummaryDiff, "summary-diff", "", "offline: compare the summary with a second log")
	rootCmd.PersistentFlags().IntVar(&gconfig.SummaryTop, "summary-top", 15, "offline: top N entries in summary output")
	rootCmd.PersistentFlags().BoolVar(&gconfig.SummaryJSON, "summary-json", false, "offline: emit the deep summary as JSON (frames/ret/latency/groups/buckets)")
	rootCmd.PersistentFlags().Uint64Var(&gconfig.SummaryBucket, "summary-bucket", 0, "offline: time bucket size in ms (0 = disabled)")
	rootCmd.PersistentFlags().BoolVar(&gconfig.SummaryExportConfig, "summary-export-config", false, "offline summary: print lightweight config suggestions (-s list / --brk candidates)")
	rootCmd.PersistentFlags().DurationVar(&gconfig.MemStatsInterval, "mem-stats", 0, "log Go/native memory stats to stderr every interval (0=off; e.g. 5s)")
	rootCmd.PersistentFlags().StringVar(&gconfig.ReadyFile, "ready-file", "", "write a JSON readiness file after modules started")
	rootCmd.PersistentFlags().StringVar(&gconfig.MapsOut, "maps-out", "", "write /proc/<pid>/maps snapshot JSON at start and close (offline --summary symbolization)")
	rootCmd.PersistentFlags().StringVar(&gconfig.SummaryMaps, "summary-maps", "", "offline summary: maps snapshot JSON (default: auto-detect <log>.maps.json)")
	rootCmd.PersistentFlags().StringVar(&gconfig.LockFile, "lock-file", "/data/local/tmp/.stackplz.lock", "flock path preventing concurrent tracers sharing the raw tracepoint (empty string disables)")
}

// FindPidsByUid 扫描 /proc/<pid>/status 找出属于指定 uid 的所有进程。
// -u 场景下原实现只加 APK 目录，不会像 -p 那样读 maps，导致 uprobe 找不到系统库。
func collectSnapshotPids() []uint32 {
	seen := map[uint32]bool{}
	add := func(pids []uint32) {
		for _, pid := range pids {
			if pid > 0 {
				seen[pid] = true
			}
		}
	}
	add(mconfig.PidWhitelist)
	for _, uid := range mconfig.UidWhitelist {
		add(FindPidsByUid(uid))
	}
	if gconfig.Iso || (mconfig.TraceGroup&util.GROUP_ISO) != 0 {
		add(FindPidsByUidRange(90000, 99999))
	}
	out := make([]uint32, 0, len(seen))
	for pid := range seen {
		out = append(out, pid)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func FindPidsByUidRange(lo, hi uint32) []uint32 {
	var pid_list []uint32
	dirs, err := os.ReadDir("/proc")
	if err != nil {
		return pid_list
	}
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(d.Name())
		if err != nil || pid <= 0 {
			continue
		}
		content, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(content), "\n") {
			if !strings.HasPrefix(line, "Uid:") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if v, err := strconv.ParseUint(fields[1], 10, 32); err == nil && uint32(v) >= lo && uint32(v) <= hi {
					pid_list = append(pid_list, uint32(pid))
				}
			}
			break
		}
	}
	return pid_list
}

func FindPidsByUid(uid uint32) []uint32 {
	var pid_list []uint32
	dirs, err := os.ReadDir("/proc")
	if err != nil {
		return pid_list
	}
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(d.Name())
		if err != nil {
			continue
		}
		content, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(content), "\n") {
			if !strings.HasPrefix(line, "Uid:") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if v, err := strconv.ParseUint(fields[1], 10, 32); err == nil && uint32(v) == uid {
					pid_list = append(pid_list, uint32(pid))
				}
			}
			break
		}
	}
	return pid_list
}

// GetSdkInt 读取目标设备 API level，读不到时按 29 处理（与上游一致）
func GetSdkInt() uint32 {
	var sdk_int uint32 = 29
	content, err := util.RunCommand("getprop", "ro.build.version.sdk")
	if err != nil || len(content) == 0 {
		return sdk_int
	}
	value, err := strconv.Atoi(strings.TrimSpace(string(content)))
	if err != nil {
		return sdk_int
	}
	return uint32(value)
}

// pickLibForSdk 按 sdk 选择解栈库：<=29 用 libstackplz10.so，否则用 libstackplz.so。
// libstackplz10.so 不存在时给出明确告警（不静默用错库）。
func pickLibForSdk(exec_path string, logger *log.Logger) {
	lib_dir := exec_path + "/preload_libs"
	target := lib_dir + "/libstackplz.so"
	if gconfig.SdkInt > 29 {
		return
	}
	alt := lib_dir + "/libstackplz10.so"
	if _, err := os.Stat(alt); err != nil {
		logger.Printf("警告: sdk-int=%d 需要 libstackplz10.so，但包内只有 android14 版本；解栈可能不可用", gconfig.SdkInt)
		return
	}
	data, err := os.ReadFile(alt)
	if err != nil {
		logger.Printf("警告: 读取 libstackplz10.so 失败: %v", err)
		return
	}
	cur, stat_err := os.ReadFile(target)
	if stat_err == nil && bytes.Equal(cur, data) {
		return // 已经是 10 版本，无需重复覆盖
	}
	if err := os.WriteFile(target, data, 0644); err != nil {
		logger.Printf("警告: 切换 libstackplz10.so 失败: %v", err)
		return
	}
	logger.Printf("sdk-int=%d: 已切换到 libstackplz10.so（恢复用 --restore-libs）", gconfig.SdkInt)
}

// writeReadyFile 在 "start N modules" 之后写就绪文件（原子替换），供外部轮询。
func writeReadyFile(path string, modules int) {
	data, _ := json.Marshal(map[string]any{
		"ready":   true,
		"ts":      time.Now().UnixNano(),
		"modules": modules,
		"pid":     os.Getpid(),
	})
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		Logger.Printf("ready file write failed: %v", err)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		Logger.Printf("ready file rename failed: %v", err)
		return
	}
	Logger.Printf("ready file: %s", path)
}

// elfClassAt 读取文件头前 5 字节，返回 ELFCLASS32(1)/ELFCLASS64(2)，失败返回 0。
func elfClassAt(path string) byte {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	var hdr [5]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return 0
	}
	if hdr[0] != 0x7f || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F' {
		return 0
	}
	if hdr[4] == 1 || hdr[4] == 2 {
		return hdr[4]
	}
	return 0
}

// resolveLibBase 返回 pid 的 maps 中该 so 的最低映射起点（=模块加载基址）。
// lib 可为全路径或 basename；同名库存在多架构时优先匹配目标 ELF class。
func resolveLibBase(pid uint32, lib string) (uint64, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return 0, err
	}
	targetClass := elfClassAt(fmt.Sprintf("/proc/%d/exe", pid))
	var bestClass uint64
	foundClass := false
	var bestAny uint64
	foundAny := false
	base := filepath.Base(lib)
	classCache := map[string]byte{}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		path := strings.Join(fields[5:], " ")
		if path != lib && filepath.Base(path) != base {
			continue
		}
		parts := strings.SplitN(fields[0], "-", 2)
		if len(parts) != 2 {
			continue
		}
		start, perr := strconv.ParseUint(parts[0], 16, 64)
		if perr != nil {
			continue
		}
		if !foundAny || start < bestAny {
			bestAny = start
			foundAny = true
		}
		cls, ok := classCache[path]
		if !ok {
			cls = elfClassAt(path)
			classCache[path] = cls
		}
		// 同进程可能同时映射多架构同名库（system_server 的 lib/bionic/libc.so 与
		// lib64/bionic/libc.so）；优先选与目标 ELF class 一致的候选，避免装错 base。
		if targetClass != 0 && cls == targetClass {
			if !foundClass || start < bestClass {
				bestClass = start
				foundClass = true
			}
		}
	}
	if foundClass {
		return bestClass, nil
	}
	if !foundAny {
		return 0, fmt.Errorf("lib %q not found in /proc/%d/maps", lib, pid)
	}
	return bestAny, nil
}
