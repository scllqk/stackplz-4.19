package config

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/exp/slices"
)

type GlobalConfig struct {
	ForceArch32 bool
	RestoreLibs bool
	Prepare     bool
	// SdkInt 目标设备 API level；0 表示自动探测。<=29 时优先使用 libstackplz10.so
	SdkInt   uint32
	ExecPath string
	Name     string
	Uid      string
	// Iso 显式追踪 Android isolated 进程（uid 90000-99999，加固壳 IsolatedService 等）。
	// 等价 -n iso，但独立开关更直观；与 -u 范围语法互补。
	Iso         bool
	NoUid       string
	Pid         string
	NoPid       string
	Tid         string
	NoTid       string
	TName       string
	NoTName     string
	ArgFilter   []string
	Color       bool
	FmtJson     bool
	UnwindStack bool
	ManualStack bool
	StackSize   uint32
	// StackFallback: unwinder 0 帧（无 FP / VMP 匿名段代码）时保守扫描栈找返回地址，默认开
	StackFallback bool
	// StackFallbackForce: 即使 unwinder 有帧也追加 fallback 扫描（调试/对照用）
	StackFallbackForce bool
	// Marker: 事件参数包含该子串时，在该事件前插一行 MARK（窗口标记，默认空）
	Marker      string
	ShowRegs    bool
	GetOff      bool
	KillSignal  string
	TKillSignal string
	Rpc         bool
	RpcPath     string
	Debug       bool
	Quiet       bool
	// Proc 是否启用全系统进程事件跟踪（fork/mmap/exit）。
	// 默认关闭：它会为设备上每个进程的每次内存映射发一条事件，启动一个 App
	// 就是上百条；实测这台 4.19 内核在这种事件洪流下会硬挂死。
	Proc bool
	// SyscallMode 系统调用挂载方式：kprobe（按调用号精确挂）或 raw（raw_tracepoint）。
	// 实测 Mystic 4.19.325 + KernelPatch 上 kprobe 程序拿不到 ctx 寄存器，raw 正常。
	SyscallMode string
	ProbeOnly   bool
	ProbeLevel  int
	NoUserRead  bool
	MaxStage    int
	NoExit      bool
	// AutoResume 配合 --kill SIGSTOP：每处理完一条事件就把目标进程恢复运行
	AutoResume bool
	// FullTName 关闭默认线程名黑名单（默认会过滤掉 RenderThread/mali/hwui 等噪声线程）
	FullTName bool
	// JavaStack 启用 Java 栈解析（走 StackPlzV2 + AndroidUnwinder，能解析 ART 帧）
	JavaStack   bool
	Buffer      uint32
	MaxOp       uint32
	BrkPid      int
	BrkAddr     string
	BrkLib      string
	BrkLen      uint64
	BrkLimit    uint64
	LogFile     string
	DumpFile    string
	ParseFile   string
	DataDir     string
	LibraryDirs []string
	HookPoint   []string
	Library     string
	RegName     string
	DumpRet     bool
	DumpHex     bool
	ShowPC      bool
	ShowTime    bool
	ShowUid     bool
	NoCheck     bool
	Btf         bool
	ExternalBTF string
	SysCall     string
	NoSysCall   string
	// 离线日志汇总（--summary），不加载任何 BPF 模块
	SummaryFile         string
	SummaryDiff         string
	SummaryTop          int
	SummaryJSON         bool
	SummaryBucket       uint64
	SummaryExportConfig bool
	// MemStatsInterval > 0 时周期性输出 Go/native 内存快照到 stderr（--mem-stats）
	MemStatsInterval time.Duration
	// ReadyFile 在 "start N modules" 之后写就绪 JSON（--ready-file）
	ReadyFile string
	// MapsOut 启动/关闭时写 /proc/<pid>/maps 快照 JSON（--maps-out），供离线 summary 解析匿名/VMP 地址
	MapsOut string
	// SummaryMaps 离线 summary 使用的 maps 快照路径（--summary-maps；空则自动探测 <log>.maps.json）
	SummaryMaps string
	// LockFile 单实例互斥锁路径（--lock-file，空字符串禁用）；防止两个实例抢同一 raw tracepoint
	LockFile    string
	ConfigFiles []string
}

func NewGlobalConfig() *GlobalConfig {
	config := &GlobalConfig{}
	// 设置常见的系统库路径 注意要检查是不是符号链接
	lib_search_path := []string{
		"/system/lib64",
		"/apex/com.android.art/lib64",
		"/apex/com.android.conscrypt/lib64",
		"/apex/com.android.runtime/bin",
		"/apex/com.android.runtime/lib64/bionic",
	}
	config.LibraryDirs = append(config.LibraryDirs, lib_search_path...)
	return config
}

func (this *GlobalConfig) FindLibInApk(library string, sconfig *StackUprobeConfig) (err error) {

	// 在常规的情况下都没找到 尝试在 apk 文件中搜索 split apk 安装后的名字都是 split_config 开头
	// - base.apk!/lib/arm64-v8a/
	// - split_config.arm64_v8a.apk!lib/arm64-v8a/
	// 目前不管 armeabi-v7a
	// - base.apk!/lib/armeabi-v7a/
	// - split_config.armeabi_v7a.apk!lib/armeabi-v7a/

	lib_search_paths := []string{"lib/arm64-v8a"}
	for _, apk_path := range this.LibraryDirs {
		// 确保只检查 .apk
		if !strings.HasSuffix(apk_path, ".apk") {
			continue
		}
		// 读取 .apk
		zf, err := zip.OpenReader(apk_path)
		if err != nil {
			return err
		}
		for _, f := range zf.File {
			for _, search_path := range lib_search_paths {
				// 这里是存在重复的可能的 不过不考虑这种情况
				check_path := search_path + "/" + library
				if f.Name == check_path {
					srcFile, err := f.Open()
					if err != nil {
						return err
					}
					// apk 路径作为最终的 uprobe 注册文件
					sconfig.RealFilePath = apk_path
					// 将文件释放到和stackplz一个目录 用于 apk + symbol
					sconfig.LibPath = filepath.Join(this.ExecPath, library)
					dstFile, err := os.OpenFile(sconfig.LibPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, f.Mode())
					if err != nil {
						panic(err)
					}
					if _, err := io.Copy(dstFile, srcFile); err != nil {
						panic(err)
					}
					dstFile.Close()
					srcFile.Close()
					offset, err := f.DataOffset()
					if err != nil {
						return err
					}
					sconfig.NonElfOffset = uint64(offset)
					return nil
				}
			}
		}
	}

	return errors.New(fmt.Sprintf("can not find %s in any apk", library))
}

func (this *GlobalConfig) Parse_Libinfo(library string, sconfig *StackUprobeConfig) (err error) {
	sconfig.LibPath = ""
	sconfig.NonElfOffset = 0
	search_paths := this.LibraryDirs

	// 不变式：只要解析出了 LibPath，RealFilePath 就必须非空。
	// RealFilePath 是真正传给 perf_uprobe 的 attr.uprobe_path，留空会让内核
	// 在 perf_uprobe_init() 里因 path[0]=='\0' 直接返回 -EINVAL
	// （表现为 "creating perf_uprobe PMU: ... invalid argument"）。
	// 用 defer 统一兜底，避免任何新增的提前 return 再次漏掉赋值。
	defer func() {
		if err == nil && sconfig.LibPath != "" && sconfig.RealFilePath == "" {
			sconfig.RealFilePath = sconfig.LibPath
		}
	}()

	if library == "" {
		return errors.New("empty library path")
	}
	// 以 / 开头的认为是完整路径 否则在提供的路径中查找
	if strings.HasPrefix(library, "/") {
		if _, err := os.Stat(library); err != nil {
			// 出现异常 提示对应的错误信息
			return err
		}
		sconfig.LibPath = library
	} else {
		var full_paths []string
		for _, search_path := range search_paths {
			// 去掉末尾可能存在的 /
			check_path := strings.TrimRight(search_path, "/") + "/" + library
			_, err := os.Stat(check_path)
			if err != nil {
				// 这里在debug模式下打印出来
				continue
			}
			path_info, err := os.Lstat(check_path)
			if err != nil {
				continue
			}
			if path_info.Mode()&os.ModeSymlink != 0 {
				real_path, err := filepath.EvalSymlinks(check_path)
				if err != nil {
					continue
				}
				check_path = real_path
			}
			if !slices.Contains(full_paths, check_path) {
				full_paths = append(full_paths, check_path)
			}
		}
		if len(full_paths) == 0 {
			// 兜底：从任意存活进程的 maps 里定位同名库。
			// Android 10+ 的系统库在 /apex/... 下，而 -u/--name 场景
			// LibraryDirs 只有 APK 目录（甚至为空），光靠目录搜索找不到 libc.so。
			if p, e := findLibFromProcMaps(library); e == nil {
				sconfig.LibPath = p
				return nil
			}
			err = this.FindLibInApk(library, sconfig)
			if err == nil {
				return err
			}
			// 没找到
			return fmt.Errorf("can not find %s in these paths\n	%s", library, strings.Join(search_paths[:], "\n	"))
		}
		// 在已有的搜索路径下可能存在多个同名的库 提示用户指定全路径
		if len(full_paths) > 1 {
			return fmt.Errorf("find %d libs with the same name\n%s", len(full_paths), strings.Join(full_paths[:], "\n\t"))
		}
		// 修正为完整路径
		sconfig.LibPath = full_paths[0]
	}
	sconfig.RealFilePath = sconfig.LibPath
	return err
}

// findLibFromProcMaps 从任意存活进程的 /proc/<pid>/maps 中定位同名库的绝对路径。
// 用于没有具体 pid、也没有显式 --libdirs 的场景：Android 10+ 的系统库都在
// /apex/com.android.runtime/... 下，APK 目录里根本找不到 libc.so。
// 多个候选时优先返回 lib64 路径（本工具只支持 arm64）。
func findLibFromProcMaps(library string) (string, error) {
	dirs, err := os.ReadDir("/proc")
	if err != nil {
		return "", err
	}
	found := make(map[string]struct{})
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(d.Name())
		if err != nil {
			continue
		}
		content, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(content), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 6 {
				continue
			}
			p := fields[5]
			if strings.HasSuffix(p, " (deleted)") || filepath.Base(p) != library {
				continue
			}
			found[p] = struct{}{}
		}
	}
	if len(found) == 0 {
		return "", fmt.Errorf("not found")
	}
	paths := make([]string, 0, len(found))
	for p := range found {
		// 只接受本进程命名空间内确实存在的路径：
		// maps 里的路径属于“那个进程”的挂载命名空间，跨命名空间时
		// 我们的 kern_path 可能解析不到，直接传给内核只会拿到 ENOENT/EINVAL。
		if _, err := os.Stat(p); err == nil {
			paths = append(paths, p)
		}
	}
	if len(paths) == 0 {
		return "", fmt.Errorf("not found")
	}
	sort.Strings(paths)
	for _, p := range paths {
		if strings.Contains(p, "lib64") {
			return p, nil
		}
	}
	return paths[0], nil
}
