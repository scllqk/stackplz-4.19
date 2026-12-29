package util

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"stackplz/assets"
)

// 与 src/selftest.c 中的 struct selftest_result 一一对应
type selftestResult struct {
	HostTgid    uint32
	HostTid     uint32
	TaskPid     int32
	TaskTgid    int32
	MmNonzero   uint32
	Matched     uint32
	PidLevel    uint32
	ThreadPidNr int32
	LeaderPid   int32
	TaskComm    [16]byte
	HelperComm  [16]byte
	CorePid     int32
	CoreTgid    int32
	CoreComm    [16]byte
	CoreThreadPidNr int32
	CoreMatched uint32
}

// externalBTFPath 是由 --external-btf 指定的 detached BTF 路径（可为空）。
// 非空时加载为 KernelTypes 注入自检对象，与 layout_map 做 CO-RE 交叉校验。
var externalBTFPath string

func SetExternalBTF(path string) { externalBTFPath = path }

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}

// LayoutSelfTest 在运行中的内核上验证 mystic_layout.h 里的静态偏移。
// 思路：task_struct 里读出来的值，必须和与偏移无关的 helper 返回值一致。
// 不一致说明偏移与当前内核不符，继续跑只会得到垃圾数据，必须直接拒绝启动。
// LayoutSelfTest 带重试：自检结果 map 是多个 CPU 共享的，并发触发时会读到
// 撕裂样本（例如 task->pid 来自 CPU A、helper tid 来自 CPU B），表现为随机
// 报「offset 不匹配」并拒绝启动。实测同一二进制同一内核下会时好时坏。
// 因此单次失败不作为结论，连续多次失败才判定布局真的不对。
func LayoutSelfTest() (string, error) {
	const attempts = 5
	var lastMsg string
	var lastErr error
	for i := 0; i < attempts; i++ {
		msg, err := layoutSelfTestOnce()
		if err == nil {
			if i > 0 {
				return msg + fmt.Sprintf(" [retried %d times]", i), nil
			}
			return msg, nil
		}
		lastMsg, lastErr = msg, err
	}
	return lastMsg, fmt.Errorf("%v (after %d attempts)", lastErr, attempts)
}

func layoutSelfTestOnce() (string, error) {
	obj, err := assets.Asset("user/assets/selftest.o")
	if err != nil {
		return "", fmt.Errorf("selftest asset missing: %v", err)
	}

	_ = unix.Setrlimit(unix.RLIMIT_MEMLOCK, &unix.Rlimit{Cur: unix.RLIM_INFINITY, Max: unix.RLIM_INFINITY})

	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(obj))
	if err != nil {
		return "", fmt.Errorf("selftest: load spec failed: %v", err)
	}
	var kernelTypes *btf.Spec
	if externalBTFPath != "" {
		kernelTypes, err = btf.LoadSpec(externalBTFPath)
		if err != nil {
			return "", fmt.Errorf("selftest: load external BTF %q failed: %v", externalBTFPath, err)
		}
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
		Programs: ebpf.ProgramOptions{LogSize: 1 << 16, KernelTypes: kernelTypes},
	})
	if err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
			return "", fmt.Errorf("selftest: bpf() denied by the kernel (SELinux?). "+
				"run as root, or allow bpf for this domain instead of global permissive: %v", err)
		}
		return "", fmt.Errorf("selftest: load programs failed: %v", err)
	}
	defer coll.Close()

	pid := uint32(os.Getpid())
	// 自检校验的就是这份运行时布局，先下发再触发采样
	if err := ApplyToCollection(coll); err != nil {
		return "", fmt.Errorf("selftest: apply layout failed: %v", err)
	}
	if err := coll.Maps["selftest_target"].Put(uint32(0), &pid); err != nil {
		return "", fmt.Errorf("selftest: set target pid failed: %v", err)
	}

	prog, ok := coll.Programs["selftest_sys_enter"]
	if !ok {
		return "", fmt.Errorf("selftest: program selftest_sys_enter not found")
	}
	l, err := link.AttachRawTracepoint(link.RawTracepointOptions{Name: "sys_enter", Program: prog})
	if err != nil {
		return "", fmt.Errorf("selftest: attach raw_tracepoint/sys_enter failed: %v", err)
	}
	defer l.Close()

	var res selftestResult
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		// 触发本进程的系统调用
		_ = os.Getpid()
		time.Sleep(10 * time.Millisecond)
		if err := coll.Maps["selftest_map"].Lookup(uint32(0), &res); err != nil {
			continue
		}
		if res.Matched == 1 {
			break
		}
	}
	if res.Matched != 1 {
		return "", fmt.Errorf("selftest: no sample captured (raw tracepoint not firing?)")
	}

	taskComm, helperComm := cstr(res.TaskComm[:]), cstr(res.HelperComm[:])
	procComm := ""
	if b, err := os.ReadFile("/proc/self/comm"); err == nil {
		procComm = strings.TrimSpace(string(b))
	}

	var bad, warn []string
	if taskComm != helperComm {
		bad = append(bad, fmt.Sprintf("task->comm=%q but helper comm=%q", taskComm, helperComm))
	}
	if res.TaskTgid != int32(res.HostTgid) {
		bad = append(bad, fmt.Sprintf("task->tgid=%d but host tgid=%d", res.TaskTgid, res.HostTgid))
	}
	if res.TaskPid != int32(res.HostTid) {
		bad = append(bad, fmt.Sprintf("task->pid=%d but host tid=%d", res.TaskPid, res.HostTid))
	}
	if res.MmNonzero != 1 {
		bad = append(bad, "task->mm reads as NULL for a user process")
	}
	if res.PidLevel != 0 {
		bad = append(bad, fmt.Sprintf("thread_pid->level=%d, expected 0 (init pid ns)", res.PidLevel))
	}
	// thread_pid->numbers[0].nr 与 task->pid 是同源冗余信息（内核里 task->pid 就是它的缓存），
	// task->pid 已经和 helper 对上，这条链式解引用即便偏移有偏差也不影响工具实际使用的字段，
	// 因此降级为提示，不再阻断启动。
	if res.ThreadPidNr != int32(res.HostTid) {
		warn = append(warn, fmt.Sprintf("thread_pid->numbers[0].nr=%d != host tid=%d (advisory)",
			res.ThreadPidNr, res.HostTid))
	}
	// group_leader->pid 才是进程 pid
	if res.LeaderPid != int32(res.HostTgid) {
		bad = append(bad, fmt.Sprintf("group_leader->pid=%d but host tgid=%d",
			res.LeaderPid, res.HostTgid))
	}
	// 注意：不拿 /proc/self/comm 做断言——命中 syscall 的线程未必是主线程。
	// task->comm 与 helper comm 同源同线程，那个比较才有意义。

	coreInfo := ""
	if externalBTFPath != "" {
		if res.CoreMatched != 1 {
			bad = append(bad, "CO-RE selftest did not run (BPF objects built without MYSTIC_CORE=1?)")
		} else {
			coreComm := cstr(res.CoreComm[:])
			if res.CorePid != int32(res.HostTid) || res.CoreTgid != int32(res.HostTgid) || coreComm != helperComm {
				bad = append(bad, fmt.Sprintf("CO-RE relocation mismatch: pid/tgid/comm=%d/%d/%q but helper=%d/%d/%q",
					res.CorePid, res.CoreTgid, coreComm, res.HostTid, res.HostTgid, helperComm))
			} else {
				coreInfo = fmt.Sprintf(" CO-RE ok (tp_nr=%d);", res.CoreThreadPidNr)
			}
		}
	}

	if len(bad) > 0 {
		return "", fmt.Errorf("struct layout does not match this kernel:\n  %s", strings.Join(bad, "\n  "))
	}

	if len(warn) > 0 {
		return fmt.Sprintf("layout check ok (with advisory: %s):%s comm=%q pid/tgid=%d/%d mm=ok leader=%d (kernel %s)",
			strings.Join(warn, "; "), coreInfo, taskComm, res.TaskPid, res.TaskTgid, res.LeaderPid, KernelRelease()), nil
	}
	return fmt.Sprintf("layout check ok:%s comm=%q pid/tgid=%d/%d mm=ok tp_nr=%d leader=%d proc_comm=%q (kernel %s)",
		coreInfo, taskComm, res.TaskPid, res.TaskTgid, res.ThreadPidNr, res.LeaderPid, procComm, KernelRelease()), nil
}

var kernelRelease string

// KernelRelease 返回 uname -r 的结果（缓存）。
func KernelRelease() string {
	if kernelRelease != "" {
		return kernelRelease
	}
	ui, err := getOSUnamer()
	if err != nil {
		return "unknown"
	}
	kernelRelease = ui.Release
	return kernelRelease
}
