package event

import (
	"bytes"
	"fmt"
	"log"
	"os"
	"sync"
	"time"
)

// jstackStopWait 是 --jstack 等目标进入 SIGSTOP 停止态的最长等待时间。
// BPF 在事件点调用 bpf_send_signal(SIGSTOP)，但 perf 事件到用户态 worker
// 之间有时序差；远程解栈（StackPlzV2）读的是目标实时内存，必须等目标真的
// 停下再解析，否则会读到已经变化的栈/ART 元数据。
const jstackStopWait = 50 * time.Millisecond

var (
	jstackResumeMu    sync.Mutex
	jstackResumeTimer = make(map[uint32]*time.Timer)
)

// jstackResumeDelay 把同一批（进程级 SIGSTOP 前）已入队的 enter 事件统一在
// 一个安静窗口后恢复，避免某个 worker 解析完就 SIGCONT、其他 worker 仍在
// 远程解栈时目标已经重新运行（之前 zzbank 2/24、Files 5/151 的 wait 超时）。
const jstackResumeDelay = 200 * time.Millisecond

// scheduleJstackResume 对 --jstack + SIGSTOP + --auto 做按目标的合并恢复：
// 同一时间窗口内只起一个定时器，后续事件不重置；到期统一 SIGCONT。
func scheduleJstackResume(pid uint32, logger *log.Logger, debug bool) {
	if pid == 0 {
		return
	}
	jstackResumeMu.Lock()
	if _, ok := jstackResumeTimer[pid]; ok {
		jstackResumeMu.Unlock()
		return
	}
	jstackResumeTimer[pid] = time.AfterFunc(jstackResumeDelay, func() {
		jstackResumeMu.Lock()
		delete(jstackResumeTimer, pid)
		jstackResumeMu.Unlock()
		if debug && logger != nil {
			logger.Printf("jstack: auto SIGCONT pid=%d after %s quiet window", pid, jstackResumeDelay)
		}
		LetItResume(pid)
	})
	jstackResumeMu.Unlock()
}

// procStatState 返回 /proc/<pid>/stat 的第 3 个字段（进程状态字符）。
// comm 里可能包含空格和右括号，所以从最后一个 ')' 往后取。
func procStatState(path string) (byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	i := bytes.LastIndexByte(b, ')')
	if i < 0 || i+2 >= len(b) {
		return 0, fmt.Errorf("malformed stat: %s", path)
	}
	return b[i+2], nil
}

// waitTargetStoppedForJstack 在 --jstack + --kill/--tkill SIGSTOP 时等待目标
// 进程（或触发线程）进入停止态。目标已退出或等待超时时立即返回，由调用方
// 继续解栈/后续 AutoResume 放行，绝不阻塞退出路径。
func waitTargetStoppedForJstack(pid, tid uint32, logger *log.Logger, debug bool) {
	if pid == 0 {
		return
	}
	procPath := fmt.Sprintf("/proc/%d/stat", pid)
	taskPath := ""
	if tid != 0 {
		taskPath = fmt.Sprintf("/proc/%d/task/%d/stat", pid, tid)
	}
	deadline := time.Now().Add(jstackStopWait)
	for {
		state, err := procStatState(procPath)
		if err != nil {
			if debug && logger != nil {
				logger.Printf("jstack: wait stopped pid=%d stat unavailable: %v", pid, err)
			}
			return
		}
		if state == 'T' || state == 't' {
			if debug && logger != nil {
				logger.Printf("jstack: pid=%d stopped (state=%c) before remote unwind", pid, state)
			}
			return
		}
		if taskPath != "" {
			if tstate, terr := procStatState(taskPath); terr == nil && (tstate == 'T' || tstate == 't') {
				if debug && logger != nil {
					logger.Printf("jstack: pid=%d tid=%d stopped (state=%c) before remote unwind", pid, tid, tstate)
				}
				return
			}
		}
		if time.Now().After(deadline) {
			if debug && logger != nil {
				logger.Printf("jstack: pid=%d not stopped within %s (state=%c), continue unwind", pid, jstackStopWait, state)
			}
			return
		}
		time.Sleep(500 * time.Microsecond)
	}
}
