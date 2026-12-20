package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// heldInstanceLock keeps the lock file open for the lifetime of the process.
// flock is released automatically by the kernel when the process exits.
var heldInstanceLock *os.File

// acquireInstanceLock 在加载 BPF 前拿独占 flock，阻止第二个 stackplz 实例共享同一
// raw tracepoint（两实例同时挂载会把事件分流，且都表现为"丢事件"）。
func acquireInstanceLock(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0644)
	if err != nil {
		return fmt.Errorf("open lock file %s failed: %w", path, err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		holder := ""
		if b, rerr := io.ReadAll(f); rerr == nil {
			holder = strings.TrimSpace(string(b))
		}
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			if len(holder) > 240 {
				holder = holder[:240] + "..."
			}
			if holder != "" {
				return fmt.Errorf("another stackplz instance is already running (lock=%s; holder: %s). Concurrent tracers share the raw tracepoint and split events; use --lock-file '' to disable", path, holder)
			}
			return fmt.Errorf("another stackplz instance is already running (lock=%s); use --lock-file '' to disable", path)
		}
		return fmt.Errorf("flock %s failed: %w", path, err)
	}
	info := fmt.Sprintf("pid=%d start=%s argv=%s\n", os.Getpid(), time.Now().Format(time.RFC3339), strings.Join(os.Args, " "))
	_ = f.Truncate(0)
	_, _ = f.Seek(0, 0)
	_, _ = f.WriteString(info)
	_ = f.Sync()
	heldInstanceLock = f
	return nil
}
