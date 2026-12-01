package util

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"stackplz/assets"
)

// 与 src/offsetscan.c 的 struct scan_result 对应
type scanResult struct {
	Tid      uint32
	Tgid     uint32
	Np       uint32
	Nt       uint32
	Nc       uint32
	Done     uint32
	PidHits  [16]uint32
	TgidHits [16]uint32
	CommHits [16]uint32
	Comm     [16]byte
}

func fmtHits(h []uint32, n uint32) string {
	parts := make([]string, 0, n)
	for i := uint32(0); i < n && i < uint32(len(h)); i++ {
		parts = append(parts, fmt.Sprintf("%d", h[i]))
	}
	return strings.Join(parts, ",")
}

// ScanOffsets 在运行内核上扫描 task_struct，打印 tid/tgid/comm 命中的偏移。
// 用于内核构建配置无法精确复现时校准 static offset。
func ScanOffsets() (string, error) {
	obj, err := assets.Asset("user/assets/offsetscan.o")
	if err != nil {
		return "", fmt.Errorf("offsetscan asset missing: %v", err)
	}

	_ = unix.Setrlimit(unix.RLIMIT_MEMLOCK, &unix.Rlimit{Cur: unix.RLIM_INFINITY, Max: unix.RLIM_INFINITY})

	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(obj))
	if err != nil {
		return "", fmt.Errorf("offsetscan: load spec failed: %v", err)
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
		Programs: ebpf.ProgramOptions{LogSize: 1 << 20},
	})
	if err != nil {
		return "", fmt.Errorf("offsetscan: load failed: %v", err)
	}
	defer coll.Close()

	pid := uint32(os.Getpid())
	if err := coll.Maps["scan_target"].Put(uint32(0), &pid); err != nil {
		return "", fmt.Errorf("offsetscan: set target failed: %v", err)
	}

	prog := coll.Programs["offsetscan_sys_enter"]
	if prog == nil {
		return "", fmt.Errorf("offsetscan: program not found")
	}
	l, err := link.AttachRawTracepoint(link.RawTracepointOptions{Name: "sys_enter", Program: prog})
	if err != nil {
		return "", fmt.Errorf("offsetscan: attach failed: %v", err)
	}
	defer l.Close()

	var res scanResult
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_ = os.Getpid()
		time.Sleep(20 * time.Millisecond)
		if err := coll.Maps["scan_map"].Lookup(uint32(0), &res); err != nil {
			continue
		}
		if res.Done == 1 {
			break
		}
	}
	if res.Done != 1 {
		return "", fmt.Errorf("offsetscan: no sample captured")
	}

	return fmt.Sprintf("scan on %s\n  tid=%d hits: %s\n  tgid=%d hits: %s\n  comm=%q hits: %s",
		KernelRelease(), res.Tid, fmtHits(res.PidHits[:], res.Np),
		res.Tgid, fmtHits(res.TgidHits[:], res.Nt),
		cstr(res.Comm[:]), fmtHits(res.CommHits[:], res.Nc)), nil
}
