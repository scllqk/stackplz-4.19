package util

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"stackplz/assets"
)

const scanBytes = 2560

// 与 src/offsetscan.c 的 struct scan_result 对应
type scanResult struct {
	Tid  uint32
	Tgid uint32
	Done uint32
	Pad  uint32
	Comm [16]byte
	Raw  [scanBytes]byte
}

func hitList(vals []uint32) string {
	parts := make([]string, 0, len(vals))
	for _, v := range vals {
		parts = append(parts, fmt.Sprintf("%d", v))
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, ",")
}

func scanRaw(r *scanResult) (pidHits, tgidHits, commHits []uint32) {
	tid, tgid := r.Tid, r.Tgid
	var comm0 [8]byte
	copy(comm0[:], r.Comm[:8])

	for off := 0; off+8 <= scanBytes; off += 4 {
		v := binary.LittleEndian.Uint32(r.Raw[off : off+4])
		if v == tid {
			pidHits = append(pidHits, uint32(off))
		}
		if v == tgid {
			tgidHits = append(tgidHits, uint32(off))
		}
		if bytes.Equal(r.Raw[off:off+8], comm0[:]) {
			commHits = append(commHits, uint32(off))
		}
	}
	return
}

// ScanOffsets 在运行内核上定位 task_struct 的 pid/tgid/comm 真实偏移。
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

	ph, th, ch := scanRaw(&res)
	return fmt.Sprintf("scan on %s\n  tid=%d  hits: %s\n  tgid=%d hits: %s\n  comm=%q hits: %s",
		KernelRelease(), res.Tid, hitList(ph), res.Tgid, hitList(th), cstr(res.Comm[:]), hitList(ch)), nil
}
