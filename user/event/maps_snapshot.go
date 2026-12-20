package event

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

// MapsSnapshotFile 是 --maps-out 落盘的 /proc/<pid>/maps 快照。
// 用途：日志里的 lr/pc 在进程退出后无法再从 /proc 读取 maps，离线 --summary
// 可用快照把地址解析到 lib.so+off 或 anon@0x<start>(perms)+off。
type MapsSnapshotFile struct {
	Version    int                 `json:"version"`
	CapturedAt uint64              `json:"captured_at"`
	Snapshots  []MapsSnapshotEntry `json:"snapshots"`
}

type MapsSnapshotEntry struct {
	Phase string   `json:"phase"` // start | close
	Pid   uint32   `json:"pid"`
	Lines []string `json:"lines"`
}

const mapsSnapshotVersion = 1
const mapsSnapshotMaxPids = 64

// WriteMapsSnapshot 读 /proc/<pid>/maps 并把快照合并写入 path。
// phase="start" 时重置文件（每次运行独立）；phase="close" 保留 start 条目并追加/替换 close 条目。
// 返回实际写入条目的 pid 数。
func WriteMapsSnapshot(path, phase string, pids []uint32) (int, error) {
	if path == "" {
		return 0, nil
	}
	seq := make([]uint32, 0, len(pids))
	seen := map[uint32]bool{}
	for _, pid := range pids {
		if pid == 0 || seen[pid] {
			continue
		}
		seen[pid] = true
		seq = append(seq, pid)
	}
	sort.Slice(seq, func(i, j int) bool { return seq[i] < seq[j] })
	if len(seq) > mapsSnapshotMaxPids {
		seq = seq[:mapsSnapshotMaxPids]
	}

	f := MapsSnapshotFile{Version: mapsSnapshotVersion}
	if phase != "start" {
		if b, err := os.ReadFile(path); err == nil {
			var old MapsSnapshotFile
			if json.Unmarshal(b, &old) == nil && old.Version == mapsSnapshotVersion {
				f = old
			}
		}
	}
	// 替换同 phase 的旧条目（重复调用不累积）
	kept := f.Snapshots[:0]
	for _, e := range f.Snapshots {
		if e.Phase == phase {
			continue
		}
		kept = append(kept, e)
	}
	f.Snapshots = kept

	written := 0
	for _, pid := range seq {
		content, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
		if err != nil || len(content) == 0 {
			continue
		}
		lines := make([]string, 0, 256)
		for _, line := range strings.Split(string(content), "\n") {
			if strings.TrimSpace(line) != "" {
				lines = append(lines, strings.TrimRight(line, "\r"))
			}
		}
		if len(lines) == 0 {
			continue
		}
		f.Snapshots = append(f.Snapshots, MapsSnapshotEntry{Phase: phase, Pid: pid, Lines: lines})
		written++
	}
	f.Version = mapsSnapshotVersion
	f.CapturedAt = uint64(time.Now().UnixNano())
	data, err := json.MarshalIndent(&f, "", "  ")
	if err != nil {
		return written, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		return written, err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return written, err
	}
	return written, nil
}

type snapshotSegment struct {
	start, end uint64
	offset     uint64
	perms      string
	label      string
	isAnon     bool
}

// MapsResolver 把地址解析为 lib.so+0x<off> / anon@0x<start>(perms)+0x<off>。
type MapsResolver struct {
	segs []snapshotSegment
}

// LoadMapsSnapshot 读取 --maps-out 文件。
func LoadMapsSnapshot(path string) (*MapsResolver, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f MapsSnapshotFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	r := &MapsResolver{}
	for _, e := range f.Snapshots {
		for _, line := range e.Lines {
			start, end, off, _, perms, _, segPath, ok := parseMapsLine(line)
			if !ok || end <= start {
				continue
			}
			label, anon := mapLabel(segPath, perms, start)
			r.segs = append(r.segs, snapshotSegment{start: start, end: end, offset: off, perms: perms, label: label, isAnon: anon})
		}
	}
	return r, nil
}

// Count 返回已加载的映射段总数。
func (r *MapsResolver) Count() int {
	if r == nil {
		return 0
	}
	return len(r.segs)
}

// ResolveAddr 返回地址的符号化结果（找不到返回空字符串）。
// 后写入的 close 快照优先（逆序查找）。
func (r *MapsResolver) ResolveAddr(addr uint64) string {
	if r == nil {
		return ""
	}
	for i := len(r.segs) - 1; i >= 0; i-- {
		s := r.segs[i]
		if addr < s.start || addr >= s.end {
			continue
		}
		delta := addr - s.start
		off := delta
		if !s.isAnon {
			off = s.offset + delta
		}
		return fmt.Sprintf("%s + 0x%x", s.label, off)
	}
	return ""
}
