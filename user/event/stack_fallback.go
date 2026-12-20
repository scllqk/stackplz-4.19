package event

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"

	"stackplz/user/util"
)

// 无 FP / VMP 匿名段代码的栈回退：
// libunwindstack（StackPlzV2 / 旧库）依赖 frame pointer 链，VMP 解释器线程无 FP 时输出 0 帧。
// 这里对内核采回的 [sp, sp+stack_size) 原始字节做保守扫描：把落在可执行映射里的 8 字节值
// 当作候选返回地址（arm64 剥掉 PAC/TBI 高位，剔除 pc/lr 自身，去重，最多 12 条），
// 并用 /proc/<pid>/maps 做 lib+off / anon+off 符号化。只在 Stackinfo 为空时触发，不影响正常 unwind。

type stackExecSeg struct {
	start, end uint64
	fileOff    uint64
	path       string
}

func (this *ContextEvent) applyStackFallback() {
	if !this.mconf.StackFallback {
		return
	}
	hadFrames := strings.TrimSpace(this.Stackinfo) != ""
	if hadFrames && !this.mconf.StackFallbackForce {
		return
	}
	if this.UnwindBuffer == nil || len(this.UnwindBuffer.Data) < 8 {
		return
	}
	maps, err := util.ReadMapsByPid(this.Pid)
	if err != nil || maps == "" {
		return
	}
	segs := parseStackExecSegs(maps)
	if len(segs) == 0 {
		return
	}
	regs := this.UnwindBuffer.Regs
	pc := stripStackAddr(regs[32])
	lr := stripStackAddr(regs[30])

	data := this.UnwindBuffer.Data
	limit := len(data)
	if limit > 4096 {
		limit = 4096
	}
	seen := map[uint64]bool{}
	var b strings.Builder
	n := 0
	const maxN = 12
	for off := 0; off+8 <= limit; off += 8 {
		v := stripStackAddr(binary.LittleEndian.Uint64(data[off : off+8]))
		if v < 0x100000 || v == pc || v == lr {
			continue
		}
		if seen[v] {
			continue
		}
		seg := findStackExecSeg(segs, v)
		if seg == nil {
			continue
		}
		seen[v] = true
		name := "anon"
		var rel uint64
		if seg.path != "" && !strings.HasPrefix(seg.path, "[") {
			name = stackPathBase(seg.path)
			if seg.start >= seg.fileOff {
				rel = v - (seg.start - seg.fileOff)
			} else {
				rel = v - seg.start
			}
		} else {
			rel = v - seg.start
		}
		fmt.Fprintf(&b, "#%02d 0x%x %s+0x%x [sp+0x%x]\n", n, v, name, rel, off)
		n++
		if n >= maxN {
			break
		}
	}
	if n == 0 {
		return
	}
	section := fmt.Sprintf("fallback(no-fp stack scan, %d candidates):\n%s", n, strings.TrimRight(b.String(), "\n"))
	if hadFrames {
		this.Stackinfo = this.Stackinfo + "\n" + section
	} else {
		this.Stackinfo = section
	}
}

func stripStackAddr(v uint64) uint64 {
	return v & 0x0000ffffffffffff
}

func parseStackExecSegs(maps string) []stackExecSeg {
	var segs []stackExecSeg
	for _, line := range strings.Split(maps, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || !strings.Contains(f[1], "x") {
			continue
		}
		parts := strings.SplitN(f[0], "-", 2)
		if len(parts) != 2 {
			continue
		}
		start, err1 := strconv.ParseUint(parts[0], 16, 64)
		end, err2 := strconv.ParseUint(parts[1], 16, 64)
		if err1 != nil || err2 != nil || end <= start {
			continue
		}
		var off uint64
		if len(f) >= 3 {
			off, _ = strconv.ParseUint(f[2], 16, 64)
		}
		var path string
		if len(f) >= 6 {
			path = strings.Join(f[5:], " ")
		}
		segs = append(segs, stackExecSeg{start: start, end: end, fileOff: off, path: path})
	}
	return segs
}

func findStackExecSeg(segs []stackExecSeg, v uint64) *stackExecSeg {
	for i := range segs {
		if v >= segs[i].start && v < segs[i].end {
			return &segs[i]
		}
	}
	return nil
}

func stackPathBase(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 && i+1 < len(p) {
		return p[i+1:]
	}
	return p
}
