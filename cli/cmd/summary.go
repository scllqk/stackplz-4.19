package cmd

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"stackplz/user/event"
	"strconv"
	"strings"
)

// 离线日志汇总（--summary）：不加载任何 BPF 模块，只在主机/设备上读日志文件。
// 支持 -j 的 JSON 逐行日志，也兼容 --getoff 的文本日志：
//   [ts|pid|tid|comm] openat(pathname="/proc/self/maps", ...) LR:0x..(off) PC:0x..(off) SP:0x..
// 汇总输出：syscall 计数、top LR/PC（带偏移列）、top 路径参数（pathname/filename/path）。
// 加 --summary-diff <second.log> 时打印两份日志的 syscall / LR 增量（B - A）。

type summaryAgg struct {
	file          string
	enter, exits  int
	markers       int
	skippedLines  int
	badEventLines int
	syscalls      map[string]int
	lrs           map[string]int
	pcs           map[string]int
	paths         map[string]int
	tsMin, tsMax  uint64
	maps          *event.MapsResolver
	stats         *summaryStats
}

func newSummaryAgg(file string) *summaryAgg {
	return &summaryAgg{
		file:     file,
		syscalls: map[string]int{},
		lrs:      map[string]int{},
		pcs:      map[string]int{},
		paths:    map[string]int{},
		stats:    newSummaryStats(),
	}
}

func (a *summaryAgg) noteTS(ts uint64) {
	if ts == 0 {
		return
	}
	if a.tsMin == 0 || ts < a.tsMin {
		a.tsMin = ts
	}
	if ts > a.tsMax {
		a.tsMax = ts
	}
}

type summaryJSONEvent struct {
	Event      string          `json:"event"`
	Comm       string          `json:"comm"`
	HostTid    uint32          `json:"host_tid"`
	Tid        uint32          `json:"tid"`
	Pid        uint32          `json:"pid"`
	Uid        uint32          `json:"uid"`
	PointName  string          `json:"point_name"`
	LR         string          `json:"lr"`
	PC         string          `json:"pc"`
	LROff      string          `json:"lr_off"`
	PCOff      string          `json:"pc_off"`
	Ts         uint64          `json:"ts"`
	PointValue json.RawMessage `json:"point_value"`
	StackStr   string          `json:"stack_str"`
}

func (a *summaryAgg) addJSON(line []byte) bool {
	var ev summaryJSONEvent
	if err := json.Unmarshal(line, &ev); err != nil {
		return false
	}
	a.noteTS(ev.Ts)
	switch ev.Event {
	case "marker":
		a.markers++
		return true
	case "sys_enter":
		a.enter++
		name := ev.PointName
		if name == "" {
			name = "?"
		}
		a.syscalls[name]++
		if ev.LR != "" {
			a.lrs[ev.LR+"|"+ev.LROff]++
		}
		if ev.PC != "" {
			a.pcs[ev.PC+"|"+ev.PCOff]++
		}
		for _, p := range extractSummaryPaths(ev.PointValue) {
			a.paths[p]++
		}
		tid := ev.HostTid
		if tid == 0 {
			tid = ev.Tid
		}
		a.stats.noteGroup(ev.Pid, uint64(tid), ev.Comm)
		a.stats.noteStack(parseStackFrames(ev.StackStr))
		a.stats.noteEnter(uint64(tid), name, ev.Ts)
		a.stats.noteBucket(ev.Ts, false)
	case "sys_exit":
		a.exits++
		name := ev.PointName
		if name == "" {
			name = "?"
		}
		tid := ev.HostTid
		if tid == 0 {
			tid = ev.Tid
		}
		a.stats.noteRet(name, extractRetValue(ev.PointValue))
		a.stats.noteExit(uint64(tid), name, ev.Ts)
		a.stats.noteBucket(ev.Ts, true)
	}
	return true
}

func extractSummaryPaths(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var arr []map[string]any
	if err := json.Unmarshal(raw, &arr); err != nil {
		return nil
	}
	var out []string
	for _, m := range arr {
		name, _ := m["arg_name"].(string)
		name = strings.TrimPrefix(name, "*")
		switch name {
		case "pathname", "filename", "path", "oldpath", "newpath":
		default:
			continue
		}
		switch v := m["arg_value"].(type) {
		case string:
			if v != "" {
				out = append(out, v)
			}
		case map[string]any:
			// 字符串参数在 JSON 里是 {"ptr":..,"ptr_value":{"value":"/path",..}}
			if pv, ok := v["ptr_value"].(map[string]any); ok {
				if sv, ok := pv["value"].(string); ok && sv != "" {
					out = append(out, sv)
				}
			} else if sv, ok := v["value"].(string); ok && sv != "" {
				out = append(out, sv)
			}
		}
	}
	return out
}

var summaryTextRe = regexp.MustCompile(`^\[([^\]]*)\] (\w+)\(.*?\) LR:0x([0-9a-fA-F]+)(?:\(([^)]*)\))? PC:0x([0-9a-fA-F]+)(?:\(([^)]*)\))?`)
var summaryPathPtrRe = regexp.MustCompile(`(?:pathname|filename|path)=0x[0-9a-fA-F]+\(([^)]*)\)`)
var summaryPathRawRe = regexp.MustCompile(`(?:pathname|filename|path)="?(/[^",)\s]+)`)

var summaryTextExitRe = regexp.MustCompile(`^\[([^\]]*)\] (\w+)\((.*)\)\s*$`)

func (a *summaryAgg) addText(line string) bool {
	if m := summaryTextRe.FindStringSubmatch(line); m != nil {
		ts, pid, tid, comm := parseSummaryUUID(m[1])
		a.noteTS(ts)
		a.enter++
		a.syscalls[m[2]]++
		lr := "0x" + m[3]
		lrOff := m[4]
		pc := "0x" + m[5]
		pcOff := m[6]
		a.lrs[lr+"|"+lrOff]++
		a.pcs[pc+"|"+pcOff]++
		for _, pm := range summaryPathPtrRe.FindAllStringSubmatch(line, -1) {
			a.paths[pm[1]]++
		}
		for _, pm := range summaryPathRawRe.FindAllStringSubmatch(line, -1) {
			a.paths[pm[1]]++
		}
		a.stats.noteGroup(pid, uint64(tid), comm)
		a.stats.noteEnter(uint64(tid), m[2], ts)
		a.stats.noteBucket(ts, false)
		return true
	}
	if m := summaryTextExitRe.FindStringSubmatch(line); m != nil {
		ts, _, tid, _ := parseSummaryUUID(m[1])
		a.noteTS(ts)
		a.exits++
		a.stats.noteRet(m[2], extractTextRet(m[3]))
		a.stats.noteExit(uint64(tid), m[2], ts)
		a.stats.noteBucket(ts, true)
		return true
	}
	return false
}

func parseSummaryFile(path string, bucketMs uint64) (*summaryAgg, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	a := newSummaryAgg(path)
	if bucketMs > 0 {
		a.stats.bucketNs = bucketMs * uint64(1e6)
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4*1024*1024), 64*1024*1024)
	var pendingFrames []string
	flushFrames := func() {
		if len(pendingFrames) > 0 {
			a.stats.noteStack(pendingFrames)
			pendingFrames = nil
		}
	}
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		if line[0] == '{' {
			flushFrames()
			if !a.addJSON(line) {
				a.badEventLines++
				a.skippedLines++
			}
			continue
		}
		str := string(line)
		if str == "Backtrace:" || strings.HasPrefix(str, "fallback(") {
			continue
		}
		if fkey, ok := parseStackFrameLine(str); ok {
			pendingFrames = append(pendingFrames, fkey)
			continue
		}
		if line[0] == '[' {
			flushFrames()
			if strings.HasPrefix(str, "[MARK] ") {
				a.markers++
				continue
			}
			if !a.addText(str) {
				a.badEventLines++
				a.skippedLines++
			}
			continue
		}
		flushFrames()
		a.skippedLines++
	}
	flushFrames()
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return a, nil
}

type summaryKV struct {
	K string
	V int
}

func topNSummary(m map[string]int, n int) []summaryKV {
	out := make([]summaryKV, 0, len(m))
	for k, v := range m {
		out = append(out, summaryKV{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].V != out[j].V {
			return out[i].V > out[j].V
		}
		return out[i].K < out[j].K
	})
	if n > 0 && len(out) > n {
		out = out[:n]
	}
	return out
}

func splitSummaryKey(k string) (string, string) {
	parts := strings.SplitN(k, "|", 2)
	if len(parts) == 2 {
		return parts[0], parts[1]
	}
	return k, ""
}

func (a *summaryAgg) resolvedSuffix(addr, off string) string {
	if a.maps == nil {
		return ""
	}
	// 日志里已有 --getoff 偏移时不重复打印；只补空偏移或 NOTFOUND/UNKNOWN（老日志/匿名段）
	need := off == "" || strings.Contains(off, "NOTFOUND") || strings.Contains(off, "UNKNOWN") || strings.Contains(off, "UNNKOWN")
	if !need {
		return ""
	}
	u, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(addr), "0x"), 16, 64)
	if err != nil {
		return ""
	}
	if s := a.maps.ResolveAddr(u); s != "" {
		return "  [maps: " + s + "]"
	}
	return ""
}

func (a *summaryAgg) printSummary(top int) {
	if top <= 0 {
		top = 15
	}
	fmt.Printf("== summary %s\n", a.file)
	fmt.Printf("   enter=%d exit=%d ts=[%d..%d] skipped_lines=%d bad_lines=%d markers=%d\n", a.enter, a.exits, a.tsMin, a.tsMax, a.skippedLines, a.badEventLines, a.markers)
	fmt.Printf("-- syscalls (enter): %d distinct\n", len(a.syscalls))
	for _, kv := range topNSummary(a.syscalls, top) {
		fmt.Printf("  %8d  %s\n", kv.V, kv.K)
	}
	fmt.Printf("-- top lr:\n")
	for _, kv := range topNSummary(a.lrs, top) {
		addr, off := splitSummaryKey(kv.K)
		fmt.Printf("  %8d  %s  %s%s\n", kv.V, addr, off, a.resolvedSuffix(addr, off))
	}
	fmt.Printf("-- top pc:\n")
	for _, kv := range topNSummary(a.pcs, top) {
		addr, off := splitSummaryKey(kv.K)
		fmt.Printf("  %8d  %s  %s%s\n", kv.V, addr, off, a.resolvedSuffix(addr, off))
	}
	fmt.Printf("-- top paths:\n")
	for _, kv := range topNSummary(a.paths, top) {
		fmt.Printf("  %8d  %s\n", kv.V, kv.K)
	}
	a.stats.printText(a, top)
}

func printSummaryDiff(a, b *summaryAgg, top int) {
	if top <= 0 {
		top = 15
	}
	fmt.Printf("== diff: %s (B) - %s (A)  [sys_enter]\n", b.file, a.file)
	fmt.Printf("   enter: %d -> %d (%+d)\n", a.enter, b.enter, b.enter-a.enter)

	keys := map[string]bool{}
	for k := range a.syscalls {
		keys[k] = true
	}
	for k := range b.syscalls {
		keys[k] = true
	}
	type deltaKV struct {
		K string
		A int
		B int
		D int
	}
	var sd []deltaKV
	for k := range keys {
		sd = append(sd, deltaKV{k, a.syscalls[k], b.syscalls[k], b.syscalls[k] - a.syscalls[k]})
	}
	sort.Slice(sd, func(i, j int) bool {
		if absInt(sd[i].D) != absInt(sd[j].D) {
			return absInt(sd[i].D) > absInt(sd[j].D)
		}
		return sd[i].K < sd[j].K
	})
	fmt.Printf("-- syscall delta (top %d by |delta|):\n", top)
	if len(sd) > top {
		sd = sd[:top]
	}
	for _, d := range sd {
		fmt.Printf("  %+8d  (%d -> %d)  %s\n", d.D, d.A, d.B, d.K)
	}

	lkeys := map[string]bool{}
	for k := range a.lrs {
		lkeys[k] = true
	}
	for k := range b.lrs {
		lkeys[k] = true
	}
	var ld []deltaKV
	for k := range lkeys {
		ld = append(ld, deltaKV{k, a.lrs[k], b.lrs[k], b.lrs[k] - a.lrs[k]})
	}
	sort.Slice(ld, func(i, j int) bool {
		if absInt(ld[i].D) != absInt(ld[j].D) {
			return absInt(ld[i].D) > absInt(ld[j].D)
		}
		return ld[i].K < ld[j].K
	})
	fmt.Printf("-- lr delta (top %d by |delta|):\n", top)
	if len(ld) > top {
		ld = ld[:top]
	}
	for _, d := range ld {
		addr, off := splitSummaryKey(d.K)
		fmt.Printf("  %+8d  (%d -> %d)  %s  %s%s\n", d.D, d.A, d.B, addr, off, a.resolvedSuffix(addr, off))
	}
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

// runSummaryCmd 是 --summary 的入口：读日志 → 输出聚合；--summary-diff 再输出对比。
func runSummaryCmd(file, diff string, top int, mapsPath string, asJSON bool, bucketMs uint64, exportCfg bool) error {
	if file == "" {
		return fmt.Errorf("--summary needs a log file")
	}
	if top <= 0 {
		top = 15
	}
	if mapsPath == "" {
		cand := file + ".maps.json"
		if _, serr := os.Stat(cand); serr == nil {
			mapsPath = cand
		}
	}
	var resolver *event.MapsResolver
	if mapsPath != "" {
		r, err := event.LoadMapsSnapshot(mapsPath)
		if err != nil {
			return fmt.Errorf("load maps snapshot %s failed: %w", mapsPath, err)
		}
		resolver = r
		if !asJSON {
			fmt.Printf("== maps snapshot %s (%d segments)\n", mapsPath, resolver.Count())
		}
	}
	a, err := parseSummaryFile(file, bucketMs)
	if err != nil {
		return err
	}
	a.maps = resolver
	if asJSON {
		rep := a.buildJSONReport(top, mapsPath)
		if exportCfg {
			rep.Export = a.buildSummaryExport(top)
		}
		if diff != "" {
			b, err := parseSummaryFile(diff, bucketMs)
			if err != nil {
				return err
			}
			b.maps = resolver
			rep.Diff = buildSummaryDiffJSON(a, b, top)
		}
		data, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(data))
		return nil
	}
	a.printSummary(top)
	if exportCfg {
		printSummaryExport(a, top)
	}
	if diff != "" {
		b, err := parseSummaryFile(diff, bucketMs)
		if err != nil {
			return err
		}
		b.maps = resolver
		printSummaryDiff(a, b, top)
	}
	return nil
}
