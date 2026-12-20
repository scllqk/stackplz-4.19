package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// summaryStats 收集 v1.5.0 的深化统计：栈帧/调用栈热点、ret/errno、
// enter->exit 配对耗时、pid/tid/comm 分布、时间桶。
type summaryStats struct {
	frames map[string]int
	stacks map[string]int
	rets   map[string]map[string]int // syscall -> retKey -> count
	errnos map[string]int
	pids   map[uint32]int
	tids   map[uint64]int
	comms  map[string]int

	durations      map[string]*summaryDurAgg
	pending        map[uint64][]summaryPending
	paired         int
	pairsNoTs      int
	unpairedExits  int
	droppedPending int

	buckets  map[uint64]*summaryBucket
	bucketNs uint64
}

type summaryPending struct {
	name string
	ts   uint64
}

type summaryDurAgg struct {
	Count   int
	SumNs   uint64
	samples []uint64
}

type summaryBucket struct {
	start uint64
	enter int
	exits int
}

func newSummaryStats() *summaryStats {
	return &summaryStats{
		frames:    map[string]int{},
		stacks:    map[string]int{},
		rets:      map[string]map[string]int{},
		errnos:    map[string]int{},
		pids:      map[uint32]int{},
		tids:      map[uint64]int{},
		comms:     map[string]int{},
		durations: map[string]*summaryDurAgg{},
		pending:   map[uint64][]summaryPending{},
		buckets:   map[uint64]*summaryBucket{},
	}
}

var summaryErrnoNames = map[int]string{
	1: "EPERM", 2: "ENOENT", 3: "ESRCH", 4: "EINTR", 5: "EIO", 6: "ENXIO",
	7: "E2BIG", 8: "ENOEXEC", 9: "EBADF", 10: "ECHILD", 11: "EAGAIN",
	12: "ENOMEM", 13: "EACCES", 14: "EFAULT", 16: "EBUSY", 17: "EEXIST",
	18: "EXDEV", 19: "ENODEV", 20: "ENOTDIR", 21: "EISDIR", 22: "EINVAL",
	23: "ENFILE", 24: "EMFILE", 25: "ENOTTY", 27: "EFBIG", 28: "ENOSPC",
	29: "ESPIPE", 30: "EROFS", 31: "EMLINK", 32: "EPIPE", 33: "EDOM",
	34: "ERANGE", 35: "EDEADLK", 36: "ENAMETOOLONG", 37: "ENOLCK",
	38: "ENOSYS", 39: "ENOTEMPTY", 40: "ELOOP", 75: "EOVERFLOW",
	88: "ENOTSOCK", 95: "EOPNOTSUPP", 97: "EAFNOSUPPORT", 98: "EADDRINUSE",
	99: "EADDRNOTAVAIL", 103: "ECONNABORTED", 104: "ECONNRESET",
	110: "ETIMEDOUT", 111: "ECONNREFUSED", 112: "EHOSTDOWN", 113: "EHOSTUNREACH",
	115: "EINPROGRESS", 125: "ECANCELED",
}

func formatRetInt(v int64) (key, errno string) {
	if v < 0 && v >= -4095 {
		n := int(-v)
		if name, ok := summaryErrnoNames[n]; ok {
			return fmt.Sprintf("%d (%s)", v, name), name
		}
		return fmt.Sprintf("%d (errno)", v), fmt.Sprintf("errno %d", n)
	}
	return strconv.FormatInt(v, 10), ""
}

func normalizeRetValue(raw string) (key, errno string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ""
	}
	if strings.HasPrefix(raw, "0x") || strings.HasPrefix(raw, "0X") ||
		strings.HasPrefix(raw, "-0x") || strings.HasPrefix(raw, "-0X") {
		if v, err := strconv.ParseInt(raw, 0, 64); err == nil {
			return formatRetInt(v)
		}
		if u, err := strconv.ParseUint(strings.TrimPrefix(strings.TrimPrefix(raw, "0x"), "0X"), 16, 64); err == nil {
			if u >= 0xfffffffffffff000 {
				return formatRetInt(int64(u))
			}
			return fmt.Sprintf("0x%x", u), ""
		}
	}
	if v, err := strconv.ParseInt(raw, 10, 64); err == nil {
		return formatRetInt(v)
	}
	return raw, ""
}

func extractRetValue(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var arr []struct {
		ArgName  string          `json:"arg_name"`
		ArgValue json.RawMessage `json:"arg_value"`
	}
	if json.Unmarshal(raw, &arr) != nil {
		return ""
	}
	for _, it := range arr {
		if strings.TrimPrefix(it.ArgName, "*") != "ret" {
			continue
		}
		var s string
		if json.Unmarshal(it.ArgValue, &s) == nil {
			return s
		}
		var n json.Number
		dec := json.NewDecoder(bytes.NewReader(it.ArgValue))
		dec.UseNumber()
		if dec.Decode(&n) == nil {
			return n.String()
		}
	}
	return ""
}

var summaryTextRetRe = regexp.MustCompile(`(?:^|,\s*)ret=([^,)]*)`)

func extractTextRet(args string) string {
	m := summaryTextRetRe.FindStringSubmatch(args)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(m[1])
}

func parseSummaryUUID(raw string) (ts uint64, pid uint32, tid uint32, comm string) {
	parts := strings.Split(raw, "|")
	n := len(parts)
	if n < 3 {
		return
	}
	comm = strings.TrimSpace(parts[n-1])
	if v, err := strconv.ParseUint(parts[n-2], 10, 32); err == nil {
		tid = uint32(v)
	}
	if v, err := strconv.ParseUint(parts[n-3], 10, 32); err == nil {
		pid = uint32(v)
	}
	if n >= 4 {
		if v, err := strconv.ParseUint(parts[n-4], 10, 64); err == nil {
			ts = v
		}
	}
	return
}

var (
	summaryStackPrimaryRe  = regexp.MustCompile(`^#\d+\s+pc\s+(?:0x)?[0-9a-fA-F]+\s+(.+)$`)
	summaryStackFallbackRe = regexp.MustCompile(`^#\d+\s+(?:0x)?[0-9a-fA-F]+\s+(\S+)\s+\[sp\+0x[0-9a-fA-F]+\]$`)
)

func normalizeSummaryFrame(rest string) string {
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return ""
	}
	if strings.HasPrefix(rest, "<") {
		return rest
	}
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return ""
	}
	head := fields[0]
	if strings.HasPrefix(head, "/") {
		if i := strings.LastIndex(head, "/"); i >= 0 && i+1 < len(head) {
			head = head[i+1:]
		}
	}
	if len(fields) == 1 {
		return head
	}
	return head + " " + strings.Join(fields[1:], " ")
}

func parseStackFrameLine(line string) (string, bool) {
	line = strings.TrimSpace(line)
	if m := summaryStackPrimaryRe.FindStringSubmatch(line); m != nil {
		f := normalizeSummaryFrame(m[1])
		return f, f != ""
	}
	if m := summaryStackFallbackRe.FindStringSubmatch(line); m != nil {
		return m[1], true
	}
	return "", false
}

func parseStackFrames(stack string) []string {
	if stack == "" {
		return nil
	}
	var frames []string
	for _, line := range strings.Split(stack, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Backtrace:") || strings.HasPrefix(line, "fallback(") {
			continue
		}
		if f, ok := parseStackFrameLine(line); ok {
			frames = append(frames, f)
		}
	}
	return frames
}

func (st *summaryStats) noteStack(frames []string) {
	if len(frames) == 0 {
		return
	}
	for _, f := range frames {
		st.frames[f]++
	}
	n := len(frames)
	if n > 3 {
		n = 3
	}
	st.stacks[strings.Join(frames[:n], " <- ")]++
}

func (st *summaryStats) noteGroup(pid uint32, tid uint64, comm string) {
	if pid != 0 {
		st.pids[pid]++
	}
	if tid != 0 {
		st.tids[tid]++
	}
	if comm == "" {
		comm = "?"
	}
	st.comms[comm]++
}

func (st *summaryStats) noteRet(syscall, ret string) {
	if ret == "" {
		return
	}
	key, errno := normalizeRetValue(ret)
	if key == "" {
		return
	}
	m := st.rets[syscall]
	if m == nil {
		m = map[string]int{}
		st.rets[syscall] = m
	}
	m[key]++
	if errno != "" {
		st.errnos[errno]++
	}
}

func (st *summaryStats) noteBucket(ts uint64, isExit bool) {
	if st.bucketNs == 0 || ts == 0 {
		return
	}
	start := (ts / st.bucketNs) * st.bucketNs
	b := st.buckets[start]
	if b == nil {
		b = &summaryBucket{start: start}
		st.buckets[start] = b
	}
	if isExit {
		b.exits++
	} else {
		b.enter++
	}
}

func (st *summaryStats) noteEnter(tid uint64, name string, ts uint64) {
	if tid == 0 {
		return
	}
	stack := st.pending[tid]
	if len(stack) >= 64 {
		stack = stack[1:]
		st.droppedPending++
	}
	st.pending[tid] = append(stack, summaryPending{name: name, ts: ts})
}

func (st *summaryStats) noteExit(tid uint64, name string, ts uint64) {
	if tid == 0 {
		st.unpairedExits++
		return
	}
	stack := st.pending[tid]
	if len(stack) == 0 {
		st.unpairedExits++
		return
	}
	idx := -1
	for i := len(stack) - 1; i >= 0; i-- {
		if stack[i].name == name {
			idx = i
			break
		}
	}
	if idx < 0 {
		st.unpairedExits++
		return
	}
	e := stack[idx]
	stack = append(stack[:idx], stack[idx+1:]...)
	if len(stack) == 0 {
		delete(st.pending, tid)
	} else {
		st.pending[tid] = stack
	}
	if e.ts == 0 || ts == 0 || ts < e.ts {
		st.pairsNoTs++
		return
	}
	dur := ts - e.ts
	st.paired++
	d := st.durations[name]
	if d == nil {
		d = &summaryDurAgg{}
		st.durations[name] = d
	}
	d.Count++
	d.SumNs += dur
	d.samples = append(d.samples, dur)
}

func (st *summaryStats) pendingEnters() int {
	n := st.droppedPending
	for _, s := range st.pending {
		n += len(s)
	}
	return n
}

func (d *summaryDurAgg) summarize() (avg, p50, p95, p99, max uint64) {
	n := len(d.samples)
	if n == 0 {
		return 0, 0, 0, 0, 0
	}
	if d.Count > 0 {
		avg = d.SumNs / uint64(d.Count)
	}
	tmp := make([]uint64, n)
	copy(tmp, d.samples)
	sort.Slice(tmp, func(i, j int) bool { return tmp[i] < tmp[j] })
	pct := func(q int) uint64 {
		idx := (n*q+99)/100 - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= n {
			idx = n - 1
		}
		return tmp[idx]
	}
	p50 = pct(50)
	p95 = pct(95)
	p99 = pct(99)
	max = tmp[n-1]
	return
}

// JSON report types
type summaryJSONKV struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type summaryJSONPath struct {
	Path  string `json:"path"`
	Count int    `json:"count"`
}

type summaryJSONAddr struct {
	Addr   string `json:"addr"`
	Offset string `json:"offset,omitempty"`
	Maps   string `json:"maps,omitempty"`
	Count  int    `json:"count"`
}

type summaryJSONRet struct {
	Syscall string `json:"syscall"`
	Ret     string `json:"ret"`
	Count   int    `json:"count"`
}

type summaryJSONDuration struct {
	Syscall string `json:"syscall"`
	Count   int    `json:"count"`
	SumNs   uint64 `json:"sum_ns"`
	AvgNs   uint64 `json:"avg_ns"`
	P50Ns   uint64 `json:"p50_ns"`
	P95Ns   uint64 `json:"p95_ns"`
	P99Ns   uint64 `json:"p99_ns"`
	MaxNs   uint64 `json:"max_ns"`
}

type summaryJSONPID struct {
	Pid   uint32 `json:"pid"`
	Count int    `json:"count"`
}

type summaryJSONTID struct {
	Tid   uint64 `json:"tid"`
	Count int    `json:"count"`
}

type summaryJSONBucket struct {
	StartNs  uint64 `json:"start_ns"`
	OffsetMs int64  `json:"offset_ms"`
	Enter    int    `json:"enter"`
	Exit     int    `json:"exit"`
}

type summaryJSONDelta struct {
	Key   string `json:"key"`
	A     int    `json:"a"`
	B     int    `json:"b"`
	Delta int    `json:"delta"`
}

type summaryJSONDiff struct {
	Baseline   string             `json:"baseline"`
	EnterA     int                `json:"enter_a"`
	EnterB     int                `json:"enter_b"`
	EnterDelta int                `json:"enter_delta"`
	Syscalls   []summaryJSONDelta `json:"syscalls"`
	LR         []summaryJSONDelta `json:"lr"`
	PC         []summaryJSONDelta `json:"pc"`
}

type summaryJSONReport struct {
	File           string                `json:"file"`
	Enter          int                   `json:"enter"`
	Exit           int                   `json:"exit"`
	TsMin          uint64                `json:"ts_min"`
	TsMax          uint64                `json:"ts_max"`
	SkippedLines   int                   `json:"skipped_lines"`
	BadLines       int                   `json:"bad_lines"`
	Markers        int                   `json:"markers"`
	MapsSnapshot   string                `json:"maps_snapshot,omitempty"`
	MapsSegments   int                   `json:"maps_segments,omitempty"`
	Syscalls       []summaryJSONKV       `json:"syscalls"`
	LR             []summaryJSONAddr     `json:"lr"`
	PC             []summaryJSONAddr     `json:"pc"`
	Paths          []summaryJSONPath     `json:"paths"`
	Frames         []summaryJSONKV       `json:"frames"`
	Stacks         []summaryJSONKV       `json:"stacks"`
	Rets           []summaryJSONRet      `json:"rets"`
	Errnos         []summaryJSONKV       `json:"errnos"`
	DurPaired      int                   `json:"duration_paired"`
	DurPairsNoTs   int                   `json:"duration_pairs_no_ts"`
	UnpairedEnters int                   `json:"unpaired_enters"`
	UnpairedExits  int                   `json:"unpaired_exits"`
	Durations      []summaryJSONDuration `json:"durations"`
	ByPid          []summaryJSONPID      `json:"by_pid"`
	ByTid          []summaryJSONTID      `json:"by_tid"`
	ByComm         []summaryJSONKV       `json:"by_comm"`
	BucketSizeMs   uint64                `json:"bucket_size_ms,omitempty"`
	Buckets        []summaryJSONBucket   `json:"buckets,omitempty"`
	Diff           *summaryJSONDiff      `json:"diff,omitempty"`
	Export         *summaryJSONExport    `json:"export,omitempty"`
}

func (a *summaryAgg) buildJSONReport(top int, mapsPath string) *summaryJSONReport {
	if top <= 0 {
		top = 15
	}
	st := a.stats
	rep := &summaryJSONReport{
		File:           a.file,
		Enter:          a.enter,
		Exit:           a.exits,
		TsMin:          a.tsMin,
		TsMax:          a.tsMax,
		SkippedLines:   a.skippedLines,
		BadLines:       a.badEventLines,
		Markers:        a.markers,
		MapsSnapshot:   mapsPath,
		MapsSegments:   a.maps.Count(),
		DurPaired:      st.paired,
		DurPairsNoTs:   st.pairsNoTs,
		UnpairedEnters: st.pendingEnters(),
		UnpairedExits:  st.unpairedExits,
		BucketSizeMs:   st.bucketNs / 1e6,
	}
	if a.maps == nil {
		rep.MapsSnapshot = ""
		rep.MapsSegments = 0
	}
	for _, kv := range topNSummary(a.syscalls, top) {
		rep.Syscalls = append(rep.Syscalls, summaryJSONKV{Name: kv.K, Count: kv.V})
	}
	buildAddr := func(m map[string]int) []summaryJSONAddr {
		out := make([]summaryJSONAddr, 0, top)
		for _, kv := range topNSummary(m, top) {
			addr, off := splitSummaryKey(kv.K)
			e := summaryJSONAddr{Addr: addr, Offset: off, Count: kv.V}
			if a.maps != nil {
				if u, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(addr), "0x"), 16, 64); err == nil {
					e.Maps = a.maps.ResolveAddr(u)
				}
			}
			out = append(out, e)
		}
		return out
	}
	rep.LR = buildAddr(a.lrs)
	rep.PC = buildAddr(a.pcs)
	for _, kv := range topNSummary(a.paths, top) {
		rep.Paths = append(rep.Paths, summaryJSONPath{Path: kv.K, Count: kv.V})
	}
	for _, kv := range topNSummary(st.frames, top) {
		rep.Frames = append(rep.Frames, summaryJSONKV{Name: kv.K, Count: kv.V})
	}
	for _, kv := range topNSummary(st.stacks, top) {
		rep.Stacks = append(rep.Stacks, summaryJSONKV{Name: kv.K, Count: kv.V})
	}
	// rets 扁平化后按 count 排序取 top N
	var rets []summaryJSONRet
	for sc, m := range st.rets {
		for r, c := range m {
			rets = append(rets, summaryJSONRet{Syscall: sc, Ret: r, Count: c})
		}
	}
	sort.Slice(rets, func(i, j int) bool {
		if rets[i].Count != rets[j].Count {
			return rets[i].Count > rets[j].Count
		}
		if rets[i].Syscall != rets[j].Syscall {
			return rets[i].Syscall < rets[j].Syscall
		}
		return rets[i].Ret < rets[j].Ret
	})
	if len(rets) > top {
		rets = rets[:top]
	}
	rep.Rets = rets
	for _, kv := range topNSummary(st.errnos, top) {
		rep.Errnos = append(rep.Errnos, summaryJSONKV{Name: kv.K, Count: kv.V})
	}
	var durs []summaryJSONDuration
	for name, d := range st.durations {
		avg, p50, p95, p99, max := d.summarize()
		durs = append(durs, summaryJSONDuration{Syscall: name, Count: d.Count, SumNs: d.SumNs, AvgNs: avg, P50Ns: p50, P95Ns: p95, P99Ns: p99, MaxNs: max})
	}
	sort.Slice(durs, func(i, j int) bool {
		if durs[i].SumNs != durs[j].SumNs {
			return durs[i].SumNs > durs[j].SumNs
		}
		return durs[i].Syscall < durs[j].Syscall
	})
	if len(durs) > top {
		durs = durs[:top]
	}
	rep.Durations = durs
	// groups
	pidKeys := make([]summaryKV, 0, len(st.pids))
	for k, v := range st.pids {
		pidKeys = append(pidKeys, summaryKV{strconv.FormatUint(uint64(k), 10), v})
	}
	sortSummaryKV(pidKeys)
	if len(pidKeys) > top {
		pidKeys = pidKeys[:top]
	}
	for _, kv := range pidKeys {
		p, _ := strconv.ParseUint(kv.K, 10, 32)
		rep.ByPid = append(rep.ByPid, summaryJSONPID{Pid: uint32(p), Count: kv.V})
	}
	tidKeys := make([]summaryKV, 0, len(st.tids))
	for k, v := range st.tids {
		tidKeys = append(tidKeys, summaryKV{strconv.FormatUint(k, 10), v})
	}
	sortSummaryKV(tidKeys)
	if len(tidKeys) > top {
		tidKeys = tidKeys[:top]
	}
	for _, kv := range tidKeys {
		t, _ := strconv.ParseUint(kv.K, 10, 64)
		rep.ByTid = append(rep.ByTid, summaryJSONTID{Tid: t, Count: kv.V})
	}
	for _, kv := range topNSummary(st.comms, top) {
		rep.ByComm = append(rep.ByComm, summaryJSONKV{Name: kv.K, Count: kv.V})
	}
	if st.bucketNs > 0 {
		starts := make([]uint64, 0, len(st.buckets))
		for k := range st.buckets {
			starts = append(starts, k)
		}
		sort.Slice(starts, func(i, j int) bool { return starts[i] < starts[j] })
		for _, k := range starts {
			b := st.buckets[k]
			var off int64
			if a.tsMin != 0 && k >= a.tsMin {
				off = int64((k - a.tsMin) / 1e6)
			}
			rep.Buckets = append(rep.Buckets, summaryJSONBucket{StartNs: k, OffsetMs: off, Enter: b.enter, Exit: b.exits})
		}
	}
	return rep
}

func sortSummaryKV(list []summaryKV) {
	sort.Slice(list, func(i, j int) bool {
		if list[i].V != list[j].V {
			return list[i].V > list[j].V
		}
		return list[i].K < list[j].K
	})
}

func buildSummaryDiffJSON(a, b *summaryAgg, top int) *summaryJSONDiff {
	if top <= 0 {
		top = 15
	}
	mk := func(ma, mb map[string]int) []summaryJSONDelta {
		keys := map[string]bool{}
		for k := range ma {
			keys[k] = true
		}
		for k := range mb {
			keys[k] = true
		}
		out := make([]summaryJSONDelta, 0, len(keys))
		for k := range keys {
			out = append(out, summaryJSONDelta{Key: k, A: ma[k], B: mb[k], Delta: mb[k] - ma[k]})
		}
		sort.Slice(out, func(i, j int) bool {
			if absInt(out[i].Delta) != absInt(out[j].Delta) {
				return absInt(out[i].Delta) > absInt(out[j].Delta)
			}
			return out[i].Key < out[j].Key
		})
		if len(out) > top {
			out = out[:top]
		}
		return out
	}
	return &summaryJSONDiff{
		Baseline:   a.file,
		EnterA:     a.enter,
		EnterB:     b.enter,
		EnterDelta: b.enter - a.enter,
		Syscalls:   mk(a.syscalls, b.syscalls),
		LR:         mk(a.lrs, b.lrs),
		PC:         mk(a.pcs, b.pcs),
	}
}

func (st *summaryStats) printText(a *summaryAgg, top int) {
	if top <= 0 {
		top = 15
	}
	if len(st.frames) > 0 {
		fmt.Printf("-- top frames:\n")
		for _, kv := range topNSummary(st.frames, top) {
			fmt.Printf("  %8d  %s\n", kv.V, kv.K)
		}
	}
	if len(st.stacks) > 0 {
		fmt.Printf("-- top stacks (leaf <- ... up to 3 frames):\n")
		for _, kv := range topNSummary(st.stacks, top) {
			fmt.Printf("  %8d  %s\n", kv.V, kv.K)
		}
	}
	if len(st.rets) > 0 {
		var all []summaryJSONRet
		for sc, m := range st.rets {
			for r, c := range m {
				all = append(all, summaryJSONRet{Syscall: sc, Ret: r, Count: c})
			}
		}
		sort.Slice(all, func(i, j int) bool {
			if all[i].Count != all[j].Count {
				return all[i].Count > all[j].Count
			}
			if all[i].Syscall != all[j].Syscall {
				return all[i].Syscall < all[j].Syscall
			}
			return all[i].Ret < all[j].Ret
		})
		fmt.Printf("-- ret (top %d):\n", top)
		if len(all) > top {
			all = all[:top]
		}
		for _, e := range all {
			fmt.Printf("  %8d  %-20s %s\n", e.Count, e.Syscall, e.Ret)
		}
	}
	if len(st.errnos) > 0 {
		fmt.Printf("-- errno totals:\n")
		for _, kv := range topNSummary(st.errnos, top) {
			fmt.Printf("  %8d  %s\n", kv.V, kv.K)
		}
	}
	if st.paired > 0 || st.pairsNoTs > 0 || st.unpairedExits > 0 || st.pendingEnters() > 0 {
		fmt.Printf("-- latency enter->exit: paired=%d (no_ts=%d) unpaired_enters=%d unpaired_exits=%d\n",
			st.paired, st.pairsNoTs, st.pendingEnters(), st.unpairedExits)
		if len(st.durations) > 0 {
			type durRow struct {
				name                         string
				count                        int
				sum, avg, p50, p95, p99, max uint64
			}
			var rows []durRow
			for name, d := range st.durations {
				avg, p50, p95, p99, max := d.summarize()
				rows = append(rows, durRow{name, d.Count, d.SumNs, avg, p50, p95, p99, max})
			}
			sort.Slice(rows, func(i, j int) bool {
				if rows[i].sum != rows[j].sum {
					return rows[i].sum > rows[j].sum
				}
				return rows[i].name < rows[j].name
			})
			if len(rows) > top {
				rows = rows[:top]
			}
			fmt.Printf("  %8s  %-20s %10s %10s %10s %10s %10s\n", "count", "syscall", "avg_ns", "p50_ns", "p95_ns", "p99_ns", "max_ns")
			for _, r := range rows {
				fmt.Printf("  %8d  %-20s %10d %10d %10d %10d %10d\n", r.count, r.name, r.avg, r.p50, r.p95, r.p99, r.max)
			}
		}
	}
	if len(st.comms) > 0 {
		fmt.Printf("-- by comm (enter, top %d):\n", top)
		for _, kv := range topNSummary(st.comms, top) {
			fmt.Printf("  %8d  %s\n", kv.V, kv.K)
		}
	}
	if len(st.pids) > 0 {
		vals := make([]summaryKV, 0, len(st.pids))
		for k, v := range st.pids {
			vals = append(vals, summaryKV{strconv.FormatUint(uint64(k), 10), v})
		}
		sortSummaryKV(vals)
		if len(vals) > top {
			vals = vals[:top]
		}
		fmt.Printf("-- by pid (enter, top %d):\n", top)
		for _, kv := range vals {
			fmt.Printf("  %8d  %s\n", kv.V, kv.K)
		}
	}
	if len(st.tids) > 0 {
		vals := make([]summaryKV, 0, len(st.tids))
		for k, v := range st.tids {
			vals = append(vals, summaryKV{strconv.FormatUint(k, 10), v})
		}
		sortSummaryKV(vals)
		if len(vals) > top {
			vals = vals[:top]
		}
		fmt.Printf("-- by tid (enter, top %d):\n", top)
		for _, kv := range vals {
			fmt.Printf("  %8d  %s\n", kv.V, kv.K)
		}
	}
	if st.bucketNs > 0 {
		starts := make([]uint64, 0, len(st.buckets))
		for k := range st.buckets {
			starts = append(starts, k)
		}
		sort.Slice(starts, func(i, j int) bool { return starts[i] < starts[j] })
		fmt.Printf("-- time buckets (size_ms=%d):\n", st.bucketNs/1e6)
		fmt.Printf("  %10s  %8s  %8s\n", "offset_ms", "enter", "exit")
		for _, k := range starts {
			b := st.buckets[k]
			var off int64
			if a.tsMin != 0 && k >= a.tsMin {
				off = int64((k - a.tsMin) / 1e6)
			}
			fmt.Printf("  %10d  %8d  %8d\n", off, b.enter, b.exits)
		}
	}
}
