package cmd

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// summaryJSONExport 是 --summary-export-config 的轻量导出结果。
// 只给候选建议，不生成完整的 -c 配置：日志无法可靠反推参数类型/过滤意图。
type summaryJSONExport struct {
	Note     string           `json:"note,omitempty"`
	Syscalls []summaryJSONKV  `json:"syscalls"`
	SArgs    string           `json:"s_args"`
	Brk      []summaryJSONBrk `json:"brk_candidates"`
}

type summaryJSONBrk struct {
	Expr   string `json:"expr"`
	Count  int    `json:"count"`
	Source string `json:"source"`
}

var summaryLibOffsetRe = regexp.MustCompile(`^(.+?)\s+\+\s+(0x[0-9a-fA-F]+)$`)

func parseSummaryLibOffset(s string) (lib, off string, ok bool) {
	m := summaryLibOffsetRe.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return "", "", false
	}
	lib = strings.TrimSpace(m[1])
	off = strings.ToLower(m[2])
	if lib == "" || strings.ContainsAny(lib, " \t") {
		return "", "", false
	}
	if strings.HasPrefix(lib, "<") || strings.HasPrefix(lib, "[") || strings.HasPrefix(lib, "anon@") ||
		strings.HasPrefix(lib, "UNKNOWN") || strings.HasPrefix(lib, "NOTFOUND") {
		return "", "", false
	}
	if i := strings.LastIndex(lib, "/"); i >= 0 && i+1 < len(lib) {
		lib = lib[i+1:]
	}
	if lib == "" {
		return "", "", false
	}
	return lib, off, true
}

func summaryBrkExpr(lib, off string) string {
	return lib + "+" + off + ":x"
}

func (a *summaryAgg) buildSummaryExport(top int) *summaryJSONExport {
	if top <= 0 {
		top = 15
	}
	exp := &summaryJSONExport{
		Note:     "suggestions only; verify before use. -s list is complete; --brk accepts one expression per run (needs --brk-pid).",
		Syscalls: []summaryJSONKV{},
		Brk:      []summaryJSONBrk{},
	}
	for name, count := range a.syscalls {
		if name == "" || name == "?" {
			continue
		}
		exp.Syscalls = append(exp.Syscalls, summaryJSONKV{Name: name, Count: count})
	}
	sort.Slice(exp.Syscalls, func(i, j int) bool {
		if exp.Syscalls[i].Count != exp.Syscalls[j].Count {
			return exp.Syscalls[i].Count > exp.Syscalls[j].Count
		}
		return exp.Syscalls[i].Name < exp.Syscalls[j].Name
	})
	var names []string
	for _, sc := range exp.Syscalls {
		names = append(names, sc.Name)
	}
	exp.SArgs = strings.Join(names, ",")

	type acc struct {
		count int
		lr    bool
		pc    bool
	}
	brk := map[string]*acc{}
	add := func(m map[string]int, isLR bool) {
		for key, count := range m {
			addr := key
			offStr := ""
			if i := strings.IndexByte(key, '|'); i >= 0 {
				addr = key[:i]
				offStr = key[i+1:]
			}
			lib, off, ok := parseSummaryLibOffset(offStr)
			if !ok && a.maps != nil && addr != "" {
				if u, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(addr), "0x"), 16, 64); err == nil {
					lib, off, ok = parseSummaryLibOffset(a.maps.ResolveAddr(u))
				}
			}
			if !ok {
				continue
			}
			expr := summaryBrkExpr(lib, off)
			e := brk[expr]
			if e == nil {
				e = &acc{}
				brk[expr] = e
			}
			e.count += count
			if isLR {
				e.lr = true
			} else {
				e.pc = true
			}
		}
	}
	add(a.lrs, true)
	add(a.pcs, false)
	for expr, v := range brk {
		src := "lr"
		if v.lr && v.pc {
			src = "lr+pc"
		} else if !v.lr {
			src = "pc"
		}
		exp.Brk = append(exp.Brk, summaryJSONBrk{Expr: expr, Count: v.count, Source: src})
	}
	sort.Slice(exp.Brk, func(i, j int) bool {
		if exp.Brk[i].Count != exp.Brk[j].Count {
			return exp.Brk[i].Count > exp.Brk[j].Count
		}
		return exp.Brk[i].Expr < exp.Brk[j].Expr
	})
	if len(exp.Brk) > top {
		exp.Brk = exp.Brk[:top]
	}
	return exp
}

func printSummaryExport(a *summaryAgg, top int) {
	exp := a.buildSummaryExport(top)
	fmt.Printf("-- export: -s list (observed syscalls, count desc):\n")
	if exp.SArgs == "" {
		fmt.Printf("  (none)\n")
	} else {
		fmt.Printf("  -s %s\n", exp.SArgs)
	}
	fmt.Printf("-- export: --brk candidates (file-backed LR/PC, top %d; verify before use; needs --brk-pid):\n", top)
	if len(exp.Brk) == 0 {
		fmt.Printf("  (none; no file-backed offsets — use --getoff / a maps snapshot)\n")
		return
	}
	for _, b := range exp.Brk {
		fmt.Printf("  --brk '%s'  # hits=%d source=%s\n", b.Expr, b.Count, b.Source)
	}
}
