package cmd

import (
	"bufio"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// startMemStats 在 --mem-stats 间隔内往 stderr 打 Go heap 与 /proc/self/smaps_rollup
// 快照，用于区分 --stack RSS 高水位来自 Go 堆还是 native 堆。返回 stop 函数。
func startMemStats(interval time.Duration) func() {
	if interval <= 0 {
		return func() {}
	}
	start := time.Now()
	sample := func() { logMemStats(start) }
	sample()

	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				sample()
			}
		}
	}()
	return func() {
		close(done)
		wg.Wait()
	}
}

type procMemSnapshot struct {
	rss, pss, anon, privClean, privDirty, sharedClean, sharedDirty int64
	lazyFree, pssAnon, pssFile, swap                               int64
	haveSmaps                                                      bool
}

func readProcMemSnapshot() procMemSnapshot {
	var snap procMemSnapshot
	f, err := os.Open("/proc/self/smaps_rollup")
	if err != nil {
		// 退路：/proc/self/statm 的 RSS 页数
		if b, e := os.ReadFile("/proc/self/statm"); e == nil {
			fields := strings.Fields(string(b))
			if len(fields) >= 2 {
				if pages, e2 := strconv.ParseInt(fields[1], 10, 64); e2 == nil {
					snap.rss = pages * int64(os.Getpagesize()) / 1024
				}
			}
		}
		return snap
	}
	defer f.Close()
	snap.haveSmaps = true
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		i := strings.IndexByte(line, ':')
		if i <= 0 {
			continue
		}
		key := line[:i]
		valStr := strings.TrimSpace(line[i+1:])
		valStr = strings.TrimSuffix(valStr, " kB")
		val, err := strconv.ParseInt(strings.TrimSpace(valStr), 10, 64)
		if err != nil {
			continue
		}
		switch key {
		case "Rss":
			snap.rss = val
		case "Pss":
			snap.pss = val
		case "Anonymous":
			snap.anon = val
		case "Private_Clean":
			snap.privClean = val
		case "Private_Dirty":
			snap.privDirty = val
		case "LazyFree":
			snap.lazyFree = val
		case "Pss_Anon":
			snap.pssAnon = val
		case "Pss_File":
			snap.pssFile = val
		case "Shared_Clean":
			snap.sharedClean = val
		case "Shared_Dirty":
			snap.sharedDirty = val
		case "Swap":
			snap.swap = val
		}
	}
	return snap
}

func logMemStats(start time.Time) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	snap := readProcMemSnapshot()
	elapsed := int64(time.Since(start) / time.Second)
	const kb = 1024
	fmt.Fprintf(os.Stderr,
		"memstats t=%ds pid=%d rss_kb=%d pss_kb=%d anon_kb=%d priv_clean_kb=%d priv_dirty_kb=%d shared_clean_kb=%d shared_dirty_kb=%d lazyfree_kb=%d pss_anon_kb=%d pss_file_kb=%d swap_kb=%d heap_alloc_kb=%d heap_sys_kb=%d heap_idle_kb=%d heap_inuse_kb=%d heap_released_kb=%d stack_sys_kb=%d go_sys_kb=%d heap_objects=%d num_gc=%d\n",
		elapsed, os.Getpid(),
		snap.rss, snap.pss, snap.anon, snap.privClean, snap.privDirty, snap.sharedClean, snap.sharedDirty,
		snap.lazyFree, snap.pssAnon, snap.pssFile, snap.swap,
		int64(ms.HeapAlloc)/kb, int64(ms.HeapSys)/kb, int64(ms.HeapIdle)/kb, int64(ms.HeapInuse)/kb,
		int64(ms.HeapReleased)/kb, int64(ms.StackSys)/kb, int64(ms.Sys)/kb, ms.HeapObjects, ms.NumGC)
}
