package config

const (
	EBPF_PROG_NONE uint32 = iota
	EBPF_SYS_ENTER
	EBPF_SYS_EXIT
	EBPF_SYS_ALL
	EBPF_UPROBE_ENTER
)

const MAX_COUNT = 1024
const MAX_FILTER_COUNT = 6

const (
	TRACE_COMMON uint32 = iota
	TRACE_ALL
	// TRACE_NONE 只计数不做任何解析/提交（对应 --probe-only，必须与 C 侧 TRACE_NONE=9 一致）
	TRACE_NONE uint32 = 9
	TRACE_FILTER_ONLY uint32 = 10
	TRACE_NO_SUBMIT   uint32 = 11
	// TRACE_FILE
	// TRACE_PROCESS
	// TRACE_NET
	// TRACE_SIGNAL
	// TRACE_STAT
)
