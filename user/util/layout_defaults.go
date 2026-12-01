package util

// 由 tools/kernel_offsets/gen_layout.py 生成，勿手改。
// 对应 src/layout_types.h 的 struct mystic_offsets。
var DefaultLayout = Layout{
	Pid:         1480,
	Tgid:        1484,
	Comm:        1920,
	Mm:          1304,
	ThreadPid:   1584,
	GroupLeader: 1544,
	PidLevel:    4,
	PidNumbers:  80,
	UpidSize:    16,
}
