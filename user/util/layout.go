package util

import (
	"fmt"
	"unsafe"

	manager "github.com/ehids/ebpfmanager"
	"github.com/cilium/ebpf"
)

// Layout 对应 src/layout_types.h 里的 struct mystic_offsets。
//
// 4.19 没有 BTF，偏移只能在编译期算；但"算出来的"和"跑起来的内核"可能
// 不是一套（配置/厂商补丁/编译选项都能让 task_struct 漂移）。所以偏移
// 走 map 下发，BPF 侧查表读取 —— 不符时改这里即可，不用重编 BPF。
type Layout struct {
	Valid       uint32
	Pid         uint32
	Tgid        uint32
	Comm        uint32
	Mm          uint32
	ThreadPid   uint32
	GroupLeader uint32
	PidLevel    uint32
	PidNumbers  uint32
	UpidSize    uint32
}

// activeLayout 是本次运行实际下发给 BPF 的偏移。
var activeLayout = DefaultLayout

// ActiveLayout 返回当前使用的布局。
func ActiveLayout() Layout { return activeLayout }

// SetLayout 覆盖布局（例如从真机扫描结果反推）。
func SetLayout(l Layout) { activeLayout = l }

// writeLayoutMap 把布局写进某个 BPF 对象里的 layout_map。
func writeLayoutMap(m *ebpf.Map) error {
	if m == nil {
		return fmt.Errorf("layout_map 不存在于该 BPF 对象")
	}
	l := activeLayout
	l.Valid = 1
	key := uint32(0)
	return m.Update(unsafe.Pointer(&key), unsafe.Pointer(&l), ebpf.UpdateAny)
}

// ApplyToCollection 给裸 cilium collection 下发布局。
func ApplyToCollection(coll *ebpf.Collection) error {
	return writeLayoutMap(coll.Maps["layout_map"])
}

// ApplyToManager 给 ebpfmanager 加载的对象下发布局。
func ApplyToManager(m *manager.Manager) error {
	bpfMap, found, err := m.GetMap("layout_map")
	if err != nil {
		return fmt.Errorf("取 layout_map 失败: %v", err)
	}
	if !found || bpfMap == nil {
		return fmt.Errorf("该 BPF 对象里没有 layout_map")
	}
	return writeLayoutMap(bpfMap)
}
