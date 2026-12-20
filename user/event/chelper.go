package event

import (
	"os"
	"path"
	"unsafe"
)

// #include <load_so.h>
// #cgo LDFLAGS: -ldl
import "C"

var LibPath string

// 旧库的 UnwindOption：{reg_mask, show_pc}
type unwindOptionOld struct {
	RegMask uint64
	ShowPC  bool
}

var hasStackV2 int8 = -1

// LibHasV2 探测当前 preload_libs 里的 libstackplz.so 是否导出 StackPlzV2。
// 旧库（598KB）只有 StackPlz 且 UnwindOption 是 {reg_mask, show_pc}；
// 新库（自建，1.25MB）额外导出 StackPlzV2 且 UnwindOption 是
// {abi, stack_size, dyn_size, reg_mask, show_pc}。两者 ABI 不兼容，必须探测后分流。
func LibHasV2() bool {
	if hasStackV2 < 0 {
		hasStackV2 = int8(C.lib_has_stackv2(C.CString(LibPath)))
	}
	return hasStackV2 == 1
}

func ParseStack(map_buffer string, opt *UnwindOption, ubuf *UnwindBuf) string {
	libPathC := C.CString(LibPath)
	defer C.stackplz_free(unsafe.Pointer(libPathC))
	mapC := C.CString(map_buffer)
	defer C.stackplz_free(unsafe.Pointer(mapC))
	var stack_str *C.char
	if LibHasV2() {
		// 新库：UnwindOption 全字段 + 裸寄存器数组
		stack_str = C.get_stack(libPathC, mapC, unsafe.Pointer(opt), unsafe.Pointer(&ubuf.Regs[0]), unsafe.Pointer(&ubuf.Data[0]))
	} else {
		// 旧库：{reg_mask, show_pc} + UnwindBuf{abi, regs[33], size, dyn_size}
		old := &unwindOptionOld{RegMask: opt.RegMask, ShowPC: opt.ShowPC}
		stack_str = C.get_stack(libPathC, mapC, unsafe.Pointer(old), unsafe.Pointer(ubuf.GetLibArg()), unsafe.Pointer(&ubuf.Data[0]))
	}
	s := C.GoString(stack_str)
	C.stackplz_free(unsafe.Pointer(stack_str))
	return s
}

// ParseStackV2 走 libstackplz.so 的 StackPlzV2（AndroidUnwinder + RemoteMaps + DexFiles），
// 不依赖事先读到的 maps 文本，能解析 ART/Java 帧。只有新库才可用。
func ParseStackV2(pid int, opt *UnwindOption, ubuf *UnwindBuf) string {
	if !LibHasV2() {
		return ""
	}
	libPathC := C.CString(LibPath)
	defer C.stackplz_free(unsafe.Pointer(libPathC))
	stack_str := C.get_stackv2(libPathC, C.int(pid), unsafe.Pointer(opt), unsafe.Pointer(&ubuf.Regs[0]), unsafe.Pointer(&ubuf.Data[0]))
	s := C.GoString(stack_str)
	C.stackplz_free(unsafe.Pointer(stack_str))
	return s
}

func init() {
	exec_path, err := os.Executable()
	if err != nil {
		return
	}
	// 获取一次 后面用得到 免去重复获取
	exec_path = path.Dir(exec_path)
	LibPath = exec_path + "/" + "preload_libs"
}
