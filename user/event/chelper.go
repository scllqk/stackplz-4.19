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

func ParseStack(map_buffer string, opt *UnwindOption, ubuf *UnwindBuf) string {
	// StackPlz(map_buffer, opt, regs_buf, stack_buf)：regs_buf 是裸寄存器数组，
	// 由 RegSet 按 opt.RegMask 的位序依次解包，不能传带 abi 头的 LibArg。
	stack_str := C.get_stack(C.CString(LibPath), C.CString(map_buffer), unsafe.Pointer(opt), unsafe.Pointer(&ubuf.Regs[0]), unsafe.Pointer(&ubuf.Data[0]))
	// char* 转到 go 的 string
	return C.GoString(stack_str)
}

// ParseStackV2 走 libstackplz.so 的 StackPlzV2（AndroidUnwinder + RemoteMaps + DexFiles），
// 不依赖事先读到的 maps 文本，能解析 ART/Java 帧。pid 必须是目标进程。
func ParseStackV2(pid int, opt *UnwindOption, ubuf *UnwindBuf) string {
	stack_str := C.get_stackv2(C.CString(LibPath), C.int(pid), unsafe.Pointer(opt), unsafe.Pointer(&ubuf.Regs[0]), unsafe.Pointer(&ubuf.Data[0]))
	return C.GoString(stack_str)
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
