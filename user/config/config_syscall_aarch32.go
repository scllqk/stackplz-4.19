package config

import (
	_ "embed"
	"encoding/json"
	"fmt"
)

// aarch32 系统调用表：ARM32 进程（在 64 位内核上以 compat 方式运行）用的是
// 另一套调用号（例：write=4、openat=322），与 aarch64 表不能混用。
//
//go:embed config_syscall_aarch32.json
var arch32SyscallJSON []byte

var (
	aarch32_syscall_points = SyscallPoints{}
	arch32_mode            bool
	arch32_loaded          bool
)

// loadArch32Table 用与 -c 配置文件完全相同的解析路径构建 32 位表，
// 保证参数类型/格式化行为与 64 位一致。
func loadArch32Table() {
	if arch32_loaded {
		return
	}
	arch32_loaded = true
	var file_config SyscallFileConfig
	if err := json.Unmarshal(arch32SyscallJSON, &file_config); err != nil {
		fmt.Printf("load aarch32 syscall table failed: %v\n", err)
		return
	}
	for _, point_config := range file_config.Points {
		var a_point_args []*PointArg
		var b_point_args []*PointArg
		for arg_index, param := range point_config.Params {
			if param.Name == "ret" {
				b_point_args = append(b_point_args, param.GetPointArg(uint32(arg_index), EBPF_SYS_EXIT))
				break
			}
			point_type := uint32(EBPF_SYS_ENTER)
			switch param.More {
			case "", "enter":
				point_type = EBPF_SYS_ENTER
			case "exit":
				point_type = EBPF_SYS_EXIT
			default:
				point_type = EBPF_SYS_ALL
			}
			point_arg := param.GetPointArg(uint32(arg_index), point_type)
			a_p := point_arg.Clone()
			a_p.SetGroupType(EBPF_SYS_ENTER)
			a_point_args = append(a_point_args, a_p)
			b_p := point_arg.Clone()
			b_p.SetGroupType(EBPF_SYS_EXIT)
			b_point_args = append(b_point_args, b_p)
		}
		aarch32_syscall_points.Add(&SyscallPoint{point_config.Nr, point_config.Name, a_point_args, b_point_args})
	}
}

// SetArch32 切换系统调用表；切换后 -s 的名称解析、白名单、参数解析都走 ARM32 表。
func SetArch32(enable bool) {
	if enable {
		loadArch32Table()
	}
	arch32_mode = enable
}

func IsArch32() bool {
	return arch32_mode
}

// activeSyscallPoints 返回当前生效的系统调用表
func activeSyscallPoints() *SyscallPoints {
	if arch32_mode {
		return &aarch32_syscall_points
	}
	return &aarch64_syscall_points
}
