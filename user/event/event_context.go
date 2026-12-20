package event

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"stackplz/user/common"
	"stackplz/user/config"
	"stackplz/user/util"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

type LibArg struct {
	Abi       uint64
	Regs      [33]uint64
	StackSize uint64
	DynSize   uint64
}

// UnwindOption 必须与 libstackplz.so 里 unwinddaemon::UnwindOption 逐字段对齐：
//
//	struct UnwindOption { uint64_t abi, stack_size, dyn_size, reg_mask; bool show_pc; };
//
// 旧版（只有 RegMask/ShowPC）会把 RegMask 塞进 abi，解出 #00 pc 0 <unknown>。
type UnwindOption struct {
	Abi       uint64
	StackSize uint64
	DynSize   uint64
	RegMask   uint64
	ShowPC    bool
}

type UnwindBuf struct {
	Abi       uint64
	Regs      [33]uint64
	StackSize uint64
	Data      []byte
	DynSize   uint64
}

func (this *UnwindBuf) GetLibArg() *LibArg {
	arg := &LibArg{}
	arg.Abi = this.Abi
	arg.Regs = this.Regs
	arg.StackSize = this.StackSize
	arg.DynSize = this.DynSize
	return arg
}

func (this *UnwindBuf) ParseContext(buf *bytes.Buffer) (err error) {
	if err = binary.Read(buf, binary.LittleEndian, &this.Abi); err != nil {
		return err
	}
	if err = binary.Read(buf, binary.LittleEndian, &this.Regs); err != nil {
		return err
	}
	if err = binary.Read(buf, binary.LittleEndian, &this.StackSize); err != nil {
		return err
	}

	stack_data := make([]byte, this.StackSize)
	if err = binary.Read(buf, binary.LittleEndian, &stack_data); err != nil {
		return err
	}
	this.Data = stack_data

	if err = binary.Read(buf, binary.LittleEndian, &this.DynSize); err != nil {
		return err
	}
	return nil
}

type RegsBuf struct {
	Abi  uint64
	Regs [33]uint64
}

func (this *RegsBuf) ParseContext(buf *bytes.Buffer) (err error) {
	if err = binary.Read(buf, binary.LittleEndian, &this.Abi); err != nil {
		return err
	}
	if err = binary.Read(buf, binary.LittleEndian, &this.Regs); err != nil {
		return err
	}
	return nil
}

type ContextEvent struct {
	CommonEvent
	config.ContextFields
	Stackinfo    string
	RegsBuffer   RegsBuf
	UnwindBuffer *UnwindBuf
}

func (this *ContextEvent) GetOffset(addr uint64) string {
	return maps_helper.GetOffset(this.Pid, addr)
}

func (this *ContextEvent) String() (s string) {
	s += fmt.Sprintf("event_id:%d ts:%d", this.EventId, this.Ts)
	s += fmt.Sprintf(", host_pid:%d, host_tid:%d", this.HostPid, this.HostTid)
	s += fmt.Sprintf(", Uid:%d, pid:%d, tid:%d", this.Uid, this.Pid, this.Tid)
	s += fmt.Sprintf(", Comm:%s, argnum:%d", util.B2STrim(this.Comm[:]), this.Argnum)
	return s
}

func (this *ContextEvent) GetUUID() string {
	return fmt.Sprintf("%d_%d", this.Pid, this.Tid)
}

func (this *ContextEvent) GetEventId() uint32 {
	return this.EventId
}

func (this *ContextEvent) ParsePadding() (err error) {
	// 好在 SampleSize 是明确的 这样我们可以正确计算下一部分 perf 数据起始位置
	// ebpf库改为全部读取之后 这里的 4 是 PERF_SAMPLE_RAW 的 size
	padding_size := this.rec.SampleSize + 4 - uint32(this.buf.Cap()-this.buf.Len())
	if padding_size > 0 {
		payload := make([]byte, padding_size)
		if err = binary.Read(this.buf, binary.LittleEndian, &payload); err != nil {
			this.logger.Printf("ContextEvent EventId:%d RawSample:\n%s", this.EventId, util.HexDump(this.rec.RawSample, util.COLORRED))
			panic(err)
		}
	}
	return nil
}

func (this *ContextEvent) ParseEvent() (IEventStruct, error) {
	switch this.rec.RecordType {
	case unix.PERF_RECORD_SAMPLE:
		// 先把需要的基础信息解析出来
		err := this.ParseContext()
		if err != nil {
			panic(fmt.Sprintf("ContextEvent.ParseContext() err:%v", err))
		}

		EventId := this.GetEventId()
		switch EventId {
		case SYSCALL_ENTER, SYSCALL_EXIT:
			return nil, nil
		case UPROBE_ENTER:
			return nil, nil
		default:
			this.logger.Printf("ContextEvent.ParseEvent() unsupported EventId:%d\n", EventId)
			this.logger.Printf("ContextEvent.ParseEvent() PERF_RECORD_SAMPLE RawSample:\n" + util.HexDump(this.rec.RawSample, util.COLORRED))
			return nil, errors.New(fmt.Sprintf("PERF_RECORD_SAMPLE EventId is %d", EventId))
		}
	default:
		return this.CommonEvent.ParseEvent()
	}

}

func (this *ContextEvent) ParseContext() (err error) {
	if this.mconf.BrkKernel {
		return nil
	}
	this.buf = bytes.NewBuffer(this.rec.RawSample)
	if err = binary.Read(this.buf, binary.LittleEndian, &this.rec.SampleSize); err != nil {
		return err
	}
	if err = binary.Read(this.buf, binary.LittleEndian, &this.Ts); err != nil {
		return err
	}
	if err = binary.Read(this.buf, binary.LittleEndian, &this.EventId); err != nil {
		return err
	}
	if err = binary.Read(this.buf, binary.LittleEndian, &this.HostTid); err != nil {
		return err
	}
	if err = binary.Read(this.buf, binary.LittleEndian, &this.HostPid); err != nil {
		return err
	}
	if err = binary.Read(this.buf, binary.LittleEndian, &this.Tid); err != nil {
		return err
	}
	if err = binary.Read(this.buf, binary.LittleEndian, &this.Pid); err != nil {
		return err
	}
	if (this.mconf.KillSignal == uint32(syscall.SIGSTOP) || this.mconf.TKillSignal == uint32(syscall.SIGSTOP)) && this.Pid != 0 {
		AddStopped(this.Pid)
	}
	if err = binary.Read(this.buf, binary.LittleEndian, &this.Uid); err != nil {
		return err
	}
	if err = binary.Read(this.buf, binary.LittleEndian, &this.Comm); err != nil {
		return err
	}
	if err = binary.Read(this.buf, binary.LittleEndian, &this.Argnum); err != nil {
		return err
	}
	if err = binary.Read(this.buf, binary.LittleEndian, &this.Padding); err != nil {
		return err
	}
	// 这一类的说明都是要关注的
	maps_helper.UpdatePidList(this.Pid)
	return nil
}

func (this *ContextEvent) Clone() IEventStruct {
	event := new(ContextEvent)
	return event
}

func (this *ContextEvent) GetStackTrace(s string) string {
	if this.mconf.RegName != "" {
		// 支持逗号分隔多个寄存器（x0..x29 / lr / sp / pc），与上游一致
		reg_info := []string{}
		for _, reg_name := range strings.Split(this.mconf.RegName, ",") {
			reg_name = strings.TrimSpace(reg_name)
			reg_value, ok := this.GetRegValue(reg_name)
			if !ok {
				reg_info = append(reg_info, fmt.Sprintf("%s(<unknown reg>)", reg_name))
				continue
			}
			info, err := util.ParseReg(this.Pid, reg_value)
			if err != nil {
				fmt.Printf("ParseReg for %s=0x%x failed", reg_name, reg_value)
			} else {
				reg_info = append(reg_info, fmt.Sprintf("%s(0x%x %s)", reg_name, reg_value, info))
			}
		}
		s += fmt.Sprintf(", RegsInfo:\n%s", strings.Join(reg_info, "\n"))
	} else if this.rec.ExtraOptions.ShowRegs {
		var tmp_regs [33]uint64
		if this.rec.ExtraOptions.UnwindStack {
			tmp_regs = this.UnwindBuffer.Regs
		} else {
			tmp_regs = this.RegsBuffer.Regs
		}
		regs := make(map[string]string)
		for regno := 0; regno <= int(common.REG_ARM64_X29); regno++ {
			regs[fmt.Sprintf("x%d", regno)] = fmt.Sprintf("0x%x", tmp_regs[regno])
		}
		regs["lr"] = fmt.Sprintf("0x%x", tmp_regs[common.REG_ARM64_LR])
		regs["sp"] = fmt.Sprintf("0x%x", tmp_regs[common.REG_ARM64_SP])
		regs["pc"] = fmt.Sprintf("0x%x", tmp_regs[common.REG_ARM64_PC])
		regs_info, err := json.Marshal(regs)
		if err != nil {
			regs_info = make([]byte, 0)
		}
		s += ", Regs:\n" + string(regs_info)
	}
	if this.Stackinfo != "" {
		if this.rec.ExtraOptions.ShowRegs {
			s += fmt.Sprintf("\nBacktrace:\n%s", this.Stackinfo)
		} else {
			s += fmt.Sprintf(", Backtrace:\n%s", this.Stackinfo)
		}
	}
	return s
}

func (this *ContextEvent) ParseContextStack() (err error) {
	this.Stackinfo = ""
	// 解栈完成后释放 8KB 的原始栈数据：事件对象还要排在 worker 队列里等输出，
	// 高负载 --stack 时队列积压会把「每条事件持有 raw+unwind 两份 8KB」放大成百 MB RSS
	defer func() {
		if this.UnwindBuffer != nil {
			this.UnwindBuffer.Data = nil
		}
	}()
	if this.rec.ExtraOptions.UnwindStack {
		// 读取完整的栈数据和寄存器数据 并解析为 UnwindBuf 结构体
		this.UnwindBuffer = &UnwindBuf{}
		err = this.UnwindBuffer.ParseContext(this.buf)
		if err != nil {
			// 截断/缺栈载荷的记录（高负载 --stack 偶发）不能 panic 整个进程：记录并跳过解栈
			this.logger.Printf("UnwindStack ParseContext failed, err:%v (EventId=%d Pid=%d, skip stack)", err, this.EventId, this.Pid)
			this.Stackinfo = ""
			return nil
		}
		opt := &UnwindOption{}
		opt.Abi = this.UnwindBuffer.Abi
		opt.StackSize = this.UnwindBuffer.StackSize
		opt.DynSize = this.UnwindBuffer.DynSize
		opt.RegMask = (1 << 33) - 1
		opt.ShowPC = this.mconf.ShowPC
		if this.mconf.Debug {
			this.logger.Printf("unwind-opt: abi=%d stack_size=%d dyn=%d data_len=%d sp=0x%x pc=0x%x lr=0x%x",
				opt.Abi, opt.StackSize, opt.DynSize, len(this.UnwindBuffer.Data),
				this.UnwindBuffer.Regs[31], this.UnwindBuffer.Regs[32], this.UnwindBuffer.Regs[30])
		}
		if LibHasV2() {
			// 新库一律走 StackPlzV2：它用 AndroidUnwinder + RemoteMaps + 远程内存，
			// 能读目标进程的 ELF/符号，也不依赖 maps 文本；StackPlz 只拿到离线栈缓冲
			// （[sp, sp+dyn)），读不到 ELF 头，Unwind() 第一帧就会失败（表现为 0 帧）。
			// --jstack 配合 --kill/--tkill SIGSTOP：BPF 在事件点发 SIGSTOP，这里先等目标
			// 真正进入停止态再做远程解栈，避免读到已经变化的栈/ART 元数据。
			if this.mconf.JavaStack && (this.EventId == SYSCALL_ENTER || this.EventId == UPROBE_ENTER) && (this.mconf.KillSignal == uint32(syscall.SIGSTOP) || this.mconf.TKillSignal == uint32(syscall.SIGSTOP)) {
				waitTargetStoppedForJstack(this.Pid, this.Tid, this.logger, this.mconf.Debug)
			}
			this.Stackinfo = ParseStackV2(int(this.Pid), opt, this.UnwindBuffer)
			this.applyStackFallback()
			return nil
		}
		// 立刻获取堆栈信息 对于某些hook点前后可能导致maps发生变化的 堆栈可能不准确
		// 这里后续可以调整为只dlopen一次 拿到要调用函数的handle 不要重复dlopen
		content, err := util.ReadMapsByPid(this.Pid)
		if err != nil || this.mconf.ManualStack {
			// 直接读取 maps 失败 那么从 mmap2 事件中获取
			// 根据测试结果 有这样的情况 -> 即 fork 产生的子进程 那么应该查找其父进程 mmap2 事件
			maps_helper.SetLogger(this.logger)
			info, err := maps_helper.GetStack(this.Pid, this.UnwindBuffer)
			if err != nil {
				// this.logger.Printf("Error when opening file:%v", err)
				this.logger.Printf("Error when GetStack:%v", err)
			} else {
				this.Stackinfo = info
			}
			this.applyStackFallback()
			return nil
		}
		this.Stackinfo = ParseStack(content, opt, this.UnwindBuffer)
		this.applyStackFallback()
	} else if this.rec.ExtraOptions.ShowRegs {
		err = this.RegsBuffer.ParseContext(this.buf)
		if err != nil {
			this.logger.Printf("Regs ParseContext failed, err:%v (EventId=%d Pid=%d, skip regs)", err, this.EventId, this.Pid)
			return nil
		}
	}
	return nil
}

// GetRegValue 按寄存器名取值；取不到返回 ok=false
func (this *ContextEvent) GetRegValue(reg_name string) (uint64, bool) {
	idx, ok := common.RegsNameMap[reg_name]
	if !ok {
		return 0, false
	}
	if this.rec.ExtraOptions.UnwindStack {
		return this.UnwindBuffer.Regs[idx], true
	}
	return this.RegsBuffer.Regs[idx], true
}
