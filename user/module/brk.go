package module

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unsafe"

	"stackplz/user/config"
	"stackplz/user/event"
	"stackplz/user/util"

	"github.com/cilium/ebpf"
	manager "github.com/ehids/ebpfmanager"
	"golang.org/x/sys/unix"
)

// 硬件执行断点常量（linux/hw_breakpoint.h）
const (
	hwBreakpointX  = 4 // HW_BREAKPOINT_X
	hwBreakpointL4 = 4 // HW_BREAKPOINT_LEN_4，arm64 执行断点只允许 4
)

// arm64 perf 采样寄存器位（arch/arm64/include/uapi/asm/perf_regs.h）
// 顺序：x0..x28, x29, LR(x30), SP, PC —— 与 libunwindstack 的 arm64 regset 顺序一致。
// 必须采全 33 个：只采 pc/sp/lr 时，unwinder 离开 libc 进主程序就会因为
// x29 等寄存器为 0 而停下（实测：只出 2 帧）。
const (
	perfRegLast   = 32
	perfRegSample = 33
)

// PerfBRK 在任意地址下硬件执行断点，命中时打印 pc/sp/lr 与调用栈。
//
// 实现选择：走原生 perf 采样（PERF_TYPE_BREAKPOINT +
// PERF_SAMPLE_REGS_USER|STACK_USER），不挂 eBPF。理由：
//   - 断点事件在 NMI 上下文，挂 BPF 还要额外承担验证器与上下文类型风险；
//   - 本内核（4.19.325 Mystic）实测 REGS_USER|STACK_USER 可用，拿到的
//     pc/sp/lr + 用户栈与 eBPF 方案完全等价；
//   - 解栈直接复用现有 libstackplz 远程解栈（ParseStackV2），输出与 --stack 一致。
type PerfBRK struct {
	Module
	bpfManager        *manager.Manager
	bpfManagerOptions manager.Options
	eventFuncMaps     map[*ebpf.Map]event.IEventStruct
	eventMaps         []*ebpf.Map
	hookBpfFile       string
	comm              string
	hits              uint64
}

func (this *PerfBRK) Init(ctx context.Context, logger *log.Logger, conf config.IConfig) error {
	this.Module.Init(ctx, logger, conf)
	this.Module.SetChild(this)
	this.eventMaps = make([]*ebpf.Map, 0, 2)
	this.eventFuncMaps = make(map[*ebpf.Map]event.IEventStruct)
	this.hookBpfFile = "perf_mmap.o"
	return nil
}

// Run 覆盖基类实现：断点模块自管 fd 与 ring buffer，不走 perf event array 读取器
func (this *PerfBRK) Run() error { return this.runBreakpoint() }

// Start 保留接口语义，实际启动在 Run 中完成
func (this *PerfBRK) Start() error { return nil }

func (this *PerfBRK) GetConf() config.IConfig { return this.mconf }

func (this *PerfBRK) runBreakpoint() error {
	if this.mconf.BrkAddr == 0 {
		return errors.New("--brk 地址为空")
	}
	pid := this.mconf.BrkPid
	addr := this.mconf.BrkAddr

	// 断点类型/长度来自 CLI（--brk addr:x|r|w|rw、--brk-len），未指定按执行断点处理
	bpType := this.mconf.BrkType
	if bpType == 0 {
		bpType = hwBreakpointX
	}
	bpLen := this.mconf.BrkLen
	if bpLen == 0 {
		bpLen = hwBreakpointL4
	}
	if bpType == hwBreakpointX && bpLen != 4 {
		// arm64 只允许 4 字节执行断点（arch_build_bp_info 的硬性要求）
		this.logger.Printf("BRK\texec 断点长度只能是 4，已把 %d 改为 4", bpLen)
		bpLen = 4
	}

	// 内核地址断点：arm64 的 hw_breakpoint_arch_parse 明确禁止 per-task 内核断点
	// （EL1 && bp->hw.target -> EINVAL），只能按 CPU 全系统挂。
	if this.mconf.BrkKernel {
		if pid > 0 {
			this.logger.Printf("BRK\t内核断点不支持 --brk-pid=%d（arm64 限制），改用全系统按 CPU 模式", pid)
		}
		return this.runKernelWide(addr, bpType, bpLen)
	}

	if pid <= 0 {
		return errors.New("--brk 需要配合 --brk-pid 指定目标进程")
	}

	commBuf, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	if err != nil {
		return fmt.Errorf("目标进程 %d 不存在或无法读取: %v", pid, err)
	}
	this.comm = strings.TrimSpace(string(commBuf))

	// 采全部 33 个通用寄存器（x0..x30, sp, pc）
	regMask := uint64(1)<<(perfRegLast+1) - 1

	// 只有需要解栈时才采用户栈：每次命中在 NMI 上下文拷贝 8KB 代价极高，
	// 断点落在热点指令上会把 CPU 拖死（实测：open64+220 死循环直接硬挂）。
	sampleType := uint64(unix.PERF_SAMPLE_IP | unix.PERF_SAMPLE_TID |
		unix.PERF_SAMPLE_TIME | unix.PERF_SAMPLE_REGS_USER)
	sampleStack := uint32(0)
	if this.mconf.UnwindStack {
		sampleType |= unix.PERF_SAMPLE_STACK_USER
		sampleStack = 8192
	}

	// bit0 disabled | bit4 exclude_user | bit5 exclude_kernel | bit6 exclude_hv
	// 内核地址断点必须反过来：exclude_kernel 会让内核态命中永远不触发，
	// 用户地址断点则相反要排除内核侧（否则同一 VA 的内核访问也会命中）。
	bits := uint64(1<<0 | 1<<6)
	if this.mconf.BrkKernel {
		bits |= 1 << 4
	} else {
		bits |= 1 << 5
	}

	attr := unix.PerfEventAttr{
		Type:              unix.PERF_TYPE_BREAKPOINT,
		Size:              uint32(unsafe.Sizeof(unix.PerfEventAttr{})),
		Bp_type:           uint32(bpType),
		Ext1:              addr,  // bp_addr
		Ext2:              bpLen, // bp_len
		Sample:            1,
		Sample_type:       sampleType,
		Sample_regs_user:  regMask,
		Sample_stack_user: sampleStack,
		Wakeup:            1,
		Bits:              bits,
	}

	fd, err := unix.PerfEventOpen(&attr, pid, -1, -1, 0)
	if err != nil {
		return fmt.Errorf("perf_event_open 失败(addr=0x%x pid=%d): %v", addr, pid, err)
	}
	defer unix.Close(fd)

	pageSize := os.Getpagesize()
	dataPages := 8
	mm, err := unix.Mmap(fd, 0, (1+dataPages)*pageSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return fmt.Errorf("mmap ring buffer 失败: %v", err)
	}
	defer unix.Munmap(mm)

	if err = unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_ENABLE, 0); err != nil {
		return fmt.Errorf("enable 断点失败: %v", err)
	}
	defer unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_DISABLE, 0)

	meta := (*unix.PerfEventMmapPage)(unsafe.Pointer(&mm[0]))
	data := mm[pageSize:]
	dataLen := uint64(len(data))

	limit := this.mconf.BrkLimit
	this.logger.Printf("BRK	hw breakpoint installed: addr=0x%x pid=%d(%s) type=%d len=%d limit=%d",
		addr, pid, this.comm, bpType, bpLen, limit)
	this.logger.Printf("BRK	提示：断点落在热点指令上会持续触发，达到 limit 后自动关闭（0=不限）")

	if this.mconf.Debug {
		this.logger.Printf("BRK\tmmap ok: data_size=%d head=%d tail=%d", meta.Data_size, meta.Data_head, meta.Data_tail)
	}

	var tail uint64
	var lostTotal uint64
	lastReport := time.Now()

	for {
		select {
		case <-this.ctx.Done():
			this.logger.Printf("BRK\tstopped, hits=%d lost=%d", this.hits, lostTotal)
			return nil
		default:
		}

		head := atomic.LoadUint64(&meta.Data_head)
		for tail < head {
			off := tail % dataLen
			hdr := make([]byte, 8)
			copyWrap(hdr, data, off)
			recType := binary.LittleEndian.Uint32(hdr[0:4])
			recSize := binary.LittleEndian.Uint16(hdr[6:8])
			if recSize < 8 || uint64(recSize) > 1<<20 {
				tail = head // 记录损坏，丢弃剩余
				break
			}
			if head-tail < uint64(recSize) {
				break // 半条记录，等下一轮
			}
			rec := make([]byte, recSize)
			copyWrap(rec, data, off)

			switch recType {
			case 9: // PERF_RECORD_SAMPLE
				this.handleSample(pid, rec[8:])
			case 2: // PERF_RECORD_LOST
				lostTotal += binary.LittleEndian.Uint64(rec[16:24])
			}
			tail += uint64(recSize)

			if limit > 0 && this.hits >= limit {
				// 先停断点再收尾，避免还在 NMI 里继续放大
				unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_DISABLE, 0)
				atomic.StoreUint64(&meta.Data_tail, tail)
				this.logger.Printf("BRK	达到命中上限 %d，已自动关闭断点（hits=%d lost=%d）", limit, this.hits, lostTotal)
				return nil
			}
		}
		atomic.StoreUint64(&meta.Data_tail, tail)
		if this.mconf.Debug && time.Since(lastReport) >= 2*time.Second {
			this.logger.Printf("BRK\tstat head=%d tail=%d hits=%d lost=%d", atomic.LoadUint64(&meta.Data_head), tail, this.hits, lostTotal)
			lastReport = time.Now()
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// copyWrap 按环形缓冲区回绕方式拷贝
func copyWrap(dst []byte, data []byte, off uint64) {
	n := copy(dst, data[off:])
	if n < len(dst) {
		copy(dst[n:], data)
	}
}

// handleSample 解析 PERF_RECORD_SAMPLE：ip,pid/tid,time,[abi,regs...],[size,stack...]
func (this *PerfBRK) handleSample(wantPid int, b []byte) {
	p := 0
	need := func(n int) bool { return p+n <= len(b) }

	if !need(8) {
		return
	}
	ip := binary.LittleEndian.Uint64(b[p:])
	p += 8
	if !need(8) {
		return
	}
	pid := int(binary.LittleEndian.Uint32(b[p:]))
	tid := int(binary.LittleEndian.Uint32(b[p+4:]))
	p += 8
	if !need(8) {
		return
	}
	p += 8 // time
	if wantPid >= 0 && pid != wantPid {
		return
	}
	comm := this.comm
	if wantPid < 0 {
		// 全系统模式：comm 按记录里的 pid 现取；进程可能已退出，回退占位符
		comm = "?"
		if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid)); err == nil {
			comm = strings.TrimSpace(string(b))
		}
	}
	if comm == "" {
		comm = "?"
	}

	if !need(8) {
		return
	}
	abi := binary.LittleEndian.Uint64(b[p:])
	p += 8
	regs := make([]uint64, perfRegSample)
	if abi != 0 {
		for i := 0; i < perfRegSample; i++ {
			if !need(8) {
				return
			}
			regs[i] = binary.LittleEndian.Uint64(b[p:])
			p += 8
		}
	}

	var stackData []byte
	if need(8) {
		size := binary.LittleEndian.Uint64(b[p:])
		p += 8
		if size > 0 && uint64(p)+size <= uint64(len(b)) {
			stackData = b[p : p+int(size)]
		}
	}

	this.hits++
	// 采样数组顺序：x0..x28, x29, lr, sp, pc
	pc := regs[32]
	sp := regs[31]
	lr := regs[30]
	if this.mconf.Debug && this.hits <= 3 {
		this.logger.Printf("BRK\tsample#%d abi=%d pc=%x sp=%x lr=%x fp=%x stack=%d bytes", this.hits, abi, pc, sp, lr, regs[29], len(stackData))
	}
	line := fmt.Sprintf("[%d|%d|%s] brk addr=0x%x pc=0x%x sp=0x%x lr=0x%x",
		pid, tid, comm, ip, pc, sp, lr)

	if this.mconf.UnwindStack && len(stackData) > 0 {
		ubuf := &event.UnwindBuf{}
		ubuf.Abi = abi
		ubuf.Data = stackData
		ubuf.StackSize = uint64(len(stackData))
		ubuf.DynSize = uint64(len(stackData))
		// perf 顺序与 libunwind regset 顺序一致，直接整块拷贝
		copy(ubuf.Regs[:33], regs[:33])
		// 33 个寄存器全部有效（perf 与 libunwind 顺序一致）
		opt := &event.UnwindOption{
			Abi:       abi,
			StackSize: ubuf.StackSize,
			DynSize:   ubuf.DynSize,
			RegMask:   (1 << 33) - 1,
			ShowPC:    this.mconf.ShowPC,
		}
		// ParseStack 内部按库能力自动走 V2(远程)/V1(maps)，不依赖部署的是哪个 libstackplz.so
		if maps, merr := util.ReadMapsByPid(uint32(pid)); merr == nil {
			line += event.ParseStack(maps, opt, ubuf)
		}
	}
	fmt.Println(line)
}

func (this *PerfBRK) Events() []*ebpf.Map { return this.eventMaps }

func (this *PerfBRK) DecodeFun(em *ebpf.Map) (event.IEventStruct, bool) {
	fun, found := this.eventFuncMaps[em]
	return fun, found
}

func (this *PerfBRK) Stop() error  { return nil }
func (this *PerfBRK) Close() error { return nil }

func (this *PerfBRK) Clone() IModule {
	mod := new(PerfBRK)
	mod.name = this.name
	mod.mType = this.mType
	return mod
}

func init() {
	mod := &PerfBRK{}
	mod.name = MODULE_NAME_BRK
	mod.mType = PROBE_TYPE_BREAKPOINT
	Register(mod)
}

// runKernelWide 全系统（按 CPU）挂内核地址硬件断点。
// arm64 不允许 per-task 内核断点，perf_event_open 必须 pid=-1 + 指定 cpu。
func (this *PerfBRK) runKernelWide(addr uint64, bpType uint32, bpLen uint64) error {
	cpus, err := onlineCpus()
	if err != nil {
		return fmt.Errorf("读取 online CPU 失败: %v", err)
	}
	regMask := uint64(1)<<(perfRegLast+1) - 1
	pageSize := os.Getpagesize()
	dataPages := 8

	type ring struct {
		cpu  int
		fd   int
		mm   []byte
		meta *unix.PerfEventMmapPage
		data []byte
		tail uint64
	}
	rings := make([]*ring, 0, len(cpus))
	cleanup := func() {
		for _, r := range rings {
			unix.IoctlSetInt(r.fd, unix.PERF_EVENT_IOC_DISABLE, 0)
			unix.Munmap(r.mm)
			unix.Close(r.fd)
		}
	}
	defer cleanup()

	limit := this.mconf.BrkLimit
	for _, cpu := range cpus {
		attr := unix.PerfEventAttr{
			Type:             unix.PERF_TYPE_BREAKPOINT,
			Size:             uint32(unsafe.Sizeof(unix.PerfEventAttr{})),
			Bp_type:          bpType,
			Ext1:             addr,
			Ext2:             bpLen,
			Sample:           1,
			Sample_type:      unix.PERF_SAMPLE_IP | unix.PERF_SAMPLE_TID | unix.PERF_SAMPLE_TIME | unix.PERF_SAMPLE_REGS_USER,
			Sample_regs_user: regMask,
			Wakeup:           1,
			// bit0 disabled | bit6 exclude_hv；内核地址必须 exclude_kernel=0
			Bits: uint64(1<<0 | 1<<6),
		}
		fd, err := unix.PerfEventOpen(&attr, -1, cpu, -1, 0)
		if err != nil {
			return fmt.Errorf("perf_event_open(cpu=%d) 失败: %v", cpu, err)
		}
		mm, err := unix.Mmap(fd, 0, (1+dataPages)*pageSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
		if err != nil {
			unix.Close(fd)
			return fmt.Errorf("mmap(cpu=%d) 失败: %v", cpu, err)
		}
		if err := unix.IoctlSetInt(fd, unix.PERF_EVENT_IOC_ENABLE, 0); err != nil {
			unix.Munmap(mm)
			unix.Close(fd)
			return fmt.Errorf("enable(cpu=%d) 失败: %v", cpu, err)
		}
		rings = append(rings, &ring{cpu: cpu, fd: fd, mm: mm,
			meta: (*unix.PerfEventMmapPage)(unsafe.Pointer(&mm[0])), data: mm[pageSize:]})
	}

	this.logger.Printf("BRK\tkernel hw breakpoint installed: addr=0x%x type=%d len=%d cpus=%d limit=%d",
		addr, bpType, bpLen, len(cpus), limit)

	for {
		select {
		case <-this.ctx.Done():
			this.logger.Printf("BRK\tstopped, hits=%d", this.hits)
			return nil
		default:
		}

		for _, r := range rings {
			dataLen := uint64(len(r.data))
			head := atomic.LoadUint64(&r.meta.Data_head)
			for r.tail < head {
				off := r.tail % dataLen
				hdr := make([]byte, 8)
				copyWrap(hdr, r.data, off)
				recType := binary.LittleEndian.Uint32(hdr[0:4])
				recSize := binary.LittleEndian.Uint16(hdr[6:8])
				if recSize < 8 || uint64(recSize) > 1<<20 {
					r.tail = head
					break
				}
				if head-r.tail < uint64(recSize) {
					break
				}
				rec := make([]byte, recSize)
				copyWrap(rec, r.data, off)
				if recType == 9 {
					this.handleSample(-1, rec[8:])
				}
				r.tail += uint64(recSize)
				if limit > 0 && this.hits >= limit {
					this.logger.Printf("BRK\t达到命中上限 %d，已自动关闭断点", limit)
					return nil
				}
			}
			atomic.StoreUint64(&r.meta.Data_tail, r.tail)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// onlineCpus 解析 /sys/devices/system/cpu/online（如 "0-7" 或 "0-3,5"）
func onlineCpus() ([]int, error) {
	b, err := os.ReadFile("/sys/devices/system/cpu/online")
	if err != nil {
		return nil, err
	}
	var cpus []int
	for _, part := range strings.Split(strings.TrimSpace(string(b)), ",") {
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			rng := strings.SplitN(part, "-", 2)
			lo, e1 := strconv.Atoi(rng[0])
			hi, e2 := strconv.Atoi(rng[1])
			if e1 != nil || e2 != nil {
				continue
			}
			for c := lo; c <= hi; c++ {
				cpus = append(cpus, c)
			}
		} else if c, e := strconv.Atoi(part); e == nil {
			cpus = append(cpus, c)
		}
	}
	if len(cpus) == 0 {
		return nil, errors.New("no online cpu")
	}
	return cpus, nil
}
