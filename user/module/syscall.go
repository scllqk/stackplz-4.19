package module

import (
    "bytes"
    "context"
    "errors"
    "fmt"
    "log"
    "path/filepath"
    "stackplz/assets"
    "stackplz/user/config"
    "stackplz/user/event"
    "stackplz/user/util"
    "strings"
    "time"
    "unsafe"

    "github.com/cilium/ebpf"
    "github.com/cilium/ebpf/link"
    "golang.org/x/sys/unix"
)

type MSyscall struct {
    Module
    coll          *ebpf.Collection
    links         []link.Link
    eventFuncMaps map[*ebpf.Map]event.IEventStruct
    eventMaps         []*ebpf.Map

    hookBpfFile string
}

func (this *MSyscall) Init(ctx context.Context, logger *log.Logger, conf config.IConfig) error {
    this.Module.Init(ctx, logger, conf)
    this.Module.SetChild(this)
    this.eventMaps = make([]*ebpf.Map, 0, 2)
    this.eventFuncMaps = make(map[*ebpf.Map]event.IEventStruct)
    this.hookBpfFile = "syscall.o"

    return nil
}

func (this *MSyscall) GetConf() config.IConfig {
    return this.mconf
}


func (this *MSyscall) Start() error {
    return this.start()
}

func (this *MSyscall) Clone() IModule {
    mod := new(MSyscall)
    mod.name = this.name
    mod.mType = this.mType
    return mod
}

func (this *MSyscall) start() error {
    // 从assets中获取eBPF程序的二进制数据
    var bpfFileName = filepath.Join("user/assets", this.hookBpfFile)
    byteBuf, err := assets.Asset(bpfFileName)
    if err != nil {
        return fmt.Errorf("%s\tcouldn't find asset %v .", this.Name(), err)
    }

    _ = unix.Setrlimit(unix.RLIMIT_MEMLOCK, &unix.Rlimit{Cur: unix.RLIM_INFINITY, Max: unix.RLIM_INFINITY})

    spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(byteBuf))
    if err != nil {
        return fmt.Errorf("%s\tload spec failed: %v", this.Name(), err)
    }
    // 只加载本次真正要用的那一组程序：另一组的验证失败不该拖累本次运行
    if this.mconf.SyscallMode == "raw" {
        delete(spec.Programs, "kprobe_sys_enter")
        delete(spec.Programs, "kretprobe_sys_exit")
    } else {
        delete(spec.Programs, "raw_sys_enter")
        delete(spec.Programs, "raw_sys_exit")
    }
    if this.mconf.NoExit {
        // 退出侧程序从对象里摘掉：加载阶段就不会去验证它
        delete(spec.Programs, "kretprobe_sys_exit")
        delete(spec.Programs, "raw_sys_exit")
    }
    coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
        Programs: ebpf.ProgramOptions{LogLevel: 1, LogSize: 64 << 20},
    })
    if err != nil {
        return fmt.Errorf("%s\tload programs failed: %v", this.Name(), err)
    }
    this.coll = coll
    this.logger.Printf("phase: programs loaded")
    util.Kmsgf("phase: programs loaded")

    // 把运行期布局写进这个 BPF 对象的 layout_map
    if err = util.ApplyToCollection(coll); err != nil {
        coll.Close()
        return fmt.Errorf("%s\tapply layout failed: %v", this.Name(), err)
    }

    // 通过更新 BPF_MAP_TYPE_HASH 类型的 map 实现过滤设定的同步
    if err = this.updateFilter(); err != nil {
        coll.Close()
        return err
    }

    this.logger.Printf("phase: filters applied")
    util.Kmsgf("phase: filters applied")

    // 按调用号挂 kprobe/kretprobe，只在我们关心的系统调用上触发
    if err = this.attachSyscalls(); err != nil {
        coll.Close()
        return err
    }

    // 计数看门狗：零事件时靠这组计数区分"程序没挂上"和"被过滤器拒了"
    go this.watchStats()

    // 加载map信息，设置eventFuncMaps，给不同的事件指定处理事件数据的函数
    return this.initDecodeFun()
}

// attachSyscalls 把同一个 BPF 程序挂到每个目标系统调用的内核包装函数上。
// __arm64_sys_<name> 的第一个参数就是 syscall 的 pt_regs，和 raw tracepoint
// 拿到的是同一份寄存器，所以参数解析逻辑可以原样复用。
// attachRawSyscalls 用 raw_tracepoint 挂全系统 sys_enter/sys_exit。
// 适用于 kprobe 程序拿不到 ctx 的内核（实测 Mystic 4.19.325 + KernelPatch）。
func (this *MSyscall) attachRawSyscalls() error {
    enterProg, ok := this.coll.Programs["raw_sys_enter"]
    if !ok {
        return fmt.Errorf("%s\tprogram raw_sys_enter not found", this.Name())
    }
    exitProg, hasExit := this.coll.Programs["raw_sys_exit"]
    if !hasExit && !this.mconf.NoExit {
        return fmt.Errorf("%s\tprogram raw_sys_exit not found", this.Name())
    }
    el, err := link.AttachRawTracepoint(link.RawTracepointOptions{Name: "sys_enter", Program: enterProg})
    if err != nil {
        return fmt.Errorf("%s\tattach raw sys_enter: %w", this.Name(), err)
    }
    this.links = append(this.links, el)
    if this.mconf.NoExit {
        this.logger.Printf("%s\tsyscall raw tracepoint attached: sys_enter only", this.Name())
        this.logger.Printf("phase: kprobes attached")
        util.Kmsgf("phase: kprobes attached")
        return nil
    }
    xl, err := link.AttachRawTracepoint(link.RawTracepointOptions{Name: "sys_exit", Program: exitProg})
    if err != nil {
        _ = el.Close()
        this.links = nil
        return fmt.Errorf("%s\tattach raw sys_exit: %w", this.Name(), err)
    }
    this.links = append(this.links, xl)
    this.logger.Printf("%s\tsyscall raw tracepoint attached: sys_enter/sys_exit", this.Name())
    this.logger.Printf("phase: kprobes attached")
    util.Kmsgf("phase: kprobes attached")
    return nil
}

func (this *MSyscall) attachSyscalls() error {
    if this.mconf != nil && this.mconf.SyscallMode == "raw" {
        return this.attachRawSyscalls()
    }
    enterProg, ok := this.coll.Programs["kprobe_sys_enter"]
    if !ok {
        return fmt.Errorf("%s\tprogram kprobe_sys_enter not found", this.Name())
    }
    exitProg, ok := this.coll.Programs["kretprobe_sys_exit"]
    if !ok && !this.mconf.NoExit {
        return fmt.Errorf("%s\tprogram kretprobe_sys_exit not found", this.Name())
    }

    attached := 0
    for _, nr := range this.mconf.SysCallConf.SysWhitelist {
        point := config.GetSyscallPointByNR(nr)
        if point == nil {
            continue
        }
        // 64 位走 __arm64_sys_*，32 位进程走 __arm64_compat_sys_*；
        // 两个都试着挂，符号不存在就跳过（不是所有 syscall 都有 compat 版本）
        symbols := []string{"__arm64_sys_" + point.Name}
        if this.mconf.Is32Bit {
            symbols = append(symbols, "__arm64_compat_sys_"+point.Name)
        }
        ok := 0
        for _, symbol := range symbols {
            kl, err := link.Kprobe(symbol, enterProg, nil)
            if err != nil {
                this.logger.Printf("%s\tskip %s: %v", this.Name(), symbol, err)
                continue
            }
            this.links = append(this.links, kl)

            if exitProg != nil {
                kr, err := link.Kretprobe(symbol, exitProg, nil)
                if err != nil {
                    this.logger.Printf("%s\tskip kretprobe %s: %v", this.Name(), symbol, err)
                    _ = kl.Close()
                    continue
                }
                this.links = append(this.links, kr)
            }
            ok++
        }
        if ok > 0 {
            attached++
        }
    }
    if attached == 0 {
        return fmt.Errorf("%s\t没有成功挂上任何系统调用", this.Name())
    }
    this.logger.Printf("%s\tsyscall kprobe attached: %d", this.Name(), attached)
    this.logger.Printf("phase: kprobes attached")
    util.Kmsgf("phase: kprobes attached")
    return nil
}

func (this *MSyscall) Stop() error {
    for _, l := range this.links {
        _ = l.Close()
    }
    this.links = nil
    if this.coll != nil {
        this.coll.Close()
        this.coll = nil
    }
    return nil
}

func (this *MSyscall) update_map(map_name string, filter_key uint32, filter_value interface{}) {
    bpf_map, err := this.FindMap(map_name)
    if err != nil {
        panic(fmt.Sprintf("find [%s] failed, err:%v", map_name, err))
    }
    err = bpf_map.Update(unsafe.Pointer(&filter_key), filter_value, ebpf.UpdateAny)
    if err != nil {
        panic(fmt.Sprintf("update [%s] failed, err:%v", map_name, err))
    }
    if this.mconf.Debug {
        this.logger.Printf("update %s success", map_name)
    }
}

func (this *MSyscall) update_base_config() {
    // 更新 base_config 用作基础的过滤 比如排除 stackplz 自身相关的调用
    var filter_key uint32 = 0
    map_name := "base_config"
    filter_value := this.mconf.GetConfigMap()
    this.update_map(map_name, filter_key, unsafe.Pointer(&filter_value))
}

func (this *MSyscall) update_common_list(items []uint32, offset uint32) {
    map_name := "common_list"
    bpf_map, err := this.FindMap(map_name)
    if err != nil {
        panic(fmt.Sprintf("find [%s] failed, err:%v", map_name, err))
    }
    for _, v := range items {
        v += offset
        err := bpf_map.Update(unsafe.Pointer(&v), unsafe.Pointer(&v), ebpf.UpdateAny)
        if err != nil {
            panic(fmt.Sprintf("update [%s] failed, err:%v", map_name, err))
        }
    }
    if this.mconf.Debug {
        p, ok := util.START_OFFSETS[offset]
        if !ok {
            panic(fmt.Sprintf("offset%d invalid", offset))
        }
        this.logger.Printf("update %s success, count:%d offset:%s", map_name, len(items), p)
    }
}

func (this *MSyscall) list2string(items []uint32) string {
    var results []string
    for _, v := range items {
        results = append(results, fmt.Sprintf("%d", v))
    }
    return strings.Join(results, ",")
}

func (this *MSyscall) update_common_filter() {
    this.update_common_list(this.mconf.UidWhitelist, util.UID_WHITELIST_START)
    this.update_common_list(this.mconf.UidBlacklist, util.UID_BLACKLIST_START)
    this.update_common_list(this.mconf.PidWhitelist, util.PID_WHITELIST_START)
    this.update_common_list(this.mconf.PidBlacklist, util.PID_BLACKLIST_START)
    this.update_common_list(this.mconf.TidWhitelist, util.TID_WHITELIST_START)
    this.update_common_list(this.mconf.TidBlacklist, util.TID_BLACKLIST_START)
    this.logger.Printf("uid => whitelist:[%s];blacklist:[%s]", this.list2string(this.mconf.UidWhitelist), this.list2string(this.mconf.UidBlacklist))
    this.logger.Printf("pid => whitelist:[%s];blacklist:[%s]", this.list2string(this.mconf.PidWhitelist), this.list2string(this.mconf.PidBlacklist))
    this.logger.Printf("tid => whitelist:[%s];blacklist:[%s]", this.list2string(this.mconf.TidWhitelist), this.list2string(this.mconf.TidBlacklist))
    var filter_key uint32 = 0
    map_name := "common_filter"
    filter_value := this.mconf.GetCommonFilter()
    this.update_map(map_name, filter_key, unsafe.Pointer(&filter_value))
}

func (this *MSyscall) update_child_parent() {
    // 这个可以合并到 common_list 后面改进
    map_name := "child_parent_map"
    for _, v := range this.mconf.PidWhitelist {
        this.update_map(map_name, v, unsafe.Pointer(&v))
    }
}

func (this *MSyscall) update_thread_filter() {
    map_name := "thread_filter"
    bpf_map, err := this.FindMap(map_name)
    if err != nil {
        panic(fmt.Sprintf("find [%s] failed, err:%v", map_name, err))
    }

    // --full-tname 时整份默认线程黑名单都不生效（上游同款行为）
    var thread_blacklist []string = []string{}
    if !this.mconf.FullTName {
        thread_blacklist = []string{
        "Profile Saver",
        "Runtime worker",
        "ReferenceQueueD",
        "FinalizerDaemon",
        "FinalizerWatchd",
        "HeapTaskDaemon",
        "perfetto_hprof_",
        // "Jit thread pool",
        "RenderThread",
        "FinalizerDaemon",
        "RxCachedThreadS",
        "mali-cmar-backe",
        "mali-utility-wo",
        "mali-mem-purge",
        "mali-hist-dump",
        "mali-event-hand",
        "hwuiTask0",
        "hwuiTask1",
        "NDK MediaCodec_",
        }
    }

    for _, v := range thread_blacklist {
        if len(v) > 16 {
            panic(fmt.Sprintf("[%s] thread name max len is 16", v))
        }
        filter_value := THREAD_NAME_BLACKLIST
        filter_key := config.ThreadFilter{}
        copy(filter_key.ThreadName[:], v)
        err = bpf_map.Update(unsafe.Pointer(&filter_key), unsafe.Pointer(&filter_value), ebpf.UpdateAny)
        if err != nil {
            panic(fmt.Sprintf("update [%s] failed, err:%v", map_name, err))
        }
    }
    for _, v := range this.mconf.TNameBlacklist {
        if len(v) > 16 {
            panic(fmt.Sprintf("[%s] thread name max len is 16", v))
        }
        filter_value := THREAD_NAME_BLACKLIST
        filter_key := config.ThreadFilter{}
        copy(filter_key.ThreadName[:], v)
        err = bpf_map.Update(unsafe.Pointer(&filter_key), unsafe.Pointer(&filter_value), ebpf.UpdateAny)
        if err != nil {
            panic(fmt.Sprintf("update [%s] failed, err:%v", map_name, err))
        }
    }
    for _, v := range this.mconf.TNameWhitelist {
        if len(v) > 16 {
            panic(fmt.Sprintf("[%s] thread name max len is 16", v))
        }
        filter_value := THREAD_NAME_WHITELIST
        filter_key := config.ThreadFilter{}
        copy(filter_key.ThreadName[:], v)
        err = bpf_map.Update(unsafe.Pointer(&filter_key), unsafe.Pointer(&filter_value), ebpf.UpdateAny)
        if err != nil {
            panic(fmt.Sprintf("update [%s] failed, err:%v", map_name, err))
        }
    }

    if this.mconf.Debug {
        this.logger.Printf("update %s success", map_name)
    }
}

func (this *MSyscall) update_arg_filter() {
    map_name := "arg_filter"
    bpf_map, err := this.FindMap(map_name)
    if err != nil {
        panic(fmt.Sprintf("find [%s] failed, err:%v", map_name, err))
    }
    // w/white b/black
    // 对于返回值以特定字符串开头的进行过滤 如果要对非首个字符串参数做过滤 那么通过 | 标识占位
    // ./stackplz -n com.termux -s "openat:f0.f2,readlinkat:|f1" -f w:/data -f w:/apex -f w:/dev

    filters := this.mconf.ArgFilterRule
    if len(this.mconf.ArgFilterRule) == 0 {
        filters = config.GetFilters()
    }

    for _, filter := range filters {
        filter_key := uint64(filter.Filter_index)
        filter_value := filter.ToEbpfValue()
        err = bpf_map.Update(unsafe.Pointer(&filter_key), unsafe.Pointer(&filter_value), ebpf.UpdateAny)
        if err != nil {
            panic(fmt.Sprintf("update [%s] failed, err:%v", map_name, err))
        }
    }
    if this.mconf.Debug {
        this.logger.Printf("update %s success", map_name)
    }
}

func (this *MSyscall) update_sysenter_point_args() {
    map_name := "sysenter_point_args"
    bpf_map, err := this.FindMap(map_name)
    if err != nil {
        panic(fmt.Sprintf("find [%s] failed, err:%v", map_name, err))
    }
    var syscall_Points []*config.SyscallPoint
    if this.mconf.SysCallConf.TraceMode == config.TRACE_ALL {
        syscall_Points = config.GetAllPoints()
    } else {
        syscall_Points = this.mconf.SysCallConf.PointArgs
    }
    for _, syscall_point := range syscall_Points {
        point_config := syscall_point.GetEnterConfig()
        // syscall 已经通过了测试 暂时不需要
        // point_config.MaxOpCount = this.mconf.MaxOp
        err := bpf_map.Update(unsafe.Pointer(&syscall_point.Nr), unsafe.Pointer(&point_config), ebpf.UpdateAny)
        if err != nil {
            panic(fmt.Sprintf("update [%s] failed, err:%v", map_name, err))
        }
    }
    if this.mconf.Debug {
        this.logger.Printf("update %s success, count:%d, whitelist:%v, mode:%d",
            map_name, len(syscall_Points), this.mconf.SysCallConf.SysWhitelist, this.mconf.SysCallConf.TraceMode)
        util.Kmsgf("point_args %s count=%d whitelist=%v mode=%d", map_name, len(syscall_Points),
            this.mconf.SysCallConf.SysWhitelist, this.mconf.SysCallConf.TraceMode)
        for i, sp := range syscall_Points {
            if i >= 4 {
                break
            }
            util.Kmsgf("point[%d] name=%s nr=%d enter_args=%d exit_args=%d enter_ops=%d exit_ops=%d",
                i, sp.Name, sp.Nr, len(sp.EnterPointArgs), len(sp.ExitPointArgs),
                sp.GetEnterConfig().OpCount, sp.GetExitConfig().OpCount)
        }
    }
}

func (this *MSyscall) update_sysexit_point_args() {
    map_name := "sysexit_point_args"
    bpf_map, err := this.FindMap(map_name)
    if err != nil {
        panic(fmt.Sprintf("find [%s] failed, err:%v", map_name, err))
    }
    var syscall_Points []*config.SyscallPoint
    if this.mconf.SysCallConf.TraceMode == config.TRACE_ALL {
        syscall_Points = config.GetAllPoints()
    } else {
        syscall_Points = this.mconf.SysCallConf.PointArgs
    }
    for _, syscall_point := range syscall_Points {
        point_config := syscall_point.GetExitConfig()
        // syscall 已经通过了测试 暂时不需要
        // point_config.MaxOpCount = this.mconf.MaxOp
        err := bpf_map.Update(unsafe.Pointer(&syscall_point.Nr), unsafe.Pointer(&point_config), ebpf.UpdateAny)
        if err != nil {
            panic(fmt.Sprintf("update [%s] failed, err:%v", map_name, err))
        }
    }
    if this.mconf.Debug {
        this.logger.Printf("update %s success", map_name)
    }
}

func (this *MSyscall) update_op_list() {
    map_name := "op_list"
    bpf_map, err := this.FindMap(map_name)
    if err != nil {
        panic(fmt.Sprintf("find [%s] failed, err:%v", map_name, err))
    }
    for op_key, op_config := range config.GetALLOpList() {
        err := bpf_map.Update(unsafe.Pointer(&op_key), unsafe.Pointer(&op_config), ebpf.UpdateAny)
        if err != nil {
            panic(fmt.Sprintf("update [%s] failed, err:%v", map_name, err))
        }
    }

    if this.mconf.Debug {
        this.logger.Printf("update %s success", map_name)
    }
}

func (this *MSyscall) updateFilter() (err error) {
    this.update_base_config()
    this.update_common_filter()
    this.update_child_parent()
    this.update_thread_filter()
    this.update_arg_filter()
    this.update_sysenter_point_args()
    this.update_sysexit_point_args()
    this.update_op_list()
    this.update_common_list(this.mconf.SysCallConf.SysWhitelist, util.SYS_WHITELIST_START)
    this.update_common_list(this.mconf.SysCallConf.SysBlacklist, util.SYS_BLACKLIST_START)
    if this.mconf.Debug {
        this.logger.Printf("SysCallConf:%s", this.mconf.SysCallConf.Info())
    }

    return nil
}

func (this *MSyscall) initDecodeFun() error {

    EventsMap, err := this.FindMap("events")
    if err != nil {
        return err
    }
    this.eventMaps = append(this.eventMaps, EventsMap)

    syscallEvent := &event.SyscallEvent{}
    this.eventFuncMaps[EventsMap] = syscallEvent

    return nil
}

func (this *MSyscall) FindMap(map_name string) (*ebpf.Map, error) {
    if this.coll == nil {
        return nil, errors.New("collection not loaded")
    }
    em, found := this.coll.Maps[map_name]
    if !found {
        return nil, fmt.Errorf("cannot find map:%s", map_name)
    }
    return em, nil
}

func (this *MSyscall) Events() []*ebpf.Map {
    return this.eventMaps
}

func (this *MSyscall) DecodeFun(em *ebpf.Map) (event.IEventStruct, bool) {
    fun, found := this.eventFuncMaps[em]
    return fun, found
}

func init() {
    mod := &MSyscall{}
    mod.name = MODULE_NAME_SYSCALL
    mod.mType = PROBE_TYPE_TRACEPOINT
    Register(mod)
}

var statNames = []string{
    "enter_run", "enter_init_fail", "enter_filtered", "enter_no_point",
    "enter_no_conf", "enter_not_listed", "enter_blacklist", "enter_submitted",
    "exit_run", "exit_submitted", "selftest_run",
    "rej_self", "pass_tid", "pass_pid", "pass_uid", "rej_final",
    "no_opctx", "skip_flag", "save_fail", "argfail", "openat_seen", "point_hit",
    "stage_val", "stage_seq",
}

// watchStats 周期性把 stats_map 的增量写进日志。
// 设备重启时最后一行就是现场：如果 enter_run 一直是 0，说明程序根本没触发。
func (this *MSyscall) watchStats() {
    m, err := this.FindMap("stats_map")
    if err != nil || m == nil {
        return
    }
    type stats struct {
        C         [24]uint64
        LastUid   uint64
        LastPid   uint64
        LastTid   uint64
        LastNr    uint64
        LastNr8   uint64
        LastP0    uint64
        LastP1    uint64
        LastKsy   uint64
        LastComm  uint64
        DiagOpidx   uint64
        DiagSaveidx uint64
    }
    tick := time.NewTicker(250 * time.Millisecond)
    defer tick.Stop()
    var prev stats
    for {
        select {
        case <-this.ctx.Done():
            return
        case <-tick.C:
            var s stats
            if err := m.Lookup(uint32(0), &s); err != nil {
                continue
            }
            if s == prev && !this.mconf.Debug {
                continue
            }
            prev = s
            if this.mconf != nil && this.mconf.Debug {
                parts := make([]string, 0, len(statNames))
                for i, n := range statNames {
                    if i < 22 && i < len(s.C) && s.C[i] != 0 {
                        parts = append(parts, fmt.Sprintf("%s=%d", n, s.C[i]))
                    }
                }
                if len(parts) > 0 {
                    line := strings.Join(parts, " ")
                    line += fmt.Sprintf(" stage=%d seq=%d", s.C[22], s.C[23])
                    this.logger.Printf("stats: %s", line)
                    // 同步进内核日志：硬挂死时磁盘日志可能丢，dmesg 已经被
                    // 另一侧实时读走，死亡瞬间的计数就是现场。
                    util.Kmsgf("stats %s", line)
                }
                this.logger.Printf("stats-ctx: uid=%d pid=%d tid=%d comm=%q sysnocall=%d x8=%d p0=%#x p1=%#x ksy=%d opidx=%d save=%d",
                    s.LastUid, s.LastPid, s.LastTid, commOf(s.LastComm), s.LastNr, s.LastNr8, s.LastP0, s.LastP1, s.LastKsy, s.DiagOpidx, s.DiagSaveidx)
            }
        }
    }
}

// commOf 把 last_comm 里前 8 字节还原成字符串。
func commOf(v uint64) string {
    b := make([]byte, 8)
    for i := 0; i < 8; i++ {
        b[i] = byte(v >> (8 * i))
    }
    for i, c := range b {
        if c == 0 {
            return string(b[:i])
        }
    }
    return string(b)
}
