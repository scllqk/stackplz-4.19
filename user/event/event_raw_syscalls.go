package event

import (
    "encoding/json"
    "fmt"
    "strings"
    "stackplz/user/common"
    "stackplz/user/config"
    "stackplz/user/util"
    "syscall"
)

type SyscallEvent struct {
    ContextEvent
    UUID         string
    RegsBuffer   RegsBuf
    UnwindBuffer UnwindBuf
    nr_point     *config.SyscallPoint
    config.SyscallFields
    Stack_str string
}

func (this *SyscallEvent) DumpRecord() bool {
    return this.mconf.DumpRecord(common.SYSCALL_EVENT, &this.rec)
}

func (this *SyscallEvent) ParseEvent() (IEventStruct, error) {
    data_e, err := this.ContextEvent.ParseEvent()
    if err != nil {
        panic("...")
    }
    if data_e == nil {
        if err := this.ParseContext(); err != nil {
            panic(fmt.Sprintf("SyscallEvent.ParseContext() err:%v", err))
        }
        return this, nil
    }
    return data_e, nil
}

func (this *SyscallEvent) ParseContext() (err error) {
    // 先注册恢复：即使 ParseContextStack 内部出错/panic，--auto 也必须把被
    // SIGSTOP 冻结的目标放行，不能把 App 永久挂住。
    // BPF 只在 syscall enter 侧发 SIGSTOP，exit 侧不重复发信号也不应提前
    // SIGCONT（避免与其他线程 worker 的冻结/解栈竞争）。
    if this.mconf.AutoResume && this.EventId == SYSCALL_ENTER {
        if this.mconf.JavaStack && (this.mconf.KillSignal == uint32(syscall.SIGSTOP) || this.mconf.TKillSignal == uint32(syscall.SIGSTOP)) {
            defer scheduleJstackResume(this.Pid, this.logger, this.mconf.Debug)
        } else {
            defer LetItResume(this.Pid)
        }
    }
    this.ReadArg(&this.NR)

    this.nr_point = this.mconf.SysCallConf.GetSyscallPointByNR(this.NR)
    // this.nr_point = config.GetSyscallPointByNR(this.NR)
    this.PointName = this.nr_point.Name

    // this.logger.Printf("ParseContext EventId:%d RawSample:\n%s", this.EventId, util.HexDump(this.rec.RawSample, util.COLORRED))
    this.PointValue = nil
    this.PointStr = ""
    if this.EventId == SYSCALL_ENTER {
        this.ReadArg(&this.LR)
        this.ReadArg(&this.SP)
        this.ReadArg(&this.PC)
        if this.mconf.FmtJson {
            this.PointValue = this.nr_point.ParsePointJson(this.buf, config.EBPF_SYS_ENTER)
        } else {
            this.PointStr = this.nr_point.ParseEnterPoint(this.buf)
        }
    } else if this.EventId == SYSCALL_EXIT {
        if this.mconf.FmtJson {
            this.PointValue = this.nr_point.ParsePointJson(this.buf, config.EBPF_SYS_EXIT)
        } else {
            this.PointStr = this.nr_point.ParseExitPoint(this.buf)
        }
    } else {
        panic(fmt.Sprintf("SyscallEvent.ParseContext() failed, EventId:%d", this.EventId))
    }
    this.ParsePadding()
    err = this.ParseContextStack()
    if err != nil {
        panic(fmt.Sprintf("ParseContextStack err:%v", err))
    }
    // 解析完即释放 perf 原始样本与 buffer（含 8KB 栈采样），避免队列积压时每条事件长期持有
    this.rec.RawSample = nil
    this.buf = nil
    return nil
}

func (this *SyscallEvent) GetUUID() string {
    s := fmt.Sprintf("%d|%d|%s", this.Pid, this.Tid, util.B2STrim(this.Comm[:]))
    if this.mconf.ShowTime {
        s = fmt.Sprintf("%d|%s", this.Ts, s)
    }
    if this.mconf.ShowUid {
        s = fmt.Sprintf("%d|%s", this.Uid, s)
    }
    return s
}

func (this *SyscallEvent) MarshalJSON() ([]byte, error) {
    type ContextAlias config.ContextFields
    type SyscallAlias config.SyscallFields
    if this.EventId == SYSCALL_ENTER {
        lr_off, pc_off := "", ""
        if this.mconf.GetOff {
            lr_off = this.GetOffset(this.LR)
            pc_off = this.GetOffset(this.PC)
        }
        return json.Marshal(&struct {
            Event string `json:"event"`
            Comm  string `json:"comm"`
            *ContextAlias
            LR string `json:"lr"`
            SP string `json:"sp"`
            PC string `json:"pc"`
            LR_off string `json:"lr_off,omitempty"`
            PC_off string `json:"pc_off,omitempty"`
            *SyscallAlias
            Stack_str string `json:"stack_str"`
        }{
            Event:        "sys_enter",
            Comm:         util.B2STrim(this.Comm[:]),
            ContextAlias: (*ContextAlias)(&this.ContextFields),
            LR:           fmt.Sprintf("0x%x", this.LR),
            SP:           fmt.Sprintf("0x%x", this.SP),
            PC:           fmt.Sprintf("0x%x", this.PC),
            LR_off:       lr_off,
            PC_off:       pc_off,
            SyscallAlias: (*SyscallAlias)(&this.SyscallFields),
            Stack_str:    this.Stack_str,
        })
    }
    return json.Marshal(&struct {
        Event string `json:"event"`
        Comm  string `json:"comm"`
        *ContextAlias
        *SyscallAlias
        Stack_str string `json:"stack_str"`
    }{
        Event:        "sys_exit",
        Comm:         util.B2STrim(this.Comm[:]),
        ContextAlias: (*ContextAlias)(&this.ContextFields),
        SyscallAlias: (*SyscallAlias)(&this.SyscallFields),
        Stack_str:    this.Stack_str,
    })
}

func (this *SyscallEvent) String() string {
    this.Stack_str = ""
    if this.EventId == SYSCALL_ENTER {
        this.Stack_str = this.GetStackTrace(this.Stack_str)
    }
    var out string
    if this.mconf.FmtJson {
        data, err := json.Marshal(this)
        if err != nil {
            panic(err)
        }
        out = string(data)
    } else {
        var base_str string
        base_str = fmt.Sprintf("[%s] %s%s", this.GetUUID(), this.nr_point.Name, this.PointStr)
        if this.EventId == SYSCALL_ENTER {
            var lr_str string
            var pc_str string
            if this.mconf.GetOff {
                lr_str = fmt.Sprintf("LR:0x%x(%s)", this.LR, this.GetOffset(this.LR))
                pc_str = fmt.Sprintf("PC:0x%x(%s)", this.PC, this.GetOffset(this.PC))
            } else {
                lr_str = fmt.Sprintf("LR:0x%x", this.LR)
                pc_str = fmt.Sprintf("PC:0x%x", this.PC)
            }
            base_str = fmt.Sprintf("%s %s %s SP:0x%x", base_str, lr_str, pc_str, this.SP)
        }
        out = base_str + this.Stack_str
    }
    // --marker：事件输出包含 marker 子串时，前置一行 MARK（窗口起点/终点），
    // 文本模式 "[MARK] <marker> ts=.. pid=.. tid=.. comm=.."，JSON 模式 {"event":"marker",...}
    if this.mconf.Marker != "" && strings.Contains(out, this.mconf.Marker) {
        out = this.markerLine() + "\n" + out
    }
    return out
}

func (this *SyscallEvent) markerLine() string {
    comm := util.B2STrim(this.Comm[:])
    if this.mconf.FmtJson {
        data, _ := json.Marshal(map[string]any{
            "event":  "marker",
            "marker": this.mconf.Marker,
            "ts":     this.Ts,
            "pid":    this.Pid,
            "tid":    this.Tid,
            "comm":   comm,
        })
        return string(data)
    }
    return fmt.Sprintf("[MARK] %s ts=%d pid=%d tid=%d comm=%s", this.mconf.Marker, this.Ts, this.Pid, this.Tid, comm)
}

func (this *SyscallEvent) Clone() IEventStruct {
    event := new(SyscallEvent)
    return event
}
