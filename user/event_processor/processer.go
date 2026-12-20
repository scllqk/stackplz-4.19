package event_processor

import (
	"log"
	"stackplz/user/event"
	"sync"
	"sync/atomic"
	"time"
)

const (
	MAX_INCOMING_CHAN_LEN = 1024
	MAX_PARSER_QUEUE_LEN  = 1024
)

type EventProcessor struct {
	sync.Mutex
	// 收包，来自调用者发来的新事件
	incoming chan event.IEventStruct

	// key为 PID+UID+COMMON等确定唯一的信息
	workerQueue map[string]IWorker

	// 关闭协调：Close() 先给 incoming/inflight 一个有限排空窗口，再置 closed 丢弃余量并等 worker 空闲退出
	closed   uint32
	inflight int32
	dropped  uint32

	logger *log.Logger
}

func (this *EventProcessor) GetLogger() *log.Logger {
	return this.logger
}

func (this *EventProcessor) init() {
	this.incoming = make(chan event.IEventStruct, MAX_INCOMING_CHAN_LEN)
	this.workerQueue = make(map[string]IWorker, MAX_PARSER_QUEUE_LEN)
}

// Write event 处理器读取事件
func (this *EventProcessor) Serve() {
	for {
		select {
		case e := <-this.incoming:
			this.dispatch(e)
		}
	}
}

func (this *EventProcessor) dispatch(map_e event.IEventStruct) {
	// Close 排空窗口结束后不再分发；统计丢弃数量（正常 SIGTERM 在途少量事件会在窗口内排空）
	if atomic.LoadUint32(&this.closed) != 0 {
		atomic.AddUint32(&this.dropped, 1)
		return
	}
	atomic.AddInt32(&this.inflight, 1)
	defer atomic.AddInt32(&this.inflight, -1)
	// 如果需要dump那就直接写到文件中去
	if map_e.DumpRecord() {
		return
	}
	// 在接收到数据之后就已经绑定了对应的事件 所以这里常规逻辑应该是直接开始解析
	// 实际上绑定的是单一事件 由于perf event flag的设置不同 读取到的还有其他类型的数据
	// 比如 fork exit 之类的 并非只有 sample
	// 也就是这里需要根据数据类型的不同解析为不同的事件
	data_e, err := map_e.ParseEvent()
	if err != nil {
		// 异常日志在 ParseEvent 进行输出
		// 因为有的的 Record 需要跳过 并非错误
		this.logger.Printf("ParseEvent faild, err:%v", err)
		return
	}
	if data_e == nil {
		// 比如是自己的 mmap2 事件 直接忽略调
		return
	}
	// 单就输出日志来说 下面这样做反而给人一种输出有延迟的感觉 如果没有必要就去掉这部分吧
	var uuid string = data_e.GetUUID()
	found, eWorker := this.getWorkerByUUID(uuid)
	if !found {
		// ADD a new eventWorker into queue
		eWorker = NewEventWorker(data_e.GetUUID(), this)
		this.addWorkerByUUID(eWorker)
	}
	err = eWorker.Write(data_e)
	if err != nil {
		//...
		this.GetLogger().Fatalf("write event failed , error:%v", err)
	}
}

//func (this *EventProcessor) Incoming() chan user.IEventStruct {
//	return this.incoming
//}

func (this *EventProcessor) getWorkerByUUID(uuid string) (bool, IWorker) {
	this.Lock()
	defer this.Unlock()
	var eWorker IWorker
	var found bool
	eWorker, found = this.workerQueue[uuid]
	if !found {
		return false, eWorker
	}
	return true, eWorker
}

func (this *EventProcessor) addWorkerByUUID(worker IWorker) {
	this.Lock()
	defer this.Unlock()
	this.workerQueue[worker.GetUUID()] = worker
}

// 每个worker调用该方法，从处理器中删除自己
func (this *EventProcessor) delWorkerByUUID(worker IWorker) {
	this.Lock()
	defer this.Unlock()
	delete(this.workerQueue, worker.GetUUID())
}

// Write event
// 外部调用者调用该方法
func (this *EventProcessor) Write(e event.IEventStruct) {
	select {
	case this.incoming <- e:
		return
	}
}

func (this *EventProcessor) workerCount() int {
	this.Lock()
	defer this.Unlock()
	return len(this.workerQueue)
}

func (this *EventProcessor) Close() error {
	// 1) 有限排空窗口（≤2s）：让 Serve 把 incoming 已入队事件尽量分发完、inflight 归零；
	//    正常 SIGTERM 时排队事件很少（几十条）会在此窗口内全部分发，不再丢在途事件。
	//    高负载关闭时窗口有界，不会无限等。
	drainDeadline := time.Now().Add(2 * time.Second)
	for {
		if len(this.incoming) == 0 && atomic.LoadInt32(&this.inflight) == 0 {
			break
		}
		if time.Now().After(drainDeadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	// 2) 窗口结束：停止接收新分发（Serve 对剩余 incoming 只计数丢弃，不再创建/喂 worker）
	atomic.StoreUint32(&this.closed, 1)
	// 3) 等 worker 把各自已分发的事件处理完并空闲退出（最后一包后约 1.1s）；
	//    不再跨 goroutine 写 worker.tickerCount（旧实现 data race 且队列清不空）。
	deadline := time.Now().Add(6 * time.Second)
	last := -1
	for {
		n := this.workerCount()
		if n == 0 {
			break
		}
		if n != last {
			this.logger.Printf("EventProcessor.Close(): waiting for %d worker(s) to flush...", n)
			last = n
		}
		if time.Now().After(deadline) {
			this.logger.Printf("EventProcessor.Close(): %d worker(s) still busy at exit deadline", n)
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if d := atomic.LoadUint32(&this.dropped); d > 0 {
		this.logger.Printf("EventProcessor.Close(): dropped %d queued event(s) at shutdown", d)
	}
	return nil
}

func NewEventProcessor(logger *log.Logger) *EventProcessor {
	var ep *EventProcessor
	ep = &EventProcessor{}
	ep.logger = logger
	ep.init()
	return ep
}
