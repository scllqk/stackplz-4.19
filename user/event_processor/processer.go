package event_processor

import (
	"fmt"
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

	// 关闭协调：Close() 关闭 closeReq → Serve 把 incoming 剩余事件全部分发完 → 关闭 serveDone
	closeReq      chan struct{}
	serveDone     chan struct{}
	closeOnce     sync.Once
	serveStarted  uint32

	logger *log.Logger
}

func (this *EventProcessor) GetLogger() *log.Logger {
	return this.logger
}

func (this *EventProcessor) init() {
	this.incoming = make(chan event.IEventStruct, MAX_INCOMING_CHAN_LEN)
	this.workerQueue = make(map[string]IWorker, MAX_PARSER_QUEUE_LEN)
	this.closeReq = make(chan struct{})
	this.serveDone = make(chan struct{})
}

// Write event 处理器读取事件
func (this *EventProcessor) Serve() {
	atomic.StoreUint32(&this.serveStarted, 1)
	for {
		select {
		case e := <-this.incoming:
			this.dispatch(e)
		case <-this.closeReq:
			// 关闭请求：把 incoming 里已缓冲的事件全部分发给 worker 后再退出，
			// 保证 SIGTERM 时在途事件不丢（仍由 worker 正常解析输出）
			for {
				select {
				case e := <-this.incoming:
					this.dispatch(e)
				default:
					close(this.serveDone)
					return
				}
			}
		}
	}
}

func (this *EventProcessor) dispatch(map_e event.IEventStruct) {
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
	// 1) 停止接收：让 Serve 把 incoming 已入队事件全部分发完（不丢在途事件）
	// 2) 等 worker 在最后一包后自然空闲退出（MAX_TICKER_COUNT=10，100ms tick ≈ 1.1s）；
	//    关闭期不再直接写 worker.tickerCount（旧实现既有 data race，又会因新事件不断归零而永远清不空）。
	if atomic.LoadUint32(&this.serveStarted) != 0 {
		this.closeOnce.Do(func() { close(this.closeReq) })
		select {
		case <-this.serveDone:
		case <-time.After(2 * time.Second):
			// Serve 仍在把大缓冲事件写入已满的 worker 通道时可能超时；不阻塞退出
			this.logger.Printf("EventProcessor.Close(): Serve drain timed out, waiting workers anyway")
		}
	}
	deadline := time.Now().Add(10 * time.Second)
	last := -1
	for {
		n := this.workerCount()
		if n == 0 {
			return nil
		}
		if n != last {
			this.logger.Printf("EventProcessor.Close(): waiting for %d worker(s) to flush...", n)
			last = n
		}
		if time.Now().After(deadline) {
			this.logger.Printf("EventProcessor.Close(): workerQueue is not empty:%d after wait", n)
			return fmt.Errorf("EventProcessor.Close(): workerQueue is not empty:%d", n)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func NewEventProcessor(logger *log.Logger) *EventProcessor {
	var ep *EventProcessor
	ep = &EventProcessor{}
	ep.logger = logger
	ep.init()
	return ep
}
