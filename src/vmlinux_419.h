#ifndef __VMLINUX_419_H__
#define __VMLINUX_419_H__

/* Sparse/address-space annotations: empty for BPF/userspace compile */
#ifndef __rcu
#define __rcu
#endif
#ifndef __user
#define __user
#endif

#ifndef BPF_NO_PRESERVE_ACCESS_INDEX
#pragma clang attribute push (__attribute__((preserve_access_index)), apply_to = record)
#endif

/* ============================================================
 * Basic integer types
 * ============================================================ */
typedef signed char __s8;
typedef unsigned char __u8;
typedef short unsigned int __u16;
typedef int __s32;
typedef unsigned int __u32;
typedef long long int __s64;
typedef long long unsigned int __u64;

typedef __s8 s8;
typedef __u8 u8;
typedef __u16 u16;
typedef __s32 s32;
typedef __u32 u32;
typedef __s64 s64;
typedef __u64 u64;

/* endian/bit types (linux/types.h) */
typedef __u16 __be16;
typedef __u16 __le16;
typedef __u32 __be32;
typedef __u32 __le32;
typedef __u64 __be64;
typedef __u64 __le64;
typedef __u32 __wsum;

/* BPF map update flags + perf flags (uapi/linux/bpf.h) */
#define BPF_ANY		0
#define BPF_NOEXIST	1
#define BPF_EXIST	2
#define BPF_F_CURRENT_CPU	0xffffffffULL

/* struct sockaddr_un (linux/un.h): 2 + 108 = 110 bytes */
typedef unsigned short __kernel_sa_family_t;
struct sockaddr_un {
	__kernel_sa_family_t sun_family;
	char sun_path[108];
};
enum bpf_map_type {
	BPF_MAP_TYPE_UNSPEC = 0,
	BPF_MAP_TYPE_HASH = 1,
	BPF_MAP_TYPE_ARRAY = 2,
	BPF_MAP_TYPE_PROG_ARRAY = 3,
	BPF_MAP_TYPE_PERF_EVENT_ARRAY = 4,
	BPF_MAP_TYPE_PERCPU_HASH = 5,
	BPF_MAP_TYPE_PERCPU_ARRAY = 6,
	BPF_MAP_TYPE_STACK_TRACE = 7,
	BPF_MAP_TYPE_CGROUP_ARRAY = 8,
	BPF_MAP_TYPE_LRU_HASH = 9,
	BPF_MAP_TYPE_LRU_PERCPU_HASH = 10,
};

enum {
	false = 0,
	true = 1,
};

typedef _Bool bool;

/* ============================================================
 * Kernel basic types
 * ============================================================ */
typedef long int __kernel_long_t;
typedef long unsigned int __kernel_ulong_t;
typedef int __kernel_pid_t;
typedef unsigned int __kernel_uid32_t;
typedef unsigned int __kernel_gid32_t;
typedef __kernel_ulong_t __kernel_size_t;
typedef __kernel_long_t __kernel_ssize_t;
typedef long long int __kernel_loff_t;
typedef __kernel_long_t __kernel_clock_t;
typedef int __kernel_timer_t;
typedef int __kernel_clockid_t;
typedef __u32 __le32;
typedef unsigned int __poll_t;
typedef u32 __kernel_dev_t;
typedef __kernel_dev_t dev_t;
typedef short unsigned int umode_t;
typedef __kernel_pid_t pid_t;
typedef __kernel_clockid_t clockid_t;
typedef __kernel_uid32_t uid_t;
typedef __kernel_gid32_t gid_t;
typedef __kernel_loff_t loff_t;
typedef __kernel_size_t size_t;
typedef __kernel_ssize_t ssize_t;
typedef s32 int32_t;
typedef u32 uint32_t;
typedef u64 sector_t;
typedef u64 blkcnt_t;
typedef u64 dma_addr_t;
typedef unsigned int gfp_t;
typedef unsigned int fmode_t;
typedef u64 phys_addr_t;
typedef long unsigned int irq_hw_number_t;

/* ============================================================
 * Atomic / refcount types
 * ============================================================ */
typedef struct {
	int counter;
} atomic_t;

typedef struct {
	long counter;
} atomic64_t;

typedef atomic64_t atomic_long_t;

typedef struct refcount_struct {
	atomic_t refs;
} refcount_t;

/* ============================================================
 * Linked list types
 * ============================================================ */
struct list_head {
	struct list_head *next, *prev;
};

struct hlist_node;

struct hlist_head {
	struct hlist_node *first;
};

struct hlist_node {
	struct hlist_node *next, **pprev;
};

/* ============================================================
 * RCU callback head (4.19 style)
 * ============================================================ */
struct callback_head {
	struct callback_head *next;
	void (*func)(struct callback_head *head);
} __attribute__((aligned(sizeof(void *))));
#define rcu_head callback_head

/* ============================================================
 * Spinlock / rwlock types
 * ============================================================ */
struct qspinlock {
	union {
		atomic_t val;
		struct {
			u8 locked;
			u8 pending;
		};
		struct {
			u16 locked_pending;
			u16 tail;
		};
	};
};

typedef struct qspinlock arch_spinlock_t;

struct qrwlock {
	union {
		atomic_t cnts;
		struct {
			u8 wlocked;
			u8 __lstate[3];
		};
	};
	arch_spinlock_t wait_lock;
};

typedef struct qrwlock arch_rwlock_t;

struct raw_spinlock {
	arch_spinlock_t raw_lock;
};

typedef struct raw_spinlock raw_spinlock_t;

struct spinlock {
	union {
		struct raw_spinlock rlock;
	};
};

typedef struct spinlock spinlock_t;

typedef struct {
	arch_rwlock_t raw_lock;
} rwlock_t;

struct lockdep_map {};

/* ============================================================
 * Generic bit spinlock (used by mutex/rwsem internals)
 * ============================================================ */
struct optimistic_spin_queue {
	atomic_t tail;
};

/* ============================================================
 * Restart block (4.19)
 * ============================================================ */
struct __kernel_timespec {
	__kernel_long_t tv_sec;
	long long int tv_nsec;
};

struct old_timespec32 {
	__kernel_long_t tv_sec;
	long tv_nsec;
};

struct pollfd {
	int fd;
	short int events;
	short int revents;
};

enum timespec_type {
	TT_NONE = 0,
	TT_NATIVE = 1,
	TT_COMPAT = 2,
};

struct restart_block {
	long int (*fn)(struct restart_block *);
	union {
		struct {
			u32 *uaddr;
			u32 val;
			u32 flags;
			u32 bitset;
			u64 time;
			u32 *uaddr2;
		} futex;
		struct {
			clockid_t clockid;
			enum timespec_type type;
			union {
				struct __kernel_timespec *rmtp;
				struct old_timespec32 *compat_rmtp;
			};
			u64 expires;
		} nanosleep;
		struct {
			struct pollfd *ufds;
			int nfds;
			int has_timeout;
			long unsigned int tv_sec;
			long unsigned int tv_nsec;
		} poll;
	};
};

/* ============================================================
 * Thread info (ARM64, 4.19)
 * ============================================================ */
typedef long unsigned int mm_segment_t;

struct thread_info {
	unsigned long		flags;		/* low level flags */
	unsigned long		padding[7];
	mm_segment_t		addr_limit;	/* address limit */
#ifdef CONFIG_ARM64_SW_TTBR0_PAN
	u64			ttbr0;		/* saved TTBR0_EL1 */
#endif
	int			preempt_count;	/* 0 => preemptable, <0 => bug */
};

/* TIF flags for ARM64 4.19 */
#define TIF_SIGPENDING		0
#define TIF_NEED_RESCHED	1
#define TIF_NOTIFY_RESUME	2
#define TIF_FOREIGN_FPSTATE	3
#define TIF_UPROBE		4
#define TIF_FSCHECK		5
#define TIF_NOHZ		7
#define TIF_SYSCALL_TRACE	8
#define TIF_SYSCALL_AUDIT	9
#define TIF_SYSCALL_TRACEPOINT	10
#define TIF_SECCOMP		11
#define TIF_MEMDIE		18
#define TIF_FREEZE		19
#define TIF_RESTORE_SIGMASK	20
#define TIF_SINGLESTEP		21
#define TIF_32BIT		22

/* ============================================================
 * Scheduling sub-structs (4.19)
 * ============================================================ */
struct load_weight {
	long unsigned int weight;
	u32 inv_weight;
};

struct rb_node {
	long unsigned int __rb_parent_color;
	struct rb_node *rb_right;
	struct rb_node *rb_left;
};

struct rb_root_cached {
	struct rb_node rb_left;
	struct rb_node *rb_right;
};

struct sched_statistics {
	u64 wait_start;
	u64 wait_max;
	u64 wait_count;
	u64 wait_sum;
	u64 iowait_count;
	u64 iowait_sum;
	u64 sleep_start;
	u64 sleep_max;
	s64 sum_sleep_runtime;
	u64 block_start;
	u64 block_max;
	u64 exec_max;
	u64 slice_max;
	u64 nr_migrations_cold;
	u64 nr_failed_migrations_affine;
	u64 nr_failed_migrations_running;
	u64 nr_failed_migrations_hot;
	u64 nr_forced_migrations;
	u64 nr_wakeups;
	u64 nr_wakeups_sync;
	u64 nr_wakeups_migrate;
	u64 nr_wakeups_local;
	u64 nr_wakeups_remote;
	u64 nr_wakeups_affine;
	u64 nr_wakeups_affine_attempts;
	u64 nr_wakeups_passive;
	u64 nr_wakeups_idle;
};

struct util_est {
	unsigned int enqueued;
	unsigned int ewma;
};

struct sched_avg {
	u64 last_update_time;
	u64 load_sum;
	u64 runnable_load_sum;
	u32 util_sum;
	u32 period_contrib;
	unsigned long load_avg;
	unsigned long runnable_load_avg;
	unsigned long util_avg;
	struct util_est util_est;
} __attribute__((__aligned__(64)));

struct sched_entity {
	struct load_weight load;
	unsigned long runnable_weight;
	struct rb_node run_node;
	struct list_head group_node;
	unsigned int on_rq;
	u64 exec_start;
	u64 sum_exec_runtime;
	u64 vruntime;
	u64 prev_sum_exec_runtime;
	u64 nr_migrations;
	struct sched_statistics statistics;
#ifdef CONFIG_FAIR_GROUP_SCHED
	int depth;
	struct sched_entity *parent;
	struct cfs_rq *cfs_rq;
	struct cfs_rq *my_q;
#endif
#ifdef CONFIG_SMP
	struct sched_avg avg;
#endif
};

struct sched_rt_entity {
	struct list_head run_list;
	unsigned long timeout;
	unsigned long watchdog_stamp;
	unsigned int time_slice;
	unsigned short on_rq;
	unsigned short on_list;
	struct sched_rt_entity *back;
#ifdef CONFIG_RT_GROUP_SCHED
	struct sched_rt_entity *parent;
	struct rt_rq *rt_rq;
	struct rt_rq *my_q;
#endif
};

struct sched_dl_entity {
	struct rb_node rb_node;
	u64 dl_runtime;
	u64 dl_deadline;
	u64 dl_period;
	u64 dl_bw;
	u64 dl_density;
	s64 runtime;
	u64 deadline;
	unsigned int flags;
	unsigned int dl_throttled : 1;
	unsigned int dl_boosted : 1;
	unsigned int dl_yielded : 1;
	unsigned int dl_non_contending : 1;
	unsigned int dl_overrun : 1;
	/* struct hrtimer is 64 bytes; content irrelevant for offsets */
	struct hrtimer_stub { u64 __opaque[8]; } dl_timer;
	struct hrtimer_stub inactive_timer;
};

/* ============================================================
 * CPU mask
 * ============================================================ */
struct cpumask {
	long unsigned int bits[1];
};
typedef struct cpumask cpumask_t;
typedef struct cpumask cpumask_var_t[1];

/* ============================================================
 * Scheduling info / plist
 * ============================================================ */
struct plist_node {
	int prio;
	struct list_head prio_list;
	struct list_head node_list;
};

struct sched_info {
	long unsigned int pcount;
	long long unsigned int run_delay;
	long unsigned int last_arrival;
	long unsigned int last_queued;
};

/* ============================================================
 * Per-task cputime
 * ============================================================ */
struct task_cputime {
	u64 stime;
	u64 utime;
	long long unsigned int sum_exec_runtime;
};

struct prev_cputime {
	u64 stime;
	u64 utime;
	raw_spinlock_t lock;
};

/* ============================================================
 * VMA / MM types needed by BPF
 * ============================================================ */
struct vm_area_struct {
	long unsigned int vm_start;
	long unsigned int vm_end;
	struct mm_struct *vm_mm;
	long unsigned int vm_flags;
};

struct mm_struct {
	long unsigned int arg_start;
	long unsigned int arg_end;
	long unsigned int env_start;
	long unsigned int env_end;
};

typedef long __kernel_time_t;

struct timespec {
	__kernel_time_t tv_sec;
	long tv_nsec;
};

struct llist_node {
	struct llist_node *next;
};

struct vm_area_struct;

#define VMACACHE_SIZE 4
struct vmacache {
	u64 seqnum;
	struct vm_area_struct *vmas[VMACACHE_SIZE];
};

struct task_rss_stat {
	int events;
	int count[5];
};

/* pid types (linux/pid.h): needed by task_struct.pid_links[] below */
#define PIDTYPE_PID  0
#define PIDTYPE_TGID 1
#define PIDTYPE_PGID 2
#define PIDTYPE_SID  3
#define PIDTYPE_MAX  4

/* rcu_special (4.19): 4 bytes */
union rcu_special {
	struct {
		u8 blocked;
		u8 need_qs;
		u8 exp_need_qs;
		u8 pad;
	} b;
	u32 s;
};

/* ============================================================
 * struct task_struct (4.19.81 OnePlus 8T)
 *
 * Fields accessed by stackplz BPF:
 *   - thread_info.flags  (for TIF_32BIT check)
 *   - thread_pid         (struct pid *)
 *   - group_leader       (struct task_struct *)
 *   - pid                (pid_t)
 *   - tgid               (pid_t)
 *   - comm[TASK_COMM_LEN]
 *   - mm                 (struct mm_struct *)
 *
 * Layout must match 4.19 exactly for field offset correctness.
 * ============================================================ */
#ifdef MYSTIC_LAYOUT
/* Offsets generated from the target kernel tree (tools/kernel_offsets/).
 * Uses explicit pads, so no CONFIG_* switch below has to match. */
#include "mystic_layout.h"
#else
struct task_struct {
#ifdef CONFIG_THREAD_INFO_IN_TASK
	struct thread_info		thread_info;
#endif
	/* -1 unrunnable, 0 runnable, >0 stopped: */
	volatile long			state;

	void				*stack;
	atomic_t			usage;
	/* Per task flags (PF_*), defined further below: */
	unsigned int			flags;
	unsigned int			ptrace;

	int compensate_need;
	unsigned int kill_flag;
	struct timespec ttu;

#ifdef CONFIG_SMP
	struct llist_node		wake_entry;
	int				on_cpu;
#ifdef CONFIG_THREAD_INFO_IN_TASK
	unsigned int			cpu;
#endif
	unsigned int			wakee_flips;
	unsigned long			wakee_flip_decay_ts;
	struct task_struct		*last_wakee;
	int				recent_used_cpu;
	int				wake_cpu;
#endif
	int				on_rq;

	int				prio;
	int				static_prio;
	int				normal_prio;
	unsigned int			rt_priority;

	const struct sched_class	*sched_class;
	struct sched_entity		se;
	struct sched_rt_entity		rt;
	u64 last_sleep_ts;

	int				boost;
	u64				boost_period;
	u64				boost_expires;
#ifdef CONFIG_SCHED_WALT
	/* WALT block (OnePlus/CAF, 4.19): ravg(104)+4+pad4+8+8+8+16+8+4+pad4 = 168 */
	struct ravg_stub { u64 __op[13]; } ravg;
	u32 init_load_pct;
	u32 __walt_pad0;
	u64 last_wake_ts;
	u64 last_enqueued_ts;
	struct related_thread_group *grp;
	struct list_head grp_list;
	u64 cpu_cycles;
	u32 unfilter;
	u32 __walt_pad1;
#endif

#ifdef CONFIG_CGROUP_SCHED
	struct task_group		*sched_task_group;
#endif
	struct sched_dl_entity		dl;

#ifdef CONFIG_PREEMPT_NOTIFIERS
	struct hlist_head		preempt_notifiers;
#endif

#ifdef CONFIG_BLK_DEV_IO_TRACE
	unsigned int			btrace_seq;
#endif

	unsigned int			policy;
	int				nr_cpus_allowed;
	cpumask_t			cpus_allowed;
	cpumask_t			cpus_requested;

#ifdef CONFIG_PREEMPT_RCU
	int				rcu_read_lock_nesting;
	union rcu_special		rcu_read_unlock_special;
	struct list_head		rcu_node_entry;
	struct rcu_node			*rcu_blocked_node;
#endif

#ifdef CONFIG_TASKS_RCU
	unsigned long			rcu_tasks_nvcsw;
	u8				rcu_tasks_holdout;
	u8				rcu_tasks_idx;
	int				rcu_tasks_idle_cpu;
	struct list_head		rcu_tasks_holdout_list;
#endif

	struct sched_info		sched_info;

	struct list_head		tasks;
#ifdef CONFIG_SMP
	struct plist_node		pushable_tasks;
	struct rb_node			pushable_dl_tasks;
#endif

	/* Running kernel (4.19.157 kebab) measures mm@1408 vs source 1376:
	 * +32 gap somewhere in [tasks..mm] (source tree != running kernel).
	 * Opaque pad keeps every runtime-used offset exact; the region
	 * before this pad stays source-faithful (bounds-verified). */
	char				_mm_gap[32];

	struct mm_struct		*mm;
	struct mm_struct		*active_mm;

	/* Per-thread vma caching: */
	struct vmacache			vmacache;

/* mm_types_task.h enables this unconditionally when
 * USE_SPLIT_PTE_PTLOCKS && MMU (true on kebab: NR_CPUS=8).
 * NR_MM_COUNTERS=5 here -> 4+5*4 = 24 bytes. */
#ifndef SPLIT_RSS_COUNTING
#define SPLIT_RSS_COUNTING 1
#endif
	struct task_rss_stat		rss_stat;
	int				exit_state;
	int				exit_code;
	int				exit_signal;
	/* The signal sent when the parent dies: */
	int				pdeath_signal;
	/* JOBCTL_*, siglock protected: */
	unsigned long			jobctl;

	/* Used for emulating ABI behavior of previous Linux versions: */
	unsigned int			personality;

	/* Scheduler bits: */
	unsigned			sched_reset_on_fork:1;
	unsigned			sched_contributes_to_load:1;
	unsigned			sched_migrated:1;
	unsigned			sched_remote_wakeup:1;

	/* Force alignment to the next boundary: */
	unsigned			:0;

	/* Unserialized, strictly 'current' */
	unsigned			in_execve:1;
	unsigned			in_iowait:1;
#ifndef TIF_RESTORE_SIGMASK
	unsigned			restore_sigmask:1;
#endif
#ifdef CONFIG_MEMCG
	unsigned			in_user_fault:1;
#ifdef CONFIG_MEMCG_KMEM
	unsigned			memcg_kmem_skip_account:1;
#endif
#endif
#ifdef CONFIG_COMPAT_BRK
	unsigned			brk_randomized:1;
#endif
#ifdef CONFIG_CGROUPS
	unsigned			no_cgroup_migration:1;
#endif

	unsigned long			atomic_flags;

	struct restart_block		restart_block;

	pid_t				pid;
	pid_t				tgid;

#ifdef CONFIG_STACKPROTECTOR
	unsigned long			stack_canary;
#endif

	/* Real parent process: */
	struct task_struct __rcu	*real_parent;
	/* Recipient of SIGCHLD, wait4() reports: */
	struct task_struct __rcu	*parent;

	struct list_head		children;
	struct list_head		sibling;
	struct task_struct		*group_leader;

	struct list_head		ptraced;
	struct list_head		ptrace_entry;

	/* PID/PID hash table linkage. */
	struct pid			*thread_pid;
	struct hlist_node		pid_links[PIDTYPE_MAX];
	struct list_head		thread_group;
	struct list_head		thread_node;

	/* Opaque padding for fields after the ones BPF accesses.
	 * This keeps struct size reasonable while ensuring the
	 * accessed fields above have correct offsets. */
	char				_after_pid_pad[512];

	/* comm must be at the correct offset - we define it explicitly */
	/* In 4.19, comm is after cred fields. We place it here
	 * at the correct relative position via the full struct. */
	char				_comm_pad[512];

	/* Final fields that BPF may read: comm */
	/* NOTE: comm is accessed via bpf_get_current_comm() which
	 * uses bpf helper, NOT direct struct access. So its position
	 * in the struct doesn't matter for BPF field access. */
};
#endif /* MYSTIC_LAYOUT */

/* pid types defined above (before task_struct) */

/* ============================================================
 * struct pid (4.19)
 * ============================================================ */
struct pid_namespace;

#ifndef MYSTIC_LAYOUT
struct upid {
	int nr;
	struct pid_namespace *ns;
};

struct pid {
	atomic_t count;
	unsigned int level;
	/* Running kernel measures numbers@80 vs source 56 (+24 inside pid).
	 * Only level/numbers are BPF-accessed; middle kept opaque. */
	char _pad[72];
	struct upid numbers[1];
};
#endif /* MYSTIC_LAYOUT */

/* ============================================================
 * struct pid_namespace (4.19)
 * ============================================================ */
struct kref {
	atomic_t refcount;
};

/* pid_namespace: only used as pointer (upid.ns); full definition not needed */

/* ============================================================
 * struct pt_regs (ARM64, 4.19)
 * ============================================================ */
struct user_pt_regs {
	__u64 regs[31];
	__u64 sp;
	__u64 pc;
	__u64 pstate;
};

struct pt_regs {
	union {
		struct user_pt_regs user_regs;
		struct {
			u64 regs[31];
			u64 sp;
			u64 pc;
			u64 pstate;
		};
	};
	u64 orig_x0;
#ifdef __AARCH64EB__
	u32 unused2;
	s32 syscallno;
#else
	s32 syscallno;
	u32 unused2;
#endif

	u64 orig_addr_limit;
	u64 unused;	/* maintain 16 byte alignment */
	u64 stackframe[2];
};

/* bpf_perf_event_data (uapi/linux/bpf_perf_event.h, 4.19) */
struct bpf_perf_event_data {
	__u64 sample_period;
	__u64 addr;
	struct pt_regs regs;
};

/* ============================================================
 * struct bpf_raw_tracepoint_args (for raw_syscalls)
 * ============================================================ */
struct bpf_raw_tracepoint_args {
	__u64 args[0];
};

/* ============================================================
 * perf_event related types (for hardware breakpoint support)
 * ============================================================ */
enum perf_event_state {
	PERF_EVENT_STATE_DEAD		=  0,
	PERF_EVENT_STATE_EXIT		= -1,
	PERF_EVENT_STATE_ERROR		= -2,
	PERF_EVENT_STATE_OFF		= -3,
	PERF_EVENT_STATE_INACTIVE	= -4,
	PERF_EVENT_STATE_ACTIVE		=  1,
};

/* Forward declarations for perf_event sub-types */
struct perf_event;
struct pmu;
struct perf_event_context;
struct bpf_prog;
struct ring_buffer;
struct fasync_struct;
struct irq_work;
struct perf_addr_filters_head;
struct perf_cgroup;
struct trace_event_call;
struct event_filter;
struct ftrace_ops;

/* perf_overflow_handler_t */
typedef void (*perf_overflow_handler_t)(struct perf_event *,
					struct perf_event_attr *,
					struct perf_read_data *);

struct perf_read_data {
	struct perf_event *event;
};

/* hw_perf_event (simplified for field offset) */
struct hw_perf_event {
	union {
		struct {
			u64 config;
			unsigned long config2;
			unsigned long branch_type;
			unsigned long config1;
		} type;
		struct {
			u64 img_size;
			unsigned long intr_latency;
		} bts;
	};
	union {
		u64 last_tag;
		u64 txn_data[6];
	};
	void *target;
};

/* perf_event_attr (simplified - only what's needed for offsets) */
struct perf_event_attr {
	__u32 type;
	__u32 size;
	__u64 config;
	union {
		__u64 sample_period;
		__u64 sample_freq;
	};
	__u64 sample_type;
	__u64 read_format;
	__u64 flags;
	__u32 wakeup_events;
	__u32 bp_type;
	__u64 config1;
	__u64 config2;
	__u64 branch_sample_type;
	__u64 sample_regs_user;
	__u32 sample_stack_user;
	__u32 clockid;
	__u64 sample_regs_intr;
	__u64 aux_watermark;
	__u16 sample_max_stack;
	__u16 __reserved_2;
	__u32 aux_sample_size;
	__u32 __reserved_3;
	__u64 sig_data;
};

/* local64_t (used by perf_event.count) */
typedef struct {
	long long counter;
} local64_t;

/* struct perf_event (4.19 layout)
 * This is needed because task_struct references perf_event_context,
 * and BPF may access perf_event fields for hardware breakpoint support.
 */
struct perf_event; /* only pointers used; full layout not needed */

/* ============================================================
 * Wait queue
 * ============================================================ */
struct wait_queue_entry;

typedef int (*wait_queue_func_t)(struct wait_queue_entry *, unsigned int, int, void *);

struct wait_queue_entry {
	unsigned int flags;
	void *private;
	wait_queue_func_t func;
	struct list_head entry;
};

typedef struct wait_queue_entry wait_queue_entry_t;

/* Wait queue head (simplified) */
typedef struct {
	long unsigned int flags;
	spinlock_t lock;
	struct list_head head;
} wait_queue_head_t;

/* ============================================================
 * Mutex (simplified for perf_event)
 * ============================================================ */
struct mutex {
	atomic_long_t owner;
	raw_spinlock_t wait_lock;
	struct list_head wait_list;
};

/* ============================================================
 * fasync_struct (simplified)
 * ============================================================ */
struct fasync_struct {
	int fa_fd;
	struct fasync_struct *fa_next;
	void (*fa_file)(void *);
};

/* ============================================================
 * Additional forward declarations
 * ============================================================ */
struct sched_class;
struct task_group;
struct rcu_node;
struct cfs_rq;
struct rt_rq;
struct dl_bw;
struct fs_struct;
struct files_struct;
struct nsproxy;
struct signal_struct;
struct sighand_struct;
struct seccomp;
struct css_set;
struct mempolicy;
struct pipe_inode_info;
struct backing_dev_info;
struct io_context;
struct capture_control;
struct request_queue;
struct uprobe_task;
struct vm_struct;
struct task_delay_info;
struct latency_record;
struct page_frag;
struct tlbflush_unmap_batch;
struct numa_group;

/* ============================================================
 * Tag access types for BPF helpers
 * ============================================================ */
typedef short __s16;
typedef __s16 s16;
typedef unsigned short __u16;
typedef __u16 u16;

/* ============================================================
 * Accessor tags used by BPF programs
 * ============================================================ */
struct task_struct___accessed_fields {
	/* These tags allow BPF_CORE_READ to find the fields */
};

#ifndef BPF_NO_PRESERVE_ACCESS_INDEX
#pragma clang attribute pop
#endif

#endif /* __VMLINUX_419_H__ */
