CMD_CLANG ?= clang
CMD_GO ?= go
CMD_RM ?= rm
CMD_BPFTOOL ?= bpftool
ASSETS_PATH ?= user/assets

DEBUG_PRINT ?=
ARCH = arm64
LINUX_ARCH = arm64
ifeq ($(DEBUG),1)
DEBUG_PRINT := -DDEBUG_PRINT
endif

# 4.19 kebab (OnePlus 8T) kernel config options that change struct layouts
# in src/vmlinux_419.h. Verified against /proc/config.gz (4.19.157).
K419DEFS := -DBPF_NO_PRESERVE_ACCESS_INDEX \
	-DCONFIG_ARM64_SW_TTBR0_PAN -DCONFIG_BLK_CGROUP -DCONFIG_CGROUPS \
	-DCONFIG_CGROUP_SCHED -DCONFIG_FAIR_GROUP_SCHED -DCONFIG_MEMCG \
	-DCONFIG_MEMCG_KMEM -DCONFIG_PREEMPT_RCU -DCONFIG_PSI \
	-DCONFIG_SCHED_WALT -DCONFIG_SMP -DCONFIG_STACKPROTECTOR \
	-DCONFIG_TASKS_RCU -DCONFIG_THREAD_INFO_IN_TASK

# Static-offset mode: struct layouts come from src/mystic_layout.h, generated
# from the target kernel tree by tools/kernel_offsets/ (see kernel-offsets.yml).
# No CONFIG_* / OPLUS_* switch has to be replicated here.
# MYSTIC_CORE=1 drops -DBPF_NO_PRESERVE_ACCESS_INDEX so clang emits CO-RE
# relocations (.BTF.ext) while BPF C still reads mystic_layout.h static offsets.
ifeq ($(MYSTIC_CORE),1)
MYSTIC_DEFS := -DMYSTIC_LAYOUT -DMYSTIC_CORE
else
MYSTIC_DEFS := -DBPF_NO_PRESERVE_ACCESS_INDEX -DMYSTIC_LAYOUT
endif

ifeq ($(MYSTIC),1)
BPF_DEFS := $(MYSTIC_DEFS)
else
BPF_DEFS := $(K419DEFS)
endif

.PHONY: all
all: ebpf_stack ebpf_syscall ebpf_perf_mmap ebpf_selftest ebpf_offsetscan genbtf assets build
	@echo $(shell date)


.PHONY: clean
clean:
	$(CMD_RM) -f user/assets/*.d
	$(CMD_RM) -f user/assets/*.o
	# $(CMD_RM) -f assets/ebpf_probe.go
	$(CMD_RM) -f bin/stackplz

.PHONY: ebpf_stack
ebpf_stack:
	clang \
	-D__TARGET_ARCH_$(LINUX_ARCH) \
	-D__MODULE_STACK \
	$(BPF_DEFS) \
	--target=bpf \
	-c \
	-nostdlibinc \
	-no-canonical-prefixes \
	-O2 \
	$(DEBUG_PRINT)	\
	-I       libbpf/src \
	-I       src \
	-g \
	-o user/assets/stack.o \
	src/stack.c

.PHONY: ebpf_syscall
ebpf_syscall:
	clang \
	-D__TARGET_ARCH_$(LINUX_ARCH) \
	-D__MODULE_SYSCALL \
	$(BPF_DEFS) \
	--target=bpf \
	-c \
	-nostdlibinc \
	-no-canonical-prefixes \
	-O2 \
	$(DEBUG_PRINT)	\
	-I       libbpf/src \
	-I       src \
	-g \
	-o user/assets/syscall.o \
	src/syscall.c

.PHONY: ebpf_perf_mmap
ebpf_perf_mmap:
	clang \
	-D__TARGET_ARCH_$(LINUX_ARCH) \
	$(BPF_DEFS) \
	--target=bpf \
	-c \
	-nostdlibinc \
	-no-canonical-prefixes \
	-O2 \
	$(DEBUG_PRINT)	\
	-I       libbpf/src \
	-I       src \
	-g \
	-o user/assets/perf_mmap.o \
	src/perf_mmap.c

.PHONY: ebpf_selftest
ebpf_selftest:
	clang \
	-D__TARGET_ARCH_$(LINUX_ARCH) \
	$(BPF_DEFS) \
	--target=bpf \
	-c \
	-nostdlibinc \
	-no-canonical-prefixes \
	-O2 \
	$(DEBUG_PRINT)	\
	-I       libbpf/src \
	-I       src \
	-g \
	-o user/assets/selftest.o \
	src/selftest.c

.PHONY: ebpf_offsetscan
ebpf_offsetscan:
	clang \
	-D__TARGET_ARCH_$(LINUX_ARCH) \
	$(BPF_DEFS) \
	--target=bpf \
	-c \
	-nostdlibinc \
	-no-canonical-prefixes \
	-O2 \
	$(DEBUG_PRINT)	\
	-I       libbpf/src \
	-I       src \
	-g \
	-o user/assets/offsetscan.o \
	src/offsetscan.c

.PHONY: genbtf
genbtf:
	cd ${ASSETS_PATH} && ./$(CMD_BPFTOOL) gen min_core_btf rock5b-5.10-f9d1b1529-arm64.btf rock5b-5.10-arm64_min.btf stack.o syscall.o
	cd ${ASSETS_PATH} && ./$(CMD_BPFTOOL) gen min_core_btf p4.btf p4_min.btf stack.o syscall.o

.PHONY: assets
assets:
	$(CMD_GO) run github.com/shuLhan/go-bindata/cmd/go-bindata -pkg assets -o "assets/ebpf_probe.go" $(wildcard ./user/assets/*.o ./user/assets/*_min.btf ./preload_libs/*.so)

.PHONY: build
build:
	GOARCH=arm64 GOOS=android CGO_ENABLED=1 CC=aarch64-linux-android29-clang $(CMD_GO) build -ldflags "-w -s -extldflags '-Wl,--hash-style=sysv'" -o bin/stackplz .