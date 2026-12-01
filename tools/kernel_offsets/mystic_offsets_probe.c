// SPDX-License-Identifier: GPL-2.0
/*
 * stackplz static-offset probe.
 *
 * Built as a single object inside the *target* kernel tree, using that tree's
 * .config and OPLUS_* KBUILD flags, so the emitted numbers are exactly the
 * layout the running kernel was compiled with. No run-time/device access is
 * needed: the array below lands in .mystic_offsets of the .o and is read back
 * on the build host.
 *
 * Keep the order in sync with tools/kernel_offsets/dump_offsets.py.
 */
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/pid.h>
#include <linux/mm_types.h>
#include <asm/ptrace.h>

#define M_OFF(type, member) ((unsigned long)offsetof(type, member))

__attribute__((section(".mystic_offsets"), used))
const unsigned long mystic_offsets[] = {
	/* struct task_struct fields stackplz BPF reads */
	M_OFF(struct task_struct, thread_pid),
	M_OFF(struct task_struct, group_leader),
	M_OFF(struct task_struct, mm),
	M_OFF(struct task_struct, pid),
	M_OFF(struct task_struct, tgid),
	M_OFF(struct task_struct, comm),

	/* struct pid: vnr lookup walks level/numbers[level].nr */
	M_OFF(struct pid, level),
	M_OFF(struct pid, numbers),

	/* sanity: whole-object sizes */
	sizeof(struct task_struct),
	sizeof(struct pid),

	/* struct pt_regs: ABI-stable, but verify against the same tree anyway */
	M_OFF(struct pt_regs, regs),
	M_OFF(struct pt_regs, sp),
	M_OFF(struct pt_regs, pc),
	M_OFF(struct pt_regs, pstate),
	M_OFF(struct pt_regs, syscallno),
};
