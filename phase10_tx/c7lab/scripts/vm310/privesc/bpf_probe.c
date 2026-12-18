/* bpf_probe.c — unprivileged bpf()/perf_event_open surface on CentOS 7.9 kernel 3.10.0-1160
 * (CONFIG_BPF_SYSCALL=y, no kernel.unprivileged_bpf_disabled knob). Run as non-root. */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <linux/bpf.h>
#include <linux/perf_event.h>

static long bpf_(int cmd, union bpf_attr *attr)
{
	return syscall(__NR_bpf, cmd, attr, sizeof(*attr));
}

int main(void)
{
	union bpf_attr attr;
	long r;

	memset(&attr, 0, sizeof(attr));
	attr.map_type = BPF_MAP_TYPE_ARRAY;
	attr.key_size = 4;
	attr.value_size = 8;
	attr.max_entries = 1;
	errno = 0;
	r = bpf_(BPF_MAP_CREATE, &attr);
	printf("bpf(BPF_MAP_CREATE) = %ld errno=%d (%s)\n", r, errno, strerror(errno));

	{
		struct bpf_insn insns[] = {
			{ .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = 0, .imm = 0 },
			{ .code = BPF_JMP | BPF_EXIT },
		};
		memset(&attr, 0, sizeof(attr));
		attr.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
		attr.insn_cnt = sizeof(insns) / sizeof(insns[0]);
		attr.insns = (uint64_t)(uintptr_t)insns;
		attr.license = (uint64_t)(uintptr_t)"GPL";
		errno = 0;
		r = bpf_(BPF_PROG_LOAD, &attr);
		printf("bpf(BPF_PROG_LOAD) = %ld errno=%d (%s)\n", r, errno, strerror(errno));
	}

	{
		struct perf_event_attr pe;
		memset(&pe, 0, sizeof(pe));
		pe.type = PERF_TYPE_SOFTWARE;
		pe.size = sizeof(pe);
		pe.config = PERF_COUNT_SW_CPU_CLOCK;
		pe.disabled = 1;
		errno = 0;
		r = syscall(__NR_perf_event_open, &pe, 0, -1, -1, 0);
		printf("perf_event_open(sw cpu-clock, self) = %ld errno=%d (%s)\n", r, errno, strerror(errno));
		if (r >= 0)
			close((int)r);
	}

	printf("uid=%d euid=%d\n", getuid(), geteuid());
	return 0;
}
