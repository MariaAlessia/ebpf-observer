/* Types shared by observer.bpf.c and main.c. */
#ifndef OBSERVER_H
#define OBSERVER_H

/* <10us, <100us, <1ms, <10ms, >=10ms */
#define SYSCALL_HIST_BUCKETS 5
enum scheduler_metric {
	SCHED_CPU_NS,
	SCHED_SWITCHES,
	SCHED_MIGRATIONS,
	SCHED_RUNNABLE_NS,
	SCHED_OFF_RUNNABLE_NS,
	SCHED_OFF_BLOCKED_NS,
	SCHED_OFF_UNKNOWN_NS,
	SCHED_METRIC_COUNT
};

struct syscall_stats {
	/* Completed syscalls, bucketed by duration. */
	__u64 duration_hist[SYSCALL_HIST_BUCKETS];
	/* Negative return values. */
	__u64 errors;
	/* Exits without a recorded entry. */
	__u64 unmatched_exits;
	/* Entry timestamps that could not be stored. */
	__u64 start_failures;
	 __u64 scheduler[SCHED_METRIC_COUNT];
};

#endif /* OBSERVER_H */
