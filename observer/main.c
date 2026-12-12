#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <linux/types.h>
#include <bpf/libbpf.h>

#include "observer.h"
#include "observer.skel.h"

#define SAMPLE_INTERVAL_SEC 1

static volatile sig_atomic_t stopping;

static void on_signal(int sign)
{
	(void)sign;
	stopping = 1;
}

static int parse_pid(const char *str, pid_t *pid)
{
	char *end;
	long val;

	errno = 0;
	val = strtol(str, &end, 10);
	if (errno || end == str || *end || val <= 0 || val > INT_MAX)
		return -1;

	*pid = (pid_t)val;
	return 0;
}

static void stats_add(struct syscall_stats *dst,
			  const struct syscall_stats *src)
{
	int b;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		dst->duration_hist[b] += src->duration_hist[b];

	dst->errors += src->errors;
	dst->unmatched_exits += src->unmatched_exits;
	dst->start_failures += src->start_failures;
	for (b = 0; b < SCHED_METRIC_COUNT; b++)
        dst->scheduler[b] += src->scheduler[b];
}

static void stats_sub(struct syscall_stats *dst,
			  const struct syscall_stats *src)
{
	/* TODO 5: dst -= src, field by field (see stats_add()). */
	//(void)dst;
	//(void)src;
	// dst porneste ca o copie a totalului curent, src e totalul anterior
	int b;
	// scad separat fiecare bucket ca sa vad cate apeluri noi am in interval
	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++) dst->duration_hist[b] -= src->duration_hist[b];
	// fac la fel pt erori, iesiri fara timestamp si salvari esuate
	dst->errors -= src->errors;
	dst->unmatched_exits -= src->unmatched_exits;
	dst->start_failures -= src->start_failures;
	for (b = 0; b < SCHED_METRIC_COUNT; b++)
        dst->scheduler[b] -= src->scheduler[b];
}

static int read_totals(const struct bpf_map *map, struct syscall_stats *percpu,
			   int ncpus, struct syscall_stats *total)
{
	__u32 zero = 0;
	int cpu;
	int err;

	/*
	 * TODO 6: stats is a PERCPU_ARRAY. Read key 0 into percpu (one entry
	 * per CPU) with bpf_map__lookup_elem() and sum all entries into total.
	 */
	// (void)map;
	// (void)percpu;
	// (void)ncpus;
	// (void)zero;
	// (void)cpu;
	// (void)err;
	// (void)stats_add;
	// memset(total, 0, sizeof(*total));
	// cheia 0 e singura din mapa stats
	// la cheia asta avem o structura de stats pt fiecare CPU
	// percpu e bufferul in care primesc toate structurile la un singur lookup
	err = bpf_map__lookup_elem(map, &zero, sizeof(zero), percpu, (size_t)ncpus * sizeof(*percpu), 0);
	// daca citirea esueaza, trimit eroarea inapoi in main
	if (err)
		return err;

	// pornesc totalul de la 0 la fiecare citire
	memset(total, 0, sizeof(*total));

	// adun in total histograma si contoarele de pe fiecare CPU
	for (cpu = 0; cpu < ncpus; cpu++)
		stats_add(total, &percpu[cpu]);

	return 0;
}
static __u64 monotonic_ns(void)
{
    struct timespec now;

    if (clock_gettime(CLOCK_MONOTONIC, &now))
        return 0;

    return (__u64)now.tv_sec * 1000000000ULL + (__u64)now.tv_nsec;
}

static void print_scheduler_sample(const struct syscall_stats *delta,
                                   const struct syscall_stats *total,
                                   __u64 interval_ns)
{
    const __u64 *m = delta->scheduler;
    double utilization = interval_ns ? 100.0 * m[SCHED_CPU_NS] / interval_ns : 0.0;
    double runnable = m[SCHED_OFF_RUNNABLE_NS] / 1000000.0;
    double blocked = m[SCHED_OFF_BLOCKED_NS] / 1000000.0;
    double unknown = m[SCHED_OFF_UNKNOWN_NS] / 1000000.0;

    printf(",\"cpu_time_ms\":%.3f", total->scheduler[SCHED_CPU_NS] / 1000000.0);
    printf(",\"cpu_percent\":%.3f", utilization);
    printf(",\"context_switches\":%llu", (unsigned long long)m[SCHED_SWITCHES]);
    printf(",\"cpu_migrations\":%llu", (unsigned long long)m[SCHED_MIGRATIONS]);
    printf(",\"runnable_delay_ms\":%.3f", m[SCHED_RUNNABLE_NS] / 1000000.0);
    printf(",\"off_cpu_time_ms\":%.3f", runnable + blocked + unknown);
    printf(",\"off_cpu_runnable_ms\":%.3f", runnable);
    printf(",\"off_cpu_blocked_ms\":%.3f", blocked);
    printf(",\"off_cpu_unclassified_ms\":%.3f", unknown);
}
static void print_sample(pid_t pid, const struct syscall_stats *s,
                         const struct syscall_stats *total, __u64 interval_ns)
{
	unsigned long long calls = 0;
	int b;

	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		calls += s->duration_hist[b];

	printf("{\"timestamp\":%lld,\"pid\":%d", (long long)time(NULL), pid);
	printf(",\"syscall_count\":%llu", calls);
	printf(",\"syscall_errors\":%llu", (unsigned long long)s->errors);
	printf(",\"unmatched_exits\":%llu",
		   (unsigned long long)s->unmatched_exits);
	printf(",\"start_failures\":%llu",
		   (unsigned long long)s->start_failures);
	printf(",\"syscall_duration_histogram\":[");
	for (b = 0; b < SYSCALL_HIST_BUCKETS; b++)
		printf("%s%llu", b ? "," : "",
			   (unsigned long long)s->duration_hist[b]);
	printf("]");
    print_scheduler_sample(s, total, interval_ns);
    printf("}\n");
	fflush(stdout);
}

int main(int argc, char **argv)
{
	struct syscall_stats prev = {0}, cur, delta;
	struct syscall_stats *percpu = NULL;
	struct observer_bpf *skel = NULL;
	__u64 prev_mono, cur_mono;
	int ret = 1;
	int ncpus;
	pid_t pid;
	int err;

	if (argc != 2 || parse_pid(argv[1], &pid)) {
		fprintf(stderr, "Usage: %s PID\n", argv[0]);
		return 1;
	}

	ncpus = libbpf_num_possible_cpus();
	if (ncpus <= 0) {
		fprintf(stderr, "Cannot determine CPU count: %s\n",
			strerror(-ncpus));
		return 1;
	}

	percpu = calloc(ncpus, sizeof(*percpu));
	if (!percpu) {
		perror("calloc");
		goto out;
	}

	skel = observer_bpf__open();
	if (!skel) {
		fprintf(stderr, "Failed to open BPF object\n");
		goto out;
	}
	skel->rodata->target_tgid = pid;

	err = observer_bpf__load(skel);
	if (!err)
		err = observer_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "Failed to load/attach BPF programs: %s\n",
			strerror(-err));
		goto out;
	}

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	fprintf(stderr, "Watching PID %d; Ctrl-C to stop.\n", pid);
	prev_mono = monotonic_ns();
	while (!stopping) {
		sleep(SAMPLE_INTERVAL_SEC);
		if (stopping)
			break; /* don't emit a partial interval */

		err = read_totals(skel->maps.stats, percpu, ncpus, &cur);
		if (err) {
			fprintf(stderr, "Failed to read stats: %s\n",
				strerror(-err));
			goto out;
		}
		delta = cur;
		stats_sub(&delta, &prev);
		prev = cur;
		        cur_mono = monotonic_ns();
        print_sample(pid, &delta, &cur,
                     prev_mono && cur_mono > prev_mono ? cur_mono - prev_mono : 0);
        prev_mono = cur_mono;
	}
	ret = 0;

out:
	observer_bpf__destroy(skel);
	free(percpu);
	return ret;
}
