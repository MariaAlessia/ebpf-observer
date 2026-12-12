#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include "observer.h"

#define NSEC_PER_USEC 1000ULL
#define NSEC_PER_MSEC 1000000ULL

char LICENSE[] SEC("license") = "Dual BSD/GPL";

const volatile __u32 target_tgid;

/* Syscall entry time per thread */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);   /* pid_tgid */
	__type(value, __u64); /* entry time, ns */
} syscall_start SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct syscall_stats);
} stats SEC(".maps");

static __always_inline bool is_target(__u64 pid_tgid)
{
	return (pid_tgid >> 32) == target_tgid;
}

static __always_inline struct syscall_stats *this_cpu_stats(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&stats, &zero);
}

static __always_inline __u32 duration_bucket(__u64 ns)
{
	/* TODO 1: Map ns to a bucket: <10us, <100us, <1ms, <10ms, >=10ms. */
	//ns- nanosec
	//primesc durata in ns si intorc indexul din duration_hist

	//constantele NSEC_PER_USEC și NSEC_PER_MSEC pt conversie
	//sub 10 microsec
	if (ns < 10 * NSEC_PER_USEC)
		return 0;
	//de la 10 mircosec pana sub 100microsec
	if (ns < 100 * NSEC_PER_USEC)
		return 1;
	//de la 100microsec pana sub 1ms
	if (ns < NSEC_PER_MSEC)
		return 2;
	//de la 1 ms pana sub 10 ms
	if (ns < 10 * NSEC_PER_MSEC)
		return 3;
	//cel putin 10 ms
	return 4;
	// (void)ns;
	// return 0;
}

SEC("tracepoint/raw_syscalls/sys_enter")
int on_sys_enter(void *ctx)
{
	/*
	 * TODO 2: If the current thread belongs to target_tgid, store the
	 * entry timestamp (bpf_ktime_get_ns()) in syscall_start, keyed by
	 * pid_tgid. Increment start_failures if the update fails.
	 */
	//TGID - thread group id
	//SALVEAZA TIMPUL DE START

	//ne da o val care contine tgid proces/ id thread
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u64 entry_ns;
	struct syscall_stats *s;

	if (!is_target(pid_tgid))
		return 0;
	//citeste timpul curent, iar codul salveaza val in mapa syscall_start
	//pid_tgid cheie, 0-31 TID- thread id, 32-63 tgid-id process
	entry_ns = bpf_ktime_get_ns();
	if (bpf_map_update_elem(&syscall_start, &pid_tgid, &entry_ns, BPF_ANY)) {
		s = this_cpu_stats();
		if (s) {
			//daca esueaza 
			s->start_failures++;
		}
	}
	return 0;
}

SEC("tracepoint/raw_syscalls/sys_exit")
int on_sys_exit(struct trace_event_raw_sys_exit *ctx)
{	//CALC DURATA SI ACTUALIZEAZA STATS
	/*
	 * TODO 3: For target threads:
	 *  - look up the entry timestamp; if missing, increment unmatched_exits
	 *  - compute the duration, delete the entry from syscall_start
	 *  - increment the matching duration_hist bucket
	 *  - increment errors if ctx->ret < 0
	 */
	//cheia completa pt thread ul curent, tgid sus, tid jos
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	//pointer la timestamul salvat in mapa
	__u64 *entry_ns;
	//valoarea duratei calculate
	__u64 elapsed_ns;
	// indica structura de stats pt CPU curent
	struct syscall_stats *s;
	//is_target()-verifica TGID, daca threadul paratine altui proces
	//handlerul se opreste aiciiii
	if (!is_target(pid_tgid))
		return 0;
	//cauta stats la cheia 0 din mapa
	//o mapa per CPU, BPF primeste copia pt CPU ul pe care ruleaza acumm
	s = this_cpu_stats();
	//cauta in syscall_start folosind aceeasi cheie ca salvarea timestampului in TODO2
	entry_ns = bpf_map_lookup_elem(&syscall_start, &pid_tgid);
	//nu a gasit timestampul
	if (!entry_ns) {
		if (s) {
			//s valid
			s->unmatched_exits++;
		}
		//iesim, nu avem de unde calcula durata
		return 0;
	}
	//bpf_ktime_get_ns- citeste timpul curent
	//*entry_ns - valoare timestamp din mapa
	//elapsed_ns = durata in nanosec
	elapsed_ns = bpf_ktime_get_ns() - *entry_ns;
	//stergem intraea dupa ce am citit o
	bpf_map_delete_elem(&syscall_start, &pid_tgid);
	//verifica daca avem unde sa scriem stats
	if (s) {
		//intoarce index din histograma
		s->duration_hist[duration_bucket(elapsed_ns)]++;
		//verifica daca syscall ul returneaza o valoare negativa
		if (ctx->ret < 0) {
			//numara asemenea iesiri pt care am gasit timestampul de intrare
			s->errors++;
		}
	}
	//incheie handlerul eBPF, rez syscall-ului ramane cel din ctx->ret
	return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int on_thread_exit(void *ctx)
{	//CURATAM MAPA SYSCALL_START, CAND SE TERMINA UN THREAD
	/* TODO 4: Remove the exiting target thread's entry from syscall_start. */
	//combinatia TGID+TID a thread ului care se termina
	//cheia cu, care TODO2 a salvat timestampul
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	//is_target verifica TGID ul, ca sa facem curatarea doar pt
	//threadurile procesului urmarit
	if (is_target(pid_tgid))	{
		//sterge intrarea acelui thread
		//daca TODO3 a sters o deja la iesirea din ultimul
		//syscall, nu mai e nimic de curatat, iar codul
		//ignora rrez stergerii
		bpf_map_delete_elem(&syscall_start, &pid_tgid);
	}
	//incheie handlerul eBPF
	return 0;
}
struct scheduler_state {
    __u64 running_since;
    __u64 off_since;
    __u64 runnable_since;
};

/* Starea e per thread si ramane cu el cand se muta pe alt CPU */
struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct scheduler_state);
} scheduler_tasks SEC(".maps");

static __always_inline bool is_target_task(struct task_struct *task)
{
    return target_tgid && (__u32)BPF_CORE_READ(task, tgid) == target_tgid;
}

static __always_inline struct scheduler_state *
scheduler_state_for(struct task_struct *task)
{
    return bpf_task_storage_get(&scheduler_tasks, task, 0,
                                BPF_LOCAL_STORAGE_GET_F_CREATE);
}

SEC("tp_btf/sched_switch")
int BPF_PROG(on_scheduler_switch, bool preempt, struct task_struct *prev,
             struct task_struct *next, unsigned int prev_state)
{
    bool prev_is_target = is_target_task(prev);
    bool next_is_target = is_target_task(next);
    struct scheduler_state *state;
    struct syscall_stats *s;
    __u64 now, runnable, off, wake;

    if (!prev_is_target && !next_is_target)
        return 0;

    s = this_cpu_stats();
    if (!s)
        return 0;

    now = bpf_ktime_get_ns();

    if (prev_is_target) {
        // thread-ul iese de pe CPU, adun timpul cat a rulat
        s->scheduler[SCHED_SWITCHES]++;
        state = scheduler_state_for(prev);
        if (state) {
            if (state->running_since && now >= state->running_since)
                s->scheduler[SCHED_CPU_NS] += now - state->running_since;

            state->running_since = 0;
            state->off_since = now;

            // daca a fost preemptat sau e TASK_RUNNING, asteapta deja un CPU
            state->runnable_since = (preempt || prev_state == 0) ? now : 0;
        }
    }

    if (next_is_target) {
        state = scheduler_state_for(next);
        if (!state)
            return 0;

        // thread-ul intra pe CPU, vad cat a asteptat de cand a devenit runnable
        wake = state->runnable_since;
        if (wake && now >= wake)
            s->scheduler[SCHED_RUNNABLE_NS] += now - wake;

        if (state->off_since && now >= state->off_since) {
            off = now - state->off_since;
            if (wake && wake >= state->off_since && now >= wake) {
                runnable = now - wake;
                s->scheduler[SCHED_OFF_RUNNABLE_NS] += runnable;
                s->scheduler[SCHED_OFF_BLOCKED_NS] += off - runnable;
            } else {
                // fara timestamp de wakeup, nu stim cum sa impartim timpul
                s->scheduler[SCHED_OFF_UNKNOWN_NS] += off;
            }
        }

        state->off_since = 0;
        state->runnable_since = 0;
        state->running_since = now;
    }

    return 0;
}

static __always_inline int record_wakeup(struct task_struct *task)
{
    struct scheduler_state *state;

    if (!is_target_task(task))
        return 0;

    state = scheduler_state_for(task);
    if (state && !state->runnable_since)
        state->runnable_since = bpf_ktime_get_ns();

    return 0;
}

SEC("tp_btf/sched_wakeup")
int BPF_PROG(on_scheduler_wakeup, struct task_struct *task)
{
    return record_wakeup(task);
}

SEC("tp_btf/sched_wakeup_new")
int BPF_PROG(on_scheduler_wakeup_new, struct task_struct *task)
{
    return record_wakeup(task);
}

SEC("tp_btf/sched_migrate_task")
int BPF_PROG(on_scheduler_migrate, struct task_struct *task, int dest_cpu)
{
    struct syscall_stats *s;

    (void)dest_cpu;
    if (!is_target_task(task))
        return 0;

    s = this_cpu_stats();
    if (s)
        s->scheduler[SCHED_MIGRATIONS]++;

    return 0;
}
