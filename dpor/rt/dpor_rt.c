/*
 * DPOR guest runtime: linked into the instrumented program, never instrumented itself.
 *
 * It provides
 *   - the hooks the instrumentation pass emits (__dpor_load/store/rmw/cas/alloc),
 *   - the __VERIFIER_* functions GenMC's headers map pthread & co. to,
 *   - `main`, which announces the explored memory, takes the snapshot every execution
 *     restarts from, and runs the program's own main (renamed __dpor_main by the pass).
 *
 * Threads are fibers: the single vCPU runs one of them until its next visible action,
 * which is reported to the host (see dpor_abi.h); the host answers with the thread to
 * run next. No guest thread is ever preempted between two reports, so the interleaving
 * is exactly the one GenMC asked for.
 */
#define _GNU_SOURCE
#include "dethv_guest.h"
#include "dpor_abi.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define DPOR_STACK_SIZE (256UL * 1024)	      /* per thread (thread 0 uses the process stack) */
#define DPOR_ARENA_SIZE (1UL * 1024 * 1024)   /* per thread: malloc + address-taken locals */
#define DPOR_MAX_ATEXIT 16

enum { FIBER_UNUSED = 0, FIBER_CREATED, FIBER_STARTED };

struct fiber {
	uint64_t rsp; /* callee-saved registers live on the fiber's own stack */
	void *(*start)(void *);
	void *arg;
	int state;
};

static struct fiber fibers[DPOR_MAX_THREADS];
static struct dpor_slot slots[DPOR_MAX_THREADS];
static int cur; /* running thread; equals its GenMC thread id */
static int dpor_on;

static char *stacks;
static char *arena;
static uint64_t arena_used[DPOR_MAX_THREADS];
static uintptr_t region_lo[DPOR_MAX_REGIONS], region_len[DPOR_MAX_REGIONS];

static void (*atexit_fns[DPOR_MAX_ATEXIT])(void);
static int atexit_cnt;

extern char __data_start[], _end[];
extern int __dpor_main(int, char **, char **);

/* void dpor_switch(uint64_t *save_rsp, uint64_t load_rsp) */
void dpor_switch(uint64_t *save_rsp, uint64_t load_rsp);
__asm__(".text\n"
	".globl dpor_switch\n"
	".type dpor_switch,@function\n"
	"dpor_switch:\n"
	"	pushq %rbp\n"
	"	pushq %rbx\n"
	"	pushq %r12\n"
	"	pushq %r13\n"
	"	pushq %r14\n"
	"	pushq %r15\n"
	"	movq %rsp, (%rdi)\n"
	"	movq %rsi, %rsp\n"
	"	popq %r15\n"
	"	popq %r14\n"
	"	popq %r13\n"
	"	popq %r12\n"
	"	popq %rbx\n"
	"	popq %rbp\n"
	"	ret\n"
	".size dpor_switch, .-dpor_switch\n");

static inline uint64_t hc4(uint64_t nr, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4)
{
	register uint64_t r10 __asm__("r10") = a4;
	uint64_t ret;
	__asm__ __volatile__("syscall"
			     : "=a"(ret)
			     : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10)
			     : "rcx", "r11", "memory");
	return ret;
}

static void __attribute__((noreturn)) die(const char *msg)
{
	static const char pfx[] = "[dpor-rt] ";
	(void)!write(2, pfx, sizeof(pfx) - 1);
	(void)!write(2, msg, strlen(msg));
	(void)!write(2, "\n", 1);
	_exit(70);
}

static inline int explored(uintptr_t a)
{
	return dpor_on && (a - region_lo[0] < region_len[0] || a - region_lo[1] < region_len[1]);
}

/*
 * Report the calling thread's next action and run whoever the host picks. Returns once
 * the host has performed this thread's action and scheduled it again.
 */
static uint64_t dpor_event(uint64_t desc, uint64_t a, uint64_t b, uint64_t c)
{
	int me = cur;
	uint64_t next = hc4(DPOR_HC_EVENT, desc, a, b, c);

	if (next >= DPOR_MAX_THREADS || fibers[next].state == FIBER_UNUSED)
		die("host scheduled a thread the runtime does not know");
	if ((int)next != me) {
		cur = (int)next;
		fibers[next].state = FIBER_STARTED;
		dpor_switch(&fibers[me].rsp, fibers[next].rsp);
	}
	return slots[me].r;
}

static void __attribute__((noreturn)) thread_finish(uint64_t retval)
{
	dpor_event(DPOR_DESC(DPOR_OP_THREAD_FINISH, 0, 0, 0, 0), retval, 0, 0);
	die("a finished thread was scheduled again");
}

static void fiber_entry(void)
{
	struct fiber *f = &fibers[cur];

	thread_finish((uint64_t)(uintptr_t)f->start(f->arg));
}

/* ------------------------------------------------------------------------------------ */
/* Hooks emitted by the instrumentation pass                                             */
/* ------------------------------------------------------------------------------------ */

static inline uint64_t mem_get(const void *p, unsigned size)
{
	switch (size) {
	case 1: return *(const uint8_t *)p;
	case 2: { uint16_t v; memcpy(&v, p, 2); return v; }
	case 4: { uint32_t v; memcpy(&v, p, 4); return v; }
	default: { uint64_t v; memcpy(&v, p, 8); return v; }
	}
}

static inline void mem_put(void *p, unsigned size, uint64_t v)
{
	switch (size) {
	case 1: *(uint8_t *)p = (uint8_t)v; break;
	case 2: { uint16_t x = (uint16_t)v; memcpy(p, &x, 2); break; }
	case 4: { uint32_t x = (uint32_t)v; memcpy(p, &x, 4); break; }
	default: memcpy(p, &v, 8); break;
	}
}

static inline uint64_t mask_of(unsigned size)
{
	return size >= 8 ? ~0ULL : ((1ULL << (size * 8)) - 1);
}

static inline int64_t sext(uint64_t v, unsigned size)
{
	unsigned sh = 64 - size * 8;
	return (int64_t)(v << sh) >> sh;
}

static uint64_t rmw_apply(unsigned op, uint64_t old, uint64_t val, unsigned size)
{
	uint64_t r;

	switch (op) {
	case DPOR_RMW_XCHG: r = val; break;
	case DPOR_RMW_ADD:  r = old + val; break;
	case DPOR_RMW_SUB:  r = old - val; break;
	case DPOR_RMW_AND:  r = old & val; break;
	case DPOR_RMW_NAND: r = ~(old & val); break;
	case DPOR_RMW_OR:   r = old | val; break;
	case DPOR_RMW_XOR:  r = old ^ val; break;
	case DPOR_RMW_MAX:  r = sext(old, size) > sext(val, size) ? old : val; break;
	case DPOR_RMW_MIN:  r = sext(old, size) < sext(val, size) ? old : val; break;
	case DPOR_RMW_UMAX: r = (old & mask_of(size)) > (val & mask_of(size)) ? old : val; break;
	case DPOR_RMW_UMIN: r = (old & mask_of(size)) < (val & mask_of(size)) ? old : val; break;
	default: die("unknown atomicrmw operation");
	}
	return r & mask_of(size);
}

/* desc carries size | ordering << 8 (| operation << 16, or failure ordering and weak flag) */
uint64_t __dpor_load(const void *p, uint32_t desc)
{
	unsigned size = desc & 0xff;

	if (!explored((uintptr_t)p))
		return mem_get(p, size);
	return dpor_event(DPOR_DESC(DPOR_OP_LOAD, size, (desc >> 8) & 0xff, 0, 0),
			  (uint64_t)(uintptr_t)p, 0, 0);
}

void __dpor_store(void *p, uint64_t val, uint32_t desc)
{
	unsigned size = desc & 0xff;

	if (!explored((uintptr_t)p)) {
		mem_put(p, size, val);
		return;
	}
	dpor_event(DPOR_DESC(DPOR_OP_STORE, size, (desc >> 8) & 0xff, 0, 0), (uint64_t)(uintptr_t)p,
		   val & mask_of(size), 0);
}

uint64_t __dpor_rmw(void *p, uint64_t val, uint32_t desc)
{
	unsigned size = desc & 0xff, op = (desc >> 16) & 0xff;

	if (!explored((uintptr_t)p)) {
		uint64_t old = mem_get(p, size);
		mem_put(p, size, rmw_apply(op, old, val, size));
		return old;
	}
	return dpor_event(DPOR_DESC(DPOR_OP_RMW, size, (desc >> 8) & 0xff, op, 0),
			  (uint64_t)(uintptr_t)p, val & mask_of(size), 0);
}

/* Returned in RAX:RDX, which is how the pass's { i64, i64 } comes back as well */
struct dpor_cas_ret {
	uint64_t old;
	uint64_t ok;
};

struct dpor_cas_ret __dpor_cas(void *p, uint64_t expected, uint64_t desired, uint32_t desc)
{
	unsigned size = desc & 0xff;
	struct dpor_cas_ret ret;

	expected &= mask_of(size);
	desired &= mask_of(size);
	if (!explored((uintptr_t)p)) {
		ret.old = mem_get(p, size);
		ret.ok = ret.old == expected;
		if (ret.ok)
			mem_put(p, size, desired);
		return ret;
	}
	ret.old = dpor_event(DPOR_DESC(DPOR_OP_CAS, size, (desc >> 8) & 0xff, (desc >> 16) & 0xff,
				       (desc >> 24) & 1),
			     (uint64_t)(uintptr_t)p, expected, desired);
	ret.ok = slots[cur].r2;
	return ret;
}

/*
 * Memory for malloc() and for locals whose address escapes. Each thread bumps through
 * its own slice, so an allocation's address depends only on that thread's own history
 * (GenMC identifies memory by address across executions) and no address is ever reused
 * within one execution.
 */
void *__dpor_alloc(uint64_t size, uint64_t align)
{
	uint64_t off;

	if (!arena)
		die("allocation before the runtime was initialised");
	if (align < 16)
		align = 16;
	off = (arena_used[cur] + align - 1) & ~(align - 1);
	if (size == 0)
		size = 1;
	if (off + size > DPOR_ARENA_SIZE)
		die("per-thread arena exhausted (DPOR_ARENA_SIZE)");
	arena_used[cur] = off + size;
	return arena + (uint64_t)cur * DPOR_ARENA_SIZE + off;
}

/* ------------------------------------------------------------------------------------ */
/* GenMC's internal functions (see genmc/lli/runtime-include/c/genmc_internal.h)         */
/* ------------------------------------------------------------------------------------ */

void *__VERIFIER_malloc(size_t size) { return __dpor_alloc(size, 16); }
void *__VERIFIER_malloc_aligned(size_t align, size_t size) { return __dpor_alloc(size, align); }
void __VERIFIER_free(void *p) { (void)p; }

int __VERIFIER_thread_create(const void *attr, void *(*start)(void *), void *arg)
{
	uint64_t tid;
	struct fiber *f;
	uint64_t *sp;

	(void)attr;
	tid = dpor_event(DPOR_DESC(DPOR_OP_THREAD_CREATE, 0, 0, 0, 0), (uint64_t)(uintptr_t)start,
			 (uint64_t)(uintptr_t)arg, 0);
	if (tid == 0 || tid >= DPOR_MAX_THREADS)
		die("too many threads (DPOR_MAX_THREADS)");

	f = &fibers[tid];
	if (f->state != FIBER_UNUSED)
		die("thread id handed out twice");
	f->start = start;
	f->arg = arg;
	f->state = FIBER_CREATED;

	/* First switch "returns" into fiber_entry with a correctly aligned stack */
	sp = (uint64_t *)(stacks + tid * DPOR_STACK_SIZE);
	*--sp = 0;			       /* fake return address of fiber_entry */
	*--sp = (uint64_t)(uintptr_t)fiber_entry;
	sp -= 6;			       /* rbp, rbx, r12..r15 */
	memset(sp, 0, 6 * sizeof(*sp));
	f->rsp = (uint64_t)(uintptr_t)sp;
	return (int)tid;
}

void *__VERIFIER_thread_join(long tid)
{
	return (void *)(uintptr_t)dpor_event(DPOR_DESC(DPOR_OP_THREAD_JOIN, 0, 0, 0, 0),
					     (uint64_t)tid, 0, 0);
}

void __VERIFIER_thread_exit(void *retval) { thread_finish((uint64_t)(uintptr_t)retval); }

long __VERIFIER_thread_self(void) { return cur; }

void __VERIFIER_assume_internal(_Bool cond, char type)
{
	if (cond)
		return;
	dpor_event(DPOR_DESC(DPOR_OP_ASSUME_FAIL, 0, 0, 0, 0), (uint64_t)(unsigned char)type, 0, 0);
	die("a thread blocked by a failed assume was scheduled again");
}

void __VERIFIER_kill_thread(_Bool cond)
{
	if (!cond)
		return;
	dpor_event(DPOR_DESC(DPOR_OP_THREAD_KILL, 0, 0, 0, 0), 0, 0, 0);
	die("a killed thread was scheduled again");
}

void __VERIFIER_loop_begin(void) { dpor_event(DPOR_DESC(DPOR_OP_LOOP_BEGIN, 0, 0, 0, 0), 0, 0, 0); }
void __VERIFIER_spin_start(void) { dpor_event(DPOR_DESC(DPOR_OP_SPIN_START, 0, 0, 0, 0), 0, 0, 0); }
void __VERIFIER_faiZNE_spin_end(void)
{
	dpor_event(DPOR_DESC(DPOR_OP_FAI_ZNE_SPIN_END, 0, 0, 0, 0), 0, 0, 0);
}
void __VERIFIER_lockZNE_spin_end(void)
{
	dpor_event(DPOR_DESC(DPOR_OP_LOCK_ZNE_SPIN_END, 0, 0, 0, 0), 0, 0, 0);
}

static int mutex_op(unsigned op, void *m)
{
	if (!explored((uintptr_t)m))
		die("mutex outside the explored memory");
	return (int)dpor_event(DPOR_DESC(op, 4, 0, 0, 0), (uint64_t)(uintptr_t)m, 0, 0);
}

int __VERIFIER_mutex_init(void *m, const void *attr)
{
	(void)attr;
	mutex_op(DPOR_OP_MUTEX_INIT, m);
	return 0;
}
int __VERIFIER_mutex_destroy(void *m) { mutex_op(DPOR_OP_MUTEX_DESTROY, m); return 0; }
int __VERIFIER_mutex_lock(void *m) { mutex_op(DPOR_OP_MUTEX_LOCK, m); return 0; }
int __VERIFIER_mutex_trylock(void *m) { return mutex_op(DPOR_OP_MUTEX_TRYLOCK, m); }
int __VERIFIER_mutex_unlock(void *m) { mutex_op(DPOR_OP_MUTEX_UNLOCK, m); return 0; }

void __VERIFIER_assert_fail(const char *expr, const char *file, int line)
{
	char msg[512];
	int n = snprintf(msg, sizeof(msg), "Assertion violation: %s (%s:%d)", expr ? expr : "?",
			 file ? file : "?", line);

	if (n < 0)
		n = 0;
	if ((size_t)n >= sizeof(msg))
		n = sizeof(msg) - 1;
	if (!dpor_on)
		die(msg);
	dpor_event(DPOR_DESC(DPOR_OP_ERROR, 0, 0, 0, 0), (uint64_t)(uintptr_t)msg, (uint64_t)n, 0);
	die("execution continued after an assertion failure");
}

int __VERIFIER_atexit(void (*fn)(void))
{
	if (atexit_cnt == DPOR_MAX_ATEXIT)
		return -1;
	atexit_fns[atexit_cnt++] = fn;
	return 0;
}

/* ------------------------------------------------------------------------------------ */

static void dpor_init(void)
{
	struct dpor_init init;

	if (!dethv_is_present())
		die("this binary is instrumented for DPOR and only runs under dethv-dpor");

	/* Fiber stacks stay out of the explored memory; the arena is part of it */
	stacks = mmap(NULL, DPOR_MAX_THREADS * DPOR_STACK_SIZE, PROT_READ | PROT_WRITE,
		      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	arena = mmap(NULL, DPOR_MAX_THREADS * DPOR_ARENA_SIZE, PROT_READ | PROT_WRITE,
		     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (stacks == MAP_FAILED || arena == MAP_FAILED)
		die("mmap failed");

	region_lo[0] = (uintptr_t)__data_start;
	region_len[0] = (uintptr_t)(_end - __data_start);
	region_lo[1] = (uintptr_t)arena;
	region_len[1] = DPOR_MAX_THREADS * DPOR_ARENA_SIZE;

	memset(&init, 0, sizeof(init));
	init.version = DPOR_ABI_VERSION;
	init.max_threads = DPOR_MAX_THREADS;
	init.slots = (uint64_t)(uintptr_t)slots;
	init.num_regions = 2;
	for (int i = 0; i < 2; i++) {
		init.regions[i].start = region_lo[i];
		init.regions[i].size = region_len[i];
	}
	if (hc4(DPOR_HC_INIT, (uint64_t)(uintptr_t)&init, sizeof(init), 0, 0) != 0)
		die("the hypervisor did not accept DPOR_HC_INIT (run this binary with dethv-dpor)");

	setvbuf(stdout, NULL, _IOLBF, 0);
	fibers[0].state = FIBER_STARTED;

	/* Every execution starts here: the host snapshots now and restores before each run */
	if (dethv_snapshot() != 1)
		die("no snapshot was taken at the start of the explored region");
	dpor_on = 1;
}

int main(int argc, char **argv, char **envp)
{
	int rc;

	dpor_init();
	rc = __dpor_main(argc, argv, envp);
	while (atexit_cnt > 0)
		atexit_fns[--atexit_cnt]();
	fflush(stdout);
	thread_finish((uint64_t)(int64_t)rc);
}
