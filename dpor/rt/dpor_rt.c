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
#include <errno.h>
#include <time.h>
#include <elf.h>
#include <stdarg.h>
#include <sys/syscall.h>
#include <asm/prctl.h>

#define DPOR_STACK_SIZE (1024UL * 1024)	      /* per thread (thread 0 uses the process stack) */
#define DPOR_ARENA_SIZE (2UL * 1024 * 1024)   /* per thread: malloc + address-taken locals */
#define DPOR_MAIN_STACK (4UL * 1024 * 1024)   /* explored part of thread 0's stack */
#define DPOR_TCB_SIZE 4096UL		      /* bytes of libc's thread descriptor we clone */
#define DPOR_MAX_ATEXIT 16

enum { FIBER_UNUSED = 0, FIBER_CREATED, FIBER_STARTED };

struct fiber {
	uint64_t rsp; /* callee-saved registers live on the fiber's own stack */
	void *(*start)(void *);
	void *arg;
	int state;
	uint64_t fsbase; /* this thread's own thread-local storage */
};

static struct fiber fibers[DPOR_MAX_THREADS];
static struct dpor_slot slots[DPOR_MAX_THREADS];
static int cur; /* running thread; equals its GenMC thread id */
static int dpor_on;

static char *stacks;
static char *arena;
static char *tls_area;
static uint64_t tls_slot_size, tls_tcb_off, tls_image_size;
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

/* Rust: >0 while the thread is inside the standard library's own machinery */
static int internal_depth[DPOR_MAX_THREADS];

void __dpor_internal(int delta) { internal_depth[cur] += delta; }
int __dpor_user_enter(void)
{
	int old = internal_depth[cur];

	internal_depth[cur] = 0;
	return old;
}
void __dpor_user_leave(int old) { internal_depth[cur] = old; }

static inline int explored(uintptr_t a)
{
	if (!dpor_on || internal_depth[cur])
		return 0;
	for (int i = 0; i < DPOR_MAX_REGIONS; i++)
		if (a - region_lo[i] < region_len[i])
			return 1;
	return 0;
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
		if (fibers[next].fsbase != fibers[me].fsbase)
			syscall(SYS_arch_prctl, ARCH_SET_FS, fibers[next].fsbase);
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

/*
 * Words that have been taken through the mutex operations. The pass rewrites the Mutex
 * code it recognises; a lock or unlock it missed still reaches the hooks below as a
 * compare-and-swap 0 -> 1 or an exchange with 0, and is routed to the same mutex
 * operations so that one lock is never modelled in two different ways.
 *
 * KNOWN GAP: a word only enters this table once a site the pass did rewrite locks it. If
 * the very first lock of a mutex goes through an unrecognised site, that mutex is
 * modelled as plain atomics until a recognised site touches it, and from then on as a
 * lock. Not observed so far; the pass prints the sites it could not rewrite.
 */
#define DPOR_MAX_LOCKS 1024
static uintptr_t lock_words[DPOR_MAX_LOCKS];
static unsigned lock_count;

static int mutex_op(unsigned op, void *m);

static int is_lock_word(const void *p)
{
	for (unsigned i = 0; i < lock_count; i++)
		if (lock_words[i] == (uintptr_t)p)
			return 1;
	return 0;
}

static void note_lock_word(const void *p)
{
	if (!is_lock_word(p) && lock_count < DPOR_MAX_LOCKS)
		lock_words[lock_count++] = (uintptr_t)p;
}

uint64_t __dpor_rmw(void *p, uint64_t val, uint32_t desc)
{
	unsigned size = desc & 0xff, op = (desc >> 16) & 0xff;

	if (size == 4 && op == DPOR_RMW_XCHG && (uint32_t)val == 0 && explored((uintptr_t)p) &&
	    is_lock_word(p) && *(const uint32_t *)p == 1) {
		mutex_op(DPOR_OP_MUTEX_UNLOCK, p);
		return 1; /* was locked, nobody to wake */
	}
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
	if (size == 4 && expected == 0 && desired == 1 && explored((uintptr_t)p) && is_lock_word(p)) {
		ret.ok = mutex_op(DPOR_OP_MUTEX_TRYLOCK, p) == 0;
		ret.old = ret.ok ? 0 : 1;
		return ret;
	}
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

/*
 * Thread-local storage. Every fiber gets its own copy of the program's TLS image and of
 * libc's thread descriptor (which sits at the FS base, right after the TLS block), so
 * `__thread` / `thread_local!` variables behave as they do with real threads.
 */
extern const Elf64_Ehdr __ehdr_start;

static void tls_setup(void)
{
	const Elf64_Phdr *ph = (const Elf64_Phdr *)((const char *)&__ehdr_start + __ehdr_start.e_phoff);
	uint64_t align = 64, memsz = 0;

	for (int i = 0; i < __ehdr_start.e_phnum; i++) {
		if (ph[i].p_type != PT_TLS)
			continue;
		memsz = ph[i].p_memsz;
		if (ph[i].p_align > align)
			align = ph[i].p_align;
	}
	tls_image_size = (memsz + align - 1) & ~(align - 1);
	tls_tcb_off = (tls_image_size + 4095) & ~4095UL;
	tls_slot_size = tls_tcb_off + DPOR_TCB_SIZE;
	tls_area = mmap(NULL, DPOR_MAX_THREADS * tls_slot_size, PROT_READ | PROT_WRITE,
			MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (tls_area == MAP_FAILED)
		die("mmap failed");
	/* Slot 0 keeps a pristine copy of the main thread's block, taken before the test runs */
	syscall(SYS_arch_prctl, ARCH_GET_FS, &fibers[0].fsbase);
	memcpy(tls_area + tls_tcb_off - tls_image_size, (char *)fibers[0].fsbase - tls_image_size,
	       tls_image_size + DPOR_TCB_SIZE);
}

static uint64_t tls_new(uint64_t tid)
{
	char *tcb = tls_area + tid * tls_slot_size + tls_tcb_off;

	memcpy(tcb - tls_image_size, tls_area + tls_tcb_off - tls_image_size,
	       tls_image_size + DPOR_TCB_SIZE);
	*(uint64_t *)(tcb + 0x00) = (uint64_t)(uintptr_t)tcb; /* tcbhead_t.tcb */
	*(uint64_t *)(tcb + 0x10) = (uint64_t)(uintptr_t)tcb; /* tcbhead_t.self */
	return (uint64_t)(uintptr_t)tcb;
}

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
	f->fsbase = tls_new(tid);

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

static void futex_wait(uint32_t *addr, uint32_t expected);

static int mutex_op(unsigned op, void *m)
{
	uint32_t *word = m;

	if (explored((uintptr_t)m)) {
		int r = (int)dpor_event(DPOR_DESC(op, 4, DPOR_ORD_SEQ_CST, 0, 0),
					(uint64_t)(uintptr_t)m, 0, 0);

		if (op == DPOR_OP_MUTEX_LOCK || (op == DPOR_OP_MUTEX_TRYLOCK && r == 0))
			note_lock_word(m);
		return r;
	}

	/* Not explored (before the snapshot, or inside the standard library's own
	 * machinery): the lock word in memory is the truth. A lock found taken is held by
	 * a thread that was switched out inside its critical section; wait for it. */
	switch (op) {
	case DPOR_OP_MUTEX_INIT:
		*word = 0;
		return 0;
	case DPOR_OP_MUTEX_DESTROY:
		*word = 0xffffffffU;
		return 0;
	case DPOR_OP_MUTEX_LOCK:
		while (*word != 0) {
			if (!dpor_on)
				die("deadlock on a mutex before the explored region");
			futex_wait(word, *word);
		}
		*word = 1;
		return 0;
	case DPOR_OP_MUTEX_TRYLOCK:
		if (*word != 0)
			return 1;
		*word = 1;
		return 0;
	default:
		*word = 0;
		return 0;
	}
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
	/* Stacks too: Rust keeps atomics and locks in locals (shared through thread::scope) */
	region_lo[2] = (uintptr_t)stacks;
	region_len[2] = DPOR_MAX_THREADS * DPOR_STACK_SIZE;
	region_lo[3] = ((uintptr_t)__builtin_frame_address(0) & ~4095UL) + 4096 - DPOR_MAIN_STACK;
	region_len[3] = DPOR_MAIN_STACK;
	/* Thread-local storage as well: parking_lot parks a thread on a word in its TLS that
	 * other threads write to wake it */
	tls_setup();
	region_lo[4] = (uintptr_t)tls_area;
	region_len[4] = DPOR_MAX_THREADS * tls_slot_size;
	region_lo[5] = (uintptr_t)fibers[0].fsbase - tls_image_size;
	region_len[5] = tls_image_size;
	init.num_regions = 6;
	for (int i = 0; i < 6; i++) {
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

/* ------------------------------------------------------------------------------------ */
/* Rust: the pass redirects the libc calls std is built on to these (see DporPass.cpp)    */
/* ------------------------------------------------------------------------------------ */

int __dpor_pthread_create(pthread_t *thread, const pthread_attr_t *attr, void *(*start)(void *),
			  void *arg)
{
	*thread = (pthread_t)__VERIFIER_thread_create(attr, start, arg);
	return 0;
}

int __dpor_pthread_join(pthread_t thread, void **retval)
{
	void *r = __VERIFIER_thread_join((long)thread);

	if (retval)
		*retval = r;
	return 0;
}

int __dpor_pthread_detach(pthread_t thread)
{
	(void)thread;
	return 0;
}

/*
 * The heap. Blocks come from the calling thread's arena, so their addresses do not depend
 * on the interleaving; nothing is reused within an execution. Blocks that libc itself
 * allocated (outside the arena) are passed back to libc.
 */
struct heap_hdr {
	uint64_t size, pad;
};

static inline int in_arena(const void *p)
{
	return arena && (uintptr_t)p - (uintptr_t)arena < DPOR_MAX_THREADS * DPOR_ARENA_SIZE;
}

static void *heap_alloc(uint64_t size, uint64_t align)
{
	char *base;
	struct heap_hdr *h;

	if (align < 16)
		align = 16;
	base = __dpor_alloc(size + align, align);
	h = (struct heap_hdr *)(base + align - sizeof(*h));
	h->size = size;
	return base + align;
}

void *__dpor_malloc(size_t size) { return arena ? heap_alloc(size, 16) : malloc(size); }

void *__dpor_calloc(size_t n, size_t size)
{
	if (!arena)
		return calloc(n, size);
	if (size && n > (size_t)-1 / size)
		return NULL;
	return heap_alloc(n * size, 16); /* arena memory is fresh, hence zero */
}

void *__dpor_aligned_alloc(size_t align, size_t size)
{
	return arena ? heap_alloc(size, align) : aligned_alloc(align, size);
}

int __dpor_posix_memalign(void **out, size_t align, size_t size)
{
	if (!arena)
		return posix_memalign(out, align, size);
	*out = heap_alloc(size, align);
	return 0;
}

void __dpor_free(void *p)
{
	if (p && !in_arena(p))
		free(p);
}

void *__dpor_realloc(void *p, size_t size)
{
	uint64_t old;
	void *q;

	if (!p)
		return __dpor_malloc(size);
	if (!in_arena(p))
		return realloc(p, size);
	old = ((struct heap_hdr *)p - 1)->size;
	q = heap_alloc(size, 16);
	memcpy(q, p, old < size ? old : size);
	return q;
}

/*
 * futex(FUTEX_WAIT, addr, expected) is modelled as "this thread continues once *addr no
 * longer holds `expected`"; wake-ups then need no modelling at all.
 */
static void futex_wait(uint32_t *addr, uint32_t expected)
{
	dpor_event(DPOR_DESC(DPOR_OP_FUTEX_WAIT, 4, DPOR_ORD_SEQ_CST, 0, 0), (uint64_t)(uintptr_t)addr,
		   expected, 0);
}

/*
 * Time. Nothing in an exploration takes real time, so a wait with a timeout would never
 * expire. The clock the program sees is the real one plus an offset; a sleep, or a timed
 * wait that is not woken, moves the offset forward by the time it would have taken.
 */
static int64_t clock_offset_ns;

int __dpor_clock_gettime(clockid_t clk, struct timespec *ts)
{
	int r = clock_gettime(clk, ts);
	int64_t ns;

	if (r != 0 || !dpor_on)
		return r;
	ns = (int64_t)ts->tv_sec * 1000000000LL + ts->tv_nsec + clock_offset_ns;
	ts->tv_sec = ns / 1000000000LL;
	ts->tv_nsec = ns % 1000000000LL;
	return 0;
}

int __dpor_nanosleep(const struct timespec *req, struct timespec *rem)
{
	if (!dpor_on)
		return nanosleep(req, rem);
	clock_offset_ns += (int64_t)req->tv_sec * 1000000000LL + req->tv_nsec;
	if (rem)
		rem->tv_sec = rem->tv_nsec = 0;
	return 0;
}

int __dpor_clock_nanosleep(clockid_t clk, int flags, const struct timespec *req, struct timespec *rem)
{
	struct timespec now;
	int64_t ns = (int64_t)req->tv_sec * 1000000000LL + req->tv_nsec;

	if (!dpor_on)
		return clock_nanosleep(clk, flags, req, rem);
	if (flags & TIMER_ABSTIME) {
		__dpor_clock_gettime(clk, &now);
		ns -= (int64_t)now.tv_sec * 1000000000LL + now.tv_nsec;
	}
	if (ns > 0)
		clock_offset_ns += ns;
	if (rem)
		rem->tv_sec = rem->tv_nsec = 0;
	return 0;
}

int __dpor_sched_yield(void) { return 0; }

/* A futex wait with a timeout: either the word has changed already, or the wait expires */
static long futex_wait_timed(uint32_t *addr, uint32_t expected, const struct timespec *to, int absolute,
			     int realtime)
{
	uint32_t seen = (uint32_t)dpor_event(DPOR_DESC(DPOR_OP_LOAD, 4, DPOR_ORD_SEQ_CST, 0, 0),
					     (uint64_t)(uintptr_t)addr, 0, 0);
	int64_t ns = (int64_t)to->tv_sec * 1000000000LL + to->tv_nsec;

	if (seen != expected) {
		errno = EAGAIN;
		return -1;
	}
	if (absolute) {
		struct timespec now;

		__dpor_clock_gettime(realtime ? CLOCK_REALTIME : CLOCK_MONOTONIC, &now);
		ns -= (int64_t)now.tv_sec * 1000000000LL + now.tv_nsec;
	}
	if (ns > 0)
		clock_offset_ns += ns;
	errno = ETIMEDOUT;
	return -1;
}

long __dpor_syscall(long nr, ...)
{
	va_list ap;
	long a[6];

	va_start(ap, nr);
	for (int i = 0; i < 6; i++)
		a[i] = va_arg(ap, long);
	va_end(ap);

	if (nr == SYS_futex && dpor_on) {
		int op = (int)a[1] & 0x7f;

		if (op == 0 /* FUTEX_WAIT */ || op == 9 /* FUTEX_WAIT_BITSET */) {
			if (a[3]) /* timeout: relative for WAIT, absolute for WAIT_BITSET */
				return futex_wait_timed((uint32_t *)a[0], (uint32_t)a[2],
							(const struct timespec *)a[3], op == 9,
							((int)a[1] & 256 /* FUTEX_CLOCK_REALTIME */) != 0);
			futex_wait((uint32_t *)a[0], (uint32_t)a[2]);
		}
		return 0;
	}
	return syscall(nr, a[0], a[1], a[2], a[3], a[4], a[5]);
}

/* Slow path of std::sync::Mutex (futex flavour): 0 = unlocked, 1 = locked */
void __dpor_futex_mutex_lock(uint32_t *state)
{
	const uint32_t desc = 4 | DPOR_ORD_ACQUIRE << 8 | DPOR_ORD_RELAXED << 16;

	if (explored((uintptr_t)state) && is_lock_word(state)) {
		mutex_op(DPOR_OP_MUTEX_LOCK, state);
		return;
	}
	for (;;) {
		struct dpor_cas_ret r = __dpor_cas(state, 0, 1, desc);

		if (r.ok)
			return;
		futex_wait(state, (uint32_t)r.old);
	}
}

struct dpor_rust_test {
	const char *name;
	uint64_t name_len;
	void (*run)(void *result);
};

int __dpor_run_rust_test(int argc, char **argv, const struct dpor_rust_test *tests, uint64_t n)
{
	uint64_t result[8] = {0}; /* Result<(), String>, written through sret */
	const char *want = argc > 1 ? argv[1] : "";
	size_t len = strlen(want);

	for (uint64_t i = 0; i < n; i++) {
		if (tests[i].name_len == len && memcmp(tests[i].name, want, len) == 0) {
			tests[i].run(result);
			return 0;
		}
	}
	die("no such test (pass the test's full name as the first argument)");
}
