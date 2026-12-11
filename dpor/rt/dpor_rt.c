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

#define DPOR_STACK_SIZE (2UL * 1024 * 1024)  /* per thread (thread 0 uses the process stack) */
#define DPOR_ARENA_SIZE (32UL * 1024 * 1024) /* per thread: 32 MiB * 64 = 2 GiB (fits 32-bit SAddr) */
#define DPOR_MAIN_STACK (8UL * 1024 * 1024)  /* explored part of thread 0's stack */
#define DPOR_TCB_SIZE 4096UL		     /* bytes of libc's thread descriptor we clone */
#define DPOR_MAX_ATEXIT 16
#define DPOR_NOOP_TID 0x7FFF0000UL	     /* sentinel TID returned by --noop-threads */

extern const int __dpor_no_na_mode __attribute__((weak));
extern const int __dpor_no_uninit_mode __attribute__((weak));
extern const int __dpor_deferred_start __attribute__((weak));
extern const struct dpor_loc __dpor_locs[] __attribute__((weak));
extern const uint32_t __dpor_num_locs __attribute__((weak));
extern void __call_tls_dtors(void) __attribute__((weak));
extern void __nptl_deallocate_tsd(void) __attribute__((weak));

static inline int no_na_mode(void) { return &__dpor_no_na_mode && __dpor_no_na_mode; }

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
static uintptr_t pretrack_arena_end;
static char *tls_area;
static uint64_t tls_slot_size, tls_tcb_off, tls_image_size;
static char main_tcb_snapshot[DPOR_TCB_SIZE];
static uint64_t main_tcb_addr;
static size_t main_tcb_len = DPOR_TCB_SIZE;
static uint64_t arena_used[DPOR_MAX_THREADS];

__attribute__((constructor(101)))
static void dpor_capture_pristine_tcb(void)
{
	if (syscall(SYS_arch_prctl, ARCH_GET_FS, &main_tcb_addr) == 0 && main_tcb_addr != 0) {
		uintptr_t brk_cur = (uintptr_t)sbrk(0);
		uintptr_t page_end = (brk_cur + 4095UL) & ~4095UL;
		size_t len = DPOR_TCB_SIZE;
		if (main_tcb_addr < page_end && page_end - main_tcb_addr < len)
			len = page_end - main_tcb_addr;
		main_tcb_len = len;
		memcpy(main_tcb_snapshot, (const char *)main_tcb_addr, len);
	}
}
static uintptr_t region_lo[DPOR_MAX_REGIONS], region_len[DPOR_MAX_REGIONS];
static int num_regions;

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
static int noop_thread_depth[DPOR_MAX_THREADS];
static uint32_t pending_loc[DPOR_MAX_THREADS];

void __dpor_set_loc(uint32_t loc) { pending_loc[cur] = loc; }
void __dpor_internal(int delta) { internal_depth[cur] += delta; }
void __dpor_noop_thread(int delta) { noop_thread_depth[cur] += delta; }
int __dpor_user_enter(void)
{
	int old = internal_depth[cur];

	internal_depth[cur] = 0;
	return old;
}
void __dpor_user_leave(int old) { internal_depth[cur] = old; }

static inline int in_explored_region(uintptr_t a)
{
	for (int i = 0; i < num_regions; i++)
		if (a - region_lo[i] < region_len[i])
			return 1;
	return 0;
}

static inline int explored(uintptr_t a)
{
	if (!dpor_on || internal_depth[cur])
		return 0;
	return in_explored_region(a);
}

/*
 * Report the calling thread's next action and run whoever the host picks. Returns once
 * the host has performed this thread's action and scheduled it again.
 */
static uint64_t dpor_event(uint64_t desc, uint64_t a, uint64_t b, uint64_t c)
{
	int me = cur;
	if (DPOR_DESC_LOC(desc) == 0 && pending_loc[me] != 0)
		desc = DPOR_DESC_WITH_LOC(desc, pending_loc[me]);
	pending_loc[me] = 0;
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
	if (!dpor_on)
		die("program finished without reaching --track-from function");
	dpor_event(DPOR_DESC(DPOR_OP_THREAD_FINISH, 0, 0, 0, 0), retval, 0, 0);
	die("a finished thread was scheduled again");
}

static void run_tls_dtors(void)
{
	if (cur == 0)
		return;
	if (&__call_tls_dtors)
		__call_tls_dtors();
	if (&__nptl_deallocate_tsd)
		__nptl_deallocate_tsd();
}

static void fiber_entry(void)
{
	struct fiber *f = &fibers[cur];
	void *ret = f->start(f->arg);

	run_tls_dtors();
	thread_finish((uint64_t)(uintptr_t)ret);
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
uint64_t __dpor_load(const void *p, uint32_t desc, uint32_t loc)
{
	unsigned size = desc & 0xff;

	if (!explored((uintptr_t)p))
		return mem_get(p, size);
	return dpor_event(
		DPOR_DESC_WITH_LOC(DPOR_DESC(DPOR_OP_LOAD, size, (desc >> 8) & 0xff, 0, 0), loc),
		(uint64_t)(uintptr_t)p, 0, 0);
}

void __dpor_store(void *p, uint64_t val, uint32_t desc, uint32_t loc)
{
	unsigned size = desc & 0xff;

	if (!explored((uintptr_t)p)) {
		mem_put(p, size, val);
		return;
	}
	dpor_event(
		DPOR_DESC_WITH_LOC(DPOR_DESC(DPOR_OP_STORE, size, (desc >> 8) & 0xff, 0, 0), loc),
		(uint64_t)(uintptr_t)p, val & mask_of(size), 0);
}

void __dpor_na_load(const void *p, uint64_t len, uint32_t loc)
{
	if (len == 0 || no_na_mode() || !explored((uintptr_t)p))
		return;
	dpor_event(
		DPOR_DESC_WITH_LOC(DPOR_DESC(DPOR_OP_NA_LOAD, 0, DPOR_ORD_PLAIN, 0, 0), loc),
		(uint64_t)(uintptr_t)p, len, 0);
}

void __dpor_na_store(void *p, uint64_t len, uint32_t loc)
{
	if (len == 0 || no_na_mode() || !explored((uintptr_t)p))
		return;
	dpor_event(
		DPOR_DESC_WITH_LOC(DPOR_DESC(DPOR_OP_NA_STORE, 0, DPOR_ORD_PLAIN, 0, 0), loc),
		(uint64_t)(uintptr_t)p, len, 0);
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
static struct {
	uintptr_t addr;
	unsigned size;
} lock_words[DPOR_MAX_LOCKS];
static unsigned lock_count;

static int mutex_op_sized(unsigned op, void *m, unsigned size);
static int mutex_op(unsigned op, void *m) { return mutex_op_sized(op, m, 4); }

static unsigned lock_word_size(const void *p)
{
	for (unsigned i = 0; i < lock_count; i++)
		if (lock_words[i].addr == (uintptr_t)p)
			return lock_words[i].size;
	return 0;
}

static int is_lock_word(const void *p) { return lock_word_size(p) != 0; }

static void note_lock_word(const void *p, unsigned size)
{
	if (!is_lock_word(p) && lock_count < DPOR_MAX_LOCKS) {
		lock_words[lock_count].addr = (uintptr_t)p;
		lock_words[lock_count].size = size;
		lock_count++;
	}
}

uint64_t __dpor_rmw(void *p, uint64_t val, uint32_t desc, uint32_t loc)
{
	unsigned size = desc & 0xff, op = (desc >> 16) & 0xff;

	if ((size == 4 || size == 1) && op == DPOR_RMW_XCHG && (val & mask_of(size)) == 0 &&
	    dpor_on && in_explored_region((uintptr_t)p) && lock_word_size(p) == size &&
	    mem_get(p, size) == 1) {
		if (loc)
			pending_loc[cur] = loc;
		mutex_op_sized(DPOR_OP_MUTEX_UNLOCK, p, size);
		return 1; /* was locked, nobody to wake */
	}
	if (!explored((uintptr_t)p)) {
		uint64_t old = mem_get(p, size);
		mem_put(p, size, rmw_apply(op, old, val, size));
		return old;
	}
	return dpor_event(
		DPOR_DESC_WITH_LOC(DPOR_DESC(DPOR_OP_RMW, size, (desc >> 8) & 0xff, op, 0), loc),
		(uint64_t)(uintptr_t)p, val & mask_of(size), 0);
}

/* Returned in RAX:RDX, which is how the pass's { i64, i64 } comes back as well */
struct dpor_cas_ret {
	uint64_t old;
	uint64_t ok;
};

struct dpor_cas_ret __dpor_cas(void *p, uint64_t expected, uint64_t desired, uint32_t desc,
			       uint32_t loc)
{
	unsigned size = desc & 0xff;
	struct dpor_cas_ret ret;

	expected &= mask_of(size);
	desired &= mask_of(size);
	if ((size == 4 || size == 1) && expected == 0 && desired == 1 && dpor_on &&
	    in_explored_region((uintptr_t)p) && lock_word_size(p) == size) {
		if (loc)
			pending_loc[cur] = loc;
		ret.ok = mutex_op_sized(DPOR_OP_MUTEX_TRYLOCK, p, size) == 0;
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
	ret.old = dpor_event(
		DPOR_DESC_WITH_LOC(DPOR_DESC(DPOR_OP_CAS, size, (desc >> 8) & 0xff,
					     (desc >> 16) & 0xff, (desc >> 24) & 1),
				   loc),
		(uint64_t)(uintptr_t)p, expected, desired);
	ret.ok = slots[cur].r2;
	return ret;
}

void __dpor_fence(uint32_t ord, uint32_t loc)
{
	if (!dpor_on || internal_depth[cur])
		return;
	dpor_event(DPOR_DESC_WITH_LOC(DPOR_DESC(DPOR_OP_FENCE, 0, ord & 0xff, 0, 0), loc), 0, 0, 0);
}

static uint64_t norm_align(uint64_t align)
{
	uint64_t a = 16;

	if (align <= 16)
		return 16;
	while (a < align && a < (1ULL << 30))
		a <<= 1;
	return a;
}

static void *arena_alloc_raw(uint64_t size, uint64_t align)
{
	uint64_t off;

	if (!arena)
		die("allocation before the runtime was initialised");
	align = norm_align(align);
	if (size == 0)
		size = 1;
	if (arena_used[cur] > DPOR_ARENA_SIZE || align - 1 > DPOR_ARENA_SIZE - arena_used[cur])
		die("per-thread arena exhausted (DPOR_ARENA_SIZE)");
	off = (arena_used[cur] + align - 1) & ~(align - 1);
	if (size > DPOR_ARENA_SIZE - off)
		die("per-thread arena exhausted (DPOR_ARENA_SIZE)");
	arena_used[cur] = off + size;
	return arena + (uint64_t)cur * DPOR_ARENA_SIZE + off;
}

static void report_alloc(void *p, uint64_t size, uint64_t align, unsigned flags)
{
	/* In --skip-na mode the whole arena is a static explored region, so bump-allocations
	 * execute with zero VMEXITs and skip GenMC's handleMalloc / handleFree overhead. */
	if (!dpor_on || no_na_mode())
		return;
	if (size == 0)
		size = 1;
	/* When --skip-std-internals suppresses std's own initializing stores, mark the
	 * allocation initialized at creation so user reads do not hit false uninit errors. */
	if (internal_depth[cur] > 0)
		flags |= DPOR_ALLOC_ZERO;
	dpor_event(DPOR_DESC(DPOR_OP_ALLOC, 0, 0, flags, 0), (uint64_t)(uintptr_t)p, size,
		   norm_align(align));
}

/*
 * Memory for malloc() and for locals whose address escapes. Each thread bumps through
 * its own slice, so an allocation's address depends only on that thread's own history
 * (GenMC identifies memory by address across executions) and no address is ever reused
 * within one execution.
 */
void *__dpor_alloc(uint64_t size, uint64_t align, uint32_t loc)
{
	uint64_t sz = size ? size : 1;
	uint64_t al = norm_align(align);
	void *p;

	if (!arena)
		return aligned_alloc(al, (sz + al - 1) & ~(al - 1));
	p = arena_alloc_raw(sz, al);
	if (loc)
		pending_loc[cur] = loc;
	report_alloc(p, sz, al, 0 /* SD_Automatic */);
	return p;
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
	uint64_t align = 1, memsz = 0, filesz = 0, tls_vaddr = 0;
	uintptr_t load_bias = 0;
	int have_load_bias = 0;

	for (int i = 0; i < __ehdr_start.e_phnum; i++) {
		if (ph[i].p_type == PT_LOAD && ph[i].p_offset == 0 && !have_load_bias) {
			load_bias = (uintptr_t)&__ehdr_start - (uintptr_t)ph[i].p_vaddr;
			have_load_bias = 1;
		}
		if (ph[i].p_type != PT_TLS)
			continue;
		memsz = ph[i].p_memsz;
		filesz = ph[i].p_filesz;
		tls_vaddr = ph[i].p_vaddr;
		if (ph[i].p_align > align)
			align = ph[i].p_align;
	}
	/* x86-64 Variant II TLS: static TLS variables sit at [fsbase - tls_image_size, fsbase),
	 * with .tdata (filesz bytes) at the start and .tbss zero-padded after it. */
	tls_image_size = memsz ? ((memsz + align - 1) & ~(align - 1)) : 0;
	tls_tcb_off = tls_image_size ? ((tls_image_size + 4095) & ~4095UL) : 4096UL;
	tls_slot_size = tls_tcb_off + DPOR_TCB_SIZE;
	tls_area = mmap(NULL, DPOR_MAX_THREADS * tls_slot_size, PROT_READ | PROT_WRITE,
			MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (tls_area == MAP_FAILED)
		die("mmap failed");
	/* Slot 0 holds the pristine template for newly spawned fibers: ELF PT_TLS (.tdata +
	 * zeroed .tbss) rather than thread 0's possibly mutated runtime TLS, plus the initial
	 * libc TCB header captured before main / std::rt::lang_start runs. */
	syscall(SYS_arch_prctl, ARCH_GET_FS, &fibers[0].fsbase);
	if (filesz > 0 && tls_image_size >= filesz)
		memcpy(tls_area + tls_tcb_off - tls_image_size,
		       (const char *)(load_bias + tls_vaddr), filesz);
	memcpy(tls_area + tls_tcb_off,
	       main_tcb_addr ? main_tcb_snapshot : (const char *)fibers[0].fsbase,
	       main_tcb_addr ? main_tcb_len : DPOR_TCB_SIZE);
}

static uint64_t tls_new(uint64_t tid)
{
	char *tcb = tls_area + tid * tls_slot_size + tls_tcb_off;
	uint64_t src_base = main_tcb_addr ? main_tcb_addr : fibers[0].fsbase;
	uint64_t dst_base = (uint64_t)(uintptr_t)tcb;
	uint64_t *words = (uint64_t *)tcb;

	memcpy(tcb - tls_image_size, tls_area + tls_tcb_off - tls_image_size,
	       tls_image_size + DPOR_TCB_SIZE);
	/* Relocate self-referential pointers inside the cloned TCB (tcbhead_t.tcb/self,
	 * glibc's pthread.specific[0] -> &specific_1stblock[0], robust list head, etc.). */
	for (size_t i = 0; i < DPOR_TCB_SIZE / sizeof(uint64_t); i++) {
		if (words[i] >= src_base && words[i] < src_base + DPOR_TCB_SIZE)
			words[i] = dst_base + (words[i] - src_base);
	}
	*(uint64_t *)(tcb + 0x00) = dst_base; /* tcbhead_t.tcb */
	*(uint64_t *)(tcb + 0x10) = dst_base; /* tcbhead_t.self */
	return dst_base;
}

static void *heap_alloc(uint64_t size, uint64_t align, unsigned flags);

void *__VERIFIER_malloc(size_t size) { return heap_alloc(size, 16, 0); }
void *__VERIFIER_malloc_aligned(size_t align, size_t size) { return heap_alloc(size, align, 0); }
void __VERIFIER_free(void *p)
{
	if (!p || !dpor_on || no_na_mode() || (uintptr_t)p < pretrack_arena_end)
		return;
	dpor_event(DPOR_DESC(DPOR_OP_FREE, 0, 0, 0, 0), (uint64_t)(uintptr_t)p, 0, 0);
}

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

void __VERIFIER_thread_exit(void *retval)
{
	run_tls_dtors();
	thread_finish((uint64_t)(uintptr_t)retval);
}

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

static int mutex_op_sized(unsigned op, void *m, unsigned size)
{
	/* Once DPOR is active, always route explored mutexes through GenMC regardless of
	 * internal_depth: mixing GenMC lock/futex_wait with guest-RAM-only unlocks deadlocks. */
	if (dpor_on && in_explored_region((uintptr_t)m)) {
		int r = (int)dpor_event(DPOR_DESC(op, size, DPOR_ORD_SEQ_CST, 0, 0),
					(uint64_t)(uintptr_t)m, 0, 0);

		if (op == DPOR_OP_MUTEX_LOCK || (op == DPOR_OP_MUTEX_TRYLOCK && r == 0))
			note_lock_word(m, size);
		return r;
	}

	/* Not explored (before the snapshot, or outside explored memory): guest RAM is truth. */
	switch (op) {
	case DPOR_OP_MUTEX_INIT:
		mem_put(m, size, 0);
		return 0;
	case DPOR_OP_MUTEX_DESTROY:
		mem_put(m, size, mask_of(size));
		return 0;
	case DPOR_OP_MUTEX_LOCK:
		while (mem_get(m, size) != 0) {
			if (!dpor_on)
				die("deadlock on a mutex before the explored region");
			if (size == 4)
				futex_wait((uint32_t *)m, *(uint32_t *)m);
			else
				die("contended non-32-bit mutex outside explored memory");
		}
		mem_put(m, size, 1);
		return 0;
	case DPOR_OP_MUTEX_TRYLOCK:
		if (mem_get(m, size) != 0)
			return 1;
		mem_put(m, size, 1);
		return 0;
	default:
		mem_put(m, size, 0);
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

int __VERIFIER_mutex_lock_u8(void *m) { mutex_op_sized(DPOR_OP_MUTEX_LOCK, m, 1); return 0; }
int __VERIFIER_mutex_trylock_u8(void *m) { return mutex_op_sized(DPOR_OP_MUTEX_TRYLOCK, m, 1); }
int __VERIFIER_mutex_unlock_u8(void *m) { mutex_op_sized(DPOR_OP_MUTEX_UNLOCK, m, 1); return 0; }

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

static void dpor_activate(void)
{
	struct dpor_init init;
	const int skip_na = no_na_mode();
	uint64_t pretrack_end = (arena_used[0] + 4095UL) & ~4095UL;

	if (dpor_on)
		return;
	if (cur != 0)
		die("--track-from must be reached on thread 0 before spawning explored threads");
	if (pretrack_end > DPOR_ARENA_SIZE)
		pretrack_end = DPOR_ARENA_SIZE;
	arena_used[0] = pretrack_end;
	pretrack_arena_end = (uintptr_t)arena + pretrack_end;

	memset(&init, 0, sizeof(init));
	init.version = DPOR_ABI_VERSION;
	init.max_threads = DPOR_MAX_THREADS;
	init.slots = (uint64_t)(uintptr_t)slots;
	if (skip_na) {
		init.flags |= DPOR_INIT_FLAG_NO_NA;
		init.arena_start = 0;
		init.arena_size = 0;
	} else {
		init.arena_start = (uint64_t)pretrack_arena_end;
		init.arena_size = DPOR_MAX_THREADS * DPOR_ARENA_SIZE - pretrack_end;
	}
	if (&__dpor_no_uninit_mode && __dpor_no_uninit_mode)
		init.flags |= DPOR_INIT_FLAG_NO_UNINIT;
	if (&__dpor_num_locs && &__dpor_locs && __dpor_num_locs > 0) {
		init.locs = (uint64_t)(uintptr_t)__dpor_locs;
		init.num_locs = __dpor_num_locs;
	}
	/* Static explored regions sent to GenMC: in --skip-na mode the whole arena is static
	 * (zero-VMEXIT bump allocator); otherwise only the pre-track setup prefix of thread 0's
	 * arena is static while post-snapshot allocations are tracked via DPOR_OP_ALLOC/FREE. */
	{
		uint32_t nr = 0;
		for (int i = 0; i < num_regions && nr < DPOR_MAX_REGIONS; i++) {
			if (region_len[i] == 0)
				continue;
			if (i == 1) {
				if (skip_na) {
					init.regions[nr].start = region_lo[1];
					init.regions[nr].size = region_len[1];
					nr++;
				} else if (pretrack_end > 0) {
					init.regions[nr].start = region_lo[1];
					init.regions[nr].size = pretrack_end;
					nr++;
				}
				continue;
			}
			init.regions[nr].start = region_lo[i];
			init.regions[nr].size = region_len[i];
			nr++;
		}
		init.num_regions = nr;
	}
	if (hc4(DPOR_HC_INIT, (uint64_t)(uintptr_t)&init, sizeof(init), 0, 0) != 0)
		die("the hypervisor did not accept DPOR_HC_INIT (run this binary with dethv-dpor)");

	/* Every execution starts here: the host snapshots now and restores before each run */
	if (dethv_snapshot() != 1)
		die("no snapshot was taken at the start of the explored region");
	dpor_on = 1;
}

void __dpor_start_tracking(void) { dpor_activate(); }

static void dpor_init(void)
{
	if (!dethv_is_present())
		die("this binary is instrumented for DPOR and only runs under dethv-dpor");

	/* Fiber stacks stay out of the explored memory; the arena is part of it */
	stacks = mmap(NULL, DPOR_MAX_THREADS * DPOR_STACK_SIZE, PROT_READ | PROT_WRITE,
		      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	arena = mmap(NULL, DPOR_MAX_THREADS * DPOR_ARENA_SIZE, PROT_READ | PROT_WRITE,
		     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (stacks == MAP_FAILED || arena == MAP_FAILED)
		die("mmap failed");
	/* Place a 4 KiB PROT_NONE guard page at the bottom of every fiber stack so overflows
	 * trap with SIGSEGV instead of silently corrupting an adjacent fiber's stack. */
	for (int i = 0; i < DPOR_MAX_THREADS; i++)
		(void)mprotect(stacks + (size_t)i * DPOR_STACK_SIZE, 4096, PROT_NONE);

	region_lo[0] = (uintptr_t)__data_start;
	region_len[0] = (uintptr_t)(_end - __data_start);
	region_lo[1] = (uintptr_t)arena;
	region_len[1] = DPOR_MAX_THREADS * DPOR_ARENA_SIZE;
	/* Stacks too: Rust keeps atomics and locks in locals (shared through thread::scope) */
	region_lo[2] = (uintptr_t)stacks;
	region_len[2] = DPOR_MAX_THREADS * DPOR_STACK_SIZE;
	{
		/* Cover the entire 8 MiB main stack up to DetHV's GUEST_STACK_TOP (including argv) */
		uintptr_t sp_page = ((uintptr_t)__builtin_frame_address(0) + 4095UL) & ~4095UL;
		uintptr_t stack_top = 0x00007FFFFFF00000UL;
		if (sp_page > stack_top || stack_top - sp_page > DPOR_MAIN_STACK)
			stack_top = sp_page + 65536UL;
		region_lo[3] = stack_top - DPOR_MAIN_STACK;
		region_len[3] = DPOR_MAIN_STACK;
	}
	/* Thread-local storage as well: parking_lot parks a thread on a word in its TLS that
	 * other threads write to wake it */
	tls_setup();
	region_lo[4] = (uintptr_t)tls_area;
	region_len[4] = DPOR_MAX_THREADS * tls_slot_size;
	region_lo[5] = (uintptr_t)fibers[0].fsbase - tls_image_size;
	region_len[5] = tls_image_size;
	num_regions = 6;

	setvbuf(stdout, NULL, _IOLBF, 0);
	fibers[0].state = FIBER_STARTED;

	if (!(&__dpor_deferred_start && __dpor_deferred_start))
		dpor_activate();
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
	pthread_t tid;

	if (noop_thread_depth[cur] > 0) {
		tid = (pthread_t)DPOR_NOOP_TID;
	} else {
		tid = (pthread_t)__VERIFIER_thread_create(attr, start, arg);
	}
	__dpor_na_store(thread, sizeof(*thread), 0);
	*thread = tid;
	return 0;
}

int __dpor_pthread_join(pthread_t thread, void **retval)
{
	void *r = (uintptr_t)thread == DPOR_NOOP_TID ? NULL : __VERIFIER_thread_join((long)thread);

	if (retval) {
		__dpor_na_store(retval, sizeof(*retval), 0);
		*retval = r;
	}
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

static void *heap_alloc(uint64_t size, uint64_t align, unsigned flags)
{
	char *base;
	struct heap_hdr *h;
	uint64_t sz = size ? size : 1;

	align = norm_align(align);
	if (sz > UINT64_MAX - align)
		die("allocation size overflow");
	base = arena_alloc_raw(sz + align, align);
	h = (struct heap_hdr *)(base + align - sizeof(*h));
	h->size = size;
	report_alloc(base + align, sz, align, DPOR_ALLOC_HEAP | flags);
	return base + align;
}

void *__dpor_malloc(size_t size) { return arena ? heap_alloc(size, 16, 0) : malloc(size); }

void *__dpor_calloc(size_t n, size_t size)
{
	if (!arena)
		return calloc(n, size);
	if (size && n > (size_t)-1 / size)
		return NULL;
	return heap_alloc(n * size, 16, DPOR_ALLOC_ZERO); /* arena memory is fresh, hence zero */
}

void *__dpor_aligned_alloc(size_t align, size_t size)
{
	return arena ? heap_alloc(size, align, 0) : aligned_alloc(align, size);
}

int __dpor_posix_memalign(void **out, size_t align, size_t size)
{
	if (!arena)
		return posix_memalign(out, align, size);
	if (align < sizeof(void *) || (align & (align - 1)) != 0)
		return EINVAL;
	__dpor_na_store(out, sizeof(*out), 0);
	*out = heap_alloc(size, align, 0);
	return 0;
}

void __dpor_free(void *p)
{
	if (!p)
		return;
	if (!in_arena(p)) {
		free(p);
		return;
	}
	if (dpor_on && !internal_depth[cur] && !no_na_mode() &&
	    (uintptr_t)p >= pretrack_arena_end)
		dpor_event(DPOR_DESC(DPOR_OP_FREE, 0, 0, 0, 0), (uint64_t)(uintptr_t)p, 0, 0);
}

void *__dpor_realloc(void *p, size_t size)
{
	uint64_t old, copy;
	void *q;

	if (!p)
		return __dpor_malloc(size);
	if (!in_arena(p))
		return realloc(p, size);
	old = ((struct heap_hdr *)p - 1)->size;
	q = heap_alloc(size, 16, 0);
	copy = old < size ? old : size;
	if (copy > 0) {
		__dpor_na_load(p, copy, 0);
		__dpor_na_store(q, copy, 0);
		memcpy(q, p, copy);
	}
	__dpor_free(p);
	return q;
}

pid_t __dpor_gettid(void) { return (pid_t)(1000 + cur); }

void *__dpor_mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off)
{
	void *p = mmap(addr, len, prot, flags, fd, off);

	if (p != MAP_FAILED && arena && (flags & MAP_ANONYMOUS) && (prot & PROT_WRITE) &&
	    len > 0) {
		size_t aligned = (len + 4095UL) & ~4095UL;
		if (num_regions < DPOR_MAX_REGIONS) {
			region_lo[num_regions] = (uintptr_t)p;
			region_len[num_regions] = aligned;
			num_regions++;
		}
		if (dpor_on) {
			dpor_event(DPOR_DESC(DPOR_OP_ALLOC, 0, 0,
					     DPOR_ALLOC_HEAP | DPOR_ALLOC_ZERO, 0),
				   (uint64_t)(uintptr_t)p, aligned, 4096);
		}
	}
	return p;
}

void *__dpor_mmap64(void *addr, size_t len, int prot, int flags, int fd, int64_t off)
{
	return __dpor_mmap(addr, len, prot, flags, fd, (off_t)off);
}

/*
 * futex(FUTEX_WAIT, addr, expected) is modelled as "this thread continues once *addr no
 * longer holds `expected`"; wake-ups then need no modelling at all.
 */
static void futex_wait_flags(uint32_t *addr, uint32_t expected, unsigned flags)
{
	dpor_event(DPOR_DESC(DPOR_OP_FUTEX_WAIT, 4, DPOR_ORD_SEQ_CST, flags, 0),
		   (uint64_t)(uintptr_t)addr, expected, 0);
}

static void futex_wait(uint32_t *addr, uint32_t expected) { futex_wait_flags(addr, expected, 0); }

/*
 * Time. Nothing in an exploration takes real time, so a wait with a timeout would never
 * expire. Each thread tracks its own virtual clock offset so one thread's sleep does not
 * spuriously expire another thread's timeout depending on exploration order.
 */
static int64_t clock_offset_ns[DPOR_MAX_THREADS];

int __dpor_clock_gettime(clockid_t clk, struct timespec *ts)
{
	int r = clock_gettime(clk, ts);
	int64_t ns;

	if (r != 0 || !dpor_on)
		return r;
	ns = (int64_t)ts->tv_sec * 1000000000LL + ts->tv_nsec + clock_offset_ns[cur];
	ts->tv_sec = ns / 1000000000LL;
	ts->tv_nsec = ns % 1000000000LL;
	return 0;
}

int __dpor_nanosleep(const struct timespec *req, struct timespec *rem)
{
	if (!dpor_on)
		return nanosleep(req, rem);
	clock_offset_ns[cur] += (int64_t)req->tv_sec * 1000000000LL + req->tv_nsec;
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
		clock_offset_ns[cur] += ns;
	if (rem)
		rem->tv_sec = rem->tv_nsec = 0;
	return 0;
}

int __dpor_sched_yield(void) { return 0; }

/*
 * A futex wait with a timeout: uses GenMC's handleOptional() to explore BOTH outcomes —
 *   branch 0 (default): woken before timeout (waits until *addr != expected)
 *   branch 1 (revisit): timed out (returns ETIMEDOUT if *addr == expected, advancing clock)
 * Because GenMC allows at most one expanded Optional per execution, wait loops cannot spin
 * forever on repeated ETIMEDOUT while both wake-before-timeout and timeout paths are explored.
 */
static long futex_wait_timed(uint32_t *addr, uint32_t expected, const struct timespec *to, int absolute,
			     int realtime)
{
	int64_t ns = (int64_t)to->tv_sec * 1000000000LL + to->tv_nsec;

	if (absolute) {
		struct timespec now;

		__dpor_clock_gettime(realtime ? CLOCK_REALTIME : CLOCK_MONOTONIC, &now);
		ns -= (int64_t)now.tv_sec * 1000000000LL + now.tv_nsec;
	}
	if (ns > 0) {
		uint64_t timed_out = dpor_event(DPOR_DESC(DPOR_OP_OPTIONAL, 0, 0, 0, 0), 0, 0, 0);

		if (!timed_out) {
			futex_wait_flags(addr, expected, DPOR_FUTEX_TIMED);
			return 0;
		}
	}
	{
		uint32_t seen = (uint32_t)dpor_event(DPOR_DESC(DPOR_OP_LOAD, 4, DPOR_ORD_SEQ_CST, 0, 0),
						     (uint64_t)(uintptr_t)addr, 0, 0);
		if (seen != expected) {
			errno = EAGAIN;
			return -1;
		}
	}
	if (ns > 0)
		clock_offset_ns[cur] += ns;
	errno = ETIMEDOUT;
	return -1;
}

/* Perform FUTEX_WAKE_OP's atomic modification of *uaddr2 using explored RMW/CAS. */
static long futex_wake_op(uint32_t *uaddr2, uint32_t val3)
{
	unsigned op = (val3 >> 28) & 0xfU;
	uint32_t oparg = (val3 >> 12) & 0xfffU;
	uint32_t desc = 4 | (DPOR_ORD_SEQ_CST << 8);

	if (op & 8U) { /* FUTEX_OP_OPARG_SHIFT */
		oparg = 1U << (oparg & 31U);
		op &= 7U;
	}
	switch (op) {
	case 0: /* FUTEX_OP_SET */
		__dpor_rmw(uaddr2, oparg, desc | (DPOR_RMW_XCHG << 16), 0);
		return 0;
	case 1: /* FUTEX_OP_ADD */
		__dpor_rmw(uaddr2, oparg, desc | (DPOR_RMW_ADD << 16), 0);
		return 0;
	case 2: /* FUTEX_OP_OR */
		__dpor_rmw(uaddr2, oparg, desc | (DPOR_RMW_OR << 16), 0);
		return 0;
	case 3: /* FUTEX_OP_ANDN */
		__dpor_rmw(uaddr2, ~oparg, desc | (DPOR_RMW_AND << 16), 0);
		return 0;
	case 4: /* FUTEX_OP_XOR */
		__dpor_rmw(uaddr2, oparg, desc | (DPOR_RMW_XOR << 16), 0);
		return 0;
	default:
		die("unsupported FUTEX_WAKE_OP sub-operation");
	}
}

long __dpor_syscall(long nr, ...)
{
	va_list ap;
	long a[6];

	va_start(ap, nr);
	for (int i = 0; i < 6; i++)
		a[i] = va_arg(ap, long);
	va_end(ap);

	if (nr == SYS_gettid)
		return (long)(1000 + cur);

	if (nr == SYS_futex && dpor_on) {
		int op = (int)a[1] & 0x7f;

		if (op == 0 /* FUTEX_WAIT */ || op == 9 /* FUTEX_WAIT_BITSET */) {
			if (a[3]) /* timeout: relative for WAIT, absolute for WAIT_BITSET */
				return futex_wait_timed((uint32_t *)a[0], (uint32_t)a[2],
							(const struct timespec *)a[3], op == 9,
							((int)a[1] & 256 /* FUTEX_CLOCK_REALTIME */) != 0);
			futex_wait((uint32_t *)a[0], (uint32_t)a[2]);
			return 0;
		}
		if (op == 1 /* FUTEX_WAKE */ || op == 10 /* FUTEX_WAKE_BITSET */ ||
		    op == 3 /* FUTEX_REQUEUE */)
			return 0;
		if (op == 4 /* FUTEX_CMP_REQUEUE */) {
			uint32_t seen = (uint32_t)__dpor_load((uint32_t *)a[0],
							      4 | (DPOR_ORD_SEQ_CST << 8), 0);
			if (seen != (uint32_t)a[5]) {
				errno = EAGAIN;
				return -1;
			}
			return 0;
		}
		if (op == 5 /* FUTEX_WAKE_OP */)
			return futex_wake_op((uint32_t *)a[4], (uint32_t)a[5]);
		die("unsupported futex operation in __dpor_syscall");
	}
	return syscall(nr, a[0], a[1], a[2], a[3], a[4], a[5]);
}

/* Slow path of std::sync::Mutex (futex flavour): 0 = unlocked, 1 = locked */
void __dpor_futex_mutex_lock(uint32_t *state)
{
	const uint32_t desc = 4 | DPOR_ORD_ACQUIRE << 8 | DPOR_ORD_RELAXED << 16;

	if (dpor_on && in_explored_region((uintptr_t)state) && is_lock_word(state)) {
		mutex_op(DPOR_OP_MUTEX_LOCK, state);
		return;
	}
	for (;;) {
		struct dpor_cas_ret r = __dpor_cas(state, 0, 1, desc, 0);

		if (r.ok)
			return;
		futex_wait(state, (uint32_t)r.old);
	}
}

struct dpor_rust_test {
	const char *name;
	uint64_t name_len;
	void (*run)(void *result);
	uint64_t flags; /* bit 0 = should_panic, bit 1 = ignore */
};

int __dpor_run_rust_test(int argc, char **argv, const struct dpor_rust_test *tests, uint64_t n)
{
	/* Result<(), String> written through sret([24 x i8]): Ok(()) stores -1 in word 0;
	 * Err(String) writes a valid String whose word 0 (cap/ptr) is never ~0ULL. */
	uint64_t result[8];
	const char *want = argc > 1 ? argv[1] : "";
	size_t len = strlen(want);

	memset(result, 0, sizeof(result));
	result[0] = ~0ULL;
	for (uint64_t i = 0; i < n; i++) {
		if (tests[i].name_len == len && memcmp(tests[i].name, want, len) == 0) {
			tests[i].run(result);
			if (tests[i].flags & 1ULL) {
				__VERIFIER_assert_fail("test did not panic as expected",
						       tests[i].name, 0);
				return 1;
			}
			if (result[0] != ~0ULL) {
				__VERIFIER_assert_fail("test returned Err", tests[i].name, 0);
				return 1;
			}
			return 0;
		}
	}
	die("no such test (pass the test's full name as the first argument)");
}
