/*
 * DPOR guest <-> host ABI, shared by the guest runtime (rt/dpor_rt.c) and the host
 * driver (host/dethv_dpor.cpp).
 *
 * The guest reports every visible action of a thread *before* performing it and then
 * runs whichever thread the host names. Two hypercalls, both in DetHV's embedder range:
 *
 *   DPOR_HC_INIT(struct dpor_init *)
 *       Announces the explored memory regions and the per-thread result slots.
 *       Called once, before the snapshot point.
 *
 *   DPOR_HC_EVENT(desc, a, b, c) -> tid
 *       "The calling thread's next action is <desc, a, b, c>." The host records it,
 *       asks GenMC which thread goes next, performs that thread's pending action in
 *       the execution graph, writes the outcome into that thread's result slot and
 *       returns its tid. The guest switches to that thread, which picks up its result.
 *       The call does not return to a thread that finished or stays blocked.
 */
#ifndef DPOR_ABI_H
#define DPOR_ABI_H

#include <stdint.h>

#define DPOR_HC_INIT  0x44455480ULL /* DETHV_HC_USER_BASE + 0 */
#define DPOR_HC_EVENT 0x44455481ULL /* DETHV_HC_USER_BASE + 1 */

#define DPOR_ABI_VERSION 4
#define DPOR_MAX_THREADS 64
#define DPOR_MAX_REGIONS 32

/* desc = op | size << 8 | ord << 16 | aux << 24 | aux2 << 32 | loc << 40 */
#define DPOR_DESC(op, size, ord, aux, aux2)                                              \
	((uint64_t)(op) | ((uint64_t)(size) << 8) | ((uint64_t)(ord) << 16) |              \
	 ((uint64_t)(aux) << 24) | ((uint64_t)(aux2) << 32))
#define DPOR_DESC_WITH_LOC(d, loc) ((d) | (((uint64_t)((uint32_t)(loc) & 0xffffffU)) << 40))
#define DPOR_DESC_OP(d)   ((unsigned)((d) & 0xff))
#define DPOR_DESC_SIZE(d) ((unsigned)(((d) >> 8) & 0xff))
#define DPOR_DESC_ORD(d)  ((unsigned)(((d) >> 16) & 0xff))
#define DPOR_DESC_AUX(d)  ((unsigned)(((d) >> 24) & 0xff))
#define DPOR_DESC_AUX2(d) ((unsigned)(((d) >> 32) & 0xff))
#define DPOR_DESC_LOC(d)  ((uint32_t)(((d) >> 40) & 0xffffffU))

enum dpor_op {
	DPOR_OP_NONE = 0,
	DPOR_OP_LOAD,	       /* a = addr                              -> r = value            */
	DPOR_OP_STORE,	       /* a = addr, b = value                                          */
	DPOR_OP_RMW,	       /* a = addr, b = operand, aux = dpor_rmw -> r = old value        */
	DPOR_OP_CAS,	       /* a = addr, b = expected, c = desired,
				  aux = failure ordering, aux2 = weak   -> r = old, r2 = success */
	DPOR_OP_FENCE,	       /* ord = memory ordering                                         */
	DPOR_OP_NA_LOAD,       /* a = addr, b = len (bytes)                                     */
	DPOR_OP_NA_STORE,      /* a = addr, b = len (bytes)                                     */
	DPOR_OP_ALLOC,	       /* a = addr, b = size, c = align, aux = alloc flags              */
	DPOR_OP_FREE,	       /* a = addr                                                      */
	DPOR_OP_THREAD_CREATE, /* a = start routine, b = argument       -> r = tid              */
	DPOR_OP_THREAD_JOIN,   /* a = tid                               -> r = return value     */
	DPOR_OP_THREAD_FINISH, /* a = return value                      (does not return)       */
	DPOR_OP_THREAD_KILL,   /*                                       (does not return)       */
	DPOR_OP_ASSUME_FAIL,   /* a = assume type (0 user, 1 barrier, 2 spinloop); blocks       */
	DPOR_OP_LOOP_BEGIN,
	DPOR_OP_SPIN_START,
	DPOR_OP_FAI_ZNE_SPIN_END,
	DPOR_OP_LOCK_ZNE_SPIN_END,
	DPOR_OP_MUTEX_INIT,    /* a = mutex                                                     */
	DPOR_OP_MUTEX_LOCK,    /* a = mutex                                                     */
	DPOR_OP_MUTEX_TRYLOCK, /* a = mutex                             -> r = 0 if acquired    */
	DPOR_OP_MUTEX_UNLOCK,  /* a = mutex                                                     */
	DPOR_OP_MUTEX_DESTROY, /* a = mutex                                                     */
	DPOR_OP_ERROR,	       /* a = message, b = length               (does not return)       */
	DPOR_OP_FUTEX_WAIT, /* a = addr, b = expected, aux = flags: returns once *addr != expected */
	DPOR_OP_OPTIONAL,   /*                                       -> r = 0 or 1 (expanded) */
	DPOR_OP_LAST
};

/* Orderings and RMW operations use GenMC's numbering (MemOrdering, RMWBinOp) */
enum dpor_ord {
	DPOR_ORD_PLAIN = 0, /* a non-atomic access; explored like any other */
	DPOR_ORD_RELAXED = 1,
	DPOR_ORD_ACQUIRE = 3,
	DPOR_ORD_RELEASE = 4,
	DPOR_ORD_ACQ_REL = 5,
	DPOR_ORD_SEQ_CST = 6
};

enum dpor_rmw {
	DPOR_RMW_XCHG = 0,
	DPOR_RMW_ADD,
	DPOR_RMW_SUB,
	DPOR_RMW_AND,
	DPOR_RMW_NAND,
	DPOR_RMW_OR,
	DPOR_RMW_XOR,
	DPOR_RMW_MAX,
	DPOR_RMW_MIN,
	DPOR_RMW_UMAX,
	DPOR_RMW_UMIN
};

struct dpor_region {
	uint64_t start;
	uint64_t size;
};

/* Written by the host before it names a thread as the next one to run */
struct dpor_slot {
	uint64_t r;
	uint64_t r2;
};

#define DPOR_ALLOC_HEAP 1U
#define DPOR_ALLOC_ZERO 2U

#define DPOR_FUTEX_TIMED 1U /* timed futex wait: blocking is pruned (timeout branch explored) */

#define DPOR_INIT_FLAG_NO_NA     1U /* guest does not report plain (non-atomic) accesses */
#define DPOR_INIT_FLAG_NO_UNINIT 2U /* skip uninit checks (Rust padding/MaybeUninit/sret) */

struct dpor_loc {
	uint64_t file; /* guest pointer to NUL-terminated file path */
	uint64_t func; /* guest pointer to NUL-terminated function name */
	uint32_t line;
	uint32_t pad;
};

struct dpor_init {
	uint32_t version;
	uint32_t max_threads;
	uint64_t slots; /* guest address of struct dpor_slot[max_threads] */
	uint64_t arena_start;
	uint64_t arena_size;
	uint32_t flags;
	uint32_t num_regions;
	struct dpor_region regions[DPOR_MAX_REGIONS]; /* static explored memory */
	uint64_t locs;				      /* guest address of dpor_loc[num_locs] */
	uint32_t num_locs;
	uint32_t pad2;
};

#endif /* DPOR_ABI_H */
