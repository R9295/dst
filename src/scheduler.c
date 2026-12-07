#include "internal.h"
#include "syscalls.h"
#include <errno.h>
#include <linux/sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>

/* ==================== Dedicated Deterministic Scheduler PRNG ==================== */

static uint64_t sched_splitmix64(uint64_t *state) {
    uint64_t z = (*state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static inline uint64_t sched_rotl64(uint64_t x, int k) {
    return (x << k) | (x >> (64 - k));
}

static void sched_rng_init(sched_state_t *sc, uint64_t seed) {
    sc->sched_seed = seed;
    uint64_t sm = seed ^ 0x517CC1B727220A95ULL;
    sc->rng_s[0] = sched_splitmix64(&sm);
    sc->rng_s[1] = sched_splitmix64(&sm);
    sc->rng_s[2] = sched_splitmix64(&sm);
    sc->rng_s[3] = sched_splitmix64(&sm);
}

static uint64_t sched_rand64(sched_state_t *sc) {
    uint64_t *s = sc->rng_s;
    const uint64_t result = sched_rotl64(s[1] * 5ULL, 7) * 9ULL;
    const uint64_t t = s[1] << 17;
    s[2] ^= s[0];
    s[3] ^= s[1];
    s[1] ^= s[2];
    s[0] ^= s[3];
    s[2] ^= t;
    s[3] = sched_rotl64(s[3], 45);
    return result;
}

static bool sched_take_fuzz_byte(dethv_vm_t *vm, uint8_t *out) {
    if (vm->cfg.sched_mode == DETHV_SCHED_FUZZ &&
        vm->sched_fuzz_buf != NULL &&
        vm->sched.fuzz_pos < vm->sched_fuzz_len) {
        *out = vm->sched_fuzz_buf[vm->sched.fuzz_pos++];
        return true;
    }
    return false;
}

/* Draw a deterministic value in [0, bound - 1] from fuzz stream (if active) or sched PRNG. */
static uint64_t sched_rand_bounded(dethv_vm_t *vm, uint64_t bound) {
    vm->sched.sched_decisions++;
    if (bound <= 1) return 0;

    if (vm->cfg.sched_mode == DETHV_SCHED_FUZZ) {
        uint8_t b0 = 0;
        if (sched_take_fuzz_byte(vm, &b0)) {
            if (bound <= 256) {
                return (uint64_t)b0 % bound;
            }
            uint8_t b1 = 0;
            uint64_t val = (uint64_t)b0;
            if (sched_take_fuzz_byte(vm, &b1)) {
                val |= ((uint64_t)b1 << 8);
                if (bound <= 65536) {
                    return val % bound;
                }
            }
            /* Mix remaining entropy from deterministic scheduler PRNG */
            return (val ^ (sched_rand64(&vm->sched) << 16)) % bound;
        }
    }

    return sched_rand64(&vm->sched) % bound;
}

static void sched_invalidate_all_slices(dethv_vm_t *vm) {
    for (uint32_t i = 0; i < vm->sched.used_slots; i++) {
        vm->sched.threads[i].slice_armed = false;
    }
    if (vm->shared) {
        vm->shared->pmu_in_landing = 0;
        vm->shared->pmu_need_prog  = 1;
    }
}

void dethv_sched_set_seed(dethv_vm_t *vm, uint64_t seed) {
    if (!vm) return;
    vm->cfg.sched_seed = seed;
    sched_rng_init(&vm->sched, seed);
    vm->sched.fuzz_pos = 0;
    sched_invalidate_all_slices(vm);
}

int dethv_sched_set_fuzz_input(dethv_vm_t *vm, const void *data, size_t len) {
    if (!vm) return -1;
    vm->sched_fuzz_len = 0;
    vm->sched.fuzz_pos = 0;
    if (len > 0 && data) {
        if (len > vm->sched_fuzz_cap || !vm->sched_fuzz_buf) {
            size_t ncap = len < 256 ? 256 : len;
            uint8_t *nb = realloc(vm->sched_fuzz_buf, ncap);
            if (!nb) return -1;
            vm->sched_fuzz_buf = nb;
            vm->sched_fuzz_cap = ncap;
        }
        memcpy(vm->sched_fuzz_buf, data, len);
        vm->sched_fuzz_len = len;
    }
    /* Seed fallback PRNG from base sched_seed mixed with fuzz input hash so exhausted
     * streams remain 100% deterministic yet distinct per input. */
    uint64_t base_seed = vm->cfg.sched_seed ? vm->cfg.sched_seed : (vm->cfg.seed ^ 0x5C4ED001ULL);
    uint64_t mixed = (len > 0 && data) ? det_hash_bytes(base_seed, data, len) : base_seed;
    sched_rng_init(&vm->sched, mixed);
    sched_invalidate_all_slices(vm);
    return 0;
}

/* Assign the next deterministic execution slice (branch budget + sub-basic-block jitter). */
static void sched_assign_slice(dethv_vm_t *vm, guest_thread_t *t) {
    if (vm->cfg.sched_mode == DETHV_SCHED_ROUND_ROBIN) {
        t->branch_budget = vm->cfg.preempt_quantum;
        t->extra_insns   = 0;
        t->slice_armed   = true;
        return;
    }

    uint64_t max_q = vm->cfg.sched_max_quantum ? vm->cfg.sched_max_quantum : vm->cfg.preempt_quantum;
    uint64_t min_q = vm->cfg.sched_min_quantum;
    if (min_q > max_q) min_q = max_q;

    uint64_t budget = min_q;
    if (max_q > min_q) {
        uint64_t span = max_q - min_q;
        if (span > (1ULL << 62)) span = (1ULL << 62);
        /* Log-uniform sampling over [min_q, max_q]:
         * Hits both tight 1..16 branch lock-free race windows and large progress slices. */
        uint32_t bits = 64U - (uint32_t)__builtin_clzll(span);
        uint32_t bucket = (uint32_t)sched_rand_bounded(vm, (uint64_t)bits + 1ULL);
        uint64_t offset = 0;
        if (bucket > 0) {
            uint64_t bmax = (bucket >= 63) ? (span + 1ULL) : (1ULL << bucket);
            if (bmax > span + 1ULL) bmax = span + 1ULL;
            offset = sched_rand_bounded(vm, bmax);
        }
        budget = min_q + offset;
    }

    uint64_t jitter = 0;
    if (vm->cfg.sched_max_jitter > 0) {
        jitter = sched_rand_bounded(vm, (uint64_t)vm->cfg.sched_max_jitter + 1ULL);
    }
    if (budget == 0 && jitter == 0) {
        jitter = 1;
    }

    t->branch_budget = budget;
    t->extra_insns   = jitter;
    t->slice_armed   = true;
}

static int sched_pick_next_runnable(dethv_vm_t *vm, int old_idx, bool prefer_other) {
    sched_state_t *sc = &vm->sched;
    uint32_t slots = sc->used_slots ? sc->used_slots : 1;

    if (vm->cfg.sched_mode == DETHV_SCHED_ROUND_ROBIN) {
        uint32_t start = prefer_other ? 1U : 0U;
        uint32_t limit = prefer_other ? slots : (slots - 1U);
        for (uint32_t step = start; step <= limit; step++) {
            int idx = (int)(((uint32_t)old_idx + step) % slots);
            if (sc->threads[idx].state == THREAD_RUNNABLE) {
                return idx;
            }
        }
        return -1;
    }

    int runnables[DETHV_MAX_THREADS];
    int others[DETHV_MAX_THREADS];
    uint32_t n_run = 0;
    uint32_t n_oth = 0;
    for (uint32_t i = 0; i < slots; i++) {
        if (sc->threads[i].state == THREAD_RUNNABLE) {
            runnables[n_run++] = (int)i;
            if ((int)i != old_idx) {
                others[n_oth++] = (int)i;
            }
        }
    }
    if (n_run == 0) return -1;
    if (n_run == 1) return runnables[0];

    if (prefer_other && n_oth > 0) {
        if (n_oth == 1) return others[0];
        return others[sched_rand_bounded(vm, n_oth)];
    }
    return runnables[sched_rand_bounded(vm, n_run)];
}

/* ==================== Core Scheduler Lifecycle ==================== */

void sched_init(dethv_vm_t *vm) {
    sched_state_t *sc = &vm->sched;
    memset(sc, 0, sizeof(*sc));
    sc->pid           = 1000;
    sc->next_tid      = 1001;
    sc->current_idx   = 0;
    sc->total_spawned = 1;
    sc->used_slots    = 1;

    uint64_t sseed = vm->cfg.sched_seed ? vm->cfg.sched_seed : (vm->cfg.seed ^ 0x5C4ED001ULL);
    sched_rng_init(sc, sseed);

    guest_thread_t *t0 = &sc->threads[0];
    t0->state         = THREAD_RUNNABLE;
    t0->tid           = 1000;
    t0->xsave         = vm->initial_xsave;
    t0->branch_budget = vm->cfg.preempt_quantum;
    t0->extra_insns   = 0;
    t0->slice_armed   = false;
}

int sched_num_runnable(const sched_state_t *sc) {
    int n = 0;
    for (uint32_t i = 0; i < sc->used_slots; i++) {
        if (sc->threads[i].state == THREAD_RUNNABLE) n++;
    }
    return n;
}

int sched_num_alive(const sched_state_t *sc) {
    int n = 0;
    for (uint32_t i = 0; i < sc->used_slots; i++) {
        if (sc->threads[i].state != THREAD_FREE && sc->threads[i].state != THREAD_EXITED)
            n++;
    }
    return n;
}

void sched_save_current(dethv_vm_t *vm) {
    guest_thread_t *cur = &vm->sched.threads[vm->sched.current_idx];
    cur->regs = vm->shared->regs;
    cur->fs_base = vm->current_fs_base;
    ioctl(vm->vcpu_fd, KVM_GET_XSAVE, &cur->xsave);
}

void sched_load_current(dethv_vm_t *vm) {
    guest_thread_t *cur = &vm->sched.threads[vm->sched.current_idx];
    vm->shared->regs = cur->regs;
    if (cur->has_pending_ret) {
        vm->shared->regs.rax = (uint64_t)cur->pending_ret;
        cur->has_pending_ret = false;
    }
    if (vm->current_fs_base != cur->fs_base) {
        vm->current_fs_base = cur->fs_base;
        vm->fs_base_dirty = true;
        vm->sregs_changed_since_snap = true;
    }
    ioctl(vm->vcpu_fd, KVM_SET_XSAVE, &cur->xsave);
}

void sched_prepare_pmu(dethv_vm_t *vm) {
    int runnable = sched_num_runnable(&vm->sched);
    uint64_t effective_max = (vm->cfg.sched_mode == DETHV_SCHED_ROUND_ROBIN)
                             ? vm->cfg.preempt_quantum
                             : (vm->cfg.sched_max_quantum ? vm->cfg.sched_max_quantum : vm->cfg.preempt_quantum);
    bool has_preempt = (effective_max > 0) ||
                       (vm->cfg.sched_mode != DETHV_SCHED_ROUND_ROBIN && vm->cfg.sched_max_jitter > 0);

    if (!vm->pmu_available || runnable <= 1 || !has_preempt) {
        vm->shared->pmu_armed = 0;
        vm->shared->pmu_in_landing = 0;
        vm->shared->pmu_need_prog = 0;
        vm->shared->pmu_extra_insns = 0;
        if (runnable <= 1) {
            vm->sched.threads[vm->sched.current_idx].slice_armed = false;
        }
        return;
    }

    if (vm->shared->pmu_in_landing) {
        vm->shared->pmu_armed = 1;
        return;
    }

    /* Fast path: if already armed & running in HW for the current thread, ZERO reprogramming! */
    if (vm->shared->pmu_armed && vm->shared->pmu_hw_on && !vm->shared->pmu_need_prog) {
        return;
    }

    guest_thread_t *cur = &vm->sched.threads[vm->sched.current_idx];
    if (!cur->slice_armed) {
        sched_assign_slice(vm, cur);
    }

    if (cur->branch_budget <= DETHV_PMU_SLACK) {
        /* Small quantum: enter Ring-0 #DB exact landing directly (zero PMI skid, zero underflow!) */
        vm->shared->pmu_landing_rem = cur->branch_budget;
        vm->shared->pmu_extra_insns = cur->extra_insns;
        vm->shared->pmu_in_landing  = 1;
        vm->shared->pmu_armed       = 1;
        vm->shared->pmu_need_prog   = 0;
        vm->lapic_touched           = true;
        return;
    }

    uint64_t pmi_dist = cur->branch_budget - DETHV_PMU_SLACK;
    uint64_t init_ctr = ((1ULL << 48) - pmi_dist) & ((1ULL << 48) - 1);
    vm->shared->pmu_init_ctr    = init_ctr;
    vm->shared->pmu_exit_ctr    = init_ctr;
    vm->shared->pmu_slack       = DETHV_PMU_SLACK;
    vm->shared->pmu_extra_insns = cur->extra_insns;
    vm->shared->pmu_in_landing  = 0;
    vm->shared->pmu_armed       = 1;
    vm->shared->pmu_need_prog   = 1;
    vm->lapic_touched           = true;
}

void sched_account_pmu(dethv_vm_t *vm) {
    /* Only account on thread switches (avoids rdmsr/wrmsr on every same-thread syscall!) */
    (void)vm;
}

bool sched_wake_expired_timers(dethv_vm_t *vm) {
    bool woke = false;
    uint64_t now = vm->det.vmono_ns;
    bool timerfd_fired = (net_earliest_timer_ns(vm) <= now);

    for (uint32_t i = 0; i < vm->sched.used_slots; i++) {
        guest_thread_t *t = &vm->sched.threads[i];
        if ((t->state == THREAD_BLOCKED_SLEEP || t->state == THREAD_BLOCKED_FUTEX) &&
            t->has_timeout && now >= t->wake_time_ns) {
            t->pending_ret     = (t->state == THREAD_BLOCKED_FUTEX) ? -ETIMEDOUT : 0;
            t->has_pending_ret = true;
            t->has_timeout     = false;
            t->state           = THREAD_RUNNABLE;
            t->branch_budget   = vm->cfg.preempt_quantum;
            t->extra_insns     = 0;
            t->slice_armed     = false;
            woke = true;
        } else if (t->state == THREAD_BLOCKED_IO) {
            if (t->has_timeout && now >= t->wake_time_ns) {
                t->io_timed_out  = true;
                t->has_timeout   = false;
                t->state         = THREAD_RUNNABLE;
                t->branch_budget = vm->cfg.preempt_quantum;
                t->extra_insns   = 0;
                t->slice_armed   = false;
                woke = true;
            } else if (timerfd_fired) {
                t->state         = THREAD_RUNNABLE;
                t->branch_budget = vm->cfg.preempt_quantum;
                t->extra_insns   = 0;
                t->slice_armed   = false;
                woke = true;
            }
        }
    }
    return woke;
}

bool sched_switch_next(dethv_vm_t *vm, bool current_yielded) {
    sched_state_t *sc = &vm->sched;
    int old_idx = sc->current_idx;
    guest_thread_t *old_t = &sc->threads[old_idx];

    sched_save_current(vm);
    if (current_yielded) {
        old_t->slice_armed = false;
        if (old_t->state == THREAD_RUNNABLE) {
            old_t->branch_budget = vm->cfg.preempt_quantum;
            old_t->extra_insns   = 0;
        }
    }
    /* Always cancel any in-progress #DB landing and force fresh PERF_CTR0
     * programming across every cooperative switch/yield so host PMI skid timing
     * can never leak a partially-consumed/overflowed counter into another thread! */
    vm->shared->pmu_in_landing  = 0;
    vm->shared->pmu_extra_insns = 0;
    vm->shared->pmu_need_prog   = 1;

    sched_wake_expired_timers(vm);

    uint32_t slots = sc->used_slots ? sc->used_slots : 1;
    int next_idx = sched_pick_next_runnable(vm, old_idx, true);

    if (next_idx < 0) {
        /* Fast-forward virtual clock deterministically to earliest timer across threads & timerfds! */
        uint64_t earliest = net_earliest_timer_ns(vm);
        for (uint32_t i = 0; i < slots; i++) {
            guest_thread_t *t = &sc->threads[i];
            if ((t->state == THREAD_BLOCKED_SLEEP ||
                 t->state == THREAD_BLOCKED_FUTEX ||
                 t->state == THREAD_BLOCKED_IO) &&
                t->has_timeout && t->wake_time_ns < earliest) {
                earliest = t->wake_time_ns;
            }
        }
        /* If stepping with a virtual time deadline, never fast-forward past it!
         * Also yields cleanly instead of deadlocking when all threads await external peer packets. */
        if (vm->step_until_vmono_ns != 0 &&
            (earliest == UINT64_MAX || earliest > vm->step_until_vmono_ns)) {
            if (vm->step_until_vmono_ns > vm->det.vmono_ns) {
                uint64_t delta = vm->step_until_vmono_ns - vm->det.vmono_ns;
                det_advance_time(&vm->det, delta);
                vm->shared->vtsc += (delta * 25) / 10;
            }
            sched_wake_expired_timers(vm);
            vm->running = false;
            vm->stop_reason = DETHV_STOP_STEP;
            return false;
        }
        if (earliest != UINT64_MAX) {
            if (earliest > vm->det.vmono_ns) {
                uint64_t delta = earliest - vm->det.vmono_ns;
                det_advance_time(&vm->det, delta);
                vm->shared->vtsc += (delta * 25) / 10;
            }
            sched_wake_expired_timers(vm);
            next_idx = sched_pick_next_runnable(vm, old_idx, true);
        }
    }

    if (next_idx < 0) {
        vm->running = false;
        vm->stop_reason = (sched_num_alive(sc) == 0) ? DETHV_STOP_EXITED : DETHV_STOP_DEADLOCK;
        return false;
    }

    sc->current_idx = next_idx;
    if (next_idx != old_idx) {
        sched_load_current(vm);
    } else if (sc->threads[next_idx].has_pending_ret) {
        vm->shared->regs.rax = (uint64_t)sc->threads[next_idx].pending_ret;
        sc->threads[next_idx].has_pending_ret = false;
    }
    return true;
}

/* Ensure current_idx points to a RUNNABLE thread before entering KVM_RUN
 * (handles resuming cleanly after DETHV_STOP_STEP when all threads had blocked). */
bool sched_ensure_runnable(dethv_vm_t *vm) {
    sched_state_t *sc = &vm->sched;
    if (sc->threads[sc->current_idx].state == THREAD_RUNNABLE) return true;

    sched_wake_expired_timers(vm);
    uint32_t slots = sc->used_slots ? sc->used_slots : 1;
    int old_idx = sc->current_idx;
    int next_idx = sched_pick_next_runnable(vm, old_idx, false);

    if (next_idx < 0) {
        uint64_t earliest = net_earliest_timer_ns(vm);
        for (uint32_t i = 0; i < slots; i++) {
            guest_thread_t *t = &sc->threads[i];
            if ((t->state == THREAD_BLOCKED_SLEEP ||
                 t->state == THREAD_BLOCKED_FUTEX ||
                 t->state == THREAD_BLOCKED_IO) &&
                t->has_timeout && t->wake_time_ns < earliest) {
                earliest = t->wake_time_ns;
            }
        }
        if (vm->step_until_vmono_ns != 0 &&
            (earliest == UINT64_MAX || earliest > vm->step_until_vmono_ns)) {
            if (vm->step_until_vmono_ns > vm->det.vmono_ns) {
                uint64_t delta = vm->step_until_vmono_ns - vm->det.vmono_ns;
                det_advance_time(&vm->det, delta);
                vm->shared->vtsc += (delta * 25) / 10;
            }
            sched_wake_expired_timers(vm);
            vm->running = false;
            vm->stop_reason = DETHV_STOP_STEP;
            return false;
        }
        if (earliest != UINT64_MAX) {
            if (earliest > vm->det.vmono_ns) {
                uint64_t delta = earliest - vm->det.vmono_ns;
                det_advance_time(&vm->det, delta);
                vm->shared->vtsc += (delta * 25) / 10;
            }
            sched_wake_expired_timers(vm);
            next_idx = sched_pick_next_runnable(vm, old_idx, false);
        }
    }

    if (next_idx < 0) {
        vm->running = false;
        vm->stop_reason = (sched_num_alive(sc) == 0) ? DETHV_STOP_EXITED : DETHV_STOP_DEADLOCK;
        return false;
    }

    sc->current_idx = next_idx;
    vm->shared->pmu_in_landing  = 0;
    vm->shared->pmu_extra_insns = 0;
    vm->shared->pmu_need_prog   = 1;
    sched_load_current(vm);
    return true;
}

bool sched_maybe_preempt_on_syscall(dethv_vm_t *vm, uint64_t sys_nr) {
    if (vm->cfg.sched_mode == DETHV_SCHED_ROUND_ROBIN) return false;
    if (sched_num_runnable(&vm->sched) <= 1) return false;

    /* Always flip a coin on synchronization / thread-creation syscalls (or any syscall if PMU off) */
    bool sync_sys = (sys_nr == LINUX_SYS_clone ||
                     sys_nr == LINUX_SYS_clone3 ||
                     sys_nr == LINUX_SYS_futex);
    if (!sync_sys && vm->pmu_available) return false;

    if (sched_rand_bounded(vm, 2) == 1) {
        sched_switch_next(vm, true);
        return true;
    }
    return false;
}

int sched_create_thread(dethv_vm_t *vm, uint64_t flags, uint64_t child_stack,
                        uint64_t ptid_vaddr, uint64_t ctid_vaddr, uint64_t tls_val) {
    sched_state_t *sc = &vm->sched;
    int slot = -1;
    for (int i = 0; i < DETHV_MAX_THREADS; i++) {
        if (sc->threads[i].state == THREAD_FREE || sc->threads[i].state == THREAD_EXITED) {
            slot = i;
            break;
        }
    }
    if (slot < 0) return -EAGAIN;

    sched_save_current(vm);
    guest_thread_t *parent = &sc->threads[sc->current_idx];
    guest_thread_t *child  = &sc->threads[slot];

    int32_t tid = sc->next_tid++;
    sc->total_spawned++;
    if ((uint32_t)(slot + 1) > sc->used_slots) sc->used_slots = (uint32_t)(slot + 1);

    memset(child, 0, sizeof(*child));
    child->state         = THREAD_RUNNABLE;
    child->tid           = tid;
    child->regs          = parent->regs;
    child->regs.rax      = 0;
    if (child_stack != 0) child->regs.rsp = child_stack;
    child->xsave         = parent->xsave;
    child->fs_base       = (flags & CLONE_SETTLS) ? tls_val : parent->fs_base;
    child->gs_base       = parent->gs_base;
    child->sigmask       = parent->sigmask;
    child->branch_budget = vm->cfg.preempt_quantum;
    child->extra_insns   = 0;
    child->slice_armed   = false;

    if (flags & CLONE_PARENT_SETTID)  mmu_copy_to_guest(vm, ptid_vaddr, &tid, sizeof(tid));
    if (flags & CLONE_CHILD_SETTID)   mmu_copy_to_guest(vm, ctid_vaddr, &tid, sizeof(tid));
    if (flags & CLONE_CHILD_CLEARTID) child->clear_child_tid = ctid_vaddr;

    return tid;
}

int sched_futex_wait(dethv_vm_t *vm, uint64_t uaddr, uint32_t val, uint32_t bitset,
                     bool has_timeout, uint64_t timeout_ns, bool abs_time) {
    uint32_t cur_val = 0;
    if (mmu_copy_from_guest(vm, &cur_val, uaddr, sizeof(cur_val)) < 0) return -EFAULT;
    if (cur_val != val) return -EAGAIN;

    guest_thread_t *cur = &vm->sched.threads[vm->sched.current_idx];
    cur->state        = THREAD_BLOCKED_FUTEX;
    cur->futex_addr   = uaddr;
    cur->futex_bitset = bitset ? bitset : 0xFFFFFFFFU;
    cur->has_timeout  = has_timeout;
    cur->wake_time_ns = has_timeout ? (abs_time ? timeout_ns : (vm->det.vmono_ns + timeout_ns)) : 0;

    sched_switch_next(vm, true);
    return 1;
}

int sched_futex_wake(dethv_vm_t *vm, uint64_t uaddr, int max_wake, uint32_t bitset) {
    if (max_wake <= 0) return 0;
    if (bitset == 0) bitset = 0xFFFFFFFFU;
    int woken = 0;

    if (vm->cfg.sched_mode == DETHV_SCHED_ROUND_ROBIN) {
        for (uint32_t i = 0; i < vm->sched.used_slots && woken < max_wake; i++) {
            guest_thread_t *t = &vm->sched.threads[i];
            if (t->state == THREAD_BLOCKED_FUTEX &&
                t->futex_addr == uaddr &&
                (t->futex_bitset & bitset) != 0) {
                t->state           = THREAD_RUNNABLE;
                t->has_timeout     = false;
                t->pending_ret     = 0;
                t->has_pending_ret = true;
                t->branch_budget   = vm->cfg.preempt_quantum;
                t->extra_insns     = 0;
                t->slice_armed     = false;
                woken++;
            }
        }
        return woken;
    }

    /* Randomized / fuzzed waiter selection (partial Fisher-Yates) */
    uint32_t matches[DETHV_MAX_THREADS];
    uint32_t n_match = 0;
    for (uint32_t i = 0; i < vm->sched.used_slots; i++) {
        guest_thread_t *t = &vm->sched.threads[i];
        if (t->state == THREAD_BLOCKED_FUTEX &&
            t->futex_addr == uaddr &&
            (t->futex_bitset & bitset) != 0) {
            matches[n_match++] = i;
        }
    }

    for (uint32_t k = 0; k < n_match && woken < max_wake; k++) {
        uint32_t rem = n_match - k;
        uint32_t pick = (rem > 1 && (uint32_t)(max_wake - woken) < rem)
                        ? (k + (uint32_t)sched_rand_bounded(vm, rem))
                        : k;
        uint32_t idx = matches[pick];
        matches[pick] = matches[k];

        guest_thread_t *t = &vm->sched.threads[idx];
        t->state           = THREAD_RUNNABLE;
        t->has_timeout     = false;
        t->pending_ret     = 0;
        t->has_pending_ret = true;
        t->branch_budget   = vm->cfg.preempt_quantum;
        t->extra_insns     = 0;
        t->slice_armed     = false;
        woken++;
    }
    return woken;
}

int sched_futex_requeue(dethv_vm_t *vm, uint64_t uaddr, int nr_wake, int nr_requeue,
                        uint64_t uaddr2, bool check_val3, uint32_t val3) {
    if (check_val3) {
        uint32_t cur = 0;
        if (mmu_copy_from_guest(vm, &cur, uaddr, sizeof(cur)) < 0) return -EFAULT;
        if (cur != val3) return -EAGAIN;
    }
    int woken = sched_futex_wake(vm, uaddr, nr_wake, 0xFFFFFFFFU);
    int requeued = 0;
    for (uint32_t i = 0; i < vm->sched.used_slots && requeued < nr_requeue; i++) {
        guest_thread_t *t = &vm->sched.threads[i];
        if (t->state == THREAD_BLOCKED_FUTEX && t->futex_addr == uaddr) {
            t->futex_addr = uaddr2;
            requeued++;
        }
    }
    return woken + requeued;
}

void sched_sleep_current(dethv_vm_t *vm, uint64_t wake_time_ns) {
    guest_thread_t *cur = &vm->sched.threads[vm->sched.current_idx];
    cur->state        = THREAD_BLOCKED_SLEEP;
    cur->has_timeout  = true;
    cur->wake_time_ns = wake_time_ns;
    sched_switch_next(vm, true);
}

/* Rewind RIP back 2 bytes to `syscall` and block until I/O event or timeout! */
void sched_block_io_current(dethv_vm_t *vm, bool has_timeout, uint64_t deadline_ns) {
    guest_thread_t *cur = &vm->sched.threads[vm->sched.current_idx];
    vm->shared->regs.rip -= 2;
    cur->state = THREAD_BLOCKED_IO;
    if (!cur->io_waiting) {
        cur->io_waiting   = true;
        cur->io_timed_out = false;
        cur->has_timeout  = has_timeout;
        cur->wake_time_ns = has_timeout ? deadline_ns : 0;
    }
    sched_switch_next(vm, true);
}

bool sched_exit_current_thread(dethv_vm_t *vm, int exit_code) {
    guest_thread_t *cur = &vm->sched.threads[vm->sched.current_idx];

    if (cur->clear_child_tid != 0) {
        int32_t zero = 0;
        mmu_copy_to_guest(vm, cur->clear_child_tid, &zero, sizeof(zero));
        sched_futex_wake(vm, cur->clear_child_tid, 1, 0xFFFFFFFFU);
        cur->clear_child_tid = 0;
    }

    cur->state = THREAD_EXITED;
    if (sched_num_alive(&vm->sched) == 0) {
        vm->exit_code   = exit_code;
        vm->stop_reason = DETHV_STOP_EXITED;
        vm->running     = false;
        return false;
    }

    return sched_switch_next(vm, true);
}
