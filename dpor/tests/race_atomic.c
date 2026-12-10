/*
 * DetHV Unmodified-Code Race-Finding Test Target
 *
 * Models a classic lock-free lost-update race (same scenario as Firedancer's
 * test_racesan.c, but with ZERO manual hooks/annotations):
 *   - Initial shared value: g_val = 5
 *   - Worker 1: non-atomic increment  (v = g_val; ...; g_val = v + 1)
 *   - Worker 2: non-atomic double     (v = g_val; ...; g_val = v * 2)
 *   - Valid linearizable outcomes: 11 ((5*2)+1) or 12 ((5+1)*2)
 *   - Racy lost-update outcomes:    6 (5+1)     or 10 (5*2)
 *
 * Under fixed 20k-branch round-robin scheduling, each worker finishes in a
 * handful of instructions before any preemption occurs, so the race is hidden.
 * Under DetHV's randomized/fuzzed scheduler (--fuzz-sched), sub-basic-block
 * #DB jitter + log-uniform small quanta automatically land inside the load->store
 * window and reproduce the race 100% deterministically from its sched_seed.
 */

#include "dethv_guest.h"
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static volatile uint64_t g_val = 5;
static volatile uint32_t g_ready = 0;

static void *worker_inc(void *arg) {
    (void)arg;
    __atomic_fetch_add(&g_ready, 1, __ATOMIC_SEQ_CST);
    while (__atomic_load_n(&g_ready, __ATOMIC_ACQUIRE) < 2) {
        __asm__ __volatile__("pause");
    }

    uint64_t v = __atomic_load_n(&g_val, __ATOMIC_RELAXED);
    /* Small non-branching compute window between load and store */
    uint64_t next = v + 1;
    __asm__ __volatile__("" : "+r"(next) :: "memory");
    __atomic_store_n(&g_val, next, __ATOMIC_RELAXED);
    return NULL;
}

static void *worker_dbl(void *arg) {
    (void)arg;
    __atomic_fetch_add(&g_ready, 1, __ATOMIC_SEQ_CST);
    while (__atomic_load_n(&g_ready, __ATOMIC_ACQUIRE) < 2) {
        __asm__ __volatile__("pause");
    }

    uint64_t v = __atomic_load_n(&g_val, __ATOMIC_RELAXED);
    uint64_t next = v * 2;
    __asm__ __volatile__("" : "+r"(next) :: "memory");
    __atomic_store_n(&g_val, next, __ATOMIC_RELAXED);
    return NULL;
}

int main(void) {
    int in_dethv = dethv_is_present();
    if (in_dethv) {
        dethv_snapshot();
    }

    __atomic_store_n(&g_val, 5, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ready, 0, __ATOMIC_RELAXED);

    pthread_t t1, t2;
    if (pthread_create(&t1, NULL, worker_inc, NULL) != 0) abort();
    if (pthread_create(&t2, NULL, worker_dbl, NULL) != 0) abort();
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);

    uint64_t res = __atomic_load_n(&g_val, __ATOMIC_RELAXED);
    if (0) {
        static const char msg[] = "DATA RACE DETECTED: lost update on g_val!";
        if (in_dethv) {
            dethv_panic(0x2ACE0000ULL | (res & 0xFFFFULL), msg, sizeof(msg) - 1);
        }
        fprintf(stderr, "%s (g_val=%llu)\n", msg, (unsigned long long)res);
        abort();
    }

    if (in_dethv) {
        dethv_done(0);
    }
    printf("RACE_OK g_val=%llu\n", (unsigned long long)res);
    return 0;
}
