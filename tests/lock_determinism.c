/*
 * Multithreaded atomic LOCK determinism regression test.
 *
 * Exercises tens of millions of LOCK-prefixed atomic instructions across
 * deterministic PMU preemptions. On AMD Zen (Family 17h/19h) hosts where
 * SpecLockMap (MSRC001_1020[54]) has not been disabled via
 * scripts/zen_workaround.py, speculative LOCK rollbacks overcount ExRetCond
 * (0xD1) and cause immediate run-to-run preemption drift under --verify.
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>

static volatile uint64_t g_cnt = 0;
static volatile uint64_t g_lock_var = 0;
static volatile int g_stop = 0;

static void *worker(void *arg) {
    (void)arg;
    uint64_t acc = 0;
    while (!g_stop) {
        acc++;
        __atomic_fetch_add(&g_lock_var, 1, __ATOMIC_SEQ_CST);
        g_cnt = acc;
    }
    return NULL;
}

int main(void) {
    pthread_t t;
    if (pthread_create(&t, NULL, worker, NULL) != 0) {
        perror("pthread_create");
        return 1;
    }
    uint64_t sum = 0;
    for (uint64_t i = 0; i < 15000000ULL; i++) {
        if ((i & 3) == 0) {
            __atomic_fetch_add(&g_lock_var, 1, __ATOMIC_SEQ_CST);
        }
        sum += i;
    }
    g_stop = 1;
    pthread_join(t, NULL);
    printf("LOCK_DET sum=%llu cnt=%llu lock=%llu\n",
           (unsigned long long)sum,
           (unsigned long long)g_cnt,
           (unsigned long long)g_lock_var);
    return 0;
}
