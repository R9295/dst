/* Store buffering: both reads returning 0 is impossible under SC, allowed under TSO. */
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>

static atomic_int x, y;
static atomic_int r0, r1;

static void *t0(void *arg)
{
	atomic_store_explicit(&x, 1, memory_order_relaxed);
	atomic_store_explicit(&r0, atomic_load_explicit(&y, memory_order_relaxed), memory_order_relaxed);
	return NULL;
}

static void *t1(void *arg)
{
	atomic_store_explicit(&y, 1, memory_order_relaxed);
	atomic_store_explicit(&r1, atomic_load_explicit(&x, memory_order_relaxed), memory_order_relaxed);
	return NULL;
}

int main(void)
{
	pthread_t a, b;
	pthread_create(&a, NULL, t0, NULL);
	pthread_create(&b, NULL, t1, NULL);
	pthread_join(a, NULL);
	pthread_join(b, NULL);
	printf("r0=%d r1=%d\n", atomic_load_explicit(&r0, memory_order_relaxed),
	       atomic_load_explicit(&r1, memory_order_relaxed));
	return 0;
}
