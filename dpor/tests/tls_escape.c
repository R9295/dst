/* Escaping __thread pointer shared with a child thread must be explored. */
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>

static __thread atomic_int tls_var;

static void *child(void *arg)
{
	atomic_int *p = arg;
	atomic_store_explicit(p, 1, memory_order_release);
	return NULL;
}

int main(void)
{
	atomic_store_explicit(&tls_var, 0, memory_order_relaxed);
	pthread_t t;
	pthread_create(&t, NULL, child, &tls_var);
	int v = atomic_load_explicit(&tls_var, memory_order_acquire);
	assert(v == 0 || v == 1);
	pthread_join(t, NULL);
	assert(atomic_load_explicit(&tls_var, memory_order_acquire) == 1);
	return 0;
}
