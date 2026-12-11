/* Guest runtime TLS, TSD destructors, gettid, and pthread_exit return value checks. */
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/syscall.h>

extern int pthread_key_create(unsigned int *key, void (*dtor)(void *));
extern int pthread_setspecific(unsigned int key, const void *val);
extern long __dpor_syscall(long nr, ...);

static __thread int tls_init_val = 42;
static __thread int tls_zero_val = 0;
static atomic_int dtor_ran = 0;
static atomic_int child_tid = 0;
static unsigned int key;

static void key_dtor(void *v)
{
	if ((long)v == 123)
		atomic_fetch_add(&dtor_ran, 1);
}

static void *worker(void *arg)
{
	(void)arg;
	assert(tls_init_val == 42);
	assert(tls_zero_val == 0);
	long my_tid = __dpor_syscall(SYS_gettid);
	atomic_store(&child_tid, (int)my_tid);
	pthread_setspecific(key, (void *)123L);
	pthread_exit((void *)7L);
	return NULL;
}

int main(void)
{
	pthread_key_create(&key, key_dtor);
	tls_init_val = 999;
	tls_zero_val = 777;
	long main_tid = __dpor_syscall(SYS_gettid);
	pthread_t t;
	pthread_create(&t, NULL, worker, NULL);
	void *rv = NULL;
	pthread_join(t, &rv);
	assert((long)rv == 7L);
	assert(atomic_load(&child_tid) != (int)main_tid);
	assert(atomic_load(&dtor_ran) == 1);
	return 0;
}
