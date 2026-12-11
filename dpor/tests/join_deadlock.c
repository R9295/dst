/* Mutual pthread_join cycle: must report a join deadlock. */
#include <pthread.h>
#include <stdatomic.h>

static atomic_uintptr_t t1_id;
static atomic_uintptr_t t2_id;

static void *f1(void *arg)
{
	(void)arg;
	while (atomic_load(&t2_id) == 0)
		;
	pthread_join((pthread_t)atomic_load(&t2_id), NULL);
	return NULL;
}

static void *f2(void *arg)
{
	(void)arg;
	while (atomic_load(&t1_id) == 0)
		;
	pthread_join((pthread_t)atomic_load(&t1_id), NULL);
	return NULL;
}

int main(void)
{
	pthread_t a, b;
	pthread_create(&a, NULL, f1, NULL);
	pthread_create(&b, NULL, f2, NULL);
	atomic_store(&t1_id, (uintptr_t)a);
	atomic_store(&t2_id, (uintptr_t)b);
	pthread_join(a, NULL);
	pthread_join(b, NULL);
	return 0;
}
