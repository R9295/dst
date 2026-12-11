/* Non-terminating spinloop: must fail by default and pass with --no-liveness. */
#include <pthread.h>
#include <stdatomic.h>

static atomic_int flag;

static void *spinner(void *arg)
{
	(void)arg;
	while (atomic_load_explicit(&flag, memory_order_acquire) == 0)
		;
	return NULL;
}

int main(void)
{
	pthread_t t;
	pthread_create(&t, NULL, spinner, NULL);
	pthread_join(t, NULL);
	return 0;
}
