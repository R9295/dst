/* Three threads race to claim a slot with compare-and-swap, then read who won. */
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>

static atomic_int owner;
static atomic_int wins;

static void *worker(void *arg)
{
	int me = (int)(long)arg;
	int expected = 0;
	if (atomic_compare_exchange_strong(&owner, &expected, me))
		atomic_fetch_add(&wins, 1);
	int seen = atomic_load(&owner);
	assert(seen != 0);
	return NULL;
}

int main(void)
{
	pthread_t t[3];
	for (long i = 0; i < 3; i++)
		pthread_create(&t[i], NULL, worker, (void *)(i + 1));
	for (int i = 0; i < 3; i++)
		pthread_join(t[i], NULL);
	assert(atomic_load(&wins) == 1);
	return 0;
}
