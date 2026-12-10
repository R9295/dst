/* Shared state lives in malloc'ed memory; each thread also allocates its own block. */
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>

struct shared {
	atomic_int hits;
	atomic_long last;
};

static void *worker(void *arg)
{
	struct shared *s = arg;
	atomic_long *mine = malloc(sizeof(*mine));
	atomic_store(mine, 7);
	atomic_fetch_add(&s->hits, 1);
	atomic_store(&s->last, atomic_load(mine) + atomic_load(&s->hits));
	free(mine);
	return NULL;
}

int main(void)
{
	struct shared *s = malloc(sizeof(*s));
	atomic_init(&s->hits, 0);
	atomic_init(&s->last, 0);
	pthread_t t[2];
	for (int i = 0; i < 2; i++)
		pthread_create(&t[i], NULL, worker, s);
	for (int i = 0; i < 2; i++)
		pthread_join(t[i], NULL);
	assert(atomic_load(&s->hits) == 2);
	long last = atomic_load(&s->last);
	assert(last == 8 || last == 9);
	free(s);
	return 0;
}
