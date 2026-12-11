/* Mixed-size non-atomic accesses ordered by release/acquire: must be accepted as race-free. */
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>

static uint32_t data;
static atomic_int ready;

static void *writer(void *arg)
{
	(void)arg;
	data = 0x11223344U;
	atomic_store_explicit(&ready, 1, memory_order_release);
	return NULL;
}

int main(void)
{
	pthread_t t;
	pthread_create(&t, NULL, writer, NULL);
	if (atomic_load_explicit(&ready, memory_order_acquire)) {
		uint8_t *b = (uint8_t *)&data;
		assert(b[0] == 0x44 && b[1] == 0x33 && b[2] == 0x22 && b[3] == 0x11);
	}
	pthread_join(t, NULL);
	return 0;
}
