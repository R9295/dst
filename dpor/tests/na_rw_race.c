/* Non-atomic read/write data race: must be reported as a Non-atomic race. */
#include <pthread.h>

static int x;

static void *writer(void *arg)
{
	(void)arg;
	x = 1;
	return NULL;
}

static void *reader(void *arg)
{
	(void)arg;
	return (void *)(long)x;
}

int main(void)
{
	pthread_t a, b;
	pthread_create(&a, NULL, writer, NULL);
	pthread_create(&b, NULL, reader, NULL);
	pthread_join(a, NULL);
	pthread_join(b, NULL);
	return 0;
}
