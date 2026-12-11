/* Non-atomic write/write data race: must be reported as a Non-atomic race. */
#include <pthread.h>

static int x;

static void *w1(void *arg)
{
	(void)arg;
	x = 1;
	return NULL;
}

static void *w2(void *arg)
{
	(void)arg;
	x = 2;
	return NULL;
}

int main(void)
{
	pthread_t a, b;
	pthread_create(&a, NULL, w1, NULL);
	pthread_create(&b, NULL, w2, NULL);
	pthread_join(a, NULL);
	pthread_join(b, NULL);
	return 0;
}
