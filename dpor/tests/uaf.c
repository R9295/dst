/* Use-after-free on heap memory: must be reported as Attempt to access freed memory. */
#include <pthread.h>
#include <stdlib.h>

static void *use_it(void *arg)
{
	int *p = arg;
	*p = 42;
	return NULL;
}

int main(void)
{
	int *p = malloc(sizeof(int));
	*p = 1;
	free(p);
	pthread_t t;
	pthread_create(&t, NULL, use_it, p);
	pthread_join(t, NULL);
	return 0;
}
