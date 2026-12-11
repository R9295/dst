/* Fiber stack overflow must fault on the PROT_NONE guard page instead of corrupting memory. */
#include <pthread.h>

static int __attribute__((noinline)) recurse(int n)
{
	char buf[4096];
	buf[n & 4095] = (char)n;
	if (n <= 0)
		return buf[0];
	int r = recurse(n - 1);
	__asm__ __volatile__("" : "+r"(r) : : "memory");
	return (r ^ 0x5a) + buf[n & 4095];
}

static void *overflower(void *arg)
{
	(void)arg;
	return (void *)(long)recurse(300); /* 300 * 4 KiB > 1 MiB fiber stack */
}

int main(void)
{
	pthread_t t;
	pthread_create(&t, NULL, overflower, NULL);
	pthread_join(t, NULL);
	return 0;
}
