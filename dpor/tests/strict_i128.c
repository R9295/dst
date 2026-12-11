/* 128-bit atomic operation: must fail instrumentation under --strict. */
#include <stdatomic.h>

static _Atomic __int128 big;

int main(void)
{
	atomic_store(&big, 1);
	return (int)atomic_load(&big);
}
