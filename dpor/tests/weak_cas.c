/* Weak CAS can fail spuriously even without contention: single-shot assert must fail. */
#include <assert.h>
#include <stdatomic.h>

static atomic_int x;

int main(void)
{
	int exp = 0;
	int ok = atomic_compare_exchange_weak(&x, &exp, 1);
	assert(ok);
	return 0;
}
