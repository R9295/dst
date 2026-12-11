/* Double-free on heap memory: must be reported as Attempt to free non-allocated memory. */
#include <stdlib.h>

int main(void)
{
	int *p = malloc(sizeof(int));
	*p = 1;
	free(p);
	free(p);
	return 0;
}
