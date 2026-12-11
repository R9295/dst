/* Reading uninitialized heap memory: must be reported as Attempt to read from uninitialized memory. */
#include <stdlib.h>

int main(void)
{
	int *p = malloc(sizeof(int));
	int v = *p;
	free(p);
	return v == 12345;
}
