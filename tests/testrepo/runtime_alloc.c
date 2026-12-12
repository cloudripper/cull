/* Allocation size computed at run time from an unbounded value. */
#include <stdlib.h>
#include <string.h>

void fill_computed_allocation(const char *text, const char *source)
{
    int count = atoi(text);
    char *block = (char *)malloc(count * sizeof(char));
    if (block == NULL)
    {
        exit(1);
    }
    memcpy(block, source, count);
    free(block);
}
