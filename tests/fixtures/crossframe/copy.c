/* Case 1, the write half: the destination is a parameter. Layer 2's extractor
   cannot resolve a capacity here, by construction: the allocation is in
   alloc.c. This is the case the CodeQL flow source exists for. */
#include <string.h>
#include "buffers.h"

void copy_into(char *dst, const char *src, size_t n)
{
    memcpy(dst, src, n);
}

void store_at(char *dst, int index, char value)
{
    dst[index] = value;
}
