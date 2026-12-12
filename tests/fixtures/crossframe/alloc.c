/* Case 1, the allocation half: the buffer is created here and written in
   another file. Nothing in this frame writes anything, so a single-function
   walker sees a malloc and no sink; the sink is in copy.c. */
#include <stdlib.h>
#include "buffers.h"

char *make_buffer(size_t n)
{
    return (char *)malloc(n);
}

/* A fixed-size heap buffer, so the capacity is a compile-time constant that is
   nonetheless invisible from the function that writes into it. */
char *make_small_buffer(void)
{
    return (char *)malloc(16);
}
