/* Fixed-size destination, fixed-size copy: decided by arithmetic alone. */
#include <string.h>

void copy_into_small_buffer(const char *source)
{
    char buffer[10];
    memcpy(buffer, source, 20);
    buffer[9] = '\0';
}

void copy_into_matching_buffer(const char *source)
{
    char buffer[20];
    memcpy(buffer, source, 20);
    buffer[19] = '\0';
}
