/* A destination pointer moved before the start of its object. */
#include <string.h>

void write_before_the_object(const char *source)
{
    char buffer[16];
    char *cursor = buffer - 4;
    memcpy(cursor, source, 4);
}

void write_inside_after_offset(const char *source)
{
    char buffer[16];
    char *cursor = buffer + 4;
    memcpy(cursor, source, 4);
}
