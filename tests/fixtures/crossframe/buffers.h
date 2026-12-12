#ifndef CULL_FIXTURE_BUFFERS_H
#define CULL_FIXTURE_BUFFERS_H

#include <stddef.h>

char *make_buffer(size_t n);
void copy_into(char *dst, const char *src, size_t n);
void store_at(char *dst, int index, char value);

#endif
