#include <string.h>
#include <unistd.h>
#include "api.h"

static void copy_len(char *dst, const char *src, size_t len)
{
    memcpy(dst, src, len);
}

int reader(int fd)
{
    char hdr[4];
    char body[64];
    unsigned char n;
    if (read(fd, hdr, sizeof hdr) != 4) return -1;
    n = (unsigned char)hdr[0];
    copy_len(body, hdr, n);
    body[n] = 0;
    return 0;
}

int api_put(char *dst, const char *src, size_t n)
{
    char tmp[16];
    memcpy(tmp, src, n);
    dst[0] = tmp[0];
    return 0;
}
