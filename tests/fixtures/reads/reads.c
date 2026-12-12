#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int bad_index(void)
{
    int a[10] = {0};
    return a[12];
}

void bad_bulk_source(char *out)
{
    char buf[16] = {0};
    memcpy(out, buf, 32);
}

char bad_heap(void)
{
    char *p = malloc(8);
    char c = p[8];
    free(p);
    return c;
}

int bad_pointer_arith(void)
{
    int arr[4] = {0};
    return *(arr + 5);
}

int bad_memcmp(const char *other)
{
    char key[16] = {0};
    return memcmp(key, other, 20);
}

void heartbleed(int fd, char *bp)
{
    unsigned char rec[64];
    unsigned short payload;
    if (read(fd, rec, sizeof rec) < 3) return;
    payload = (unsigned short)((rec[1] << 8) | rec[2]);
    memcpy(bp, rec + 3, payload);
}

int good_index(void)
{
    int a[10] = {0};
    return a[9];
}

int good_guarded(int i)
{
    int a[10] = {0};
    if (i < 0 || i >= 10) return -1;
    return a[i];
}

int good_loop(void)
{
    int a[10] = {0}, s = 0;
    for (int i = 0; i < 10; i++) s += a[i];
    return s;
}

void good_bulk_source(char *out)
{
    char buf[16] = {0};
    memcpy(out, buf, 16);
}

char good_heap(void)
{
    char *p = malloc(8);
    char c = p[7];
    free(p);
    return c;
}

size_t not_reads(void)
{
    int a[10] = {0};
    int *q = &a[10];
    int m[3][4] = {{0}};
    (void)q;
    return sizeof(a[100]) + (size_t)m[2][3];
}

/* a byte buffer with a length of its own, compared as a string: read up to a
   NUL nothing puts there */
struct blob { unsigned char *data; unsigned int size; };

int byte_strcmp(const struct blob *b)
{
    return strcmp((const char *) b->data, "magic") == 0;
}

typedef unsigned char u8;

int byte_strstr(const u8 *buf)
{
    return strstr((const char *) buf, "key") != NULL;
}

/* at most 4 bytes of an 8-byte array: in bounds */
int good_byte_strncmp(void)
{
    unsigned char tag[8] = {0};
    return strncmp((const char *) tag, "abcd", 4);
}

/* char strings are terminated where they are made: no read recorded */
int char_strcmp(const char *s)
{
    char name[16] = {0};
    return strcmp(name, s);
}

/* a project's own comparison macro: its string type, not recorded */
#define str_eq(a, b) (strcmp((const char *) (a), (const char *) (b)) == 0)

int macro_strcmp(const u8 *name)
{
    return str_eq(name, "key");
}
