/*
 * unpack: a deliberately vulnerable toy archive extractor.
 *
 * It exists so that a first `cull scan` has something to find. Do not use it
 * for anything else. It carries one instance of each bug class the example
 * pack looks for:
 *
 *   1. a memory copy whose length comes from the archive and is never
 *      checked against the destination (read_entry);
 *   2. an entry count from the archive multiplied into an allocation size
 *      that can overflow (read_index);
 *   3. an entry name from the archive used as a file path, so `../` escapes
 *      the output directory (extract_entry).
 *
 * Archive format (little endian):
 *   u32 count, then count records of { u16 name_len, name, u16 data_len, data }
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct entry {
    char name[64];
    unsigned char data[256];
    size_t data_len;
};

static unsigned read_u16(FILE *f)
{
    unsigned char b[2];
    if (fread(b, 1, 2, f) != 2)
        return 0;
    return b[0] | (b[1] << 8);
}

static uint32_t read_u32(FILE *f)
{
    unsigned char b[4];
    if (fread(b, 1, 4, f) != 4)
        return 0;
    return (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) |
           ((uint32_t)b[3] << 24);
}

/* Bug 1: data_len comes from the file and is never compared with sizeof data. */
static int read_entry(FILE *f, struct entry *e)
{
    unsigned char scratch[4096];
    unsigned name_len = read_u16(f);

    if (name_len >= sizeof e->name)
        return -1;
    if (fread(e->name, 1, name_len, f) != name_len)
        return -1;
    e->name[name_len] = '\0';

    unsigned data_len = read_u16(f);
    if (fread(scratch, 1, sizeof scratch, f) == 0)
        return -1;
    memcpy(e->data, scratch, data_len);
    e->data_len = data_len;
    return 0;
}

/* Bug 2: count * sizeof(struct entry) wraps on a 32-bit size_t. */
static struct entry *read_index(FILE *f, uint32_t *count_out)
{
    uint32_t count = read_u32(f);
    struct entry *entries = malloc(count * sizeof(struct entry));
    if (entries == NULL)
        return NULL;
    for (uint32_t i = 0; i < count; i++) {
        if (read_entry(f, &entries[i]) != 0) {
            free(entries);
            return NULL;
        }
    }
    *count_out = count;
    return entries;
}

/* Bug 3: the entry's name is joined to the output directory as it is. */
static int extract_entry(const char *outdir, const struct entry *e)
{
    char path[512];
    snprintf(path, sizeof path, "%s/%s", outdir, e->name);
    FILE *out = fopen(path, "wb");
    if (out == NULL)
        return -1;
    fwrite(e->data, 1, e->data_len, out);
    fclose(out);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: %s ARCHIVE OUTDIR\n", argv[0]);
        return 2;
    }
    FILE *f = fopen(argv[1], "rb");
    if (f == NULL)
        return 1;
    uint32_t count = 0;
    struct entry *entries = read_index(f, &count);
    fclose(f);
    if (entries == NULL)
        return 1;
    for (uint32_t i = 0; i < count; i++)
        extract_entry(argv[2], &entries[i]);
    free(entries);
    return 0;
}
