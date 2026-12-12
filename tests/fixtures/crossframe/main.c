/* The driver, and case 2: a local array whose capacity IS in this frame, which
   is the case the tree-sitter walker already handles. It is here as a control:
   the allocation provenance for it must come back same_function true. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "buffers.h"

char *make_small_buffer(void);

/* Case 1: untrusted length, buffer allocated in another file. */
void case_cross_file(const char *src)
{
    char *dst = make_buffer(32);
    size_t n = (size_t)atoi(getenv("CULL_FIXTURE_N") ? getenv("CULL_FIXTURE_N") : "0");
    copy_into(dst, src, n);
    free(dst);
}

/* Case 2: the control. Everything is in this frame. */
void case_same_frame(void)
{
    char buf[64];
    char input[128];
    ssize_t got = read(0, input, sizeof(input) - 1);
    if (got > 0) {
        input[got] = '\0';
        strcpy(buf, input);
    }
}

/* Case 3: an untrusted index, stored through a function in another file. */
void case_cross_file_index(void)
{
    char *dst = make_small_buffer();
    int index = atoi(getenv("CULL_FIXTURE_I") ? getenv("CULL_FIXTURE_I") : "0");
    store_at(dst, index, 'x');
    free(dst);
}

int main(int argc, char **argv)
{
    if (argc > 1)
        case_cross_file(argv[1]);
    case_same_frame();
    case_cross_file_index();
    return 0;
}
