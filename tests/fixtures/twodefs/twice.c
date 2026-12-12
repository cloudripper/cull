/* One path built into two programs, as configure's conftest.c is: the
   function `probe` has a definition in each, at different lines. */
#include <stddef.h>

#ifdef PROBE_A
int probe(int *p, int i)
{
  char buf[4];
  int *q = NULL;
  buf[i] = 0;
  if (p)
    q = p;
  return *q + buf[0];
}
#else
/* the second program's probe, further down the same path */


int probe(int *p, int i)
{
  char tag[8];
  int *q = NULL;
  tag[i] = 0;
  if (!p)
    return 0;
  return *q + tag[0];
}
#endif
