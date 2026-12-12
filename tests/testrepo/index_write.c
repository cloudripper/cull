/* Indexed stores: two with constant indices, one guarded by a runtime check. */
#include <stdlib.h>

void store_past_the_end(char value)
{
    char slots[10];
    slots[12] = value;
}

void store_at_the_last_slot(char value)
{
    char slots[10];
    slots[9] = value;
}

void store_at_a_checked_index(const char *text, char value)
{
    char slots[10];
    int index = atoi(text);
    if (index >= 0 && index < 10)
    {
        slots[index] = value;
    }
}
