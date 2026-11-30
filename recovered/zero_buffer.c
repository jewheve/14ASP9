#include <stddef.h>
#include <stdint.h>

/* Independent implementation of observed ordinary-RAM postcondition.
 * Not an MMIO, fault-order, register-state or timing equivalent. */
void *zero_buffer(void *destination, size_t length)
{
    uint8_t *p = destination;
    for (size_t i = 0; i < length; ++i)
        p[i] = 0;
    return destination;
}
