#include <stdbool.h>
#include <stdint.h>
#include <string.h>

/* Model the observable outputs of APMF function 7 with a resolved APX7 hook.
 * The callers supply decoded input fields and simulated port state.
 */
void model_pmf7(bool hook_resolved, uint8_t mode, uint32_t index,
                uint8_t response[static 255], uint32_t *trace_value)
{
    if (!hook_resolved)
        return;

    *trace_value = UINT32_C(0xd6070000) | (index << 8) | mode;
    response[0] = 10;
    response[1] = 0;
    memset(response + 2, 0xff, 8);
}
