#include "pei_core_ppi.h"
#include <string.h>

bool pei_core_locate_ppi_model(const struct pei_core_ppi_row *rows,
    size_t count, const uint8_t guid[16], uint32_t instance,
    uint32_t *descriptor, uint32_t *interface_value, uint32_t *status)
{
    if (!status || (count && (!rows || !guid)) || count > UINT32_MAX)
        return false;
    for (size_t i = 0; i < count; ++i) {
        if (memcmp(rows[i].guid, guid, sizeof rows[i].guid) != 0)
            continue;
        if (instance != 0) {
            --instance;
            continue;
        }
        /* Preserve the original output order, including aliased outputs. */
        if (descriptor)
            *descriptor = rows[i].descriptor;
        if (interface_value)
            *interface_value = rows[i].interface_value;
        *status = 0;
        return true;
    }
    *status = UINT32_C(0x8000000e);
    return true;
}
