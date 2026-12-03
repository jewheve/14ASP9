#ifndef PEI_CORE_PPI_H
#define PEI_CORE_PPI_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Ordinary, bounded host-side descriptor projection. Numeric addresses
 * are opaque 32-bit fixture tokens, never host or hardware pointers. */
struct pei_core_ppi_row {
    uint8_t guid[16];
    uint32_t descriptor, interface_value;
};
bool pei_core_locate_ppi_model(const struct pei_core_ppi_row *rows,
    size_t count, const uint8_t guid[16], uint32_t instance,
    uint32_t *descriptor, uint32_t *interface_value, uint32_t *status);
#endif
