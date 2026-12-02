#ifndef PEI_MEMORY_SELECTION_H
#define PEI_MEMORY_SELECTION_H

#include <stdbool.h>
#include <stdint.h>

struct pei_memory_range {
    uint64_t base;
    uint64_t length;
};

struct pei_memory_selection {
    struct pei_memory_range largest_low;
    /* High available, UMA, MMIO, and all other types, in that order. */
    uint8_t counts[4];
    struct pei_memory_range groups[4][8];
};

/* Complete HOB list containing the map. Non-high categories must fit their
 * eight-record input contract; excess high available ranges are ignored. */
void pei_memory_select_model(const uint8_t *hobs, struct pei_memory_selection *out);

/* A present memory-type HOB has complete records and a type-16 terminator
 * within the original 8-bit record-index range. */
uint32_t pei_memory_budget_model(const uint8_t *hobs, uint32_t boot_status,
                                 uint32_t boot_mode, bool *boot_mode_queried);

#endif
