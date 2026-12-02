#ifndef PEI_CORE_HOB_H
#define PEI_CORE_HOB_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Ordinary bounded host memory. Addresses are synthetic 32-bit values,
 * mapped into bytes, not dereferenced as machine physical pointers. */
struct pei_core_hob_arena {
    uint8_t *bytes;
    size_t capacity;
    uint32_t base;
    uint32_t list;
};
struct pei_core_hob_result {
    uint32_t status;
    uint32_t address;
};
/* False indicates invalid host bounds, not an original EFI status. */
bool pei_core_get_hob_list_model(const struct pei_core_hob_arena *arena,
                                 struct pei_core_hob_result *out);
bool pei_core_create_hob_model(struct pei_core_hob_arena *arena,
                               uint32_t type, uint32_t length,
                               struct pei_core_hob_result *out);
#endif
