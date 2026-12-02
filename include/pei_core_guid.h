#ifndef PEI_CORE_GUID_H
#define PEI_CORE_GUID_H
#include "pei_core_hob.h"

/* Only AL is the original comparator's Boolean return value. */
bool pei_core_guid_equal_model(const uint8_t a[16], const uint8_t b[16]);
bool pei_core_find_guid_from_model(const struct pei_core_hob_arena *arena,
                                    uint32_t start, const uint8_t guid[16],
                                    uint32_t *address);
bool pei_core_find_guid_model(const struct pei_core_hob_arena *arena,
                               const uint8_t guid[16], uint32_t *address);
#endif
