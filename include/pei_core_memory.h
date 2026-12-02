#ifndef PEI_CORE_MEMORY_H
#define PEI_CORE_MEMORY_H
#include "pei_core_hob.h"

#define PEI_CORE_MEMORY_STATE_MIN 0x144u

struct pei_core_page_copy {
    bool requested;
    uint32_t source;
    uint32_t destination;
    uint32_t length;
};

/* Bounded ordinary-memory projections. State is the private-state base;
 * the original InstallPeiMemory receives a pointer four bytes into it.
 * The arena is disjoint from state. False denotes host fixture rejection,
 * not an original EFI status. No physical addresses are dereferenced. */
bool pei_core_install_memory_model(uint8_t *state, size_t state_bytes,
                                   uint64_t base, uint64_t length,
                                   uint32_t *status);
bool pei_core_migrate_pages_model(uint8_t *state, size_t state_bytes,
                                 struct pei_core_hob_arena *arena,
                                 uint8_t moved, struct pei_core_page_copy *copy);
#endif
