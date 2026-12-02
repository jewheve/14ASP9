#ifndef APOB_MEMORY_MAP_H
#define APOB_MEMORY_MAP_H

#include <stddef.h>
#include <stdint.h>

/* Offline services. The HOB list must terminate, and the mapped APOB contains
 * bounded, complete records with positive record lengths. Successful
 * allocations provide distinct, writable host memory of the requested size. */
struct apob_map_services {
    const uint8_t *(*hob_list)(void *context);
    const uint8_t *(*map_apob)(void *context, uint32_t address);
    uint32_t (*allocate)(void *context, size_t size, uint8_t **buffer);
    void (*diagnostic)(void *context, uint32_t code);
};

uint32_t apob_memory_map_model(const struct apob_map_services *services, void *context,
                               uint32_t *state, uint32_t *count, uint64_t *field,
                               const uint8_t **records);

#endif
