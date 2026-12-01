#include "apob_hob.h"

/* Host projection of binary RVA 0x14d9 to 0x15fd with a stable APOB header and
 * simulated services. The original uses the low address half for header reads. */
struct apob_handoff apob_hob_model(bool found, uint64_t address, uint32_t signature,
                                 uint32_t size, bool guid_hob_available)
{
    struct apob_handoff handoff = {0};

    if (!found || signature != UINT32_C(0x424f5041))
        return handoff;

    if (size == 0) {
        handoff.diagnostic = UINT32_C(0x20320302);
        return handoff;
    }
    if (size == UINT32_MAX) {
        handoff.diagnostic = UINT32_C(0x20320303);
        return handoff;
    }

    handoff.address = address;
    handoff.size = size;
    handoff.request_guid_hob = true;
    handoff.copy_guid_payload = guid_hob_available;

    /* The type-2 request proceeds even when the GUID HOB allocation fails.
     * The original rounds with 32-bit arithmetic before zero-extending. */
    handoff.allocation_size = (size + UINT32_C(0xfff)) & UINT32_C(0xfffff000);
    handoff.request_allocation_hob = true;
    return handoff;
}
