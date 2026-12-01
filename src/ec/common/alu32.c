#include "recovered.h"

/* PSEC24WW common CODE helpers. R4..R7 are a big-endian word, R0..R3
 * the second word (or R0 the shift count). Model selected R registers,
 * accumulator and CY; AC, OV, parity, stack, interrupts and timing excluded. */
static uint32_t word(const uint8_t r[static 4])
{
    return ((uint32_t)r[0] << 24) | ((uint32_t)r[1] << 16) |
           ((uint32_t)r[2] << 8) | r[3];
}

static void store(uint8_t r[static 4], uint32_t v)
{
    for (unsigned i = 0; i < 4; ++i)
        r[i] = (uint8_t)(v >> (24 - 8 * i));
}

void ec_u32_add(struct ec_alu_state *s)
{
    uint64_t v = (uint64_t)word(s->r + 4) + word(s->r);
    store(s->r + 4, (uint32_t)v);
    s->a = s->r[4];
    s->cy = (uint8_t)(v >> 32);
}

void ec_u32_and(struct ec_alu_state *s)
{
    store(s->r + 4, word(s->r + 4) & word(s->r));
    s->a = s->r[4];
}

void ec_u32_or(struct ec_alu_state *s)
{
    store(s->r + 4, word(s->r + 4) | word(s->r));
    s->a = s->r[4];
}

void ec_u32_xor(struct ec_alu_state *s)
{
    store(s->r + 4, word(s->r + 4) ^ word(s->r));
    s->a = s->r[4];
}

void ec_u32_not(struct ec_alu_state *s)
{
    store(s->r + 4, ~word(s->r + 4));
}

void ec_u32_neg(struct ec_alu_state *s)
{
    uint32_t v = word(s->r + 4);
    store(s->r + 4, UINT32_C(0) - v);
    s->a = s->r[4];
    s->cy = v != 0;
}

void ec_u32_shr(struct ec_alu_state *s)
{
    unsigned n = s->r[0];
    uint32_t v = word(s->r + 4);
    s->a = 0;
    if (!n)
        return;
    s->cy = n <= 32 ? (uint8_t)((v >> (n - 1)) & 1u) : 0;
    store(s->r + 4, n < 32 ? v >> n : 0);
    s->a = s->r[7];
    s->r[0] = 0;
}

void ec_u32_shl(struct ec_alu_state *s)
{
    unsigned n = s->r[0];
    uint32_t v = word(s->r + 4);
    s->a = 0;
    if (!n)
        return;
    s->cy = n <= 32 ? (uint8_t)((v >> (32 - n)) & 1u) : 0;
    store(s->r + 4, n < 32 ? v << n : 0);
    s->a = s->r[4];
    s->r[0] = 0;
}
