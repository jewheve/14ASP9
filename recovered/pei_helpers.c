/* Independent reconstructions, scoped to the observed input contracts. */
typedef unsigned char u8;
typedef unsigned short u16;

/* Low byte of the PEI SPD address selection block, before the right shift. */
u8 spd_selector(u8 a, u8 b)
{
    if (a > 1) return 0;
    return (u8)(0xa0u + 2u*a + (b != 0 ? 4u : 0u));
}

/* Valid, readable PI HOB list only: each non-end record has positive
 * length, next header in bounds, and list terminates. Not a validator. */
const u8 *next_guid_hob(const u8 *p)
{
    for (;;) {
        u16 type = (u16)(p[0] | ((u16)p[1] << 8));
        if (type == 0xffff) return 0;
        if (type == 4) return p;
        p += (u16)(p[2] | ((u16)p[3] << 8));
    }
}
