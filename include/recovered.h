#ifndef RECOVERED_H
#define RECOVERED_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Host-side analysis interfaces, not vendor ABI declarations. */
void *zero_buffer(void *destination, size_t length);
void *move_buffer(void *destination, const void *source, size_t n);
int64_t compare_buffer(const void *left, const void *right, size_t n);
unsigned char spd_selector(unsigned char a, unsigned char b);
const unsigned char *next_guid_hob(const unsigned char *p);
uint32_t tmp_result(int ec_available, int mutex_exists, int sensor_exists, uint8_t raw);
uint32_t crt_result(uint8_t threshold);
typedef uint8_t (*recovered_read_mock)(void *, uint32_t, uint32_t *);
typedef void (*recovered_page_mock)(void *, uint32_t, uint32_t *);
uint32_t spd_read_model(uint8_t address, uint8_t *out, void *ctx,
                        recovered_read_mock read, recovered_page_mock page);
uint8_t guid_equal(const uint8_t input[16], const uint8_t reference[16]);
size_t spd_hob_payload(uint8_t *out, size_t capacity, uint8_t count,
                       const uint8_t rows[20]);
typedef uint64_t (*recovered_fan_byte_reader)(void *, uint16_t, uint16_t *);
uint64_t fan_read_model(void *ctx, recovered_fan_byte_reader read, uint16_t first,
                        uint16_t second, uint32_t mode, uint8_t selector, uint16_t *out);
void model_pmf7(bool hook_resolved, uint8_t mode, uint32_t index,
                uint8_t response[static 255], uint32_t *trace_value);
uint32_t model_spd_cache_location(const uint8_t *records, uint8_t count,
                                  uint8_t key_a, uint8_t key_b);

/* Offline services for well-formed HOB lists and mapped 512-byte cache entries.
 * The callbacks supply synthetic memory and device results. */
struct spd_cache_services {
    const uint8_t *(*hob_list)(void *);
    uint8_t (*get_count)(void *);
    recovered_read_mock read;
    recovered_page_mock page;
    const uint8_t *(*cache)(void *, uint32_t, size_t);
};
bool spd_cache_read_model(const struct spd_cache_services *services, void *ctx,
                          uint8_t address, uint8_t key_a, uint8_t key_b,
                          uint8_t out[static 512]);

/* The service context supplies a well-formed, writable HOB list with space
 * for the selected record result, including the original no-match index. */
struct spd_request_services {
    uint8_t *(*hob_list)(void *);
    uint8_t (*get_count)(void *);
    uint32_t (*locate_reader)(void *);
    uint8_t (*read_cache)(void *, uint8_t, uint8_t, uint8_t, uint8_t *);
    uint32_t (*read_device)(void *, uint8_t, uint8_t *);
};
uint32_t spd_read_request_model(const struct spd_request_services *services, void *ctx,
                               uint8_t key_a, uint8_t key_b, uint8_t out[static 512]);

void model_ec_fan_reply(uint16_t speed, uint8_t reply[static 2]);
uint16_t model_ec_fan_speed(uint16_t counter);

/* Original common CODE helper 0x6f91: R3, R2, R1 respectively.
 * A also holds the final byte on return. The host result is not an 8051 ABI. */
struct ec_code_pointer {
    uint8_t tag;
    uint8_t high;
    uint8_t low;
};
struct ec_code_pointer ec_code_pointer_load(const uint8_t code[static 65536], uint16_t dptr);

/* Selected 8051 register bank and accumulator/carry projection, not a CPU. */
struct ec_alu_state { uint8_t r[8], a, cy; };
void ec_u32_add(struct ec_alu_state *s);
void ec_u32_and(struct ec_alu_state *s);
void ec_u32_or(struct ec_alu_state *s);
void ec_u32_xor(struct ec_alu_state *s);
void ec_u32_not(struct ec_alu_state *s);
void ec_u32_neg(struct ec_alu_state *s);
void ec_u32_shr(struct ec_alu_state *s);
void ec_u32_shl(struct ec_alu_state *s);

#endif
