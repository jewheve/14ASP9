#include <stdint.h>

/* Model the two reply bytes emitted for a supported fan channel.
 * The input is the already computed EC speed word. No I/O is performed.
 */
void model_ec_fan_reply(uint16_t speed, uint8_t reply[static 2])
{
    reply[0] = (uint8_t)speed;
    reply[1] = (uint8_t)(speed >> 8);
}
