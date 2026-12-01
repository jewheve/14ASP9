#include <stdint.h>

/* Convert a stable synthetic counter value to the EC's cached speed word. */
uint16_t model_ec_fan_speed(uint16_t counter)
{
    if (counter == 0)
        return 0;

    uint16_t speed = (uint16_t)(UINT32_C(2156250) / counter);
    return speed > 10000 ? 10000 : speed;
}
