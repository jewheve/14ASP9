#include <stdint.h>
/* Pure arithmetic model: does not read EC, acquire locks or implement protection. */
uint32_t tmp_result(int ec_available, int mutex_exists, int sensor_exists, uint8_t raw)
{
    if (ec_available && mutex_exists && sensor_exists)
        return 2732u + 10u * raw;
    return 2932u;
}
uint32_t crt_result(uint8_t threshold)
{
    return 2732u + 10u * threshold;
}
