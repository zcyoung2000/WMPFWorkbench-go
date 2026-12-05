#ifndef WMPF_CORE_CONTROL_H
#define WMPF_CORE_CONTROL_H
#include <stdint.h>
/* Own protocol only. FD 100 sends Begin, FD 101 receives Go AFTER the parent
 * arms its deadline. No target call is permitted if this handshake fails. */
int wmpf_core_observation_begin(void);
_Noreturn void wmpf_core_observation_wait(void);
uint64_t wmpf_core_monotonic_ns(void);
#endif
