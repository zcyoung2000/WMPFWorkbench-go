#ifndef WMPF_CORE_TELEMETRY_H
#define WMPF_CORE_TELEMETRY_H

#include "observer_probe.h"
#include <stdatomic.h>
#include <stdint.h>

/* Anonymous, unlinked, fixed-size scratch file; only this parent's inherited
 * descriptor 102 is mapped. No Mach service, shm namespace or new sandbox rule.
 * No pointers or schema-controlled sizes cross this parent/child boundary. */
enum { WMPF_TELEMETRY_FD = 102, WMPF_TELEMETRY_VERSION = 1 };
#define WMPF_TELEMETRY_MAGIC UINT64_C(0x574d50464a4e4c31)
typedef struct {
    uint64_t magic;
    uint32_t version;
    uint32_t bytes;
    _Atomic uint32_t attached;
    _Atomic uint32_t call_began;
    _Atomic uint32_t wrapper_returned;
    uint32_t wrapper_raw;
    uint64_t wrapper_monotonic_ns;
    WmpfObserverStore observer;
} WmpfCoreTelemetry;

/* Parent owns creation/destruction. Child only maps the inherited descriptor;
 * both mappings last through the whole observed process lifetime. */
int wmpf_telemetry_create(const char *profile_path, WmpfCoreTelemetry **mapping);
int wmpf_telemetry_attach(void);
void wmpf_telemetry_mark_begin(void);
void wmpf_telemetry_mark_wrapper(uint32_t raw, uint64_t monotonic_ns);
void wmpf_telemetry_print_after_reap(WmpfCoreTelemetry *mapping);

#endif
