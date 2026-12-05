#ifndef WMPF_CORE_TELEMETRY_H
#define WMPF_CORE_TELEMETRY_H

#include "observer_probe.h"
#include <stdatomic.h>
#include <stdint.h>

/* Anonymous, unlinked, fixed-size scratch file; only this parent's inherited
 * descriptor 102 is mapped. No Mach service, shm namespace or new sandbox rule.
 * No pointers or schema-controlled sizes cross this parent/child boundary. */
enum { WMPF_TELEMETRY_FD = 102, WMPF_TELEMETRY_VERSION = 2 };
enum { WMPF_BOOTSTRAP_ENGINE = 1, WMPF_BOOTSTRAP_OWNED_FIXTURE = 2 };
#define WMPF_BOOTSTRAP_CALLER_RVA UINT64_C(0x2bb73ac)
typedef struct {
    _Atomic uint32_t armed;
    _Atomic uint32_t state; /* 0 absent, 1 reserved, 2 release-published */
    uint32_t source;
    uint32_t raw32;
    uint64_t caller_rva; /* constant provenance, never a runtime pointer */
    uint64_t monotonic_ns;
} WmpfBootstrapTelemetry;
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
    WmpfBootstrapTelemetry bootstrap;
    WmpfObserverStore observer;
} WmpfCoreTelemetry;

/* Parent owns creation/destruction. Child only maps the inherited descriptor;
 * both mappings last through the whole observed process lifetime. */
int wmpf_telemetry_create(const char *profile_path, WmpfCoreTelemetry **mapping);
int wmpf_telemetry_attach(void);
void wmpf_telemetry_mark_begin(void);
void wmpf_telemetry_mark_wrapper(uint32_t raw, uint64_t monotonic_ns);
/* Caller address is configured only after main-thread image/fingerprint checks
 * and Begin/Go. It stays private to this helper, outside the shared journal. */
int wmpf_telemetry_arm_bootstrap(uintptr_t return_site, uint32_t source);
void wmpf_telemetry_record_bootstrap(uintptr_t return_site, uint32_t raw);
void wmpf_telemetry_print_after_reap(WmpfCoreTelemetry *mapping);

#endif
