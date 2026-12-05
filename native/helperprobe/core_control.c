#include "core_control.h"
#include "core_telemetry.h"
#include "observer_probe.h"
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

static _Atomic int cutoff_received;
_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "signal flag must be lock-free");
static void cutoff(int number) {
    (void)number;
    atomic_store_explicit(&cutoff_received, 1, memory_order_relaxed);
    wmpf_observer_request_stop();
}
uint64_t wmpf_core_monotonic_ns(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 0;
    return (uint64_t)now.tv_sec * UINT64_C(1000000000) + (uint64_t)now.tv_nsec;
}
static void *record_at_cutoff(void *unused) {
    (void)unused;
    while (!atomic_load_explicit(&cutoff_received, memory_order_relaxed)) {
        const struct timespec tick = {.tv_sec = 0, .tv_nsec = 10000000};
        (void)nanosleep(&tick, NULL);
    }
    /* Callbacks never write a pipe or wait for target progress. Only this own
     * logger prints, to the regular log file inherited from the parent. */
    wmpf_observer_print_records();
    puts("observer_cutoff_snapshot=printed; no ready or first-screen claim");
    fflush(stdout);
    return NULL;
}
int wmpf_core_observation_begin(void) {
    /* Fail closed before Begin/Go if the parent-owned journal cannot be used. */
    if (!wmpf_telemetry_attach()) return 0;
    struct sigaction action = {0};
    action.sa_handler = cutoff;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGTERM, &action, NULL) != 0) return 0;
    pthread_t logger;
    if (pthread_create(&logger, NULL, record_at_cutoff, NULL) != 0) return 0;
    /* Process-lifetime observer/logger; no join/destructor/online cleanup. */
    if (write(100, "B", 1) != 1) return 0;
    char go = 0;
    if (read(101, &go, 1) != 1 || go != 'G' ||
        atomic_load_explicit(&cutoff_received, memory_order_relaxed)) return 0;
    wmpf_telemetry_mark_begin();
    printf("core_call_begin monotonic_ns=%llu\n",
           (unsigned long long)wmpf_core_monotonic_ns());
    fflush(stdout);
    return 1;
}
_Noreturn void wmpf_core_observation_wait(void) {
    for (;;) pause(); /* Never exit main/dlclose while target work may be live. */
}
