#include "core_telemetry.h"

#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

_Static_assert(ATOMIC_LONG_LOCK_FREE == 2, "caller-site atomics must be lock-free");
_Static_assert(ATOMIC_INT_LOCK_FREE == 2, "journal atomics must be lock-free");
_Static_assert(sizeof(WmpfCoreTelemetry) < 512 * 1024, "journal must remain bounded");
_Static_assert(ATOMIC_POINTER_LOCK_FREE == 2, "journal pointer atomics must be lock-free");
static _Atomic(WmpfCoreTelemetry *) child_journal;
static atomic_uintptr_t bootstrap_return_site;

int wmpf_telemetry_create(const char *profile_path, WmpfCoreTelemetry **mapping) {
    char filename[4096];
    const int length = snprintf(filename, sizeof(filename), "%s.journal.XXXXXX", profile_path);
    if (length < 0 || (size_t)length >= sizeof(filename)) return -1;
    int descriptor = mkstemp(filename);
    if (descriptor < 0) return -1;
    /* Keep no pathname for target/other processes to reopen. FD possession
     * and the known fixed layout are the only authority used by this feature. */
    if (unlink(filename) != 0 ||
        fcntl(descriptor, F_SETFD, FD_CLOEXEC) != 0 ||
        ftruncate(descriptor, (off_t)sizeof(WmpfCoreTelemetry)) != 0) {
        close(descriptor);
        return -1;
    }
    void *address = mmap(NULL, sizeof(WmpfCoreTelemetry), PROT_READ | PROT_WRITE,
                         MAP_SHARED, descriptor, 0);
    if (address == MAP_FAILED) {
        close(descriptor);
        return -1;
    }
    WmpfCoreTelemetry *journal = address;
    memset(journal, 0, sizeof(*journal));
    journal->magic = WMPF_TELEMETRY_MAGIC;
    journal->version = WMPF_TELEMETRY_VERSION;
    journal->bytes = sizeof(*journal);
    atomic_init(&journal->attached, 0);
    atomic_init(&journal->call_began, 0);
    atomic_init(&journal->wrapper_returned, 0);
    atomic_init(&journal->bootstrap.armed, 0);
    atomic_init(&journal->bootstrap.state, 0);
    atomic_init(&journal->observer.reserved, 0);
    atomic_init(&journal->observer.overflow, 0);
    atomic_init(&journal->observer.stop_requested, 0);
    for (size_t i = 0; i < WMPF_OBSERVER_MAX_RECORDS; i++) {
        atomic_init(&journal->observer.records[i].published, 0);
    }
    *mapping = journal;
    return descriptor;
}

int wmpf_telemetry_attach(void) {
    struct stat status;
    if (fstat(WMPF_TELEMETRY_FD, &status) != 0 || !S_ISREG(status.st_mode) ||
        status.st_size != (off_t)sizeof(WmpfCoreTelemetry)) return 0;
    void *address = mmap(NULL, sizeof(WmpfCoreTelemetry), PROT_READ | PROT_WRITE,
                         MAP_SHARED, WMPF_TELEMETRY_FD, 0);
    if (address == MAP_FAILED) return 0;
    WmpfCoreTelemetry *journal = address;
    if (journal->magic != WMPF_TELEMETRY_MAGIC ||
        journal->version != WMPF_TELEMETRY_VERSION || journal->bytes != sizeof(*journal)) {
        (void)munmap(address, sizeof(WmpfCoreTelemetry));
        return 0;
    }
    child_journal = journal;
    wmpf_observer_use_store(&journal->observer);
    atomic_store_explicit(&journal->attached, 1, memory_order_release);
    return 1;
}

void wmpf_telemetry_mark_begin(void) {
    if (child_journal != NULL) {
        atomic_store_explicit(&child_journal->call_began, 1, memory_order_release);
    }
}

void wmpf_telemetry_mark_wrapper(uint32_t raw, uint64_t monotonic_ns) {
    if (child_journal == NULL) return;
    child_journal->wrapper_raw = raw;
    child_journal->wrapper_monotonic_ns = monotonic_ns;
    atomic_store_explicit(&child_journal->wrapper_returned, 1, memory_order_release);
}

int wmpf_telemetry_arm_bootstrap(uintptr_t return_site, uint32_t source) {
    if (return_site == 0 || child_journal == NULL ||
        (source != WMPF_BOOTSTRAP_ENGINE && source != WMPF_BOOTSTRAP_OWNED_FIXTURE) ||
        atomic_load_explicit(&child_journal->call_began, memory_order_acquire) != 1 ||
        atomic_load_explicit(&child_journal->bootstrap.armed, memory_order_relaxed) != 0) return 0;
    child_journal->bootstrap.source = source;
    child_journal->bootstrap.caller_rva = source == WMPF_BOOTSTRAP_ENGINE
                                            ? WMPF_BOOTSTRAP_CALLER_RVA : 0;
    atomic_store_explicit(&bootstrap_return_site, return_site, memory_order_relaxed);
    atomic_store_explicit(&child_journal->bootstrap.armed, 1, memory_order_release);
    return 1;
}

void wmpf_telemetry_record_bootstrap(uintptr_t return_site, uint32_t raw) {
    if (child_journal == NULL ||
        atomic_load_explicit(&child_journal->bootstrap.armed, memory_order_acquire) != 1 ||
        return_site != atomic_load_explicit(&bootstrap_return_site, memory_order_relaxed)) return;
    uint32_t expected = 0;
    if (!atomic_compare_exchange_strong_explicit(&child_journal->bootstrap.state,
            &expected, 1, memory_order_relaxed, memory_order_relaxed)) return;
    struct timespec now;
    const uint64_t ns = clock_gettime(CLOCK_MONOTONIC, &now) == 0
        ? (uint64_t)now.tv_sec * UINT64_C(1000000000) + (uint64_t)now.tv_nsec : 0;
    child_journal->bootstrap.raw32 = raw;
    child_journal->bootstrap.monotonic_ns = ns;
    atomic_store_explicit(&child_journal->bootstrap.state, 2, memory_order_release);
}

static void print_bootstrap_after_reap(const WmpfBootstrapTelemetry *sample) {
    const uint32_t armed = atomic_load_explicit(&sample->armed, memory_order_acquire);
    const uint32_t state = atomic_load_explicit(&sample->state, memory_order_acquire);
    if (armed == 0 && state == 0) {
        puts("parent_bootstrap_sample status=unarmed; raw32=unavailable");
        return;
    }
    if (armed != 1 || state > 2 ||
        (sample->source != WMPF_BOOTSTRAP_ENGINE && sample->source != WMPF_BOOTSTRAP_OWNED_FIXTURE) ||
        sample->caller_rva != (sample->source == WMPF_BOOTSTRAP_ENGINE ? WMPF_BOOTSTRAP_CALLER_RVA : 0)) {
        puts("parent_bootstrap_sample status=invalid; raw32=unavailable");
        return;
    }
    if (state != 2) {
        printf("parent_bootstrap_sample status=%s; raw32=unavailable\n",
               state == 1 ? "unpublished" : "absent");
        return;
    }
    printf("parent_bootstrap_sample status=published source=%s caller_rva=0x%" PRIx64
           " raw32=%" PRIu32 " signed32=%" PRId32 " monotonic_ns=%" PRIu64
           "; scalar_only=1\n",
           sample->source == WMPF_BOOTSTRAP_ENGINE ? "engine_return_site" : "owned_fixture",
           sample->caller_rva, sample->raw32, (int32_t)sample->raw32, sample->monotonic_ns);
}

void wmpf_telemetry_print_after_reap(WmpfCoreTelemetry *journal) {
    /* Child memory is untrusted even though the fixture/helper is ours.
     * Check fixed header and cap every record field before any output loop.
     * A killed writer may reserve a slot without publishing it: skip it. */
    if (journal->magic != WMPF_TELEMETRY_MAGIC ||
        journal->version != WMPF_TELEMETRY_VERSION || journal->bytes != sizeof(*journal)) {
        puts("parent_journal_invalid=1; no record interpretation");
        return;
    }
    const uint32_t attached = atomic_load_explicit(&journal->attached, memory_order_acquire);
    const uint32_t began = atomic_load_explicit(&journal->call_began, memory_order_acquire);
    const uint32_t returned = atomic_load_explicit(&journal->wrapper_returned, memory_order_acquire);
    printf("parent_journal source=post_reap bytes=%zu attached=%u call_began=%u wrapper_returned=%u\n",
           sizeof(*journal), attached == 1, began == 1, returned == 1);
    if (attached != 1) {
        puts("parent_journal_coverage=unattached; callbacks_not_observed");
        return;
    }
    if (returned == 1) {
        printf("parent_journal_wrapper_raw32=%" PRIu32 " signed32=%" PRId32
               " monotonic_ns=%" PRIu64 "; submission_only=1\n",
               journal->wrapper_raw, (int32_t)journal->wrapper_raw,
               journal->wrapper_monotonic_ns);
    }
    print_bootstrap_after_reap(&journal->bootstrap);
    wmpf_observer_use_store(&journal->observer);
    wmpf_observer_print_records();
    puts("parent_journal_coverage=published_records_only; no ready or total-callback-absence claim");
}
