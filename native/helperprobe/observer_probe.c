#include "observer_probe.h"

#include "memory_probe.h"

#include <inttypes.h>
#include <mach/mach.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

_Static_assert(ATOMIC_INT_LOCK_FREE == 2,
               "observer publication and signal flag require lock-free int atomics");

static WmpfObserverStore local_store;
static WmpfObserverStore *active_store = &local_store;
#define g_reserved_records (active_store->reserved)
#define g_overflow_records (active_store->overflow)
#define g_stop_requested (active_store->stop_requested)
#define g_records (active_store->records)

void wmpf_observer_use_store(WmpfObserverStore *store) {
    active_store = store == NULL ? &local_store : store;
}

static const uintptr_t g_observer_vtable[6] = {
    (uintptr_t)wmpf_observer_slot0,
    (uintptr_t)wmpf_observer_slot1,
    (uintptr_t)wmpf_observer_slot2,
    (uintptr_t)wmpf_observer_slot3,
    (uintptr_t)wmpf_observer_slot4,
    (uintptr_t)wmpf_observer_slot5,
};

const WmpfObserverReceiver wmpf_observer_receiver = {
    .vtable = g_observer_vtable,
};

static uint64_t monotonic_nanoseconds(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0 || now.tv_sec < 0 ||
        (uint64_t)now.tv_sec > UINT64_MAX / UINT64_C(1000000000)) {
        return 0;
    }
    return (uint64_t)now.tv_sec * UINT64_C(1000000000) +
           (uint64_t)now.tv_nsec;
}

static WmpfObserverSlot *reserve_record(uint32_t kind, const void *receiver) {
    if (atomic_load_explicit(&g_stop_requested, memory_order_relaxed) != 0) {
        return NULL;
    }
    const uint32_t index = atomic_fetch_add_explicit(&g_reserved_records, 1,
                                                     memory_order_relaxed);
    if (index >= WMPF_OBSERVER_MAX_RECORDS) {
        (void)atomic_fetch_add_explicit(&g_overflow_records, 1,
                                        memory_order_relaxed);
        return NULL;
    }

    WmpfObserverSlot *slot = &g_records[index];
    WmpfObserverRecord *record = &slot->value;
    memset(record, 0, sizeof(*record));
    record->sequence = (uint64_t)index + 1;
    record->monotonic_ns = monotonic_nanoseconds();
    (void)pthread_threadid_np(NULL, &record->thread_id);
    record->kind = kind;
    record->receiver_matches = receiver == &wmpf_observer_receiver;
    return slot;
}

static void publish_record(WmpfObserverSlot *slot) {
    atomic_store_explicit(&slot->published, 1, memory_order_release);
}

static void copy_name_bounded(WmpfObserverRecord *record, const char *source) {
    uint8_t temporary[WMPF_OBSERVER_MAX_NAME_BYTES];
    if (source == NULL || (uintptr_t)source > UINTPTR_MAX - sizeof(temporary)) {
        record->name_read_status = KERN_INVALID_ARGUMENT;
        return;
    }

    vm_prot_t protection = 0;
    kern_return_t status = wmpf_read_bytes(source, temporary, sizeof(temporary),
                                           &protection);
    if (status == KERN_SUCCESS && (protection & VM_PROT_READ) != 0) {
        const uint8_t *terminator = memchr(temporary, 0, sizeof(temporary));
        const size_t length = terminator == NULL
                                  ? sizeof(temporary)
                                  : (size_t)(terminator - temporary);
        memcpy(record->name, temporary, length);
        record->name_copied_len = (uint32_t)length;
        record->name_original_len = (uint32_t)length;
        record->name_truncated = terminator == NULL;
        record->name_read_status = KERN_SUCCESS;
        return;
    }

    /* A valid short name can straddle a readable-region boundary. Fall back to
     * checked single-byte reads; never dereference an unvalidated target byte. */
    record->name_read_status = status;
    for (size_t i = 0; i < sizeof(record->name); i++) {
        uint8_t byte = 0;
        status = wmpf_read_u8((const uint8_t *)source + i, &byte, NULL);
        if (status != KERN_SUCCESS) {
            record->name_read_status = status;
            record->name_original_len = (uint32_t)i;
            record->name_truncated = 1;
            return;
        }
        if (byte == 0) {
            record->name_original_len = (uint32_t)i;
            record->name_read_status = KERN_SUCCESS;
            return;
        }
        record->name[i] = byte;
        record->name_copied_len = (uint32_t)(i + 1);
    }
    record->name_original_len = WMPF_OBSERVER_MAX_NAME_BYTES;
    record->name_truncated = 1;
    record->name_read_status = KERN_SUCCESS;
}

static void copy_payload_bounded(WmpfObserverRecord *record, const void *source,
                                 uint32_t byte_count) {
    record->data_original_len = byte_count;
    const uint32_t length = byte_count > WMPF_OBSERVER_MAX_DATA_BYTES
                                ? WMPF_OBSERVER_MAX_DATA_BYTES
                                : byte_count;
    if (length == 0) {
        record->data_read_status = KERN_SUCCESS;
        return;
    }
    if (source == NULL) {
        record->data_read_status = KERN_INVALID_ARGUMENT;
        record->data_truncated = 1;
        return;
    }

    /* The owned POD store may straddle Mach VM subregions (e.g. __bss's
     * file-backed/zero-fill boundary). Validate/copy borrowed bytes into an
     * owned stack buffer, then memcpy into the known fixed writable store. */
    uint8_t temporary[WMPF_OBSERVER_MAX_DATA_BYTES];
    vm_prot_t protection = 0;
    const kern_return_t status = wmpf_read_bytes(source, temporary, length,
                                                 &protection);
    record->data_read_status = status;
    if (status == KERN_SUCCESS && (protection & VM_PROT_READ) != 0) {
        memcpy(record->data, temporary, length);
        record->data_copied_len = length;
        record->data_truncated = byte_count > length;
    } else {
        memset(record->data, 0, length);
        record->data_truncated = 1;
    }
}

void wmpf_observer_record_connected(void *receiver) {
    WmpfObserverSlot *slot = reserve_record(WMPF_OBSERVER_RECORD_CONNECTED, receiver);
    if (slot != NULL) {
        publish_record(slot);
    }
}

void wmpf_observer_record_disconnected(void *receiver) {
    WmpfObserverSlot *slot = reserve_record(WMPF_OBSERVER_RECORD_DISCONNECTED, receiver);
    if (slot != NULL) {
        publish_record(slot);
    }
}

void wmpf_observer_record_rejected_event(void *receiver, const char *name,
                                         uint32_t raw_id, const void *data,
                                         uint32_t data_len) {
    WmpfObserverSlot *slot = reserve_record(WMPF_OBSERVER_RECORD_EVENT_REJECTED, receiver);
    if (slot == NULL) {
        return;
    }
    slot->value.raw_id = raw_id;
    copy_name_bounded(&slot->value, name);
    copy_payload_bounded(&slot->value, data, data_len);
    publish_record(slot);
}

void wmpf_observer_request_stop(void) {
    atomic_store_explicit(&g_stop_requested, 1, memory_order_relaxed);
}

size_t wmpf_observer_reserved_count(void) {
    const uint32_t count = atomic_load_explicit(&g_reserved_records,
                                                memory_order_acquire);
    return count > WMPF_OBSERVER_MAX_RECORDS ? WMPF_OBSERVER_MAX_RECORDS : count;
}

uint32_t wmpf_observer_overflow_count(void) {
    return atomic_load_explicit(&g_overflow_records, memory_order_relaxed);
}

int wmpf_observer_copy_record(size_t index, WmpfObserverRecord *output) {
    if (index >= WMPF_OBSERVER_MAX_RECORDS || output == NULL ||
        atomic_load_explicit(&g_records[index].published,
                             memory_order_acquire) != 1) {
        return 0;
    }
    memcpy(output, &g_records[index].value, sizeof(*output));
    return output->name_copied_len <= WMPF_OBSERVER_MAX_NAME_BYTES &&
           output->data_copied_len <= WMPF_OBSERVER_MAX_DATA_BYTES &&
           output->kind >= WMPF_OBSERVER_RECORD_CONNECTED &&
           output->kind <= WMPF_OBSERVER_RECORD_EVENT_REJECTED;
}

static void print_escaped_name(const WmpfObserverRecord *record) {
    putchar('"');
    for (uint32_t i = 0; i < record->name_copied_len; i++) {
        const uint8_t byte = record->name[i];
        if (byte >= 0x20 && byte <= 0x7e && byte != '"' && byte != '\\') {
            putchar((int)byte);
        } else {
            printf("\\x%02x", byte);
        }
    }
    putchar('"');
}

void wmpf_observer_print_records(void) {
    const size_t count = wmpf_observer_reserved_count();
    size_t printed = 0;
    for (size_t i = 0; i < count; i++) {
        WmpfObserverRecord record;
        if (!wmpf_observer_copy_record(i, &record)) {
            printf("observer_record_unavailable index=%zu; incomplete_or_invalid=1\n", i);
            continue;
        }
        printed++;
        if (!record.receiver_matches) {
            printf("observer_unexpected_receiver seq=%" PRIu64 "; internals_not_read=1\n", record.sequence);
        }
        if (record.kind == WMPF_OBSERVER_RECORD_CONNECTED) {
            printf("handler_notify_18_channel_connected seq=%" PRIu64
                   " monotonic_ns=%" PRIu64 " thread_id=%" PRIu64 "\n",
                   record.sequence, record.monotonic_ns, record.thread_id);
        } else if (record.kind == WMPF_OBSERVER_RECORD_DISCONNECTED) {
            printf("handler_notify_20_service_disconnected seq=%" PRIu64
                   " monotonic_ns=%" PRIu64 " thread_id=%" PRIu64 "\n",
                   record.sequence, record.monotonic_ns, record.thread_id);
        } else if (record.kind == WMPF_OBSERVER_RECORD_EVENT_REJECTED) {
            printf("handler_event_rejected_raw_id=0x%08" PRIx32
                   " seq=%" PRIu64 " monotonic_ns=%" PRIu64
                   " thread_id=%" PRIu64 " name_len=%" PRIu32 "/%" PRIu32
                   " name_status=%" PRId32 " name=",
                   record.raw_id, record.sequence, record.monotonic_ns,
                   record.thread_id, record.name_copied_len,
                   record.name_original_len, record.name_read_status);
            print_escaped_name(&record);
            printf(" payload_len=%" PRIu32 "/%" PRIu32
                   " payload_status=%" PRId32 " name_truncated=%u"
                   " payload_truncated=%u\n",
                   record.data_copied_len, record.data_original_len,
                   record.data_read_status, (unsigned)record.name_truncated,
                   (unsigned)record.data_truncated);
        }
    }
    printf("observer_record_summary reserved=%zu published=%zu overflow=%" PRIu32
           " payload_bytes_disclosed=0\n",
           count, printed, wmpf_observer_overflow_count());
}

void wmpf_observer_reset_for_fixture(void) {
    atomic_store_explicit(&g_reserved_records, 0, memory_order_relaxed);
    atomic_store_explicit(&g_overflow_records, 0, memory_order_relaxed);
    atomic_store_explicit(&g_stop_requested, 0, memory_order_relaxed);
    for (size_t i = 0; i < WMPF_OBSERVER_MAX_RECORDS; i++) {
        memset(&g_records[i].value, 0, sizeof(g_records[i].value));
        atomic_store_explicit(&g_records[i].published, 0, memory_order_relaxed);
    }
}
