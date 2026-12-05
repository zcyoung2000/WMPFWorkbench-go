#include "observer_probe.h"

#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int fail(const char *message) {
    fprintf(stderr, "observer ABI fixture failed: %s\n", message);
    return 1;
}

int main(void) {
    typedef uint64_t (*constant_slot_fn)(void *, const char *, uint32_t,
                                         const void *, uint32_t);
    typedef uintptr_t (*zero_slot_fn)(void);
    typedef void (*notification_slot_fn)(void *);
    typedef uint32_t (*event_slot_fn)(void *, const char *, uint32_t,
                                      const void *, uint32_t);
    union { uintptr_t address; constant_slot_fn call; } slot0 = {
        .address = wmpf_observer_receiver.vtable[0],
    };
    union { uintptr_t address; zero_slot_fn call; } slot1 = {
        .address = wmpf_observer_receiver.vtable[1],
    };
    union { uintptr_t address; zero_slot_fn call; } slot2 = {
        .address = wmpf_observer_receiver.vtable[2],
    };
    union { uintptr_t address; notification_slot_fn call; } slot3 = {
        .address = wmpf_observer_receiver.vtable[3],
    };
    union { uintptr_t address; notification_slot_fn call; } slot4 = {
        .address = wmpf_observer_receiver.vtable[4],
    };
    union { uintptr_t address; event_slot_fn call; } slot5 = {
        .address = wmpf_observer_receiver.vtable[5],
    };

    wmpf_observer_reset_for_fixture();
    const uint64_t slot0_result = slot0.call(
        (void *)&wmpf_observer_receiver, "ignored", UINT32_C(0xaabbccdd),
        (const void *)(uintptr_t)1, UINT32_MAX);
    if (slot0_result != UINT64_C(0x00000000ffffffff)) {
        return fail("slot 0 did not zero-extend w0=-1");
    }
    if (slot1.call() != 0 || slot2.call() != 0) {
        return fail("slot 1 or 2 did not return x0=0");
    }

    slot3.call((void *)&wmpf_observer_receiver);
    slot4.call((void *)&wmpf_observer_receiver);

    static const char event_name[] = "fixture_event";
    static const uint8_t payload[] = {0x00, 0x01, 0x7f, 0x80, 0xff};
    if (slot5.call((void *)&wmpf_observer_receiver, event_name,
                   UINT32_C(0xfedcba98), payload, sizeof(payload)) != 0) {
        return fail("event slot did not explicitly reject with w0=0");
    }

    WmpfObserverRecord record;
    if (!wmpf_observer_copy_record(0, &record) ||
        record.kind != WMPF_OBSERVER_RECORD_CONNECTED ||
        !wmpf_observer_copy_record(1, &record) ||
        record.kind != WMPF_OBSERVER_RECORD_DISCONNECTED) {
        return fail("notification slots did not record distinct event types");
    }
    if (!wmpf_observer_copy_record(2, &record) ||
        record.kind != WMPF_OBSERVER_RECORD_EVENT_REJECTED ||
        record.raw_id != UINT32_C(0xfedcba98) ||
        record.name_copied_len != sizeof(event_name) - 1 ||
        record.name_original_len != sizeof(event_name) - 1 ||
        record.name_read_status != KERN_SUCCESS ||
        memcmp(record.name, event_name, sizeof(event_name) - 1) != 0 ||
        record.data_original_len != sizeof(payload) ||
        record.data_copied_len != sizeof(payload) ||
        record.data_read_status != KERN_SUCCESS ||
        memcmp(record.data, payload, sizeof(payload)) != 0) {
        return fail("bounded event name/payload capture or raw ID was incorrect");
    }

    uint8_t large_payload[WMPF_OBSERVER_MAX_DATA_BYTES + 1];
    memset(large_payload, 0x5a, sizeof(large_payload));
    if (slot5.call((void *)&wmpf_observer_receiver, "long_payload", 7,
                   large_payload, sizeof(large_payload)) != 0 ||
        !wmpf_observer_copy_record(3, &record) ||
        record.data_original_len != sizeof(large_payload) ||
        record.data_copied_len != WMPF_OBSERVER_MAX_DATA_BYTES ||
        record.data_truncated != 1 ||
        record.data[WMPF_OBSERVER_MAX_DATA_BYTES - 1] != 0x5a) {
        fprintf(stderr, "payload fixture details: original=%u copied=%u status=%d truncated=%u last=%u\n",
                record.data_original_len, record.data_copied_len, record.data_read_status,
                record.data_truncated, record.data[WMPF_OBSERVER_MAX_DATA_BYTES - 1]);
        return fail("payload copy limit/truncation accounting was incorrect");
    }

    if (slot5.call((void *)&wmpf_observer_receiver, (const char *)(uintptr_t)1,
                   9, (const void *)(uintptr_t)1, 12) != 0 ||
        !wmpf_observer_copy_record(4, &record) ||
        record.name_read_status == KERN_SUCCESS ||
        record.data_read_status == KERN_SUCCESS ||
        record.data_copied_len != 0) {
        return fail("unreadable event pointers were not rejected safely");
    }

    for (size_t i = 0; i < 59; i++) {
        slot3.call((void *)&wmpf_observer_receiver);
    }
    slot3.call((void *)&wmpf_observer_receiver);
    if (wmpf_observer_reserved_count() != WMPF_OBSERVER_MAX_RECORDS ||
        wmpf_observer_overflow_count() != 1) {
        return fail("64-record cap or overflow accounting failed");
    }
    wmpf_observer_request_stop();
    slot3.call((void *)&wmpf_observer_receiver);
    if (wmpf_observer_reserved_count() != WMPF_OBSERVER_MAX_RECORDS ||
        wmpf_observer_overflow_count() != 1) {
        return fail("stop flag did not prevent new recorder entries");
    }

    puts("PASS: self-owned observer ABI fixture verified all six arm64 slots");
    puts("PASS: exact w0/x0 return effects and bounded nonblocking event recording verified");
    puts("PASS: payload cap, invalid pointer rejection, overflow cap, and stop gate verified");
    return 0;
}
