#ifndef WMPF_OBSERVER_PROBE_H
#define WMPF_OBSERVER_PROBE_H

#include <stddef.h>
#include <stdint.h>
#include <stdatomic.h>

enum {
    WMPF_OBSERVER_MAX_RECORDS = 64,
    WMPF_OBSERVER_MAX_NAME_BYTES = 256,
    WMPF_OBSERVER_MAX_DATA_BYTES = 4096,
};

typedef enum {
    WMPF_OBSERVER_RECORD_CONNECTED = 1,
    WMPF_OBSERVER_RECORD_DISCONNECTED = 2,
    WMPF_OBSERVER_RECORD_EVENT_REJECTED = 3,
} WmpfObserverRecordKind;

typedef struct {
    uint64_t sequence;
    uint64_t monotonic_ns;
    uint64_t thread_id;
    uint32_t kind;
    uint32_t raw_id;
    uint32_t name_original_len;
    uint32_t name_copied_len;
    int32_t name_read_status;
    uint32_t data_original_len;
    uint32_t data_copied_len;
    int32_t data_read_status;
    uint8_t name_truncated;
    uint8_t data_truncated;
    uint8_t receiver_matches;
    uint8_t name[WMPF_OBSERVER_MAX_NAME_BYTES];
    uint8_t data[WMPF_OBSERVER_MAX_DATA_BYTES];
} WmpfObserverRecord;

/* Only POD values and lock-free publication words; safe to keep in the owned
 * parent's MAP_SHARED journal. Reader inspects it only after child wait/reap. */
typedef struct {
    _Atomic uint32_t published;
    WmpfObserverRecord value;
} WmpfObserverSlot;
typedef struct {
    _Atomic uint32_t reserved;
    _Atomic uint32_t overflow;
    _Atomic int stop_requested;
    WmpfObserverSlot records[WMPF_OBSERVER_MAX_RECORDS];
} WmpfObserverStore;

/* Switch only before callbacks start, or in parent after child is reaped. */
void wmpf_observer_use_store(WmpfObserverStore *store);

typedef struct {
    const uintptr_t *vtable;
} WmpfObserverReceiver;

extern const WmpfObserverReceiver wmpf_observer_receiver;

/* Raw arm64 ABI stubs. Their C declarations are intentionally minimal; the
 * native caller's private formal signatures are not guessed here. */
uint64_t wmpf_observer_slot0(void);
uintptr_t wmpf_observer_slot1(void);
uintptr_t wmpf_observer_slot2(void);
void wmpf_observer_slot3(void *receiver);
void wmpf_observer_slot4(void *receiver);
uint32_t wmpf_observer_slot5(void *receiver, const char *name, uint32_t raw_id,
                             const void *data, uint32_t data_len);

void wmpf_observer_record_connected(void *receiver);
void wmpf_observer_record_disconnected(void *receiver);
void wmpf_observer_record_rejected_event(void *receiver, const char *name,
                                         uint32_t raw_id, const void *data,
                                         uint32_t data_len);

void wmpf_observer_request_stop(void);
size_t wmpf_observer_reserved_count(void);
uint32_t wmpf_observer_overflow_count(void);
int wmpf_observer_copy_record(size_t index, WmpfObserverRecord *output);
void wmpf_observer_print_records(void);

/* Self-fixture helpers; reset is only valid before any callbacks are active. */
void wmpf_observer_reset_for_fixture(void);

#endif
