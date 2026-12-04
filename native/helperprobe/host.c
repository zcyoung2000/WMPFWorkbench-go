#include "fixture.h"
#include "activity_probe.h"
#include "memory_probe.h"
#include <dlfcn.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <mach/mach_init.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>

static int validate_probe_rejections(void) {
    vm_prot_t protection = 0;
    uintptr_t sample = 0;
    uintptr_t too_many[17] = {0};
    const kern_return_t null_status =
        wmpf_query_readable_region(NULL, 1, &protection);
    const kern_return_t zero_status =
        wmpf_query_readable_region(&sample, 0, &protection);
    const kern_return_t null_protection_status =
        wmpf_query_readable_region(&sample, 1, NULL);
    const kern_return_t overflow_status =
        wmpf_query_readable_region((const void *)(UINTPTR_MAX - 3), 8,
                                   &protection);
    const kern_return_t alignment_status =
        wmpf_read_pointer_word((const void *)((uintptr_t)&sample + 1), &sample,
                               &protection);
    const kern_return_t output_alignment_status =
        wmpf_read_pointer_word(&sample,
                               (uintptr_t *)((uintptr_t)&sample + 1),
                               &protection);
    const kern_return_t limit_status =
        wmpf_read_pointer_array(&sample, too_many, 17, &protection);
    const kern_return_t array_null_status =
        wmpf_read_pointer_array(NULL, too_many, 1, &protection);
    const kern_return_t array_zero_status =
        wmpf_read_pointer_array(&sample, too_many, 0, &protection);
    const kern_return_t array_overflow_status =
        wmpf_read_pointer_array((const void *)(UINTPTR_MAX - 7), too_many, 2,
                                &protection);
    int valid = null_status == KERN_INVALID_ARGUMENT &&
                zero_status == KERN_INVALID_ARGUMENT &&
                null_protection_status == KERN_INVALID_ARGUMENT &&
                overflow_status == KERN_INVALID_ADDRESS &&
                alignment_status == KERN_INVALID_ARGUMENT &&
                output_alignment_status == KERN_INVALID_ARGUMENT &&
                limit_status == KERN_INVALID_ARGUMENT &&
                array_null_status == KERN_INVALID_ARGUMENT &&
                array_zero_status == KERN_INVALID_ARGUMENT &&
                array_overflow_status == KERN_INVALID_ADDRESS;

    const size_t page_size = (size_t)vm_page_size;
    if (page_size < sizeof(uintptr_t) || page_size > SIZE_MAX / 2) {
        fprintf(stderr, "probe rejection test has invalid Mach page size: %zu\n", page_size);
        return 0;
    }
    const size_t bytes = page_size * 2;
    char *pages = mmap(NULL, bytes, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANON, -1, 0);
    if (pages == MAP_FAILED) {
        fprintf(stderr, "probe rejection test mmap failed: errno=%d\n", errno);
        return 0;
    }
    kern_return_t protected_status = KERN_FAILURE;
    kern_return_t crossing_status = KERN_FAILURE;
    kern_return_t valid_destination_status =
        wmpf_read_pointer_word(&sample, (uintptr_t *)pages, &protection);
    kern_return_t readonly_destination_status = KERN_FAILURE;
    kern_return_t crossing_destination_status = KERN_FAILURE;
    if (mprotect(pages + page_size, page_size, PROT_NONE) == 0 &&
        mprotect(pages, page_size, PROT_READ) == 0) {
        uintptr_t crossing[2] = {0};
        const void *boundary = pages + page_size - sizeof(uintptr_t);
        protected_status = wmpf_query_readable_region(pages + page_size, 1,
                                                      &protection);
        crossing_status = wmpf_read_pointer_array(boundary, crossing, 2,
                                                  &protection);
        readonly_destination_status =
            wmpf_read_pointer_word(&sample, (uintptr_t *)pages, &protection);
        crossing_destination_status =
            wmpf_read_pointer_array(&sample, (uintptr_t *)boundary, 2,
                                    &protection);
    } else {
        fprintf(stderr, "probe rejection test mprotect failed: errno=%d\n", errno);
        valid = 0;
    }
    (void)munmap(pages, bytes);
    if (protected_status != KERN_PROTECTION_FAILURE ||
        crossing_status != KERN_INVALID_ADDRESS ||
        valid_destination_status != KERN_SUCCESS ||
        readonly_destination_status != KERN_PROTECTION_FAILURE ||
        crossing_destination_status != KERN_INVALID_ADDRESS) {
        valid = 0;
    }
    if (!valid) {
        fprintf(stderr,
                "probe rejection status: null=%d zero=%d null-protection=%d overflow=%d "
                "unaligned=%d output-unaligned=%d count=%d array-null=%d array-zero=%d "
                "array-overflow=%d protected=%d cross-source=%d valid-output=%d "
                "readonly-output=%d cross-output=%d\n",
                null_status, zero_status, null_protection_status, overflow_status,
                alignment_status, output_alignment_status, limit_status,
                array_null_status, array_zero_status, array_overflow_status,
                protected_status, crossing_status, valid_destination_status,
                readonly_destination_status, crossing_destination_status);
    }
    return valid;
}

static int validate_fixture_contract(void *handle, void *reference_symbol) {
    void *version_symbol;
    void *xweb_symbol;
    void *query_symbol;
    void *secondary_symbol;
    void *(*get_contract_object)(void);
    union {
        void *symbol;
        uint32_t (*call)(void);
    } version_entry;
    union {
        void *symbol;
        uint32_t (*call)(void);
    } xweb_entry;
    union {
        uintptr_t address;
        int32_t (*call)(void *, const char *, void *);
    } query_entry;
    uintptr_t address_points[2] = {0, 0};
    uintptr_t primary_entry = 0;
    uintptr_t secondary_entry = 0;
    uintptr_t secondary_metadata[2] = {0, 0};
    vm_prot_t object_protection = 0;
    vm_prot_t primary_protection = 0;
    vm_prot_t secondary_protection = 0;
    vm_prot_t metadata_protection = 0;
    kern_return_t object_status;
    kern_return_t primary_status;
    kern_return_t secondary_status;
    kern_return_t metadata_status = KERN_FAILURE;
    Dl_info reference_image;
    Dl_info primary_image;
    Dl_info secondary_image;
    int primary_same_image = 0;
    int secondary_same_image = 0;
    uint32_t version;
    uint32_t xweb_version;
    int32_t query_result;

    dlerror();
    version_symbol = dlsym(handle, "wmpf_fixture_applet_version");
    if (version_symbol == NULL || dlerror() != NULL) {
        fprintf(stderr, "fixture contract symbol lookup failed: applet version\n");
        return 0;
    }
    dlerror();
    xweb_symbol = dlsym(handle, "wmpf_fixture_xweb_version");
    if (xweb_symbol == NULL || dlerror() != NULL) {
        fprintf(stderr, "fixture contract symbol lookup failed: xweb version\n");
        return 0;
    }
    dlerror();
    query_symbol = dlsym(handle, "wmpf_fixture_query_interface");
    if (query_symbol == NULL || dlerror() != NULL) {
        fprintf(stderr, "fixture contract symbol lookup failed: QueryInterface\n");
        return 0;
    }
    dlerror();
    secondary_symbol = dlsym(handle, "wmpf_fixture_secondary_entry");
    if (secondary_symbol == NULL || dlerror() != NULL) {
        fprintf(stderr, "fixture contract symbol lookup failed: secondary entry\n");
        return 0;
    }
    dlerror();
    *(void **)(&get_contract_object) = dlsym(handle, "wmpf_fixture_contract_object");
    if (get_contract_object == NULL || dlerror() != NULL) {
        fprintf(stderr, "fixture contract symbol lookup failed: contract object\n");
        return 0;
    }

    version_entry.symbol = version_symbol;
    xweb_entry.symbol = xweb_symbol;
    version = version_entry.call();
    xweb_version = xweb_entry.call();
    void *contract_object = get_contract_object();
    object_status = wmpf_read_pointer_array(contract_object, address_points, 2,
                                             &object_protection);
    primary_status = KERN_FAILURE;
    secondary_status = KERN_FAILURE;
    if (object_status == KERN_SUCCESS && address_points[0] != 0 &&
        address_points[1] != 0) {
        primary_status = wmpf_read_pointer_array((const void *)address_points[0],
                                                 &primary_entry, 1,
                                                 &primary_protection);
        secondary_status = wmpf_read_pointer_array((const void *)address_points[1],
                                                   &secondary_entry, 1,
                                                   &secondary_protection);
        if (secondary_status == KERN_SUCCESS &&
            address_points[1] >= 2 * sizeof(uintptr_t)) {
            metadata_status = wmpf_read_pointer_array(
                (const void *)(address_points[1] - 2 * sizeof(uintptr_t)),
                secondary_metadata, 2, &metadata_protection);
        }
    }
    if (dladdr(reference_symbol, &reference_image) != 0 &&
        primary_status == KERN_SUCCESS &&
        dladdr((void *)address_points[0], &primary_image) != 0 &&
        dladdr((void *)address_points[1], &secondary_image) != 0) {
        primary_same_image = reference_image.dli_fbase != NULL &&
                             reference_image.dli_fbase == primary_image.dli_fbase;
        secondary_same_image = reference_image.dli_fbase != NULL &&
                               reference_image.dli_fbase == secondary_image.dli_fbase;
    }
    const int primary_address_point = object_status == KERN_SUCCESS &&
                                      address_points[0] != 0 && primary_same_image;
    const int secondary_address_point = object_status == KERN_SUCCESS &&
                                        address_points[1] != 0 && secondary_same_image;
    const int primary_matches = primary_status == KERN_SUCCESS &&
                                primary_entry == (uintptr_t)query_symbol;
    const int secondary_matches = secondary_status == KERN_SUCCESS &&
                                  secondary_entry == (uintptr_t)secondary_symbol;
    const int secondary_metadata_matches =
        metadata_status == KERN_SUCCESS && secondary_metadata[0] == UINTPTR_MAX - 7 &&
        secondary_metadata[1] == 0 && address_points[1] >= address_points[0] &&
        address_points[1] - address_points[0] == 4 * sizeof(uintptr_t);
    printf("fixture contract: versions=%" PRIu32 "/%" PRIu32
           " primary_address_point=%d secondary_address_point=%d"
           " primary_entry=%d secondary_entry=%d metadata_minus8_zero=%d"
           " primary_read_only=%d secondary_read_only=%d metadata_read_only=%d\n",
           version, xweb_version, primary_address_point, secondary_address_point,
           primary_matches, secondary_matches, secondary_metadata_matches,
           primary_status == KERN_SUCCESS && (primary_protection & VM_PROT_WRITE) == 0,
           secondary_status == KERN_SUCCESS &&
               (secondary_protection & VM_PROT_WRITE) == 0,
           metadata_status == KERN_SUCCESS &&
               (metadata_protection & VM_PROT_WRITE) == 0);
    if (version != 1667 || xweb_version != 26333 || !primary_address_point ||
        !secondary_address_point || !primary_matches || !secondary_matches ||
        !secondary_metadata_matches || primary_status != KERN_SUCCESS ||
        secondary_status != KERN_SUCCESS || metadata_status != KERN_SUCCESS ||
        (primary_protection & VM_PROT_WRITE) != 0 ||
        (secondary_protection & VM_PROT_WRITE) != 0 ||
        (metadata_protection & VM_PROT_WRITE) != 0) {
        fprintf(stderr, "self-owned contract address-point validation failed\n");
        return 0;
    }
    query_entry.address = primary_entry;
    query_result = query_entry.call(contract_object, "IAppletManagerV3", NULL);
    printf("fixture QueryInterface null output: signed32=%" PRId32
           " unsigned32=%" PRIu32 "\n", query_result,
           (uint32_t)query_result);
    return query_result == INT32_C(-1);
}

static uint64_t monotonic_nanoseconds(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        return 0;
    }
    return (uint64_t)now.tv_sec * UINT64_C(1000000000) +
           (uint64_t)now.tv_nsec;
}

static int validate_fixture_activity(void *handle, void *reference_symbol) {
    void *(*get_root)(void);
    void *(*get_not_ready_root)(void);
    Dl_info reference_image;
    WmpfActivitySnapshot good;
    WmpfActivitySnapshot not_ready;
    WmpfActivitySnapshot bad_root;
    WmpfActivitySnapshot boundary;
    uint64_t started;
    uint64_t finished;
    uint64_t bounded_ms;
    const size_t page_size = (size_t)vm_page_size;
    char *page = NULL;

    dlerror();
    *(void **)(&get_root) = dlsym(handle, "wmpf_fixture_activity_root");
    if (get_root == NULL || dlerror() != NULL) {
        fprintf(stderr, "fixture activity symbol lookup failed: ready root\n");
        return 0;
    }
    dlerror();
    *(void **)(&get_not_ready_root) = dlsym(handle,
                                             "wmpf_fixture_activity_not_ready_root");
    if (get_not_ready_root == NULL || dlerror() != NULL) {
        fprintf(stderr, "fixture activity symbol lookup failed: not-ready root\n");
        return 0;
    }
    if (reference_symbol == NULL || dladdr(reference_symbol, &reference_image) == 0 ||
        reference_image.dli_fbase == NULL) {
        fprintf(stderr, "fixture activity reference image lookup failed\n");
        return 0;
    }

    if (!wmpf_capture_activity_snapshot(get_root(), reference_symbol,
                                        &reference_image, UINT64_C(0x999999), &good) ||
        !wmpf_capture_activity_snapshot(get_not_ready_root(), reference_symbol,
                                        &reference_image, UINT64_C(0x999999), &not_ready) ||
        !wmpf_capture_activity_snapshot((void *)(uintptr_t)1, reference_symbol,
                                        &reference_image, UINT64_C(0x999999), &bad_root)) {
        fprintf(stderr, "fixture activity snapshot call failed\n");
        return 0;
    }
    good.attempt = 1;
    good.elapsed_ms = 1;
    not_ready.attempt = 1;
    not_ready.elapsed_ms = 1;
    bad_root.attempt = 1;
    bad_root.elapsed_ms = 1;

    started = monotonic_nanoseconds();
    if (!wmpf_capture_activity_snapshot((void *)(uintptr_t)1, reference_symbol,
                                        &reference_image, UINT64_C(0x999999), &bad_root)) {
        fprintf(stderr, "fixture activity bad-root retry failed\n");
        return 0;
    }
    finished = monotonic_nanoseconds();
    bounded_ms = finished >= started ? (finished - started) / UINT64_C(1000000) : UINT64_MAX;

    if (page_size < sizeof(uintptr_t) || page_size > SIZE_MAX / 2) {
        fprintf(stderr, "fixture activity invalid page size: %zu\n", page_size);
        return 0;
    }
    page = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANON, -1, 0);
    if (page == MAP_FAILED) {
        fprintf(stderr, "fixture activity boundary mmap failed: errno=%d\n", errno);
        return 0;
    }
    if (!wmpf_capture_activity_snapshot(page + page_size - sizeof(uintptr_t),
                                         reference_symbol, &reference_image,
                                         UINT64_C(0x999999), &boundary)) {
        (void)munmap(page, page_size);
        fprintf(stderr, "fixture activity boundary snapshot call failed\n");
        return 0;
    }
    (void)munmap(page, page_size);

    const int good_complete = wmpf_activity_snapshot_complete(&good);
    const int not_ready_complete = wmpf_activity_snapshot_complete(&not_ready);
    const int bad_root_rejected = bad_root.root_task_status != KERN_SUCCESS;
    const int boundary_rejected = boundary.root_task_status != KERN_SUCCESS;
    const int role_distinct = good.task_thread_differs_from_helper &&
                              good.mojo_thread_differs_from_helper &&
                              good.task_and_mojo_roles_distinct;
    printf("fixture activity: complete=%d role_distinct=%d not_ready_complete=%d "
           "bad_root_task_status=%d boundary_task_status=%d bounded_ms=%" PRIu64 "\n",
           good_complete, role_distinct, not_ready_complete,
           bad_root.root_task_status, boundary.root_task_status, bounded_ms);
    return good_complete && role_distinct && !not_ready_complete &&
           bad_root_rejected && boundary_rejected && bounded_ms < 100;
}

int main(int argc, char **argv) {
    char executable[PATH_MAX];
    char library[PATH_MAX];
    char *slash;
    void *handle;
    int (*add)(int, int);
    void *(*get_fixture_object)(void);
    void *fixture_object = NULL;
    uintptr_t first_word = 0;
    uintptr_t first_slot = 0;
    vm_prot_t object_protection = 0;
    vm_prot_t table_protection = 0;
    vm_prot_t slot_protection = 0;
    kern_return_t object_status = KERN_FAILURE;
    kern_return_t table_status = KERN_FAILURE;
    kern_return_t slot_status = KERN_FAILURE;
    int same_image = 0;
    int slot_same_image = 0;
    int first_word_readable = 0;
    int target_read_only = 0;
    int slot_read_only = 0;
    Dl_info code_image;
    Dl_info table_image;
    Dl_info slot_image;
    const char *marker = getenv("WMPF_PROBE_MARKER");
    const char *report = getenv("WMPF_PROBE_REPORT");
    int result;

    if (argc != 1 || realpath(argv[0], executable) == NULL) {
        fprintf(stderr, "fixture host expects no arguments and a resolvable executable path\n");
        return 2;
    }
    if (!validate_probe_rejections()) {
        fprintf(stderr, "fixture probe did not reject invalid, oversized, or cross-region reads\n");
        return 9;
    }
    puts("fixture rejection checks: invalid/overflow/alignment/permissions and source/destination region checks passed");
    slash = strrchr(executable, '/');
    if (slash == NULL || (size_t)(slash - executable) + sizeof("/libwmpf_probe_fixture.dylib") > sizeof(library)) {
        fprintf(stderr, "invalid fixture host path\n");
        return 2;
    }
    *slash = '\0';
    (void)snprintf(library, sizeof(library), "%s/libwmpf_probe_fixture.dylib", executable);

    handle = dlopen(library, RTLD_NOW | RTLD_LOCAL);
    if (handle == NULL) {
        fprintf(stderr, "fixture dlopen failed: %s\n", dlerror());
        return 3;
    }
    dlerror();
    *(void **)(&add) = dlsym(handle, "wmpf_probe_add");
    if (dlerror() != NULL || add == NULL) {
        fprintf(stderr, "fixture symbol lookup failed\n");
        dlclose(handle);
        return 4;
    }
    result = add(19, 23);
    if (result != 42) {
        fprintf(stderr, "fixture ABI mismatch: got %d\n", result);
        dlclose(handle);
        return 5;
    }
    dlerror();
    *(void **)(&get_fixture_object) = dlsym(handle, "wmpf_fixture_object");
    if (dlerror() != NULL || get_fixture_object == NULL) {
        fprintf(stderr, "fixture object getter lookup failed\n");
        dlclose(handle);
        return 7;
    }
    fixture_object = get_fixture_object();
    object_status = wmpf_read_pointer_word(fixture_object, &first_word, &object_protection);
    if (object_status == KERN_SUCCESS && first_word != 0) {
        first_word_readable = 1;
        table_status = wmpf_read_pointer_array((const void *)first_word,
                                               &first_slot, 1, &table_protection);
        target_read_only = table_status == KERN_SUCCESS &&
                           (table_protection & VM_PROT_WRITE) == 0;
        if (dladdr((void *)add, &code_image) != 0 &&
            dladdr((void *)first_word, &table_image) != 0) {
            same_image = code_image.dli_fbase != NULL &&
                         code_image.dli_fbase == table_image.dli_fbase;
        }
        if (table_status == KERN_SUCCESS && first_slot != 0) {
            slot_status = wmpf_query_readable_region((const void *)first_slot,
                                                    (mach_vm_size_t)sizeof(uintptr_t),
                                                    &slot_protection);
            slot_read_only = slot_status == KERN_SUCCESS &&
                             (slot_protection & VM_PROT_WRITE) == 0;
            if (dladdr((void *)add, &code_image) != 0 &&
                dladdr((void *)first_slot, &slot_image) != 0) {
                slot_same_image = code_image.dli_fbase != NULL &&
                                  code_image.dli_fbase == slot_image.dli_fbase;
            }
        }
    }
    printf("fixture memory probe: object_readable=%d first_word_readable=%d "
           "target_read_only=%d target_same_image=%d table_slot_readable=%d "
           "table_slot_same_image=%d table_slot_read_only=%d\n",
           object_status == KERN_SUCCESS, first_word_readable, target_read_only, same_image,
           slot_status == KERN_SUCCESS, slot_same_image, slot_read_only);
    if (object_status != KERN_SUCCESS || !first_word_readable ||
        !target_read_only || !same_image || slot_status != KERN_SUCCESS ||
        !slot_same_image || !slot_read_only) {
        fprintf(stderr, "self-owned fixture pointer-region validation failed\n");
        dlclose(handle);
        return 8;
    }
    if (!validate_fixture_contract(handle, (void *)add)) {
        fprintf(stderr, "self-owned fixture contract probe failed\n");
        dlclose(handle);
        return 10;
    }
    puts("fixture validates primary/secondary address points, version leaves, QueryInterface null-output rejection, and 32-bit return width");
    if (!validate_fixture_activity(handle, (void *)add)) {
        fprintf(stderr, "self-owned activity fixture probe failed\n");
        dlclose(handle);
        return 11;
    }
    puts("fixture validates bounded activity snapshots, role distinction, missing fields, and boundary rejection");
    if (marker == NULL || report == NULL) {
        fprintf(stderr, "fixture isolation paths are not configured\n");
        dlclose(handle);
        return 6;
    }
    printf("self-owned fixture loaded; known C ABI result=%d; object first-word and read-only same-image target verified; contract fixture checks passed; scratch marker/report created\n", result);
    dlclose(handle);
    return 0;
}
