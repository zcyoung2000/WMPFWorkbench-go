#include "fixture.h"
#include "memory_probe.h"
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <mach/mach_init.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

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
    if (marker == NULL || report == NULL) {
        fprintf(stderr, "fixture isolation paths are not configured\n");
        dlclose(handle);
        return 6;
    }
    printf("self-owned fixture loaded; known C ABI result=%d; object first-word and read-only same-image target verified; scratch marker/report created\n", result);
    dlclose(handle);
    return 0;
}
