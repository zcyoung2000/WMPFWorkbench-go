#include "memory_probe.h"

#include <mach/vm_region.h>

#include <stddef.h>

#define WMPF_MAX_POINTERS 16

kern_return_t wmpf_query_readable_region(const void *address, mach_vm_size_t length,
                                          vm_prot_t *protection) {
    if (address == NULL || length == 0 || protection == NULL) {
        return KERN_INVALID_ARGUMENT;
    }
    if (sizeof(uintptr_t) != sizeof(mach_vm_address_t) ||
        sizeof(mach_vm_size_t) != sizeof(uint64_t)) {
        return KERN_NOT_SUPPORTED;
    }

    const mach_vm_address_t requested = (mach_vm_address_t)(uintptr_t)address;
    if (requested > UINT64_MAX - length) {
        return KERN_INVALID_ADDRESS;
    }

    mach_vm_address_t region_address = requested;
    mach_vm_size_t region_size = 0;
    vm_region_basic_info_data_64_t region_info;
    mach_msg_type_number_t info_count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object_name = MACH_PORT_NULL;
    kern_return_t status = mach_vm_region(
        mach_task_self(), &region_address, &region_size, VM_REGION_BASIC_INFO_64,
        (vm_region_info_t)&region_info, &info_count, &object_name);
    if (object_name != MACH_PORT_NULL) {
        (void)mach_port_deallocate(mach_task_self(), object_name);
    }
    if (status != KERN_SUCCESS) {
        return status;
    }
    if (info_count < VM_REGION_BASIC_INFO_COUNT_64 || region_size == 0) {
        return KERN_FAILURE;
    }
    if (region_address > UINT64_MAX - region_size || requested < region_address ||
        requested + length > region_address + region_size) {
        return KERN_INVALID_ADDRESS;
    }
    if ((region_info.protection & VM_PROT_READ) == 0) {
        return KERN_PROTECTION_FAILURE;
    }

    *protection = region_info.protection;
    return KERN_SUCCESS;
}

kern_return_t wmpf_read_bytes(const void *address, void *output, size_t bytes,
                               vm_prot_t *protection) {
    if (address == NULL || output == NULL || bytes == 0) {
        return KERN_INVALID_ARGUMENT;
    }
    if (sizeof(uintptr_t) != sizeof(mach_vm_address_t) ||
        sizeof(mach_vm_size_t) != sizeof(uint64_t)) {
        return KERN_NOT_SUPPORTED;
    }

    const mach_vm_address_t source = (mach_vm_address_t)(uintptr_t)address;
    if (source > UINT64_MAX - bytes) {
        return KERN_INVALID_ADDRESS;
    }

    vm_prot_t source_protection = 0;
    kern_return_t status = wmpf_query_readable_region(address,
                                                       (mach_vm_size_t)bytes,
                                                       &source_protection);
    if (status != KERN_SUCCESS) {
        return status;
    }

    vm_prot_t destination_protection = 0;
    status = wmpf_query_readable_region(output, (mach_vm_size_t)bytes,
                                        &destination_protection);
    if (status != KERN_SUCCESS) {
        return status;
    }
    if ((destination_protection & VM_PROT_WRITE) == 0) {
        return KERN_PROTECTION_FAILURE;
    }

    mach_vm_size_t copied = 0;
    status = mach_vm_read_overwrite(
        mach_task_self(), source, (mach_vm_size_t)bytes,
        (mach_vm_address_t)(uintptr_t)output, &copied);
    if (status != KERN_SUCCESS) {
        return status;
    }
    if (copied != (mach_vm_size_t)bytes) {
        return KERN_FAILURE;
    }

    if (protection != NULL) {
        *protection = source_protection;
    }
    return KERN_SUCCESS;
}

kern_return_t wmpf_read_u8(const void *address, uint8_t *value,
                            vm_prot_t *protection) {
    return wmpf_read_bytes(address, value, sizeof(*value), protection);
}

kern_return_t wmpf_read_u64(const void *address, uint64_t *value,
                             vm_prot_t *protection) {
    if (address == NULL || value == NULL ||
        ((uintptr_t)address % _Alignof(uint64_t)) != 0 ||
        ((uintptr_t)value % _Alignof(uint64_t)) != 0) {
        return KERN_INVALID_ARGUMENT;
    }
    return wmpf_read_bytes(address, value, sizeof(*value), protection);
}

kern_return_t wmpf_read_pointer_array(const void *address, uintptr_t *values,
                                       size_t count, vm_prot_t *protection) {
    if (address == NULL || values == NULL || count == 0 ||
        count > WMPF_MAX_POINTERS ||
        ((uintptr_t)address % _Alignof(uintptr_t)) != 0 ||
        ((uintptr_t)values % _Alignof(uintptr_t)) != 0 ||
        count > SIZE_MAX / sizeof(*values)) {
        return KERN_INVALID_ARGUMENT;
    }
    if (sizeof(uintptr_t) != sizeof(mach_vm_address_t)) {
        return KERN_NOT_SUPPORTED;
    }

    const mach_vm_size_t bytes = (mach_vm_size_t)(count * sizeof(*values));
    return wmpf_read_bytes(address, values, (size_t)bytes, protection);
}

kern_return_t wmpf_read_pointer_word(const void *address, uintptr_t *value,
                                     vm_prot_t *protection) {
    return wmpf_read_pointer_array(address, value, 1, protection);
}
