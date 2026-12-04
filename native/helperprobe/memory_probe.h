#ifndef WMPF_MEMORY_PROBE_H
#define WMPF_MEMORY_PROBE_H

#include <mach/mach.h>
#include <mach/mach_vm.h>

#include <stddef.h>
#include <stdint.h>

/* Read-only inspection of this helper's own address space. */
kern_return_t wmpf_query_readable_region(const void *address, mach_vm_size_t length,
                                         vm_prot_t *protection);
kern_return_t wmpf_read_bytes(const void *address, void *output, size_t bytes,
                               vm_prot_t *protection);
kern_return_t wmpf_read_u8(const void *address, uint8_t *value,
                            vm_prot_t *protection);
kern_return_t wmpf_read_u64(const void *address, uint64_t *value,
                             vm_prot_t *protection);
kern_return_t wmpf_read_pointer_word(const void *address, uintptr_t *value,
                                     vm_prot_t *protection);
kern_return_t wmpf_read_pointer_array(const void *address, uintptr_t *values,
                                       size_t count, vm_prot_t *protection);

#endif
