#include "core_telemetry.h"
#include <errno.h>
#include <servers/bootstrap.h>
#include <stdint.h>

/* OUR disposable helper links this owned dylib at startup. It is never
 * inserted into any existing process or official executable. dyld excludes
 * this replacing image's own original reference from interposition: forward
 * exactly once with the original pointers/port, then restore the system call's
 * errno after scalar publication. No service-name read or target instruction
 * patch. The independent owned caller dylib must pass before target execution. */
_Static_assert(sizeof(kern_return_t) == sizeof(uint32_t), "bootstrap result is 32 bits");
__attribute__((noinline))
static kern_return_t capture_bootstrap_check_in(mach_port_t port,
                                               const name_t name,
                                               mach_port_t *receive) {
    const uintptr_t caller = (uintptr_t)__builtin_extract_return_addr(
        __builtin_return_address(0));
    const kern_return_t raw = bootstrap_check_in(port, name, receive);
    const int saved_errno = errno;
    wmpf_telemetry_record_bootstrap(caller, (uint32_t)raw);
    errno = saved_errno;
    return raw;
}

__attribute__((used, section("__DATA,__interpose")))
static const struct {
    const void *replacement;
    const void *original;
} bootstrap_interposition = {
    (const void *)capture_bootstrap_check_in,
    (const void *)bootstrap_check_in,
};
