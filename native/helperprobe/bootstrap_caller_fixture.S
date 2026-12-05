#if !defined(__aarch64__) && !defined(__arm64__)
#error This fixture requires the native arm64 ABI
#endif
.text
.p2align 2
.globl _wmpf_owned_bootstrap_call
_wmpf_owned_bootstrap_call:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    bl _bootstrap_check_in
.globl _wmpf_owned_bootstrap_return_site
_wmpf_owned_bootstrap_return_site:
    ldp x29, x30, [sp], #16
    ret
