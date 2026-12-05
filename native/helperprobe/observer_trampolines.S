.text
.p2align 2
.globl _wmpf_observer_slot0
_wmpf_observer_slot0:
    movn w0, #0
    ret

.p2align 2
.globl _wmpf_observer_slot1
_wmpf_observer_slot1:
    mov x0, #0
    ret

.p2align 2
.globl _wmpf_observer_slot2
_wmpf_observer_slot2:
    mov x0, #0
    ret

.p2align 2
.globl _wmpf_observer_slot3
_wmpf_observer_slot3:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    bl _wmpf_observer_record_connected
    ldp x29, x30, [sp], #16
    ret

.p2align 2
.globl _wmpf_observer_slot4
_wmpf_observer_slot4:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    bl _wmpf_observer_record_disconnected
    ldp x29, x30, [sp], #16
    ret

.p2align 2
.globl _wmpf_observer_slot5
_wmpf_observer_slot5:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    bl _wmpf_observer_record_rejected_event
    mov w0, #0
    ldp x29, x30, [sp], #16
    ret
