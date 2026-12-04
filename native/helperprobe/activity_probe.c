#define _DARWIN_C_SOURCE
#include "activity_probe.h"

#include <inttypes.h>
#include <mach/mach_error.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#define WMPF_ROOT_TASK_THREAD_OFFSET ((size_t)0x20)
#define WMPF_ROOT_RUNNER_OFFSET ((size_t)0x28)
#define WMPF_ROOT_MOJO_THREAD_OFFSET ((size_t)0x30)
#define WMPF_ROOT_TAIL_OFFSET ((size_t)0x38)
#define WMPF_THREAD_ID_OFFSET ((size_t)0x98)
#define WMPF_THREAD_DELEGATE_OFFSET ((size_t)0xc8)
#define WMPF_DELEGATE_MANAGER_OFFSET ((size_t)0x8)
#define WMPF_MANAGER_CONTROLLER_OFFSET ((size_t)0x30)
#define WMPF_CONTROLLER_BOUND_OFFSET ((size_t)0x180)
#define WMPF_CONTROLLER_HANDLE_OFFSET ((size_t)0x1a0)
#define WMPF_CONTROLLER_RUNNER_OFFSET ((size_t)0x210)
#define WMPF_HANDLE_RUNNER_OFFSET ((size_t)0)

static kern_return_t pointer_field(uintptr_t object, size_t offset, uintptr_t *value) {
    if (object == 0 || offset > UINTPTR_MAX - object) {
        if (value != NULL) {
            *value = 0;
        }
        return KERN_INVALID_ADDRESS;
    }
    return wmpf_read_pointer_word((const void *)(object + offset), value, NULL);
}

static kern_return_t u64_field(uintptr_t object, size_t offset, uint64_t *value) {
    if (object == 0 || offset > UINTPTR_MAX - object) {
        if (value != NULL) {
            *value = 0;
        }
        return KERN_INVALID_ADDRESS;
    }
    return wmpf_read_u64((const void *)(object + offset), value, NULL);
}

static kern_return_t u8_field(uintptr_t object, size_t offset, uint8_t *value) {
    if (object == 0 || offset > UINTPTR_MAX - object) {
        if (value != NULL) {
            *value = 0;
        }
        return KERN_INVALID_ADDRESS;
    }
    return wmpf_read_u8((const void *)(object + offset), value, NULL);
}

static void init_statuses(WmpfActivitySnapshot *snapshot) {
    snapshot->root_task_status = KERN_INVALID_ARGUMENT;
    snapshot->root_runner_status = KERN_INVALID_ARGUMENT;
    snapshot->root_mojo_status = KERN_INVALID_ARGUMENT;
    snapshot->root_tail_status = KERN_INVALID_ARGUMENT;
    snapshot->task_vtable_status = KERN_INVALID_ARGUMENT;
    snapshot->task_thread_id_status = KERN_INVALID_ARGUMENT;
    snapshot->delegate_status = KERN_INVALID_ARGUMENT;
    snapshot->delegate_vtable_status = KERN_INVALID_ARGUMENT;
    snapshot->manager_status = KERN_INVALID_ARGUMENT;
    snapshot->manager_vtable_status = KERN_INVALID_ARGUMENT;
    snapshot->controller_status = KERN_INVALID_ARGUMENT;
    snapshot->controller_vtable_status = KERN_INVALID_ARGUMENT;
    snapshot->controller_bound_status = KERN_INVALID_ARGUMENT;
    snapshot->controller_runner_status = KERN_INVALID_ARGUMENT;
    snapshot->runner_vtable_status = KERN_INVALID_ARGUMENT;
    snapshot->runner_handle_status = KERN_INVALID_ARGUMENT;
    snapshot->handle_runner_status = KERN_INVALID_ARGUMENT;
    snapshot->mojo_vtable_status = KERN_INVALID_ARGUMENT;
    snapshot->mojo_thread_id_status = KERN_INVALID_ARGUMENT;
}

static void probe_image_vtable(uintptr_t object, void *reference_symbol,
                               const Dl_info *reference_image,
                               kern_return_t *status, int *same_engine,
                               int *read_only) {
    uintptr_t vtable = 0;
    vm_prot_t protection = 0;
    Dl_info vtable_image;

    *status = pointer_field(object, 0, &vtable);
    *same_engine = 0;
    *read_only = 0;
    if (*status != KERN_SUCCESS || vtable == 0 || reference_symbol == NULL ||
        reference_image == NULL || reference_image->dli_fbase == NULL) {
        return;
    }
    *status = wmpf_query_readable_region((const void *)vtable,
                                         (mach_vm_size_t)sizeof(uintptr_t),
                                         &protection);
    if (*status != KERN_SUCCESS) {
        return;
    }
    *read_only = (protection & VM_PROT_WRITE) == 0;
    if (dladdr((void *)vtable, &vtable_image) == 0 ||
        vtable_image.dli_fbase == NULL) {
        *status = KERN_FAILURE;
        return;
    }
    *same_engine = vtable_image.dli_fbase == reference_image->dli_fbase;
}

int wmpf_capture_activity_snapshot(void *root, void *reference_symbol,
                                    const Dl_info *reference_image,
                                    uint64_t helper_main_thread_id,
                                    WmpfActivitySnapshot *snapshot) {
    if (snapshot == NULL) {
        return 0;
    }
    memset(snapshot, 0, sizeof(*snapshot));
    init_statuses(snapshot);
    snapshot->helper_main_thread_id = helper_main_thread_id;

    const uintptr_t root_address = (uintptr_t)root;
    snapshot->root_task_status = pointer_field(
        root_address, WMPF_ROOT_TASK_THREAD_OFFSET, &snapshot->root_task_thread);
    snapshot->root_runner_status = pointer_field(
        root_address, WMPF_ROOT_RUNNER_OFFSET, &snapshot->root_runner);
    snapshot->root_mojo_status = pointer_field(
        root_address, WMPF_ROOT_MOJO_THREAD_OFFSET, &snapshot->root_mojo_thread);
    snapshot->root_tail_status = pointer_field(
        root_address, WMPF_ROOT_TAIL_OFFSET, &snapshot->root_tail_object);

    if (snapshot->root_task_status == KERN_SUCCESS && snapshot->root_task_thread != 0) {
        probe_image_vtable(snapshot->root_task_thread, reference_symbol, reference_image,
                           &snapshot->task_vtable_status,
                           &snapshot->task_vtable_same_engine,
                           &snapshot->task_vtable_read_only);
        snapshot->task_thread_id_status = u64_field(
            snapshot->root_task_thread, WMPF_THREAD_ID_OFFSET,
            &snapshot->task_thread_id);
        snapshot->delegate_status = pointer_field(
            snapshot->root_task_thread, WMPF_THREAD_DELEGATE_OFFSET,
            &snapshot->delegate);
    }

    if (snapshot->delegate_status == KERN_SUCCESS && snapshot->delegate != 0) {
        probe_image_vtable(snapshot->delegate, reference_symbol, reference_image,
                           &snapshot->delegate_vtable_status,
                           &snapshot->delegate_vtable_same_engine,
                           &snapshot->delegate_vtable_read_only);
        snapshot->manager_status = pointer_field(
            snapshot->delegate, WMPF_DELEGATE_MANAGER_OFFSET, &snapshot->manager);
    }

    if (snapshot->manager_status == KERN_SUCCESS && snapshot->manager != 0) {
        probe_image_vtable(snapshot->manager, reference_symbol, reference_image,
                           &snapshot->manager_vtable_status,
                           &snapshot->manager_vtable_same_engine,
                           &snapshot->manager_vtable_read_only);
        snapshot->controller_status = pointer_field(
            snapshot->manager, WMPF_MANAGER_CONTROLLER_OFFSET, &snapshot->controller);
    }

    if (snapshot->controller_status == KERN_SUCCESS && snapshot->controller != 0) {
        probe_image_vtable(snapshot->controller, reference_symbol, reference_image,
                           &snapshot->controller_vtable_status,
                           &snapshot->controller_vtable_same_engine,
                           &snapshot->controller_vtable_read_only);
        snapshot->controller_bound_status = u8_field(
            snapshot->controller, WMPF_CONTROLLER_BOUND_OFFSET,
            &snapshot->controller_bound);
        snapshot->controller_runner_status = pointer_field(
            snapshot->controller, WMPF_CONTROLLER_RUNNER_OFFSET,
            &snapshot->controller_runner);
        snapshot->runner_handle_status = pointer_field(
            snapshot->controller, WMPF_CONTROLLER_HANDLE_OFFSET,
            &snapshot->runner_handle);
    }

    if (snapshot->runner_handle_status == KERN_SUCCESS && snapshot->runner_handle != 0) {
        snapshot->handle_runner_status = pointer_field(
            snapshot->runner_handle, WMPF_HANDLE_RUNNER_OFFSET,
            &snapshot->handle_runner);
    }

    if (snapshot->root_runner_status == KERN_SUCCESS && snapshot->root_runner != 0) {
        probe_image_vtable(snapshot->root_runner, reference_symbol, reference_image,
                           &snapshot->runner_vtable_status,
                           &snapshot->runner_vtable_same_engine,
                           &snapshot->runner_vtable_read_only);
    }

    if (snapshot->root_mojo_status == KERN_SUCCESS && snapshot->root_mojo_thread != 0) {
        probe_image_vtable(snapshot->root_mojo_thread, reference_symbol, reference_image,
                           &snapshot->mojo_vtable_status,
                           &snapshot->mojo_vtable_same_engine,
                           &snapshot->mojo_vtable_read_only);
        snapshot->mojo_thread_id_status = u64_field(
            snapshot->root_mojo_thread, WMPF_THREAD_ID_OFFSET,
            &snapshot->mojo_thread_id);
    }

    snapshot->root_runner_matches_controller =
        snapshot->root_runner_status == KERN_SUCCESS &&
        snapshot->controller_runner_status == KERN_SUCCESS &&
        snapshot->root_runner != 0 &&
        snapshot->root_runner == snapshot->controller_runner;
    snapshot->handle_runner_matches_controller =
        snapshot->handle_runner_status == KERN_SUCCESS &&
        snapshot->controller_runner_status == KERN_SUCCESS &&
        snapshot->handle_runner != 0 &&
        snapshot->handle_runner == snapshot->controller_runner;
    snapshot->task_thread_differs_from_helper =
        snapshot->task_thread_id_status == KERN_SUCCESS &&
        snapshot->task_thread_id != 0 && helper_main_thread_id != 0 &&
        snapshot->task_thread_id != helper_main_thread_id;
    snapshot->mojo_thread_differs_from_helper =
        snapshot->mojo_thread_id_status == KERN_SUCCESS &&
        snapshot->mojo_thread_id != 0 && helper_main_thread_id != 0 &&
        snapshot->mojo_thread_id != helper_main_thread_id;
    snapshot->task_and_mojo_roles_distinct =
        snapshot->root_task_thread != 0 && snapshot->root_mojo_thread != 0 &&
        snapshot->root_task_thread != snapshot->root_mojo_thread;
    return 1;
}

static int vtable_ok(kern_return_t status, int same_engine, int read_only) {
    return status == KERN_SUCCESS && same_engine && read_only;
}

int wmpf_activity_snapshot_complete(const WmpfActivitySnapshot *snapshot) {
    if (snapshot == NULL) {
        return 0;
    }
    return snapshot->root_task_status == KERN_SUCCESS &&
           snapshot->root_runner_status == KERN_SUCCESS &&
           snapshot->root_mojo_status == KERN_SUCCESS &&
           snapshot->root_tail_status == KERN_SUCCESS &&
           snapshot->root_task_thread != 0 && snapshot->root_runner != 0 &&
           snapshot->root_mojo_thread != 0 && snapshot->root_tail_object != 0 &&
           vtable_ok(snapshot->task_vtable_status,
                     snapshot->task_vtable_same_engine,
                     snapshot->task_vtable_read_only) &&
           snapshot->task_thread_id_status == KERN_SUCCESS &&
           snapshot->task_thread_id != 0 &&
           snapshot->delegate_status == KERN_SUCCESS && snapshot->delegate != 0 &&
           vtable_ok(snapshot->delegate_vtable_status,
                     snapshot->delegate_vtable_same_engine,
                     snapshot->delegate_vtable_read_only) &&
           snapshot->manager_status == KERN_SUCCESS && snapshot->manager != 0 &&
           vtable_ok(snapshot->manager_vtable_status,
                     snapshot->manager_vtable_same_engine,
                     snapshot->manager_vtable_read_only) &&
           snapshot->controller_status == KERN_SUCCESS && snapshot->controller != 0 &&
           vtable_ok(snapshot->controller_vtable_status,
                     snapshot->controller_vtable_same_engine,
                     snapshot->controller_vtable_read_only) &&
           snapshot->controller_bound_status == KERN_SUCCESS &&
           snapshot->controller_bound == 1 &&
           snapshot->controller_runner_status == KERN_SUCCESS &&
           snapshot->controller_runner != 0 &&
           vtable_ok(snapshot->runner_vtable_status,
                     snapshot->runner_vtable_same_engine,
                     snapshot->runner_vtable_read_only) &&
           snapshot->runner_handle_status == KERN_SUCCESS &&
           snapshot->runner_handle != 0 &&
           snapshot->handle_runner_status == KERN_SUCCESS &&
           snapshot->handle_runner_matches_controller &&
           snapshot->root_runner_matches_controller &&
           snapshot->mojo_vtable_status == KERN_SUCCESS &&
           snapshot->mojo_vtable_same_engine &&
           snapshot->mojo_vtable_read_only &&
           snapshot->mojo_thread_id_status == KERN_SUCCESS &&
           snapshot->mojo_thread_id != 0 &&
           snapshot->task_thread_differs_from_helper &&
           snapshot->mojo_thread_differs_from_helper &&
           snapshot->task_and_mojo_roles_distinct;
}

const char *wmpf_activity_status_name(kern_return_t status) {
    const char *name = mach_error_string(status);
    return name == NULL ? "unknown" : name;
}

static void print_status(const char *label, kern_return_t status) {
    printf("%s=%d(%s)", label, status, wmpf_activity_status_name(status));
}

void wmpf_print_activity_snapshot(const WmpfActivitySnapshot *snapshot) {
    if (snapshot == NULL) {
        return;
    }
    printf("activity_snapshot: attempt=%" PRIu64 " elapsed_ms=%" PRIu64
           " helper_main_thread_id=%" PRIu64 "\n",
           snapshot->attempt, snapshot->elapsed_ms,
           snapshot->helper_main_thread_id);
    printf("activity_root: task_thread=0x%" PRIxPTR " ", snapshot->root_task_thread);
    print_status("task_status", snapshot->root_task_status);
    printf(" runner=0x%" PRIxPTR " ", snapshot->root_runner);
    print_status("runner_status", snapshot->root_runner_status);
    printf(" mojo_thread=0x%" PRIxPTR " ", snapshot->root_mojo_thread);
    print_status("mojo_status", snapshot->root_mojo_status);
    printf(" tail_object=0x%" PRIxPTR " ", snapshot->root_tail_object);
    print_status("tail_status", snapshot->root_tail_status);
    printf("\n");

    printf("activity_task: thread_id=%" PRIu64 " ", snapshot->task_thread_id);
    print_status("id_status", snapshot->task_thread_id_status);
    printf(" differs_helper=%d delegate=0x%" PRIxPTR " ",
           snapshot->task_thread_differs_from_helper, snapshot->delegate);
    print_status("delegate_status", snapshot->delegate_status);
    printf(" vtable_same_engine=%d vtable_read_only=%d ",
           snapshot->task_vtable_same_engine, snapshot->task_vtable_read_only);
    print_status("vtable_status", snapshot->task_vtable_status);
    printf("\n");

    printf("activity_chain: manager=0x%" PRIxPTR " ", snapshot->manager);
    print_status("manager_status", snapshot->manager_status);
    printf(" controller=0x%" PRIxPTR " ", snapshot->controller);
    print_status("controller_status", snapshot->controller_status);
    printf(" delegate_vtable_same_engine=%d manager_vtable_same_engine=%d"
           " controller_vtable_same_engine=%d\n",
           snapshot->delegate_vtable_same_engine,
           snapshot->manager_vtable_same_engine,
           snapshot->controller_vtable_same_engine);

    printf("activity_controller: bound_u8=%u ", snapshot->controller_bound);
    print_status("bound_status", snapshot->controller_bound_status);
    printf(" runner=0x%" PRIxPTR " ", snapshot->controller_runner);
    print_status("runner_status", snapshot->controller_runner_status);
    printf(" root_runner_matches=%d handle=0x%" PRIxPTR " ",
           snapshot->root_runner_matches_controller, snapshot->runner_handle);
    print_status("handle_status", snapshot->runner_handle_status);
    printf(" handle_first=0x%" PRIxPTR " ", snapshot->handle_runner);
    print_status("handle_first_status", snapshot->handle_runner_status);
    printf(" handle_runner_matches=%d\n", snapshot->handle_runner_matches_controller);

    printf("activity_mojo: thread_id=%" PRIu64 " ", snapshot->mojo_thread_id);
    print_status("id_status", snapshot->mojo_thread_id_status);
    printf(" differs_helper=%d vtable_same_engine=%d vtable_read_only=%d ",
           snapshot->mojo_thread_differs_from_helper,
           snapshot->mojo_vtable_same_engine, snapshot->mojo_vtable_read_only);
    print_status("vtable_status", snapshot->mojo_vtable_status);
    printf(" task_and_mojo_roles_distinct=%d\n",
           snapshot->task_and_mojo_roles_distinct);

    printf("activity_probe_markers: controller_bound=%d root_runner_match=%d"
           " handle_runner_match=%d task_thread_id_nonzero=%d mojo_thread_id_nonzero=%d"
           " root_tail_nonnull=%d\n",
           snapshot->controller_bound == 1,
           snapshot->root_runner_matches_controller,
           snapshot->handle_runner_matches_controller,
           snapshot->task_thread_id != 0,
           snapshot->mojo_thread_id != 0,
           snapshot->root_tail_object != 0);
}
