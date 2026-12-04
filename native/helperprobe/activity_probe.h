#ifndef WMPF_ACTIVITY_PROBE_H
#define WMPF_ACTIVITY_PROBE_H

#include "memory_probe.h"
#include <dlfcn.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint64_t attempt;
    uint64_t elapsed_ms;
    uint64_t helper_main_thread_id;

    uintptr_t root_task_thread;
    uintptr_t root_runner;
    uintptr_t root_mojo_thread;
    uintptr_t root_tail_object;

    uintptr_t delegate;
    uintptr_t manager;
    uintptr_t controller;
    uintptr_t controller_runner;
    uintptr_t runner_handle;
    uintptr_t handle_runner;

    uint64_t task_thread_id;
    uint64_t mojo_thread_id;
    uint8_t controller_bound;

    kern_return_t root_task_status;
    kern_return_t root_runner_status;
    kern_return_t root_mojo_status;
    kern_return_t root_tail_status;
    kern_return_t task_vtable_status;
    kern_return_t task_thread_id_status;
    kern_return_t delegate_status;
    kern_return_t delegate_vtable_status;
    kern_return_t manager_status;
    kern_return_t manager_vtable_status;
    kern_return_t controller_status;
    kern_return_t controller_vtable_status;
    kern_return_t controller_bound_status;
    kern_return_t controller_runner_status;
    kern_return_t runner_vtable_status;
    kern_return_t runner_handle_status;
    kern_return_t handle_runner_status;
    kern_return_t mojo_vtable_status;
    kern_return_t mojo_thread_id_status;

    int task_vtable_same_engine;
    int task_vtable_read_only;
    int delegate_vtable_same_engine;
    int delegate_vtable_read_only;
    int manager_vtable_same_engine;
    int manager_vtable_read_only;
    int controller_vtable_same_engine;
    int controller_vtable_read_only;
    int runner_vtable_same_engine;
    int runner_vtable_read_only;
    int mojo_vtable_same_engine;
    int mojo_vtable_read_only;
    int root_runner_matches_controller;
    int handle_runner_matches_controller;
    int task_thread_differs_from_helper;
    int mojo_thread_differs_from_helper;
    int task_and_mojo_roles_distinct;
} WmpfActivitySnapshot;

int wmpf_capture_activity_snapshot(void *root, void *reference_symbol,
                                    const Dl_info *reference_image,
                                    uint64_t helper_main_thread_id,
                                    WmpfActivitySnapshot *snapshot);
int wmpf_activity_snapshot_complete(const WmpfActivitySnapshot *snapshot);
void wmpf_print_activity_snapshot(const WmpfActivitySnapshot *snapshot);
const char *wmpf_activity_status_name(kern_return_t status);

#ifdef __cplusplus
}
#endif
#endif
