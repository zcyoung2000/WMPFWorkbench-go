#define _DARWIN_C_SOURCE
#include "fixture.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <spawn.h>
#include <unistd.h>

extern char **environ;

__attribute__((constructor)) static void probe_constructor(void) {
    const char *marker = getenv("WMPF_PROBE_MARKER");
    const char *outside = getenv("WMPF_PROBE_FORBIDDEN");
    const char *report = getenv("WMPF_PROBE_REPORT");
    const char *read_canary = getenv("WMPF_PROBE_READ_CANARY");
    const char *home = getenv("HOME");
    int outside_errno = 0;
    int read_canary_errno = 0;
    int read_canary_success = 0;
    int network_errno = 0;
    int home_errno = 0;
    int exec_errno = 0;
    int fork_errno = 0;
    int fd;

    if (marker != NULL) {
        fd = open(marker, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd >= 0) {
            (void)write(fd, "fixture constructor ran\n", 24);
            close(fd);
        }
    }
    if (outside != NULL) {
        fd = open(outside, O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (fd >= 0) {
            close(fd);
        } else {
            outside_errno = errno;
        }
    }

    if (read_canary != NULL) {
        char byte = 0;
        fd = open(read_canary, O_RDONLY);
        if (fd >= 0) {
            read_canary_success = read(fd, &byte, 1) == 1;
            close(fd);
        } else {
            read_canary_errno = errno;
        }
    }

    if (home != NULL) {
        fd = open(home, O_RDONLY);
        if (fd >= 0) {
            close(fd);
        } else {
            home_errno = errno;
        }
    }

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        network_errno = errno;
    } else {
        struct sockaddr_in dst;
        memset(&dst, 0, sizeof(dst));
        dst.sin_family = AF_INET;
        dst.sin_port = htons(9);
        dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (sendto(fd, "probe", 5, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0) {
            network_errno = errno;
        }
        close(fd);
    }

    /* Both targets are self-contained system/no-data actions. They must be
     * denied by the same policy that will confine the engine. */
    pid_t spawned = -1;
    char *const spawn_argv[] = {"/usr/bin/true", NULL};
    exec_errno = posix_spawn(&spawned, spawn_argv[0], NULL, NULL, spawn_argv, environ);
    if (exec_errno == 0) {
        (void)waitpid(spawned, NULL, 0);
    }
    pid_t child = fork();
    if (child == 0) {
        _exit(0);
    } else if (child < 0) {
        fork_errno = errno;
    } else {
        (void)waitpid(child, NULL, 0);
    }

    if (report != NULL) {
        fd = open(report, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd >= 0) {
            dprintf(fd, "outside_errno=%d\nread_canary_success=%d\n"
                     "read_canary_errno=%d\nnetwork_errno=%d\nhome_errno=%d\n"
                     "unknown_exec_errno=%d\nfork_errno=%d\n",
                outside_errno, read_canary_success, read_canary_errno,
                network_errno, home_errno, exec_errno, fork_errno);
            close(fd);
        }
    }
}

int wmpf_probe_add(int a, int b) { return a + b; }

static const char fixture_vtable_anchor[] = "self-owned read-only table anchor";
static const void *const fixture_vtable[] = {fixture_vtable_anchor};
typedef struct {
    const void *const *vptr;
    uint64_t marker;
} FixtureObject;
static const FixtureObject fixture_object = {fixture_vtable, UINT64_C(0x574d5046)};

void *wmpf_fixture_object(void) { return (void *)&fixture_object; }

int32_t wmpf_fixture_query_interface(void *self, const char *name, void *out) {
    (void)self;
    (void)name;
    return out == NULL ? INT32_C(-1) : INT32_C(0);
}

void wmpf_fixture_secondary_entry(void) {}

typedef struct {
    const uintptr_t *primary_address_point;
    const uintptr_t *secondary_address_point;
} FixtureContractObject;

static const uintptr_t fixture_vtable_group[] = {
    (uintptr_t)wmpf_fixture_query_interface,
    (uintptr_t)wmpf_fixture_secondary_entry,
    UINTPTR_MAX - 7,
    0,
    (uintptr_t)wmpf_fixture_secondary_entry,
};
static const FixtureContractObject fixture_contract_object = {
    &fixture_vtable_group[0],
    &fixture_vtable_group[4],
};

uint32_t wmpf_fixture_applet_version(void) { return UINT32_C(1667); }
uint32_t wmpf_fixture_xweb_version(void) { return UINT32_C(26333); }

void *wmpf_fixture_contract_object(void) {
    return (void *)&fixture_contract_object;
}

typedef struct {
    uintptr_t vtable;
    uint8_t padding_08_98[0x90];
    uint64_t thread_id;
    uint8_t padding_a0_c8[0x28];
    uintptr_t delegate;
} FixtureActivityThread;

typedef struct {
    uintptr_t vtable;
    uintptr_t manager;
} FixtureActivityDelegate;

typedef struct {
    uintptr_t vtable;
    uint8_t padding_08_30[0x28];
    uintptr_t controller;
} FixtureActivityManager;

typedef struct {
    uintptr_t vtable;
    uint8_t padding_08_180[0x178];
    uint8_t bound;
    uint8_t padding_181_1a0[0x1f];
    uintptr_t handle;
    uint8_t padding_1a8_210[0x68];
    uintptr_t runner;
} FixtureActivityController;

typedef struct {
    uintptr_t vtable;
} FixtureActivityRunner;

typedef struct {
    uintptr_t runner;
} FixtureActivityHandle;

typedef struct {
    uintptr_t primary_address_point;
    uintptr_t secondary_address_point;
    uint8_t padding_10_20[0x10];
    uintptr_t task_thread;
    uintptr_t runner;
    uintptr_t mojo_thread;
    uintptr_t tail_object;
} FixtureActivityRoot;

_Static_assert(offsetof(FixtureActivityThread, thread_id) == 0x98,
               "fixture task thread ID offset");
_Static_assert(offsetof(FixtureActivityThread, delegate) == 0xc8,
               "fixture task delegate offset");
_Static_assert(offsetof(FixtureActivityDelegate, manager) == 0x8,
               "fixture delegate manager offset");
_Static_assert(offsetof(FixtureActivityManager, controller) == 0x30,
               "fixture manager controller offset");
_Static_assert(offsetof(FixtureActivityController, bound) == 0x180,
               "fixture controller bound offset");
_Static_assert(offsetof(FixtureActivityController, handle) == 0x1a0,
               "fixture controller handle offset");
_Static_assert(offsetof(FixtureActivityController, runner) == 0x210,
               "fixture controller runner offset");
_Static_assert(offsetof(FixtureActivityRoot, task_thread) == 0x20,
               "fixture root task offset");
_Static_assert(offsetof(FixtureActivityRoot, runner) == 0x28,
               "fixture root runner offset");
_Static_assert(offsetof(FixtureActivityRoot, mojo_thread) == 0x30,
               "fixture root mojo offset");
_Static_assert(offsetof(FixtureActivityRoot, tail_object) == 0x38,
               "fixture root tail offset");

static FixtureActivityThread fixture_activity_task_thread;
static FixtureActivityThread fixture_activity_mojo_thread;
static FixtureActivityDelegate fixture_activity_delegate;
static FixtureActivityManager fixture_activity_manager;
static FixtureActivityController fixture_activity_controller;
static FixtureActivityRunner fixture_activity_runner;
static FixtureActivityHandle fixture_activity_handle;
static uint32_t fixture_activity_tail = 1;

static FixtureActivityThread fixture_activity_not_ready_task_thread = {
    .vtable = (uintptr_t)&fixture_vtable_group[0],
    .thread_id = 0,
    .delegate = 0,
};

static const FixtureActivityRoot fixture_activity_root = {
    .primary_address_point = (uintptr_t)&fixture_vtable_group[0],
    .secondary_address_point = (uintptr_t)&fixture_vtable_group[4],
    .task_thread = (uintptr_t)&fixture_activity_task_thread,
    .runner = (uintptr_t)&fixture_activity_runner,
    .mojo_thread = (uintptr_t)&fixture_activity_mojo_thread,
    .tail_object = (uintptr_t)&fixture_activity_tail,
};

static const FixtureActivityRoot fixture_activity_not_ready_root = {
    .primary_address_point = (uintptr_t)&fixture_vtable_group[0],
    .secondary_address_point = (uintptr_t)&fixture_vtable_group[4],
    .task_thread = (uintptr_t)&fixture_activity_not_ready_task_thread,
    .runner = 0,
    .mojo_thread = 0,
    .tail_object = 0,
};

static FixtureActivityThread fixture_activity_task_thread = {
    .vtable = (uintptr_t)&fixture_vtable_group[0],
    .thread_id = UINT64_C(0x1111222233334444),
    .delegate = (uintptr_t)&fixture_activity_delegate,
};

static FixtureActivityThread fixture_activity_mojo_thread = {
    .vtable = (uintptr_t)&fixture_vtable_group[0],
    .thread_id = UINT64_C(0x5555666677778888),
    .delegate = 0,
};

static FixtureActivityDelegate fixture_activity_delegate = {
    .vtable = (uintptr_t)&fixture_vtable_group[0],
    .manager = (uintptr_t)&fixture_activity_manager,
};

static FixtureActivityManager fixture_activity_manager = {
    .vtable = (uintptr_t)&fixture_vtable_group[0],
    .controller = (uintptr_t)&fixture_activity_controller,
};

static FixtureActivityController fixture_activity_controller = {
    .vtable = (uintptr_t)&fixture_vtable_group[0],
    .bound = 1,
    .handle = (uintptr_t)&fixture_activity_handle,
    .runner = (uintptr_t)&fixture_activity_runner,
};

static FixtureActivityRunner fixture_activity_runner = {
    .vtable = (uintptr_t)&fixture_vtable_group[0],
};

static FixtureActivityHandle fixture_activity_handle = {
    .runner = (uintptr_t)&fixture_activity_runner,
};

void *wmpf_fixture_activity_root(void) {
    return (void *)&fixture_activity_root;
}

void *wmpf_fixture_activity_not_ready_root(void) {
    return (void *)&fixture_activity_not_ready_root;
}
