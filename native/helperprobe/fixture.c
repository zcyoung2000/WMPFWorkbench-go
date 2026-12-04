#define _DARWIN_C_SOURCE
#include "fixture.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

__attribute__((constructor)) static void probe_constructor(void) {
    const char *marker = getenv("WMPF_PROBE_MARKER");
    const char *outside = getenv("WMPF_PROBE_FORBIDDEN");
    const char *report = getenv("WMPF_PROBE_REPORT");
    const char *home = getenv("HOME");
    int outside_errno = 0;
    int network_errno = 0;
    int home_errno = 0;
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

    if (report != NULL) {
        fd = open(report, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd >= 0) {
            dprintf(fd, "outside_errno=%d\nnetwork_errno=%d\nhome_errno=%d\n", outside_errno, network_errno, home_errno);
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
