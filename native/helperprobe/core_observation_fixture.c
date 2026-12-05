#include "core_control.h"
#include "observer_probe.h"
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>
#include <unistd.h>

static int query_pagesize(void) {
    errno = 0;
    const long value = sysconf(_SC_PAGESIZE);
    const int query_errno = errno;
    int named_value = 0, mib_value = 0;
    size_t bytes = sizeof(named_value);
    errno = 0;
    const int named_status = sysctlbyname("hw.pagesize_compat", &named_value, &bytes, NULL, 0);
    const int named_errno = errno;
    const size_t named_bytes = bytes;
    int mib[] = {CTL_HW, HW_PAGESIZE};
    bytes = sizeof(mib_value);
    errno = 0;
    const int mib_status = sysctl(mib, 2, &mib_value, &bytes, NULL, 0);
    const int mib_errno = errno;
    printf("pagesize_observation sysconf_name=%d sysconf_value=%ld sysconf_errno=%d "
           "sysctl_name=hw.pagesize_compat named_status=%d named_value=%d named_errno=%d named_bytes=%zu "
           "mib=%d,%d mib_status=%d mib_value=%d mib_errno=%d mib_bytes=%zu\n",
           _SC_PAGESIZE, value, query_errno, named_status, named_value, named_errno, named_bytes,
           mib[0], mib[1], mib_status, mib_value, mib_errno, bytes);
    return value > 0 && query_errno == 0 && named_status == 0 && mib_status == 0 &&
           value == named_value && value == mib_value &&
           named_bytes == sizeof(int) && bytes == sizeof(int);
}

static int deny_other_scalar(const char *name) {
    int64_t value = 0;
    size_t bytes = sizeof(value);
    errno = 0;
    const int status = sysctlbyname(name, &value, &bytes, NULL, 0);
    const int denied_errno = errno;
    printf("unrelated_scalar sysctl_name=%s status=%d errno=%d\n", name, status, denied_errno);
    return status == -1 && denied_errno == EPERM;
}

int main(int argc, char **argv) {
    (void)setvbuf(stdout, NULL, _IONBF, 0);
    if (argc != 2) return 2;
    if (strcmp(argv[1], "early-exit") == 0) return 17;
    if (strcmp(argv[1], "pagesize-unconfined") == 0) {
        int mib[CTL_MAXNAME] = {0};
        size_t count = CTL_MAXNAME;
        const int mapped = sysctlnametomib("hw.pagesize_compat", mib, &count);
        printf("pagesize_mapping name=hw.pagesize_compat status=%d count=%zu mib=%d,%d\n",
               mapped, count, mib[0], mib[1]);
        return mapped == 0 && count == 2 && mib[0] == CTL_HW && mib[1] == HW_PAGESIZE &&
               query_pagesize() ? 0 : 8;
    }
    if (!wmpf_core_observation_begin()) return 3;
    if (strcmp(argv[1], "pagesize") == 0) {
        (void)query_pagesize();
        return 0; /* Observation of the original deny-all profile. */
    }
    if (strcmp(argv[1], "pagesize-check") == 0) {
        const int valid = query_pagesize();
        const int other_denied = deny_other_scalar("hw.ncpu");
        const int modern_denied = deny_other_scalar("hw.pagesize");
        return valid && other_denied && modern_denied ? 0 : 8;
    }
    if (strcmp(argv[1], "fault") == 0) {
        (void)raise(SIGABRT);
        return 99;
    }
    wmpf_observer_slot3((void *)&wmpf_observer_receiver);
    if (wmpf_observer_slot5((void *)&wmpf_observer_receiver, "fixture_prelaunch",
                           7, "fixture", 7) != 0) return 4;
    if (strcmp(argv[1], "returned") == 0) {
        puts("core_wrapper_return_raw32=0; fixture_only=1");
    } else if (strcmp(argv[1], "blocked") == 0) {
        puts("fixture_wrapper_blocked=1");
    } else {
        return 2;
    }
    /* Both returned and blocked wrappers must be bounded by the parent. */
    wmpf_core_observation_wait();
}
