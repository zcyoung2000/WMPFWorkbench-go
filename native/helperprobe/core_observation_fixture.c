#include "core_control.h"
#include "observer_probe.h"
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    (void)setvbuf(stdout, NULL, _IONBF, 0);
    if (argc != 2) return 2;
    if (strcmp(argv[1], "early-exit") == 0) return 17;
    if (!wmpf_core_observation_begin()) return 3;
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
