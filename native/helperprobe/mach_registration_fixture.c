/* A self-owned bootstrap experiment. No engine, vendor service, lookup,
 * registration fallback, launchd job, or persistent port is involved.
 * The launcher re-execs through sandbox-exec without changing its PID, so a
 * later reviewed profile can allow exactly this one owned name via -D.
 */
#include <mach/mach.h>
#include <servers/bootstrap.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int owned_name(char *output, size_t capacity) {
    int count = snprintf(output, capacity,
                         "com.wmpfworkbench.helperprobe.MachPortRendezvousServer.%d",
                         getpid());
    return count > 0 && (size_t)count < capacity;
}

int main(int argc, char **argv) {
    char name[BOOTSTRAP_MAX_NAME_LEN];
    if (!owned_name(name, sizeof(name))) return 2;
    if (argc == 4 && strcmp(argv[1], "--sandbox") == 0 &&
        (strcmp(argv[3], "denied") == 0 || strcmp(argv[3], "success") == 0)) {
        char parameter[sizeof(name) + 32];
        int count = snprintf(parameter, sizeof(parameter), "OWNED_MACH_SERVICE=%s", name);
        if (count < 0 || (size_t)count >= sizeof(parameter)) return 2;
        char *const child[] = {"/usr/bin/sandbox-exec", "-D", parameter,
                              "-f", argv[2], argv[0], "--check", name, argv[3], NULL};
        execv(child[0], child);
        perror("owned sandbox launcher");
        return 3;
    }
    if (argc != 4 || strcmp(argv[1], "--check") != 0 ||
        strcmp(argv[2], name) != 0 ||
        (strcmp(argv[3], "denied") != 0 && strcmp(argv[3], "success") != 0)) {
        fputs("usage: owned-fixture --sandbox PROFILE denied|success\n", stderr);
        return 2;
    }
    (void)setvbuf(stdout, NULL, _IONBF, 0);
    printf("owned_name=%s\n", name);
    /* Allow the existing process-group supervisor to establish its identity. */
    usleep(200000);
    mach_port_t receive = MACH_PORT_NULL;
    kern_return_t result = bootstrap_check_in(bootstrap_port, name, &receive);
    mach_port_type_t type = 0;
    kern_return_t type_result = KERN_INVALID_NAME;
    kern_return_t drop_result = KERN_SUCCESS;
    if (result == BOOTSTRAP_SUCCESS && MACH_PORT_VALID(receive)) {
        type_result = mach_port_type(mach_task_self(), receive, &type);
        if (type_result == KERN_SUCCESS && (type & MACH_PORT_TYPE_RECEIVE) != 0) {
            drop_result = mach_port_mod_refs(mach_task_self(), receive,
                                             MACH_PORT_RIGHT_RECEIVE, -1);
        }
    }
    printf("check_in_calls=1 bootstrap_kr=%d receive_valid=%d receive_right=%d "
           "receive_drop_kr=%d core_calls=0\n",
           result, MACH_PORT_VALID(receive),
           type_result == KERN_SUCCESS && (type & MACH_PORT_TYPE_RECEIVE) != 0,
           drop_result);
    if (strcmp(argv[3], "denied") == 0) {
        return result == BOOTSTRAP_NOT_PRIVILEGED && receive == MACH_PORT_NULL ? 0 : 1;
    }
    return result == BOOTSTRAP_SUCCESS && type_result == KERN_SUCCESS &&
           (type & MACH_PORT_TYPE_RECEIVE) != 0 && drop_result == KERN_SUCCESS ? 0 : 1;
}
