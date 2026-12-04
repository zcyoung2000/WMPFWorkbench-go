#include "fixture.h"
#include <dlfcn.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    char executable[PATH_MAX];
    char library[PATH_MAX];
    char *slash;
    void *handle;
    int (*add)(int, int);
    const char *marker = getenv("WMPF_PROBE_MARKER");
    const char *report = getenv("WMPF_PROBE_REPORT");
    int result;

    if (argc != 1 || realpath(argv[0], executable) == NULL) {
        fprintf(stderr, "fixture host expects no arguments and a resolvable executable path\n");
        return 2;
    }
    slash = strrchr(executable, '/');
    if (slash == NULL || (size_t)(slash - executable) + sizeof("/libwmpf_probe_fixture.dylib") > sizeof(library)) {
        fprintf(stderr, "invalid fixture host path\n");
        return 2;
    }
    *slash = '\0';
    (void)snprintf(library, sizeof(library), "%s/libwmpf_probe_fixture.dylib", executable);

    handle = dlopen(library, RTLD_NOW | RTLD_LOCAL);
    if (handle == NULL) {
        fprintf(stderr, "fixture dlopen failed: %s\n", dlerror());
        return 3;
    }
    dlerror();
    *(void **)(&add) = dlsym(handle, "wmpf_probe_add");
    if (dlerror() != NULL || add == NULL) {
        fprintf(stderr, "fixture symbol lookup failed\n");
        dlclose(handle);
        return 4;
    }
    result = add(19, 23);
    if (result != 42) {
        fprintf(stderr, "fixture ABI mismatch: got %d\n", result);
        dlclose(handle);
        return 5;
    }
    if (marker == NULL || report == NULL) {
        fprintf(stderr, "fixture isolation paths are not configured\n");
        dlclose(handle);
        return 6;
    }
    printf("self-owned fixture loaded; known C ABI result=%d; scratch marker/report created\n", result);
    dlclose(handle);
    return 0;
}
