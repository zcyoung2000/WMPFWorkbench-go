#include <dlfcn.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const char engine_path[] =
    "/Applications/WeChat.app/Contents/MacOS/WeChatAppEx.app/Contents/Resources/"
    "WeChatAppEx Framework.framework/Versions/C/WeChatAppEx Framework";

static void report_fatal_signal(int signal_number) {
    static const char message[] = "factory_signal=abnormal termination\n";
    (void)write(STDERR_FILENO, message, sizeof(message) - 1);
    _exit(128 + signal_number);
}

int main(int argc, char **argv) {
    int call_factory = argc == 2 && argv[1][0] == '-' && argv[1][1] == '-';
    if (argc > 2 || (argc == 2 && !call_factory)) {
        fprintf(stderr, "usage: engine-host [--call-browsing-factory]\n");
        return 2;
    }
    if (call_factory && strcmp(argv[1], "--call-browsing-factory") != 0) {
        fprintf(stderr, "usage: engine-host [--call-browsing-factory]\n");
        return 2;
    }

    (void)signal(SIGABRT, report_fatal_signal);
    (void)signal(SIGBUS, report_fatal_signal);
    (void)signal(SIGFPE, report_fatal_signal);
    (void)signal(SIGILL, report_fatal_signal);
    (void)signal(SIGSEGV, report_fatal_signal);

    void *handle = dlopen(engine_path, RTLD_LAZY | RTLD_LOCAL);
    if (handle == NULL) {
        const char *error = dlerror();
        fprintf(stderr, "isolated engine dlopen failed: %s\n", error == NULL ? "unknown" : error);
        return 3;
    }

    dlerror();
    void *factory_symbol = dlsym(handle, "GetBrowsingService");
    const char *factory_error = dlerror();
    dlerror();
    void *entry = dlsym(handle, "FlueMain");
    const char *entry_error = dlerror();

    printf("engine image loaded in disposable sandbox; GetBrowsingService=%s; FlueMain=%s\n",
           factory_symbol != NULL && factory_error == NULL ? "present" : "absent",
           entry != NULL && entry_error == NULL ? "present" : "absent");
    if (!call_factory) {
        puts("No exported function or C++ interface was called; process exits without explicit dlclose.");
        return 0;
    }
    if (factory_symbol == NULL || factory_error != NULL) {
        fprintf(stderr, "factory_error=GetBrowsingService symbol unavailable\n");
        return 4;
    }

    /* Static arm64 inspection of this exact export showed a no-argument
       pointer-returning C entry: it reads/initializes an internal singleton
       and returns that pointer in x0. Do not infer or invoke any vtable. */
    union {
        void *symbol;
        void *(*call)(void);
    } entrypoint = {.symbol = factory_symbol};
    fputs("factory_call=begin; no arguments; no returned object methods invoked\n", stderr);
    fflush(stderr);
    void *result = entrypoint.call();
    printf("factory_call=returned; result=%s; object deliberately not destroyed; disposable process will exit\n",
           result == NULL ? "null" : "non_null");
    return 0;
}
