#include <dlfcn.h>
#include "memory_probe.h"
#include <inttypes.h>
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
       and returns that pointer in x0. Treat its first word only as an
       untyped candidate pointer; inspect bounded metadata, never call a slot. */
    union {
        void *symbol;
        void *(*call)(void);
    } entrypoint = {.symbol = factory_symbol};
    fputs("factory_call=begin; no arguments; no returned object methods invoked\n", stderr);
    fflush(stderr);
    void *result = entrypoint.call();
    printf("factory_call=returned; result=%s; object deliberately not destroyed; disposable process will exit\n",
           result == NULL ? "null" : "non_null");
    if (result != NULL) {
        Dl_info factory_image;
        Dl_info first_word_image;
        uintptr_t first_word = 0;
        uintptr_t candidate_slots[8] = {0};
        vm_prot_t object_protection = 0;
        vm_prot_t table_protection = 0;
        kern_return_t object_status = wmpf_read_pointer_word(result, &first_word,
                                                             &object_protection);
        int table_status = KERN_FAILURE;
        int same_image = 0;
        int table_read_only = 0;
        if (object_status == KERN_SUCCESS && first_word != 0 &&
            dladdr(factory_symbol, &factory_image) != 0 &&
            dladdr((void *)first_word, &first_word_image) != 0) {
            same_image = factory_image.dli_fbase != NULL &&
                         factory_image.dli_fbase == first_word_image.dli_fbase;
            if (same_image) {
                table_status = wmpf_read_pointer_array((const void *)first_word,
                                                       candidate_slots, 8,
                                                       &table_protection);
                table_read_only = table_status == KERN_SUCCESS &&
                                  (table_protection & VM_PROT_WRITE) == 0;
            }
        }
        printf("first_word_probe: object_readable=%d target_same_engine_image=%d "
               "bounded_8_pointer_read=%d target_read_only=%d\n",
               object_status == KERN_SUCCESS, same_image,
               table_status == KERN_SUCCESS, table_read_only);
        if (table_status == KERN_SUCCESS && table_read_only && same_image) {
            const uintptr_t engine_base = (uintptr_t)factory_image.dli_fbase;
            if (first_word >= engine_base) {
                printf("candidate_table_rva=0x%" PRIxPTR "\n",
                       first_word - engine_base);
            } else {
                puts("candidate_table_address_before_image_base");
            }
            puts("candidate_table_prefix=8 pointers; no slot invoked; no full layout or signature inferred");
            for (size_t i = 0; i < 8; i++) {
                Dl_info target_image;
                vm_prot_t target_protection = 0;
                kern_return_t target_status;
                if (candidate_slots[i] == 0) {
                    printf("candidate_slot_%zu=null\n", i);
                    continue;
                }
                target_status = wmpf_query_readable_region(
                    (const void *)candidate_slots[i], (mach_vm_size_t)sizeof(uint32_t),
                    &target_protection);
                if (target_status != KERN_SUCCESS ||
                    (target_protection & VM_PROT_EXECUTE) == 0 ||
                    dladdr((void *)candidate_slots[i], &target_image) == 0) {
                    printf("candidate_slot_%zu=unresolved_or_non_executable\n", i);
                    continue;
                }
                if (target_image.dli_fbase == factory_image.dli_fbase &&
                    candidate_slots[i] >= engine_base) {
                    printf("candidate_slot_%zu=engine_rva:0x%" PRIxPTR "\n", i,
                           candidate_slots[i] - engine_base);
                } else if (target_image.dli_fbase == factory_image.dli_fbase) {
                    printf("candidate_slot_%zu=engine_address_before_image_base\n", i);
                } else {
                    printf("candidate_slot_%zu=executable_in_other_image\n", i);
                }
            }
        }
    }
    return 0;
}
