#include "activity_probe.h"
#include "core_control.h"
#include "core_telemetry.h"
#include "observer_probe.h"
#include <dlfcn.h>
#include "memory_probe.h"
#include <inttypes.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static const char engine_path[] =
    "/Applications/WeChat.app/Contents/MacOS/WeChatAppEx.app/Contents/Resources/"
    "WeChatAppEx Framework.framework/Versions/C/WeChatAppEx Framework";

static const uintptr_t kGetAppletPublicLibVersionRva = (uintptr_t)0x364d358;
static const uintptr_t kGetXwebVersionRva = (uintptr_t)0x364d360;
static const uintptr_t kPrimaryAddressPointRva = (uintptr_t)0xb4aedf8;
static const uintptr_t kSecondaryAddressPointRva = (uintptr_t)0xb4aeef0;
static const uintptr_t kQueryInterfaceRva = (uintptr_t)0x974b1d0;
static const uintptr_t kQueryInterfaceNullOutRva = (uintptr_t)0x974b354;
static const uintptr_t kInitializeBrowsingCoreRva = (uintptr_t)0x974bcd8;
static const uintptr_t kBootstrapCheckInCallRva = (uintptr_t)0x2bb73a8;
static const unsigned char kBootstrapCallReturnBytes[] =
    {0xc2, 0x6b, 0xb8, 0x95, 0xf4, 0x03, 0x00, 0xaa};
static const uintptr_t kAddressPointSpan = (uintptr_t)0xf8;

static const unsigned char kGetAppletPublicLibVersionBytes[] =
    {0x60, 0xd0, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6};
static const unsigned char kGetXwebVersionBytes[] =
    {0xa0, 0xdb, 0x8c, 0x52, 0xc0, 0x03, 0x5f, 0xd6};
static const unsigned char kQueryInterfaceEntryBytes[] =
    {0x22, 0x0c, 0x00, 0xb4};
static const unsigned char kQueryInterfaceNullOutBytes[] =
    {0x00, 0x00, 0x80, 0x12, 0xc0, 0x03, 0x5f, 0xd6};

typedef uint32_t (*version_function_t)(void);
typedef int32_t (*query_interface_function_t)(void *, const char *, void *);
typedef uint32_t (*initialize_core_function_t)(void *, const char *, const char *, const void *);
static const unsigned char kInitializeCoreEntryBytes[] = {
    0xff, 0x83, 0x06, 0xd1, 0xfa, 0x67, 0x15, 0xa9,
    0xf8, 0x5f, 0x16, 0xa9, 0xf6, 0x57, 0x17, 0xa9,
};

static void report_fatal_signal(int signal_number) {
    static const char message[] = "factory_signal=abnormal termination\n";
    (void)write(STDERR_FILENO, message, sizeof(message) - 1);
    _exit(128 + signal_number);
}

static int same_image(void *address, void *reference, Dl_info *address_image) {
    Dl_info reference_image;
    Dl_info local_image;
    Dl_info *target_image = address_image == NULL ? &local_image : address_image;
    if (address == NULL || reference == NULL ||
        dladdr(address, target_image) == 0 || dladdr(reference, &reference_image) == 0) {
        return 0;
    }
    return target_image->dli_fbase != NULL &&
           target_image->dli_fbase == reference_image.dli_fbase;
}

static int address_has_rva(void *address, const Dl_info *image, uintptr_t rva) {
    if (address == NULL || image == NULL || image->dli_fbase == NULL) {
        return 0;
    }
    const uintptr_t base = (uintptr_t)image->dli_fbase;
    return rva <= UINTPTR_MAX - base &&
           (uintptr_t)address == base + rva;
}

static int read_code_fingerprint(void *address, const Dl_info *engine_image,
                                 uintptr_t expected_rva,
                                 const unsigned char *expected, size_t length) {
    Dl_info target_image;
    uintptr_t aligned;
    size_t offset;
    size_t word_count;
    uintptr_t words[2] = {0, 0};
    unsigned char actual[sizeof(words)];
    vm_prot_t protection = 0;

    if (length == 0 || length > sizeof(actual) ||
        dladdr(address, &target_image) == 0 ||
        target_image.dli_fbase != engine_image->dli_fbase ||
        !address_has_rva(address, engine_image, expected_rva)) {
        return 0;
    }
    protection = 0;
    aligned = (uintptr_t)address & ~(sizeof(uintptr_t) - 1);
    offset = (size_t)((uintptr_t)address - aligned);
    if (offset > sizeof(actual) || length > sizeof(actual) - offset) {
        return 0;
    }
    word_count = (offset + length + sizeof(uintptr_t) - 1) / sizeof(uintptr_t);
    if (word_count == 0 || word_count > 2 ||
        wmpf_read_pointer_array((const void *)aligned, words, word_count,
                                &protection) != KERN_SUCCESS ||
        (protection & VM_PROT_EXECUTE) == 0) {
        return 0;
    }
    memcpy(actual, words, word_count * sizeof(uintptr_t));
    return memcmp(actual + offset, expected, length) == 0;
}

static int verify_leaf_export(void *symbol, void *factory_symbol,
                              const Dl_info *engine_image, uintptr_t expected_rva,
                              const unsigned char *expected, size_t expected_length,
                              const char *name, uint32_t expected_value,
                              uint32_t *actual_value) {
    union {
        void *symbol;
        version_function_t call;
    } entrypoint = {.symbol = symbol};
    if (symbol == NULL || !same_image(symbol, factory_symbol, NULL) ||
        !read_code_fingerprint(symbol, engine_image, expected_rva, expected,
                               expected_length)) {
        fprintf(stderr, "contract_error=%s export address or fingerprint mismatch\n", name);
        return 0;
    }
    *actual_value = entrypoint.call();
    printf("%s_probe=verified; rva=0x%" PRIxPTR "; return_u32=%" PRIu32
           "; expected_u32=%" PRIu32 "\n",
           name, expected_rva, *actual_value, expected_value);
    if (*actual_value != expected_value) {
        fprintf(stderr, "contract_error=%s returned unexpected value\n", name);
        return 0;
    }
    return 1;
}

static int verify_primary_method_prefix(const uintptr_t *methods, size_t count,
                                        void *factory_symbol, const Dl_info *engine_image) {
    if (count == 0 || methods[0] == 0 ||
        !same_image((void *)methods[0], factory_symbol, NULL) ||
        !address_has_rva((void *)methods[0], engine_image, kQueryInterfaceRva) ||
        !read_code_fingerprint((void *)methods[0], engine_image, kQueryInterfaceRva,
                               kQueryInterfaceEntryBytes,
                               sizeof(kQueryInterfaceEntryBytes))) {
        fprintf(stderr, "contract_error=primary QueryInterface entry validation failed\n");
        return 0;
    }
    return 1;
}

static uint64_t activity_monotonic_nanoseconds(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        return 0;
    }
    return (uint64_t)now.tv_sec * UINT64_C(1000000000) +
           (uint64_t)now.tv_nsec;
}

static int run_activity_probe(void *root, void *factory_symbol,
                              const Dl_info *factory_image) {
    uint64_t helper_main_thread_id = 0;
    const int thread_id_status = pthread_threadid_np(NULL, &helper_main_thread_id);
    const uint64_t timeout_ns = UINT64_C(5000000000);
    const uint64_t retry_ns = UINT64_C(10000000);
    const uint64_t started = activity_monotonic_nanoseconds();
    uint64_t attempt = 0;
    WmpfActivitySnapshot last_snapshot;
    if (started == 0) {
        fprintf(stderr, "activity_probe_error=monotonic_clock_unavailable\n");
        return 1;
    }
    memset(&last_snapshot, 0, sizeof(last_snapshot));
    last_snapshot.helper_main_thread_id = helper_main_thread_id;

    printf("activity_probe_window_ms=5000 retry_interval_ms=10 snapshot_non_atomic=1 "
           "helper_main_thread_status=%d helper_main_thread_id=%" PRIu64 "\n",
           thread_id_status, helper_main_thread_id);
    puts("activity_probe_scope=factory_object_graph_only; no Core/QI-success/FlueMain/private-method/handler/TLS call");

    for (;;) {
        const uint64_t now = activity_monotonic_nanoseconds();
        if (now == 0) {
            fprintf(stderr, "activity_probe_error=monotonic_clock_unavailable\n");
            return 1;
        }
        const uint64_t elapsed = now >= started ? now - started : 0;
        if (elapsed > timeout_ns) {
            break;
        }
        memset(&last_snapshot, 0, sizeof(last_snapshot));
        if (!wmpf_capture_activity_snapshot(root, factory_symbol, factory_image,
                                            helper_main_thread_id,
                                            &last_snapshot)) {
            fprintf(stderr, "activity_probe_error=snapshot_capture_failed\n");
            return 1;
        }
        attempt++;
        last_snapshot.attempt = attempt;
        last_snapshot.elapsed_ms = elapsed / UINT64_C(1000000);
        if (wmpf_activity_snapshot_complete(&last_snapshot)) {
            wmpf_print_activity_snapshot(&last_snapshot);
            puts("activity_probe_result=observed; bounded snapshot markers were simultaneously present at one non-atomic sample");
            return 0;
        }
        if (elapsed + retry_ns > timeout_ns) {
            break;
        }
        struct timespec retry = {
            .tv_sec = 0,
            .tv_nsec = (long)retry_ns,
        };
        (void)nanosleep(&retry, NULL);
    }

    last_snapshot.attempt = attempt;
    const uint64_t finished = activity_monotonic_nanoseconds();
    last_snapshot.elapsed_ms = finished >= started
                                   ? (finished - started) / UINT64_C(1000000)
                                   : 5000;
    wmpf_print_activity_snapshot(&last_snapshot);
    printf("activity_probe_result=unobserved; reason=timeout_or_incomplete; attempts=%" PRIu64
           "; timeout_ms=5000; no_lifecycle_conclusion=1\n", attempt);
    return 2;
}

static int observe_core_once(void *receiver, uintptr_t entry,
                              const Dl_info *image) {
    const char *config = getenv("WMPF_PROBE_CORE_CONFIG");
    if (config == NULL || strlen(config) > 4095 ||
        !read_code_fingerprint((void *)entry, image, kInitializeBrowsingCoreRva,
                               kInitializeCoreEntryBytes, sizeof(kInitializeCoreEntryBytes))) {
        fputs("core_not_attempted=1; entry fingerprint or owned configuration failed\n", stderr);
        return 15;
    }
    const uintptr_t base = (uintptr_t)image->dli_fbase;
    if (base > UINTPTR_MAX - WMPF_BOOTSTRAP_CALLER_RVA ||
        !read_code_fingerprint((void *)(base + kBootstrapCheckInCallRva), image,
                               kBootstrapCheckInCallRva, kBootstrapCallReturnBytes,
                               sizeof(kBootstrapCallReturnBytes))) {
        fputs("core_not_attempted=1; bootstrap caller fingerprint mismatch\n", stderr);
        return 17;
    }
    /* Research contract: public service slot 5, x0=this, x1=JSON bytes,
     * x2=runtime parent bytes, x3=stable own observer. No internal/TLS entry. */
    static const char runtime_parent[] = "/Applications/WeChat.app/Contents/MacOS";
    union { uintptr_t address; initialize_core_function_t call; } core = {.address = entry};
    puts("preflight_passed; reject_only=1; target_call_count_max=1");
    fflush(stdout);
    if (!wmpf_core_observation_begin()) {
        fputs("core_not_attempted=1; parent deadline handshake failed\n", stderr);
        return 16;
    }
    if (!wmpf_telemetry_arm_bootstrap(base + WMPF_BOOTSTRAP_CALLER_RVA,
                                     WMPF_BOOTSTRAP_ENGINE)) {
        fputs("core_not_attempted=1; bootstrap scalar journal could not be armed\n", stderr);
        return 18;
    }
    puts("bootstrap_capture_armed=1; source=verified_engine_return_site; rva=0x2bb73ac; forward_unchanged=1");
    const uint32_t raw = core.call(receiver, config, runtime_parent, &wmpf_observer_receiver);
    const uint64_t returned_ns = wmpf_core_monotonic_ns();
    wmpf_telemetry_mark_wrapper(raw, returned_ns);
    printf("core_wrapper_return_raw32=%" PRIu32 " signed32=%" PRId32
           " monotonic_ns=%" PRIu64 "; submission_only=1\n",
           raw, (int32_t)raw, returned_ns);
    fflush(stdout);
    wmpf_core_observation_wait();
}

int main(int argc, char **argv) {
    int call_factory = 0;
    int contract_probe = 0;
    int activity_probe = 0;
    int core_observe = 0;
    (void)setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 2 || (argc == 2 && argv[1][0] != '-')) {
        fprintf(stderr, "usage: engine-host [--call-browsing-factory|--contract-probe|--activity-probe|--core-observe]\n");
        return 2;
    }
    if (argc == 2) {
        if (strcmp(argv[1], "--call-browsing-factory") == 0) {
            call_factory = 1;
        } else if (strcmp(argv[1], "--contract-probe") == 0) {
            call_factory = 1;
            contract_probe = 1;
        } else if (strcmp(argv[1], "--activity-probe") == 0) {
            call_factory = 1;
            contract_probe = 1;
            activity_probe = 1;
        } else if (strcmp(argv[1], "--core-observe") == 0) {
            call_factory = contract_probe = activity_probe = core_observe = 1;
        } else {
            fprintf(stderr, "usage: engine-host [--call-browsing-factory|--contract-probe|--activity-probe|--core-observe]\n");
            return 2;
        }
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

    Dl_info factory_image;
    if (dladdr(factory_symbol, &factory_image) == 0 || factory_image.dli_fbase == NULL) {
        fprintf(stderr, "contract_error=factory image identity unavailable\n");
        return 5;
    }

    if (contract_probe) {
        dlerror();
        void *applet_version_symbol = dlsym(handle, "GetAppletPublicLibVersion");
        const char *applet_version_error = dlerror();
        dlerror();
        void *xweb_version_symbol = dlsym(handle, "GetXwebVersion");
        const char *xweb_version_error = dlerror();
        uint32_t applet_version = 0;
        uint32_t xweb_version = 0;
        if (applet_version_symbol == NULL || applet_version_error != NULL ||
            xweb_version_symbol == NULL || xweb_version_error != NULL) {
            fprintf(stderr, "contract_error=version export unavailable\n");
            return 6;
        }
        if (!verify_leaf_export(applet_version_symbol, factory_symbol, &factory_image,
                                kGetAppletPublicLibVersionRva,
                                kGetAppletPublicLibVersionBytes,
                                sizeof(kGetAppletPublicLibVersionBytes),
                                "GetAppletPublicLibVersion", 1667, &applet_version) ||
            !verify_leaf_export(xweb_version_symbol, factory_symbol, &factory_image,
                                kGetXwebVersionRva, kGetXwebVersionBytes,
                                sizeof(kGetXwebVersionBytes), "GetXwebVersion", 26333,
                                &xweb_version)) {
            return 7;
        }
        puts("version_values_are_leaf_contracts_only; no application-ready or SDK-ready claim");
    }

    /* Static arm64 inspection of this exact export showed a no-argument
       pointer-returning C entry: it reads/initializes an internal singleton
       and returns that pointer in x0. The first two fields are the primary
       and secondary address points of a multiple-inheritance vtable group;
       inspect bounded metadata, never call an unknown entry. */
    union {
        void *symbol;
        void *(*call)(void);
    } entrypoint = {.symbol = factory_symbol};
    fputs("factory_call=begin; no arguments; no returned object methods invoked\n", stderr);
    fflush(stderr);
    void *result = entrypoint.call();
    printf("factory_call=returned; result=%s; object deliberately not destroyed; disposable process will exit\n",
           result == NULL ? "null" : "non_null");
    if (result == NULL) {
        return 8;
    }

    uintptr_t object_fields[2] = {0, 0};
    uintptr_t primary_methods[8] = {0};
    uintptr_t secondary_methods[1] = {0};
    vm_prot_t object_protection = 0;
    vm_prot_t primary_protection = 0;
    vm_prot_t secondary_protection = 0;
    kern_return_t object_status = wmpf_read_pointer_array(
        result, object_fields, 2, &object_protection);
    kern_return_t primary_status = KERN_FAILURE;
    kern_return_t secondary_status = KERN_FAILURE;
    int primary_same = 0;
    int secondary_same = 0;
    int address_point_relation = 0;
    if (object_status == KERN_SUCCESS) {
        primary_status = wmpf_read_pointer_array(
            (const void *)object_fields[0], primary_methods, 8, &primary_protection);
        secondary_status = wmpf_read_pointer_array(
            (const void *)object_fields[1], secondary_methods, 1, &secondary_protection);
        address_point_relation = object_fields[0] <= UINTPTR_MAX - kAddressPointSpan &&
                                 object_fields[1] == object_fields[0] + kAddressPointSpan;
    }
    Dl_info primary_image;
    Dl_info secondary_image;
    if (object_status == KERN_SUCCESS) {
        primary_same = same_image((void *)object_fields[0], factory_symbol, &primary_image);
        secondary_same = same_image((void *)object_fields[1], factory_symbol, &secondary_image);
    }
    int primary_rva_ok = primary_same && address_has_rva(
        (void *)object_fields[0], &factory_image, kPrimaryAddressPointRva);
    int secondary_rva_ok = secondary_same && address_has_rva(
        (void *)object_fields[1], &factory_image, kSecondaryAddressPointRva);
    printf("object_address_points_probe: readable=%d primary_rva=0x%" PRIxPTR
           " secondary_rva=0x%" PRIxPTR " primary_same_engine=%d"
           " secondary_same_engine=%d relation_primary_plus_0xf8=%d"
           " primary_read_only=%d secondary_read_only=%d\n",
           object_status == KERN_SUCCESS,
           primary_same && object_fields[0] >= (uintptr_t)factory_image.dli_fbase
               ? object_fields[0] - (uintptr_t)factory_image.dli_fbase : 0,
           secondary_same && object_fields[1] >= (uintptr_t)factory_image.dli_fbase
               ? object_fields[1] - (uintptr_t)factory_image.dli_fbase : 0,
           primary_same, secondary_same, address_point_relation,
           primary_status == KERN_SUCCESS && (primary_protection & VM_PROT_WRITE) == 0,
           secondary_status == KERN_SUCCESS && (secondary_protection & VM_PROT_WRITE) == 0);
    if (object_status != KERN_SUCCESS || !primary_rva_ok || !secondary_rva_ok ||
        !address_point_relation || primary_status != KERN_SUCCESS ||
        secondary_status != KERN_SUCCESS ||
        (primary_protection & VM_PROT_WRITE) != 0 ||
        (secondary_protection & VM_PROT_WRITE) != 0) {
        fprintf(stderr, "contract_error=primary/secondary address point validation failed\n");
        return 9;
    }

    int method_prefix_read_only = (primary_protection & VM_PROT_WRITE) == 0;
    printf("primary_method_prefix_probe: bounded_8_pointer_read=%d read_only=%d\n",
           primary_status == KERN_SUCCESS, method_prefix_read_only);
    if (!method_prefix_read_only || !verify_primary_method_prefix(
            primary_methods, 8, factory_symbol, &factory_image)) {
        return 10;
    }
    puts("primary_method_0=engine_rva:0x974b1d0; identified=QueryInterface; no call yet");
    for (size_t i = 0; i < 8; i++) {
        Dl_info target_image;
        vm_prot_t target_protection = 0;
        if (primary_methods[i] == 0 ||
            wmpf_query_readable_region((const void *)primary_methods[i], sizeof(uint32_t),
                                       &target_protection) != KERN_SUCCESS ||
            (target_protection & VM_PROT_EXECUTE) == 0 ||
            dladdr((void *)primary_methods[i], &target_image) == 0) {
            printf("primary_method_%zu=unresolved_or_non_executable\n", i);
        } else if (target_image.dli_fbase == factory_image.dli_fbase &&
                   primary_methods[i] >= (uintptr_t)factory_image.dli_fbase) {
            printf("primary_method_%zu=engine_rva:0x%" PRIxPTR "\n", i,
                   primary_methods[i] - (uintptr_t)factory_image.dli_fbase);
        } else {
            printf("primary_method_%zu=executable_in_other_image\n", i);
        }
    }

    if (contract_probe) {
        unsigned char *branch_address = (unsigned char *)factory_image.dli_fbase +
                                        kQueryInterfaceNullOutRva;
        if (!read_code_fingerprint(branch_address, &factory_image,
                                   kQueryInterfaceNullOutRva,
                                   kQueryInterfaceNullOutBytes,
                                   sizeof(kQueryInterfaceNullOutBytes))) {
            fprintf(stderr, "contract_error=QueryInterface null-output branch fingerprint mismatch\n");
            return 11;
        }
        if (!read_code_fingerprint((void *)primary_methods[0], &factory_image,
                                   kQueryInterfaceRva, kQueryInterfaceEntryBytes,
                                   sizeof(kQueryInterfaceEntryBytes))) {
            fprintf(stderr, "contract_error=QueryInterface entry fingerprint mismatch\n");
            return 12;
        }
        union {
            uintptr_t address;
            query_interface_function_t call;
        } query_entry = {.address = primary_methods[0]};
        static const char known_interface_name[] = "IAppletManagerV3";
        int32_t query_result = query_entry.call(result, known_interface_name, NULL);
        printf("query_interface_null_out=returned; signed32=%" PRId32
               "; unsigned32=%" PRIu32 "; x1_name=%s; x2_is_null=1\n",
               query_result, (uint32_t)query_result, known_interface_name);
        if (query_result != INT32_C(-1)) {
            fprintf(stderr, "contract_error=QueryInterface null-output rejection result mismatch\n");
            return 13;
        }
        puts("query_interface_null_out_contract=verified; no output memory, unknown slot, supported-name success path, initializer, or destructor invoked");
    }

    puts("factory address-point metadata verified; no unknown object method invoked");
    if (activity_probe) {
        int activity_status = run_activity_probe(result, factory_symbol, &factory_image);
        if (activity_status == 1 || (core_observe && activity_status != 0)) {
            fputs("core_not_attempted=1; activity preflight incomplete\n", stderr);
            return 14;
        }
    }
    if (core_observe) return observe_core_once(result, primary_methods[5], &factory_image);
    return 0;
}
