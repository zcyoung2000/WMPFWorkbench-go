/* Owned parent, outside Seatbelt. The child is a new process group and retains
 * its PID until all group signalling is over (waitid WNOWAIT before waitpid).
 * A two-pipe handshake arms an absolute deadline BEFORE the child may call Core.
 * No process name matching, user-session attachment, or target cleanup calls. */
#include "core_telemetry.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;
static volatile sig_atomic_t interrupted;
static void stop_requested(int value) { interrupted = value; }

static uint64_t now_ms(void) {
    struct timespec value;
    if (clock_gettime(CLOCK_MONOTONIC, &value) != 0) {
        return 0;
    }
    return (uint64_t)value.tv_sec * 1000 + (uint64_t)value.tv_nsec / 1000000;
}

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "usage: core-supervisor PROFILE OWNED-HOST MODE\n");
        return 2;
    }
    (void)setvbuf(stdout, NULL, _IONBF, 0);
    (void)signal(SIGPIPE, SIG_IGN);
    (void)signal(SIGTERM, stop_requested);
    (void)signal(SIGINT, stop_requested);
    int begin[2], ack[2];
    if (pipe(begin) || pipe(ack)) {
        perror("core-supervisor pipe");
        return 3;
    }
    for (size_t i = 0; i < 2; i++) {
        if (fcntl(begin[i], F_SETFD, FD_CLOEXEC) < 0 ||
            fcntl(ack[i], F_SETFD, FD_CLOEXEC) < 0) {
            return 3;
        }
    }
    WmpfCoreTelemetry *journal = NULL;
    const int journal_fd = wmpf_telemetry_create(argv[1], &journal);
    if (journal_fd < 0) {
        fputs("core_not_attempted=1; parent journal creation failed\n", stderr);
        return 3;
    }
    posix_spawnattr_t attributes;
    posix_spawn_file_actions_t actions;
    if (posix_spawnattr_init(&attributes) ||
        posix_spawn_file_actions_init(&actions) ||
        posix_spawnattr_setflags(&attributes, POSIX_SPAWN_SETPGROUP) ||
        posix_spawnattr_setpgroup(&attributes, 0) ||
        posix_spawn_file_actions_adddup2(&actions, begin[1], 100) ||
        posix_spawn_file_actions_adddup2(&actions, ack[0], 101) ||
        posix_spawn_file_actions_adddup2(&actions, journal_fd, WMPF_TELEMETRY_FD)) {
        return 3;
    }
    char *const child_argv[] = {"/usr/bin/sandbox-exec", "-f", argv[1], argv[2], argv[3], NULL};
    pid_t child = -1;
    const int spawned = posix_spawn(&child, child_argv[0], &actions,
                                     &attributes, child_argv, environ);
    (void)posix_spawn_file_actions_destroy(&actions);
    (void)posix_spawnattr_destroy(&attributes);
    close(begin[1]);
    close(ack[0]);
    close(journal_fd);
    if (spawned != 0) {
        fprintf(stderr, "core_not_attempted spawn_errno=%d\n", spawned);
        close(begin[0]);
        close(ack[1]);
        return 3;
    }

    const pid_t child_group = getpgid(child);
    printf("owned_processes supervisor_pid=%d supervisor_pgid=%d child_pid=%d child_pgid=%d\n",
           getpid(), getpgrp(), child, child_group);
    /* posix_spawn creates the group atomically. Keep the child unreaped until
     * all group signals are sent; the numeric group cannot be reused. */
    if (child_group != child || getpgrp() == child_group) {
        (void)kill(child, SIGKILL);
        while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {}
        fputs("core_not_attempted=1; child process-group validation failed\n", stderr);
        return 3;
    }
    const uint64_t started = now_ms();
    uint64_t deadline = started + 60000; /* bounded loader/factory preflight */
    uint64_t call_begin = 0, terminated = 0;
    int began = 0, cutoff = 0, monitor_error = started == 0;
    puts("core_supervisor_started loader_deadline_ms=60000 core_deadline_ms=5000 hard_kill_grace_ms=500");
    for (;;) {
        siginfo_t status = {0};
        if (waitid(P_PID, (id_t)child, &status, WEXITED | WNOHANG | WNOWAIT) != 0) {
            if (errno == EINTR) continue;
            monitor_error = 1;
            break;
        }
        if (status.si_pid == child) break;
        const uint64_t now = now_ms();
        /* Stop this observation as soon as the exact engine scalar is safely
         * published. The wrapper still returns the original result; only this
         * owned supervisor controls process lifetime. Invalid/fixture samples
         * do not qualify, and the absolute deadline is never extended. */
        const int captured = began &&
            atomic_load_explicit(&journal->bootstrap.armed, memory_order_acquire) == 1 &&
            atomic_load_explicit(&journal->bootstrap.state, memory_order_acquire) == 2 &&
            journal->bootstrap.source == WMPF_BOOTSTRAP_ENGINE &&
            journal->bootstrap.caller_rva == WMPF_BOOTSTRAP_CALLER_RVA;
        if (captured) puts("parent_bootstrap_captured_stop=1; no retry or readiness claim");
        if (monitor_error || now == 0 || interrupted || now >= deadline || captured) {
            cutoff = 1;
            terminated = now;
            printf("parent_deadline_terminate core_began=%d elapsed_from_begin_ms=%llu interrupted=%d\n",
                   began, (unsigned long long)(began ? now - call_begin : 0), (int)interrupted);
            (void)kill(-child, SIGTERM);
            /* Fixed, non-resettable grace. The child can print its bounded
             * snapshot; target return or callbacks never extend this deadline. */
            const uint64_t grace_deadline = now + 500;
            while (now_ms() != 0 && now_ms() < grace_deadline) {
                const struct timespec tick = {.tv_sec = 0, .tv_nsec = 10000000};
                (void)nanosleep(&tick, NULL);
            }
            break;
        }
        if (!began) {
            struct pollfd input = {.fd = begin[0], .events = POLLIN};
            const int polled = poll(&input, 1, 10);
            if (polled < 0 && errno != EINTR) {
                monitor_error = 1;
                continue;
            }
            if (polled > 0 && (input.revents & POLLIN)) {
                char marker = 0;
                if (read(begin[0], &marker, 1) != 1 || marker != 'B') {
                    monitor_error = 1;
                    continue;
                }
                call_begin = now_ms();
                if (call_begin == 0) {
                    monitor_error = 1;
                    continue;
                }
                began = 1;
                deadline = call_begin + 5000;
                printf("parent_core_deadline_armed monotonic_ms=%llu\n",
                       (unsigned long long)call_begin);
                if (write(ack[1], "G", 1) != 1) monitor_error = 1;
            } else if (polled > 0) {
                /* Pipe closed during preflight. Keep the outer deadline. */
                const struct timespec tick = {.tv_sec = 0, .tv_nsec = 10000000};
                (void)nanosleep(&tick, NULL);
            }
        } else {
            const struct timespec tick = {.tv_sec = 0, .tv_nsec = 10000000};
            (void)nanosleep(&tick, NULL);
        }
    }
    /* PID has not been reaped. It cannot be reused for an unrelated group. */
    (void)kill(-child, SIGKILL);
    if (cutoff) {
        printf("parent_hard_kill elapsed_from_begin_ms=%llu grace_elapsed_ms=%llu\n",
               (unsigned long long)(began ? now_ms() - call_begin : 0),
               (unsigned long long)(now_ms() - terminated));
    }
    close(begin[0]);
    close(ack[1]);
    int result = 0;
    while (waitpid(child, &result, 0) < 0) {
        if (errno != EINTR) {
            perror("core-supervisor waitpid");
            return 3;
        }
    }
    if (WIFSIGNALED(result)) {
        printf("target_exit_or_signal signal=%d\n", WTERMSIG(result));
    } else if (WIFEXITED(result)) {
        printf("target_exit_or_signal exit=%d\n", WEXITSTATUS(result));
    }
    puts("parent_reaped=1");
    wmpf_telemetry_print_after_reap(journal);
    (void)munmap(journal, sizeof(*journal));
    if (!began) puts("core_not_attempted=1; no begin handshake");
    return monitor_error || !began || interrupted ? 3 : 0;
}
