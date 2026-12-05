#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

static void ignore_term_forever(void) {
    (void)signal(SIGTERM, SIG_IGN);
    for (;;) {
        (void)sleep(30);
    }
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: reaper-fixture normal|ignore-term|self-term|ignore-term-child [pid-file]\n");
        return 2;
    }
    if (strcmp(argv[1], "normal") == 0) {
        return 0;
    }
    if (strcmp(argv[1], "self-term") == 0) {
        const struct timespec pause = {.tv_sec = 0, .tv_nsec = 100 * 1000 * 1000};
        (void)nanosleep(&pause, NULL);
        (void)raise(SIGTERM);
        return 99;
    }
    if (strcmp(argv[1], "ignore-term") == 0) {
        ignore_term_forever();
    }
    if (strcmp(argv[1], "ignore-term-child") == 0 && argc == 3) {
        const pid_t child = fork();
        if (child < 0) {
            perror("fork");
            return 3;
        }
        if (child == 0) {
            ignore_term_forever();
        }
        FILE *pid_file = fopen(argv[2], "w");
        if (pid_file == NULL) {
            perror("fopen pid file");
            return 4;
        }
        fprintf(pid_file, "%d\n", child);
        fclose(pid_file);
        ignore_term_forever();
    }
    fprintf(stderr, "unknown reaper-fixture mode: %s\n", argv[1]);
    return 2;
}
