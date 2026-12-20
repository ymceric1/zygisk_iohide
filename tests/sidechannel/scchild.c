/*
 * scchild.c - non-target helper for sidechannel_probe.
 *
 * Normal mode: do one known read of 100000 bytes from /dev/zero, then read
 * /proc/self/io once and write the raw result to stdout.  Because comm is
 * "scchild" (not "scprobe"), the BPF target match must fail and the output
 * must contain the real task_io_accounting values (rchar >= 100000).
 *
 * --bench [N]: measure open+read+close for /proc/self/io and
 * /proc/self/status as a non-target process, printing avg/median/min/p95/max
 * in nanoseconds.  Used as the unmodified-procfs timing baseline.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static uint64_t mono_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static void bench_path(const char *label, const char *path, int n)
{
    uint64_t *samples = calloc((size_t)n, sizeof(*samples));
    char buf[1024];
    uint64_t sum = 0;
    int ok = 0;

    if (!samples) {
        printf("%s FAIL calloc\n", label);
        return;
    }
    for (int i = 0; i < n; i++) {
        uint64_t t0 = mono_ns();
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            ssize_t r = read(fd, buf, sizeof(buf));
            (void)r;
            close(fd);
            ok++;
        }
        uint64_t t1 = mono_ns();
        samples[i] = t1 - t0;
        sum += samples[i];
    }
    qsort(samples, (size_t)n, sizeof(*samples), cmp_u64);
    printf("%s N=%d ok=%d avg=%llu median=%llu p95=%llu min=%llu max=%llu\n",
           label, n, ok,
           (unsigned long long)(n ? sum / (uint64_t)n : 0),
           (unsigned long long)samples[n / 2],
           (unsigned long long)samples[(n * 95) / 100],
           (unsigned long long)samples[0],
           (unsigned long long)samples[n - 1]);
    free(samples);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--bench") == 0) {
        int n = argc > 2 ? atoi(argv[2]) : 2000;
        if (n <= 0) n = 2000;
        bench_path("scchild baseline /proc/self/io:", "/proc/self/io", n);
        bench_path("scchild baseline /proc/self/status:", "/proc/self/status", n);
        return 0;
    }
    const size_t nbytes = 100000;
    char *buf = malloc(nbytes);
    if (!buf) return 2;
    int zfd = open("/dev/zero", O_RDONLY | O_CLOEXEC);
    if (zfd < 0) { free(buf); return 2; }
    ssize_t nr = read(zfd, buf, nbytes);
    close(zfd);
    free(buf);
    if (nr != (ssize_t)nbytes) return 2;

    char iobuf[1024];
    int ifd = open("/proc/self/io", O_RDONLY | O_CLOEXEC);
    if (ifd < 0) return 2;
    ssize_t n = read(ifd, iobuf, sizeof(iobuf));
    close(ifd);
    if (n <= 0) return 2;

    ssize_t off = 0;
    while (off < n) {
        ssize_t w = write(STDOUT_FILENO, iobuf + off, (size_t)(n - off));
        if (w <= 0) break;
        off += w;
    }
    return 0;
}
