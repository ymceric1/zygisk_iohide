#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/types.h>
#include <unistd.h>

static ssize_t read_file_once(const char *path, char *buf, size_t sz, int *err_out)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    ssize_t n;
    int saved;

    if (fd < 0) {
        if (err_out)
            *err_out = errno;
        return -1;
    }
    n = read(fd, buf, sz - 1);
    saved = errno;
    close(fd);
    if (err_out)
        *err_out = saved;
    if (n < 0)
        return -1;
    buf[n] = '\0';
    return n;
}

static void print_io_block(const char *tag)
{
    char buf[1024];
    int err = 0;
    ssize_t n = read_file_once("/proc/self/io", buf, sizeof(buf), &err);

    if (n < 0)
        printf("== %s read_n=%zd errno=%d ==\n<read failed: %s>\n",
               tag, n, err, strerror(err));
    else
        printf("== %s read_n=%zd ==\n%s", tag, n, buf);
    fflush(stdout);
}

static void print_status_fields(const char *tag)
{
    char buf[4096];
    int err = 0;
    ssize_t n = read_file_once("/proc/self/status", buf, sizeof(buf), &err);
    char *p;

    printf("== %s ==\n", tag);
    if (n < 0) {
        printf("status read failed: %s\n", strerror(err));
        fflush(stdout);
        return;
    }
    p = buf;
    while (*p) {
        char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);

        if ((len >= 8 && !strncmp(p, "Seccomp:", 8)) ||
            (len >= 16 && !strncmp(p, "Seccomp_filters:", 16)) ||
            (len >= 10 && !strncmp(p, "NoNewPrivs:", 11)) ||
            (len >= 7 && !strncmp(p, "SigCgt:", 7))) {
            printf("%.*s\n", (int)len, p);
        }
        if (!nl)
            break;
        p = nl + 1;
    }
    fflush(stdout);
}

static void print_identity(const char *tag)
{
    char comm[32];
    long sec;
    int err;

    memset(comm, 0, sizeof(comm));
    if (prctl(PR_GET_NAME, (unsigned long)comm, 0, 0, 0) < 0)
        snprintf(comm, sizeof(comm), "<err:%s>", strerror(errno));
    errno = 0;
    sec = prctl(PR_GET_SECCOMP, 0, 0, 0, 0);
    err = errno;
    printf("== %s ==\n", tag);
    printf("pid=%d ppid=%d comm=%s prctl_seccomp=%ld prctl_errno=%d\n",
           (int)getpid(), (int)getppid(), comm, sec, err);
    fflush(stdout);
}

int main(int argc, char **argv)
{
    const char *path = argc > 1 ? argv[1] : "/etc/hostname";
    char tmp[4096];
    int fd;
    ssize_t rn = -1;
    int rerr = 0;

    setvbuf(stdout, NULL, _IONBF, 0);

    print_identity("identity-before");
    print_status_fields("status-before");
    print_io_block("io-first");

    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        rn = read(fd, tmp, sizeof(tmp));
        rerr = errno;
        close(fd);
    } else {
        rerr = errno;
    }
    printf("real_read path=%s n=%zd errno=%d\n", path, rn, rn < 0 ? rerr : 0);
    fflush(stdout);

    print_io_block("io-second");
    print_identity("identity-after");
    print_status_fields("status-after");
    return 0;
}
