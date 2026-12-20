#define _GNU_SOURCE
#include "common.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

void util_set_err(char *err, size_t errsz, const char *fmt, ...)
{
    va_list ap;

    if (!err || errsz == 0)
        return;
    va_start(ap, fmt);
    vsnprintf(err, errsz, fmt, ap);
    va_end(ap);
    err[errsz - 1] = '\0';
}

int util_read_file(const char *path, unsigned char **out, size_t *outlen,
                   size_t max_len, char *err, size_t errsz)
{
    int fd = -1;
    struct stat st;
    unsigned char *buf = NULL;
    size_t cap = 4096, len = 0;

    if (out)
        *out = NULL;
    if (outlen)
        *outlen = 0;

    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        util_set_err(err, errsz, "open(%s) failed: %s", path, strerror(errno));
        return -1;
    }
    /* Note: sysfs files often report st_size=4096; do not trust it as a
     * rejection criterion, only as a hint for initial allocation. */
    if (fstat(fd, &st) == 0 && st.st_size > 0) {
        cap = (size_t)st.st_size;
        if (cap > max_len)
            cap = max_len;
    }
    if (cap > max_len)
        cap = max_len;
    if (cap == 0)
        cap = 1;

    buf = malloc(cap + 1);
    if (!buf) {
        util_set_err(err, errsz, "out of memory reading %s", path);
        close(fd);
        return -1;
    }

    for (;;) {
        ssize_t n;

        if (len == cap) {
            size_t ncap;
            unsigned char *nbuf;

            if (len >= max_len) {
                util_set_err(err, errsz, "%s exceeds max size %zu", path, max_len);
                free(buf);
                close(fd);
                return -1;
            }
            ncap = cap * 2;
            if (ncap > max_len)
                ncap = max_len;
            if (ncap <= cap)
                ncap = cap + 1;
            nbuf = realloc(buf, ncap + 1);
            if (!nbuf) {
                util_set_err(err, errsz, "out of memory reading %s", path);
                free(buf);
                close(fd);
                return -1;
            }
            buf = nbuf;
            cap = ncap;
        }
        n = read(fd, buf + len, cap - len);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            util_set_err(err, errsz, "read(%s) failed: %s", path, strerror(errno));
            free(buf);
            close(fd);
            return -1;
        }
        if (n == 0)
            break;
        len += (size_t)n;
    }
    close(fd);
    buf[len] = '\0';
    if (out)
        *out = buf;
    else
        free(buf);
    if (outlen)
        *outlen = len;
    return 0;
}
