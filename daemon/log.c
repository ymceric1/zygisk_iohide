#define _GNU_SOURCE
#include "common.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

int g_log_fd = -1;
int g_foreground = 1;
int g_verbose = 1;

static void log_write_all(const char *buf, size_t len)
{
    if (g_log_fd >= 0) {
        size_t off = 0;
        while (off < len) {
            ssize_t n = write(g_log_fd, buf + off, len - off);
            if (n < 0) {
                if (errno == EINTR)
                    continue;
                break;
            }
            off += (size_t)n;
        }
    }
    if (g_foreground) {
        size_t off = 0;
        while (off < len) {
            ssize_t n = write(STDERR_FILENO, buf + off, len - off);
            if (n < 0) {
                if (errno == EINTR)
                    continue;
                break;
            }
            off += (size_t)n;
        }
    }
}

void log_msg(int level, const char *fmt, ...)
{
    char msg[1800];
    char line[2048];
    va_list ap;
    int mlen, n;
    struct timeval tv;
    struct tm tm;
    const char *tag;

    if (level == LOG_DEBUG && !g_verbose)
        return;

    va_start(ap, fmt);
    mlen = vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    if (mlen < 0)
        return;
    if ((size_t)mlen >= sizeof(msg))
        mlen = (int)sizeof(msg) - 1;

    switch (level) {
    case LOG_ERR: tag = "ERROR"; break;
    case LOG_WARN: tag = "WARN"; break;
    case LOG_INFO: tag = "INFO"; break;
    default: tag = "DEBUG"; break;
    }

    gettimeofday(&tv, NULL);
    localtime_r(&tv.tv_sec, &tm);
    n = snprintf(line, sizeof(line),
                 "%04d-%02d-%02d %02d:%02d:%02d.%03d [%s] %.*s\n",
                 tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                 tm.tm_hour, tm.tm_min, tm.tm_sec, (int)(tv.tv_usec / 1000),
                 tag, mlen, msg);
    if (n <= 0)
        return;
    if ((size_t)n >= sizeof(line))
        n = (int)sizeof(line) - 1;
    log_write_all(line, (size_t)n);
}

void log_multiline(int level, const char *prefix, const char *text)
{
    size_t len, off = 0;
    int lines = 0;

    if (!text)
        return;
    len = strlen(text);
    while (off < len && lines < 400) {
        const char *base = text + off;
        const char *nl = memchr(base, '\n', len - off);
        size_t l = nl ? (size_t)(nl - base) : len - off;
        if (l > 0)
            log_msg(level, "%s%.*s", prefix, (int)(l > 1600 ? 1600 : l), base);
        off += l + (nl ? 1 : 0);
        lines++;
    }
    if (off < len)
        log_msg(level, "%s... [output truncated after %d lines]", prefix, lines);
}

int log_open_file(const char *path)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd < 0)
        return -1;
    if (g_log_fd >= 0)
        close(g_log_fd);
    g_log_fd = fd;
    return 0;
}

void log_close_file(void)
{
    if (g_log_fd >= 0) {
        close(g_log_fd);
        g_log_fd = -1;
    }
}
