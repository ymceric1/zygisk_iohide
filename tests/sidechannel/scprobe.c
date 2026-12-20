/*
 * scprobe - comprehensive side-channel / consistency verifier for
 * iohide v3 pure-eBPF /proc/self/io rewrite.
 *
 * Build:
 *   gcc -O2 -g -Wall -Wextra -D_GNU_SOURCE -I../../src \
 *       -o scprobe scprobe.c -lbpf -lpthread
 *
 * Modes:
 *   (default)   load $IOHIDE_BPF_OBJ (default build/iohide.bpf.o), configure
 *               target comm "scprobe", attach kprobe/kretprobe, run A..K/J.
 *   --no-load   do not load/attach; expect an external daemon to have
 *               attached the same BPF program (cfg_map inaccessible, so the
 *               fixed/dynamic switch check I is skipped).
 *   --child     internal helper: exit 0 immediately (used for exec tests).
 *
 * Output is buffered in memory and written once at exit so that the test's
 * own stdout writes do not perturb /proc/self/io accounting between reads.
 * All reads/writes performed by the probe after the dynamic baseline capture
 * are accounted in tr_* and used to compute exact expected fake counters.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <linux/types.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "iohide_abi.h"

#ifndef PROC_SUPER_MAGIC
#define PROC_SUPER_MAGIC 0x9fa0
#endif
#ifndef F_GET_SEALS
#define F_GET_SEALS 1034
#endif
#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif

static const char *bpf_obj_path(void)
{
    const char *p = getenv("IOHIDE_BPF_OBJ");
    return (p && *p) ? p : "build/iohide.bpf.o";
}

/* ------------------------------------------------------------------ */
/* output buffer                                                       */
/* ------------------------------------------------------------------ */
struct sbuf {
    char *p;
    size_t len;
    size_t cap;
};

static void *xrealloc(void *p, size_t n)
{
    void *q = realloc(p, n);
    if (!q) {
        static const char msg[] = "out of memory\n";
        write(2, msg, sizeof(msg) - 1);
        _exit(2);
    }
    return q;
}

static void sb_reserve(struct sbuf *b, size_t extra)
{
    if (b->len + extra + 1 <= b->cap)
        return;
    size_t ncap = b->cap ? b->cap * 2 : 4096;
    while (ncap < b->len + extra + 1)
        ncap *= 2;
    b->p = xrealloc(b->p, ncap);
    b->cap = ncap;
}

static void sb_add(struct sbuf *b, const char *fmt, ...)
{
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n > 0) {
        sb_reserve(b, (size_t)n);
        vsnprintf(b->p + b->len, b->cap - b->len, fmt, ap2);
        b->len += (size_t)n;
    }
    va_end(ap2);
}

static void sb_vadd(struct sbuf *b, const char *fmt, va_list ap)
{
    va_list ap2;
    va_copy(ap2, ap);
    int n = vsnprintf(NULL, 0, fmt, ap);
    if (n > 0) {
        sb_reserve(b, (size_t)n);
        vsnprintf(b->p + b->len, b->cap - b->len, fmt, ap2);
        b->len += (size_t)n;
    }
    va_end(ap2);
}

static int g_pass, g_fail, g_skip, g_info;

static void emit_v(struct sbuf *b, const char *tag, const char *status,
                   const char *fmt, va_list ap)
{
    sb_add(b, "[%s] %-4s ", tag, status);
    sb_vadd(b, fmt, ap);
    sb_add(b, "\n");
}

static void check_pass(struct sbuf *b, const char *tag, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
static void check_fail(struct sbuf *b, const char *tag, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
static void check_skip(struct sbuf *b, const char *tag, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
static void check_info(struct sbuf *b, const char *tag, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));

static void check_pass(struct sbuf *b, const char *tag, const char *fmt, ...)
{
    va_list ap;
    g_pass++;
    va_start(ap, fmt);
    emit_v(b, tag, "PASS", fmt, ap);
    va_end(ap);
}

static void check_fail(struct sbuf *b, const char *tag, const char *fmt, ...)
{
    va_list ap;
    g_fail++;
    va_start(ap, fmt);
    emit_v(b, tag, "FAIL", fmt, ap);
    va_end(ap);
}

static void check_skip(struct sbuf *b, const char *tag, const char *fmt, ...)
{
    va_list ap;
    g_skip++;
    va_start(ap, fmt);
    emit_v(b, tag, "SKIP", fmt, ap);
    va_end(ap);
}

static void check_info(struct sbuf *b, const char *tag, const char *fmt, ...)
{
    va_list ap;
    g_info++;
    va_start(ap, fmt);
    emit_v(b, tag, "INFO", fmt, ap);
    va_end(ap);
}

/* libbpf messages go into memory, never stderr (stderr writes would perturb
 * the fake wchar tracking if they happened after the baseline). */
static struct sbuf g_libbpf_log;

static int libbpf_print_fn(enum libbpf_print_level level, const char *fmt,
                           va_list args)
{
    if (level == LIBBPF_DEBUG)
        return 0;
    sb_vadd(&g_libbpf_log, fmt, args);
    return 0;
}

/* ------------------------------------------------------------------ */
/* /proc/self/io accounting tracker                                    */
/* ------------------------------------------------------------------ */
static int g_track_enabled;
static unsigned long long tr_rchar, tr_wchar, tr_syscr, tr_syscw;
/* I/O folded into our signal_struct.ioac: exited threads (and children once
 * reaped with waitpid).  We defer all child reaping until after the checks,
 * so during the checks only the joined pthread K is folded in. */
static unsigned long long fx_rchar, fx_wchar, fx_syscr, fx_syscw;

static ssize_t tracked_read(int fd, void *buf, size_t n)
{
    ssize_t r = read(fd, buf, n);
    if (g_track_enabled && r >= 0) {
        tr_syscr++;
        if (r > 0)
            tr_rchar += (unsigned long long)r;
    }
    return r;
}

static ssize_t tracked_write(int fd, const void *buf, size_t n)
{
    ssize_t r = write(fd, buf, n);
    if (g_track_enabled && r >= 0) {
        tr_syscw++;
        if (r > 0)
            tr_wchar += (unsigned long long)r;
    }
    return r;
}

static ssize_t read_file_raw(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    ssize_t r = read(fd, buf, cap);
    int e = errno;
    close(fd);
    errno = e;
    return r;
}

static ssize_t read_file_tracked(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    ssize_t r = tracked_read(fd, buf, cap);
    int e = errno;
    close(fd);
    errno = e;
    return r;
}

/* Deferred child reaping: waitpid() folds a reaped child's signal->ioac into
 * the parent's signal->ioac (and thus into /proc/self/io).  We peek status
 * with waitid(WNOWAIT) so child I/O stays out of our own accounting until all
 * checks are done, then reap everything at the very end. */
static pid_t g_defer_pids[64];
static int g_ndefer;

static void defer_add(pid_t p)
{
    if (p > 0 && g_ndefer < (int)(sizeof(g_defer_pids) / sizeof(g_defer_pids[0])))
        g_defer_pids[g_ndefer++] = p;
}

static void reap_deferred(void)
{
    for (int i = 0; i < g_ndefer; i++) {
        int st;
        while (waitpid(g_defer_pids[i], &st, 0) < 0 && errno == EINTR)
            ;
    }
    g_ndefer = 0;
}

static int peek_child_status(pid_t p, int *status_out)
{
    siginfo_t si;
    memset(&si, 0, sizeof(si));
    int rc;
    do {
        rc = waitid(P_PID, (id_t)p, &si, WEXITED | WNOWAIT);
    } while (rc < 0 && errno == EINTR);
    if (rc < 0)
        return -1;
    int st = 0;
    if (si.si_code == CLD_EXITED)
        st = (si.si_status & 0xff) << 8;
    else if (si.si_code == CLD_KILLED)
        st = si.si_status & 0x7f;
    else if (si.si_code == CLD_DUMPED)
        st = (si.si_status & 0x7f) | 0x80;
    if (status_out)
        *status_out = st;
    defer_add(p);
    return 0;
}

/* ------------------------------------------------------------------ */
/* /proc/self/io parser                                                */
/* ------------------------------------------------------------------ */
static const char *const io_labels[7] = {
    "rchar", "wchar", "syscr", "syscw",
    "read_bytes", "write_bytes", "cancelled_write_bytes"
};

struct io_stats {
    unsigned long long v[7];
    int lines;
    int final_nl;
    int trailing_spaces;
    int nul_count;
    int ok;
};

static int parse_io_buf(const char *buf, ssize_t len, struct io_stats *st)
{
    memset(st, 0, sizeof(*st));
    if (len <= 0)
        return -1;
    for (ssize_t i = 0; i < len; i++) {
        if (buf[i] == '\0')
            st->nul_count++;
    }
    ssize_t pos = 0;
    for (int i = 0; i < 7; i++) {
        size_t ll = strlen(io_labels[i]);
        if (pos + (ssize_t)ll >= len)
            return -1;
        if (memcmp(buf + pos, io_labels[i], ll) != 0)
            return -1;
        pos += (ssize_t)ll;
        if (pos >= len || buf[pos] != ':')
            return -1;
        pos++;
        while (pos < len && (buf[pos] == ' ' || buf[pos] == '\t'))
            pos++;
        if (pos >= len || buf[pos] < '0' || buf[pos] > '9')
            return -1;
        char num[32];
        int ni = 0;
        while (pos < len && buf[pos] >= '0' && buf[pos] <= '9') {
            if (ni < (int)sizeof(num) - 1)
                num[ni++] = buf[pos];
            pos++;
        }
        num[ni] = '\0';
        char *end = NULL;
        errno = 0;
        unsigned long long val = strtoull(num, &end, 10);
        if (end == num)
            return -1;
        st->v[i] = val;
        st->lines++;
        if (i < 6) {
            while (pos < len && (buf[pos] == ' ' || buf[pos] == '\t'))
                pos++;
            if (pos >= len || buf[pos] != '\n')
                return -1;
            pos++;
        } else {
            int sp = 0;
            while (pos < len && (buf[pos] == ' ' || buf[pos] == '\t')) {
                pos++;
                sp++;
            }
            st->trailing_spaces = sp;
            if (pos < len && buf[pos] == '\n') {
                st->final_nl = 1;
                pos++;
            }
        }
    }
    st->ok = (st->lines == 7 && st->final_nl == 1 &&
              st->nul_count == 0 && pos == len);
    return st->ok ? 0 : -1;
}

static void fmt_stats(char *s, size_t sz, const struct io_stats *st)
{
    snprintf(s, sz,
             "rchar=%llu wchar=%llu syscr=%llu syscw=%llu "
             "read_bytes=%llu write_bytes=%llu cancelled_write_bytes=%llu",
             st->v[0], st->v[1], st->v[2], st->v[3],
             st->v[4], st->v[5], st->v[6]);
}

static void fmt_exp(char *s, size_t sz, const unsigned long long e[7])
{
    snprintf(s, sz,
             "rchar=%llu wchar=%llu syscr=%llu syscw=%llu "
             "read_bytes=%llu write_bytes=%llu cancelled_write_bytes=%llu",
             e[0], e[1], e[2], e[3], e[4], e[5], e[6]);
}

static int stats_equal(const struct io_stats *st, const unsigned long long exp[7],
                       char *diff, size_t dsz)
{
    int ok = 1;
    size_t off = 0;
    if (dsz)
        diff[0] = '\0';
    for (int i = 0; i < 7; i++) {
        if (st->v[i] != exp[i]) {
            ok = 0;
            if (off + 1 < dsz) {
                int n = snprintf(diff + off, dsz - off, "%s%s=%llu(exp %llu)",
                                 off ? ", " : "", io_labels[i], st->v[i], exp[i]);
                if (n > 0)
                    off += (size_t)n;
            }
        }
    }
    return ok;
}

/* Dynamic mode expectation: base_rchar=4096, base_syscr=8 plus all real
 * read/write/bytes accounted since the first /proc/self/io read. */
static void expected_dynamic(unsigned long long exp[7],
                             unsigned long long add_r,
                             unsigned long long add_w,
                             unsigned long long add_syscr,
                             unsigned long long add_syscw)
{
    exp[0] = 4096ULL + tr_rchar + fx_rchar + add_r;
    exp[1] = tr_wchar + fx_wchar + add_w;
    exp[2] = 8ULL + tr_syscr + fx_syscr + add_syscr;
    exp[3] = tr_syscw + fx_syscw + add_syscw;
    exp[4] = 0;
    exp[5] = 0;
    exp[6] = 0;
}

/* ------------------------------------------------------------------ */
/* /proc/self/status parser                                            */
/* ------------------------------------------------------------------ */
struct proc_status {
    int have_seccomp, have_filters, have_nnp, have_sigcgt;
    unsigned long long seccomp, filters, nnp, sigcgt;
};

static int parse_status_buf(const char *buf, ssize_t len, struct proc_status *st)
{
    memset(st, 0, sizeof(*st));
    if (len <= 0)
        return -1;
    char *copy = strndup(buf, (size_t)len);
    if (!copy)
        return -1;
    char *save = NULL;
    for (char *line = strtok_r(copy, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        if (strncmp(line, "Seccomp:", 8) == 0) {
            st->seccomp = strtoull(line + 8, NULL, 10);
            st->have_seccomp = 1;
        } else if (strncmp(line, "Seccomp_filters:", 16) == 0) {
            st->filters = strtoull(line + 16, NULL, 10);
            st->have_filters = 1;
        } else if (strncmp(line, "NoNewPrivs:", 11) == 0) {
            st->nnp = strtoull(line + 11, NULL, 10);
            st->have_nnp = 1;
        } else if (strncmp(line, "SigCgt:", 7) == 0) {
            st->sigcgt = strtoull(line + 7, NULL, 16);
            st->have_sigcgt = 1;
        }
    }
    free(copy);
    return (st->have_seccomp && st->have_filters &&
            st->have_nnp && st->have_sigcgt) ? 0 : -1;
}

static int read_status_raw(const char *path, struct proc_status *st)
{
    char buf[8192];
    ssize_t n = read_file_raw(path, buf, sizeof(buf) - 1);
    if (n < 0)
        return -1;
    return parse_status_buf(buf, n, st);
}

static int read_status_tracked(const char *path, struct proc_status *st)
{
    char buf[8192];
    ssize_t n = read_file_tracked(path, buf, sizeof(buf) - 1);
    if (n < 0)
        return -1;
    return parse_status_buf(buf, n, st);
}

/* ------------------------------------------------------------------ */
/* globals for BPF object and test state                               */
/* ------------------------------------------------------------------ */
static struct bpf_object *g_obj;
static struct bpf_link *g_links[8];
static int g_nlinks;
static int g_cfg_fd = -1;
static struct iohide_cfg g_cfg;
static int g_no_load;
static struct proc_status g_status_boot, g_status_attach;
static char g_exe_path[PATH_MAX];
static char g_exe_dir[PATH_MAX];
static dev_t g_ref_dev;
static ino_t g_ref_ino;
static int g_ref_valid;
static char g_a2_buf[1024];
static ssize_t g_a2_len;
static struct io_stats g_a2_st;

static void fill_cfg(struct iohide_cfg *c)
{
    memset(c, 0, sizeof(*c));
    c->enabled = 1;
    c->io_mode = 0;
    c->match_exact = 1;
    c->match_isolated = 1;
    c->match_child = 1;
    c->ntargets = 1;
    c->epoch = 1;
    c->ioac_off = 2304;
    c->group_leader_off = 1560;
    c->signal_off = 2032;
    c->signal_ioac_off = 608;
    c->thread_group_off = 1672;
    c->field_off[0] = 0;
    c->field_off[1] = 8;
    c->field_off[2] = 16;
    c->field_off[3] = 24;
    c->field_off[4] = 40;
    c->field_off[5] = 48;
    c->field_off[6] = 56;
    c->base_rchar = 4096;
    c->base_syscr = 8;
    c->targets[0].name_len = 7;
    memcpy(c->targets[0].name, "scprobe", 7);
    memcpy(c->targets[0].comm, "scprobe", 7);
}

static int update_cfg_map(int *err_out)
{
    __u32 zero = 0;
    if (g_cfg_fd < 0) {
        if (err_out)
            *err_out = -1;
        return -1;
    }
    int rc = bpf_map_update_elem(g_cfg_fd, &zero, &g_cfg, BPF_ANY);
    if (err_out)
        *err_out = rc ? errno : 0;
    return rc;
}

/* ------------------------------------------------------------------ */
/* A. io output spoofing (first read + dynamic known I/O)              */
/* ------------------------------------------------------------------ */
static void check_A(struct sbuf *b)
{
    char buf[1024];
    struct io_stats st1, st2;
    unsigned long long exp[7];
    char got[512], want[512], diff[256];

    expected_dynamic(exp, 0, 0, 0, 0);
    ssize_t n1 = read_file_tracked("/proc/self/io", buf, sizeof(buf));
    if (n1 < 0 || parse_io_buf(buf, n1, &st1) < 0) {
        check_fail(b, "A", "first read /proc/self/io failed n=%zd errno=%d",
                   n1, errno);
        return;
    }
    fmt_stats(got, sizeof(got), &st1);
    fmt_exp(want, sizeof(want), exp);
    if (stats_equal(&st1, exp, diff, sizeof(diff)))
        check_pass(b, "A", "first read len=%zd %s (no trailing data issue; lines=7 final_nl=%d)",
                   n1, got, st1.final_nl);
    else
        check_fail(b, "A", "first read len=%zd %s | expected %s | diff: %s",
                   n1, got, want, diff);

    const size_t N = 32768, M = 12345;
    static char zbuf[32768];
    int fz = open("/dev/zero", O_RDONLY | O_CLOEXEC);
    ssize_t nr = -1;
    if (fz >= 0) {
        nr = tracked_read(fz, zbuf, N);
        close(fz);
    }
    int fn = open("/dev/null", O_WRONLY | O_CLOEXEC);
    ssize_t nw = -1;
    if (fn >= 0) {
        nw = tracked_write(fn, zbuf, M);
        close(fn);
    }
    if (nr != (ssize_t)N || nw != (ssize_t)M) {
        check_fail(b, "A", "known I/O failed: read(/dev/zero,%zu)=%zd write(/dev/null,%zu)=%zd",
                   N, nr, M, nw);
    }

    expected_dynamic(exp, 0, 0, 0, 0);
    ssize_t n2 = read_file_tracked("/proc/self/io", buf, sizeof(buf));
    if (n2 < 0 || parse_io_buf(buf, n2, &st2) < 0) {
        check_fail(b, "A", "second read /proc/self/io failed n=%zd errno=%d",
                   n2, errno);
        return;
    }
    memcpy(g_a2_buf, buf, (size_t)n2 < sizeof(g_a2_buf) ? (size_t)n2 : sizeof(g_a2_buf));
    g_a2_len = n2;
    g_a2_st = st2;

    fmt_stats(got, sizeof(got), &st2);
    fmt_exp(want, sizeof(want), exp);
    if (stats_equal(&st2, exp, diff, sizeof(diff)))
        check_pass(b, "A", "after known I/O read=%zd + write=%zd (len1=%zd, len2=%zd): %s",
                   nr, nw, n1, n2, got);
    else
        check_fail(b, "A", "after known I/O read=%zd + write=%zd (len1=%zd, len2=%zd): %s | expected %s | diff: %s",
                   nr, nw, n1, n2, got, want, diff);
}

/* ------------------------------------------------------------------ */
/* B. object identity: real procfs object, not memfd                   */
/* ------------------------------------------------------------------ */
static int fd_link(int fd, char *out, size_t outsz, ssize_t *lenout)
{
    char path[64];
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    ssize_t n = readlinkat(AT_FDCWD, path, out, outsz - 1);
    if (n < 0)
        return -1;
    out[n] = '\0';
    if (lenout)
        *lenout = n;
    return 0;
}

static void check_B(struct sbuf *b)
{
    const char *tag = "B";
    int fd = open("/proc/self/io", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        check_fail(b, tag, "open /proc/self/io failed: %s", strerror(errno));
        return;
    }

    struct statfs sfs;
    memset(&sfs, 0, sizeof(sfs));
    errno = 0;
    int rfs = fstatfs(fd, &sfs);
    int rfs_errno = errno;
    if (rfs == 0 && sfs.f_type == PROC_SUPER_MAGIC)
        check_pass(b, tag, "fstatfs(fd) f_type=0x%lx == PROC_SUPER_MAGIC(0x%x)",
                   (unsigned long)sfs.f_type, PROC_SUPER_MAGIC);
    else
        check_fail(b, tag, "fstatfs(fd) f_type=0x%lx (errno=%d %s) expected PROC_SUPER_MAGIC 0x%x",
                   (unsigned long)sfs.f_type, rfs_errno,
                   strerror(rfs_errno), PROC_SUPER_MAGIC);

    struct stat st_path, st_fd;
    memset(&st_path, 0, sizeof(st_path));
    memset(&st_fd, 0, sizeof(st_fd));
    int rps = stat("/proc/self/io", &st_path);
    int rfd = fstat(fd, &st_fd);
    if (rps == 0 && rfd == 0) {
        g_ref_dev = st_fd.st_dev;
        g_ref_ino = st_fd.st_ino;
        g_ref_valid = 1;
        if (st_fd.st_dev == st_path.st_dev && st_fd.st_ino == st_path.st_ino)
            check_pass(b, tag, "fstat(fd) dev=%llu ino=%llu mode=0%o == stat('/proc/self/io') dev=%llu ino=%llu",
                       (unsigned long long)st_fd.st_dev,
                       (unsigned long long)st_fd.st_ino, st_fd.st_mode,
                       (unsigned long long)st_path.st_dev,
                       (unsigned long long)st_path.st_ino);
        else
            check_fail(b, tag, "fstat(fd) dev=%llu ino=%llu != stat('/proc/self/io') dev=%llu ino=%llu",
                       (unsigned long long)st_fd.st_dev,
                       (unsigned long long)st_fd.st_ino,
                       (unsigned long long)st_path.st_dev,
                       (unsigned long long)st_path.st_ino);
    } else {
        check_fail(b, tag, "fstat/stat failed rfd=%d rps=%d errno=%d %s",
                   rfd, rps, errno, strerror(errno));
    }

    struct statx stx;
    memset(&stx, 0, sizeof(stx));
    errno = 0;
    int rsx = statx(fd, "", AT_EMPTY_PATH, STATX_BASIC_STATS, &stx);
    if (rsx == 0) {
        dev_t xdev = makedev(stx.stx_dev_major, stx.stx_dev_minor);
        int same = (rps == 0 &&
                    xdev == st_path.st_dev &&
                    (ino_t)stx.stx_ino == st_path.st_ino);
        if (same)
            check_pass(b, tag, "statx(fd,\"\",AT_EMPTY_PATH) dev=(%u,%u)->%llu ino=%llu == stat('/proc/self/io')",
                       stx.stx_dev_major, stx.stx_dev_minor,
                       (unsigned long long)xdev,
                       (unsigned long long)stx.stx_ino);
        else
            check_fail(b, tag, "statx(fd) dev=(%u,%u)->%llu ino=%llu != stat('/proc/self/io') dev=%llu ino=%llu",
                       stx.stx_dev_major, stx.stx_dev_minor,
                       (unsigned long long)xdev,
                       (unsigned long long)stx.stx_ino,
                       (unsigned long long)st_path.st_dev,
                       (unsigned long long)st_path.st_ino);
    } else {
        check_fail(b, tag, "statx(fd,\"\",AT_EMPTY_PATH) failed errno=%d (%s)",
                   errno, strerror(errno));
    }

    errno = 0;
    void *mp = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
    int mm_errno = errno;
    if (mp == MAP_FAILED)
        check_pass(b, tag, "mmap(fd,4096,PROT_READ,MAP_PRIVATE,0) failed as expected errno=%d (%s)",
                   mm_errno, strerror(mm_errno));
    else {
        check_fail(b, tag, "mmap(fd,...) unexpectedly succeeded at %p", mp);
        munmap(mp, 4096);
    }

    errno = 0;
    int seals = fcntl(fd, F_GET_SEALS);
    int seal_errno = errno;
    if (seals == -1)
        check_pass(b, tag, "fcntl(fd,F_GET_SEALS) failed as expected errno=%d (%s)",
                   seal_errno, strerror(seal_errno));
    else
        check_fail(b, tag, "fcntl(fd,F_GET_SEALS) unexpectedly returned %d", seals);

    errno = 0;
    off_t le = lseek(fd, 0, SEEK_END);
    int le_errno = errno;
    off_t sle = -2;
    int sle_errno = 0;
    int sfd = open("/proc/self/status", O_RDONLY | O_CLOEXEC);
    if (sfd >= 0) {
        errno = 0;
        sle = lseek(sfd, 0, SEEK_END);
        sle_errno = errno;
        close(sfd);
    }
    int lsame = (le == sle) && (le < 0 ? le_errno == sle_errno : 1);
    if (lsame)
        check_pass(b, tag, "lseek(fd,0,SEEK_END)=%lld errno=%d (%s) matches /proc/self/status lseek=%lld errno=%d",
                   (long long)le, le_errno, strerror(le_errno),
                   (long long)sle, sle_errno);
    else
        check_fail(b, tag, "lseek(SEEK_END): /proc/self/io=%lld errno=%d vs /proc/self/status=%lld errno=%d",
                   (long long)le, le_errno, (long long)sle, sle_errno);

    char fdinfo_path[64], fi[1024];
    snprintf(fdinfo_path, sizeof(fdinfo_path), "/proc/self/fdinfo/%d", fd);
    ssize_t fin = read_file_tracked(fdinfo_path, fi, sizeof(fi) - 1);
    if (fin >= 0) {
        fi[fin] = '\0';
        char *midp = strstr(fi, "mnt_id:");
        unsigned long long mnt_id = 0;
        if (midp)
            sscanf(midp, "mnt_id: %llu", &mnt_id);
        int has_mnt = midp != NULL;
        int bad = (strstr(fi, "memfd") != NULL || strstr(fi, "ashmem") != NULL);
        if (has_mnt && !bad)
            check_pass(b, tag, "fdinfo(%d) bytes=%zd mnt_id=%llu, no memfd/ashmem",
                       fd, fin, mnt_id);
        else
            check_fail(b, tag, "fdinfo(%d) bytes=%zd mnt_id=%d bad_memfd_ashmem=%d",
                       fd, fin, has_mnt, bad);
    } else {
        check_fail(b, tag, "read %s failed: %s", fdinfo_path, strerror(errno));
    }

    char link[512];
    ssize_t lr = 0;
    if (fd_link(fd, link, sizeof(link), &lr) == 0) {
        size_t ll = strlen(link);
        int ends_io = (ll >= 3 && strcmp(link + ll - 3, "/io") == 0);
        int is_proc = strstr(link, "/proc/") != NULL;
        int bad = (strstr(link, "memfd") != NULL || strstr(link, "ashmem") != NULL);
        if (is_proc && ends_io && !bad)
            check_pass(b, tag, "readlinkat(/proc/self/fd/%d) -> %s", fd, link);
        else
            check_fail(b, tag, "readlinkat(/proc/self/fd/%d) -> %s (is_proc=%d ends_io=%d bad=%d)",
                       fd, link, is_proc, ends_io, bad);
    } else {
        check_fail(b, tag, "readlinkat(/proc/self/fd/%d) failed: %s", fd, strerror(errno));
    }
    close(fd);
}

/* ------------------------------------------------------------------ */
/* C. dup/close and fd-number reuse                                    */
/* ------------------------------------------------------------------ */
static void check_C(struct sbuf *b)
{
    const char *tag = "C";
    int fd1 = open("/proc/self/io", O_RDONLY | O_CLOEXEC);
    if (fd1 < 0) {
        check_fail(b, tag, "open /proc/self/io failed: %s", strerror(errno));
        return;
    }
    int fd2 = dup(fd1);
    if (fd2 < 0) {
        check_fail(b, tag, "dup(%d) failed: %s", fd1, strerror(errno));
        close(fd1);
        return;
    }

    struct statfs s1, s2;
    struct stat t1, t2;
    memset(&s1, 0, sizeof(s1));
    memset(&s2, 0, sizeof(s2));
    memset(&t1, 0, sizeof(t1));
    memset(&t2, 0, sizeof(t2));
    int rf1 = fstatfs(fd1, &s1), rf2 = fstat(fd1, &t1);
    int rf3 = fstatfs(fd2, &s2), rf4 = fstat(fd2, &t2);
    char l1[512] = {0}, l2[512] = {0};
    int rl1 = fd_link(fd1, l1, sizeof(l1), NULL);
    int rl2 = fd_link(fd2, l2, sizeof(l2), NULL);
    int dup_ok = (rf1 == 0 && rf2 == 0 && rf3 == 0 && rf4 == 0 &&
                  s1.f_type == PROC_SUPER_MAGIC && s2.f_type == PROC_SUPER_MAGIC &&
                  t1.st_dev == t2.st_dev && t1.st_ino == t2.st_ino &&
                  rl1 == 0 && rl2 == 0 && strcmp(l1, l2) == 0 &&
                  strstr(l1, "/proc/") && !strstr(l1, "memfd") && !strstr(l1, "ashmem"));
    if (dup_ok)
        check_pass(b, tag, "dup fd1=%d fd2=%d: both procfs f_type=0x%lx dev=%llu ino=%llu link=%s",
                   fd1, fd2, (unsigned long)s1.f_type,
                   (unsigned long long)t1.st_dev,
                   (unsigned long long)t1.st_ino, l1);
    else
        check_fail(b, tag, "dup fd1=%d fd2=%d: f_type=(0x%lx,0x%lx) dev=(%llu,%llu) ino=(%llu,%llu) links=(%s,%s)",
                   fd1, fd2, (unsigned long)s1.f_type, (unsigned long)s2.f_type,
                   (unsigned long long)t1.st_dev, (unsigned long long)t2.st_dev,
                   (unsigned long long)t1.st_ino, (unsigned long long)t2.st_ino,
                   l1, l2);

    close(fd1);
    close(fd2);

    char tmp_path[PATH_MAX + 32];
    snprintf(tmp_path, sizeof(tmp_path), "%s/fd_reuse.tmp", g_exe_dir);
    int fd3 = open(tmp_path, O_CREAT | O_RDWR | O_TRUNC | O_CLOEXEC, 0600);
    if (fd3 < 0) {
        check_fail(b, tag, "open temp %s failed: %s", tmp_path, strerror(errno));
        return;
    }
    int reused = (fd3 == fd1 || fd3 == fd2);

    struct statfs sf3, sfref;
    struct stat t3, tref;
    memset(&sf3, 0, sizeof(sf3));
    memset(&sfref, 0, sizeof(sfref));
    memset(&t3, 0, sizeof(t3));
    memset(&tref, 0, sizeof(tref));
    int r1 = fstatfs(fd3, &sf3);
    int r2 = fstat(fd3, &t3);
    int r3 = statfs(tmp_path, &sfref);
    int r4 = stat(tmp_path, &tref);
    char l3[512] = {0};
    int rl3 = fd_link(fd3, l3, sizeof(l3), NULL);
    int reuse_ok = (reused && r1 == 0 && r2 == 0 && r3 == 0 && r4 == 0 &&
                    sf3.f_type != PROC_SUPER_MAGIC &&
                    sf3.f_type == sfref.f_type &&
                    t3.st_ino == tref.st_ino &&
                    rl3 == 0 && strstr(l3, "fd_reuse.tmp") &&
                    !strstr(l3, "/proc/"));
    if (reuse_ok)
        check_pass(b, tag, "fd reuse: closed %d/%d, temp opened as fd=%d, f_type=0x%lx (==statfs), ino=%llu, link=%s",
                   fd1, fd2, fd3, (unsigned long)sf3.f_type,
                   (unsigned long long)t3.st_ino, l3);
    else
        check_fail(b, tag, "fd reuse: closed %d/%d got fd=%d reused=%d f_type=0x%lx ref=0x%lx ino=%llu ref=%llu link=%s",
                   fd1, fd2, fd3, reused, (unsigned long)sf3.f_type,
                   (unsigned long)sfref.f_type,
                   (unsigned long long)t3.st_ino,
                   (unsigned long long)tref.st_ino, l3);
    close(fd3);
    unlink(tmp_path);
}

/* ------------------------------------------------------------------ */
/* D. path independence                                                */
/* ------------------------------------------------------------------ */
static void check_D(struct sbuf *b)
{
    const char *tag = "D";
    if (!g_ref_valid) {
        struct stat st;
        if (stat("/proc/self/io", &st) == 0) {
            g_ref_dev = st.st_dev;
            g_ref_ino = st.st_ino;
            g_ref_valid = 1;
        }
    }
    char cwd[PATH_MAX];
    if (!getcwd(cwd, sizeof(cwd)))
        snprintf(cwd, sizeof(cwd), "/");

    struct variant {
        const char *label;
        char path[128];
        int relative;
    } vs[5];
    int nv = 0;
    snprintf(vs[nv].path, sizeof(vs[nv].path), "/proc/self/io");
    vs[nv].label = "direct /proc/self/io"; vs[nv].relative = 0; nv++;
    snprintf(vs[nv].path, sizeof(vs[nv].path), "/proc/./self/io");
    vs[nv].label = "/proc/./self/io"; vs[nv].relative = 0; nv++;
    snprintf(vs[nv].path, sizeof(vs[nv].path), "/proc//self/io");
    vs[nv].label = "/proc//self/io"; vs[nv].relative = 0; nv++;
    snprintf(vs[nv].path, sizeof(vs[nv].path), "/proc/%d/io", (int)getpid());
    vs[nv].label = "/proc/<pid>/io"; vs[nv].relative = 0; nv++;
    snprintf(vs[nv].path, sizeof(vs[nv].path), "io");
    vs[nv].label = "relative 'io' after chdir('/proc/self')"; vs[nv].relative = 1; nv++;

    for (int i = 0; i < nv; i++) {
        unsigned long long exp[7];
        char got[512], want[512], diff[256];
        char buf[1024];
        expected_dynamic(exp, 0, 0, 0, 0);
        if (vs[i].relative)
            chdir("/proc/self");
        int fd = open(vs[i].path, O_RDONLY | O_CLOEXEC);
        if (vs[i].relative)
            chdir(cwd);
        if (fd < 0) {
            check_fail(b, tag, "%s: open failed errno=%d (%s)",
                       vs[i].label, errno, strerror(errno));
            continue;
        }
        struct statfs sfs;
        struct stat st;
        memset(&sfs, 0, sizeof(sfs));
        memset(&st, 0, sizeof(st));
        int rfs = fstatfs(fd, &sfs);
        int rst = fstat(fd, &st);
        ssize_t n = tracked_read(fd, buf, sizeof(buf));
        close(fd);
        struct io_stats stt;
        int pok = parse_io_buf(buf, n, &stt);
        int feq = (pok == 0) && stats_equal(&stt, exp, diff, sizeof(diff));
        int obj = (rfs == 0 && sfs.f_type == PROC_SUPER_MAGIC &&
                   rst == 0 && g_ref_valid &&
                   st.st_dev == g_ref_dev && st.st_ino == g_ref_ino);
        fmt_stats(got, sizeof(got), &stt);
        fmt_exp(want, sizeof(want), exp);
        if (feq && obj)
            check_pass(b, tag, "%s: len=%zd f_type=0x%lx ino=%llu %s",
                       vs[i].label, n, (unsigned long)sfs.f_type,
                       (unsigned long long)st.st_ino, got);
        else
            check_fail(b, tag, "%s: len=%zd parse=%d f_type=0x%lx ino=%llu(ref %llu) %s | exp %s | diff: %s",
                       vs[i].label, n, pok, (unsigned long)sfs.f_type,
                       (unsigned long long)st.st_ino,
                       (unsigned long long)g_ref_ino, got, want, diff);
    }
}

/* ------------------------------------------------------------------ */
/* K. multithread summation (whole=1 semantics)                        */
/* ------------------------------------------------------------------ */
struct thread_io_args {
    size_t nread;
    size_t nwrite;
};

static atomic_long th_nr, th_nw;
static atomic_int th_done, th_exit;

static void *thread_worker(void *arg)
{
    struct thread_io_args *a = arg;
    char *buf = malloc(a->nread ? a->nread : 1);
    long nr = -1, nw = -1;
    if (buf) {
        int fz = open("/dev/zero", O_RDONLY | O_CLOEXEC);
        if (fz >= 0) {
            ssize_t r = read(fz, buf, a->nread);
            nr = (long)r;
            close(fz);
        }
        int fn = open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (fn >= 0) {
            ssize_t w = write(fn, buf, a->nwrite);
            nw = (long)w;
            close(fn);
        }
        free(buf);
    }
    atomic_store(&th_nr, nr);
    atomic_store(&th_nw, nw);
    atomic_store_explicit(&th_done, 1, memory_order_release);
    while (!atomic_load_explicit(&th_exit, memory_order_acquire))
        sched_yield();
    return NULL;
}

static void check_K(struct sbuf *b)
{
    const char *tag = "K";
    const size_t TR = 20000, TW = 7777;
    struct thread_io_args args = { TR, TW };
    atomic_store(&th_nr, -1);
    atomic_store(&th_nw, -1);
    atomic_store(&th_done, 0);
    atomic_store(&th_exit, 0);

    pthread_t tid;
    int rc = pthread_create(&tid, NULL, thread_worker, &args);
    if (rc != 0) {
        check_fail(b, tag, "pthread_create failed rc=%d", rc);
        return;
    }
    while (!atomic_load_explicit(&th_done, memory_order_acquire))
        sched_yield();
    long nr = atomic_load(&th_nr);
    long nw = atomic_load(&th_nw);
    int input_ok = (nr == (long)TR && nw == (long)TW);

    unsigned long long exp[7];
    char buf[1024], got[512], want[512], diff[256];
    unsigned long long add_r = nr > 0 ? (unsigned long long)nr : 0;
    unsigned long long add_w = nw > 0 ? (unsigned long long)nw : 0;

    expected_dynamic(exp, add_r, add_w, 1, 1);
    ssize_t n = read_file_tracked("/proc/self/io", buf, sizeof(buf));
    struct io_stats st;
    memset(&st, 0, sizeof(st));
    int pok = (n > 0) ? parse_io_buf(buf, n, &st) : -1;
    fmt_stats(got, sizeof(got), &st);
    fmt_exp(want, sizeof(want), exp);
    int eq = (pok == 0) && stats_equal(&st, exp, diff, sizeof(diff));
    if (input_ok && eq)
        check_pass(b, tag, "alive thread: thread read=%ld write=%ld (syscr+1 syscw+1), main read /proc/self/io len=%zd: %s",
                   nr, nw, n, got);
    else
        check_fail(b, tag, "alive thread: thread read=%ld write=%ld input_ok=%d len=%zd %s | exp %s | diff: %s",
                   nr, nw, input_ok, n, got, want, diff);

    atomic_store_explicit(&th_exit, 1, memory_order_release);
    pthread_join(tid, NULL);

    /* The exited thread's ioac is now folded into signal->ioac and remains
     * part of /proc/self/io for the rest of the process lifetime. */
    if (nr >= 0) {
        fx_syscr++;
        if (nr > 0)
            fx_rchar += (unsigned long long)nr;
    }
    if (nw >= 0) {
        fx_syscw++;
        if (nw > 0)
            fx_wchar += (unsigned long long)nw;
    }
    expected_dynamic(exp, 0, 0, 0, 0);
    ssize_t n2 = read_file_tracked("/proc/self/io", buf, sizeof(buf));
    struct io_stats st2;
    int pok2 = (n2 > 0) ? parse_io_buf(buf, n2, &st2) : -1;
    fmt_stats(got, sizeof(got), &st2);
    fmt_exp(want, sizeof(want), exp);
    int eq2 = (pok2 == 0) && stats_equal(&st2, exp, diff, sizeof(diff));
    if (eq2)
        check_pass(b, tag, "post-join (thread ioac folded into signal->ioac): len=%zd %s",
                   n2, got);
    else
        check_fail(b, tag, "post-join: len=%zd %s | exp %s | diff: %s",
                   n2, got, want, diff);
}

/* ------------------------------------------------------------------ */
/* E. seccomp / signal baseline                                        */
/* ------------------------------------------------------------------ */
static volatile sig_atomic_t g_sigsys_count;

static void sigsys_handler(int sig, siginfo_t *info, void *ucontext)
{
    (void)sig; (void)info; (void)ucontext;
    g_sigsys_count++;
}

static void check_E(struct sbuf *b)
{
    const char *tag = "E";
    struct proc_status cur;
    if (read_status_tracked("/proc/self/status", &cur) < 0) {
        check_fail(b, tag, "read /proc/self/status failed");
        return;
    }

    int attach_same = (cur.seccomp == g_status_attach.seccomp &&
                       cur.filters == g_status_attach.filters &&
                       cur.nnp == g_status_attach.nnp);
    int boot_same = (cur.seccomp == g_status_boot.seccomp &&
                     cur.filters == g_status_boot.filters &&
                     cur.nnp == g_status_boot.nnp);
    if (attach_same && boot_same)
        check_pass(b, tag, "status baseline%s: Seccomp=%llu Seccomp_filters=%llu NoNewPrivs=%llu SigCgt=0x%016llx (boot filters=%llu, attach filters=%llu)",
                   g_no_load ? " (no-load snapshot)" : " unchanged by load+attach",
                   cur.seccomp, cur.filters, cur.nnp, cur.sigcgt,
                   g_status_boot.filters, g_status_attach.filters);
    else
        check_fail(b, tag, "status changed: now Seccomp=%llu filters=%llu nnp=%llu SigCgt=0x%016llx | boot %llu/%llu/%llu | attach %llu/%llu/%llu",
                   cur.seccomp, cur.filters, cur.nnp, cur.sigcgt,
                   g_status_boot.seccomp, g_status_boot.filters, g_status_boot.nnp,
                   g_status_attach.seccomp, g_status_attach.filters, g_status_attach.nnp);

    errno = 0;
    long pm = prctl(PR_GET_SECCOMP, 0, 0, 0, 0);
    int pme = errno;
    if (pm >= 0 && (unsigned long long)pm == cur.seccomp)
        check_pass(b, tag, "prctl(PR_GET_SECCOMP)=%ld matches status Seccomp=%llu",
                   pm, cur.seccomp);
    else
        check_fail(b, tag, "prctl(PR_GET_SECCOMP)=%ld errno=%d (%s) vs status Seccomp=%llu",
                   pm, pme, strerror(pme), cur.seccomp);

    errno = 0;
    long pn = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
    int pne = errno;
    if (pn >= 0 && (unsigned long long)pn == cur.nnp)
        check_pass(b, tag, "prctl(PR_GET_NO_NEW_PRIVS)=%ld matches status NoNewPrivs=%llu",
                   pn, cur.nnp);
    else
        check_fail(b, tag, "prctl(PR_GET_NO_NEW_PRIVS)=%ld errno=%d (%s) vs status NoNewPrivs=%llu",
                   pn, pne, strerror(pne), cur.nnp);

    struct sigaction sa, old;
    memset(&sa, 0, sizeof(sa));
    memset(&old, 0, sizeof(old));
    sa.sa_sigaction = sigsys_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO;
    if (sigaction(SIGSYS, &sa, &old) < 0) {
        check_fail(b, tag, "sigaction(SIGSYS) failed: %s", strerror(errno));
    } else {
        g_sigsys_count = 0;
        char tbuf[1024];
        int fd = open("/proc/self/io", O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            struct statfs sf;
            fstatfs(fd, &sf);
            ssize_t r = tracked_read(fd, tbuf, sizeof(tbuf));
            (void)r;
            close(fd);
        }
        char lb[256];
        (void)readlinkat(AT_FDCWD, "/proc/self/fd/1", lb, sizeof(lb) - 1);
        (void)read_file_tracked("/proc/self/status", tbuf, sizeof(tbuf));
        (void)read_file_tracked("/proc/self/io", tbuf, sizeof(tbuf));
        (void)prctl(PR_GET_SECCOMP, 0, 0, 0, 0);
        sig_atomic_t cnt = g_sigsys_count;
        sigaction(SIGSYS, &old, NULL);
        if (cnt == 0)
            check_pass(b, tag, "SIGSYS SA_SIGINFO handler count=0 across open/fstatfs/read/readlinkat of /proc/self/io+status");
        else
            check_fail(b, tag, "SIGSYS SA_SIGINFO handler invoked %d times", (int)cnt);
    }

    struct proc_status after;
    if (read_status_tracked("/proc/self/status", &after) < 0) {
        check_fail(b, tag, "post-handler status read failed");
        return;
    }
    if (after.sigcgt == cur.sigcgt && after.seccomp == cur.seccomp &&
        after.filters == cur.filters && after.nnp == cur.nnp)
        check_pass(b, tag, "handler restored: SigCgt=0x%016llx Seccomp=%llu Seccomp_filters=%llu NoNewPrivs=%llu unchanged",
                   after.sigcgt, after.seccomp, after.filters, after.nnp);
    else
        check_fail(b, tag, "status after restore differs: SigCgt=0x%016llx (before 0x%016llx) Seccomp=%llu filters=%llu nnp=%llu",
                   after.sigcgt, cur.sigcgt, after.seccomp, after.filters, after.nnp);
}

/* ------------------------------------------------------------------ */
/* F. exec / child process behavior                                    */
/* ------------------------------------------------------------------ */
static void fmt_wait(int st, char *s, size_t sz)
{
    if (WIFEXITED(st))
        snprintf(s, sz, "exited code=%d", WEXITSTATUS(st));
    else if (WIFSIGNALED(st))
        snprintf(s, sz, "killed by signal=%d (%s)%s",
                 WTERMSIG(st), strsignal(WTERMSIG(st)),
                 WTERMSIG(st) == SIGSYS ? " [SIGSYS]" : "");
    else
        snprintf(s, sz, "status=0x%x", st);
}

static pid_t spawn_exec(const char *path, char *const argv[])
{
    pid_t p = fork();
    if (p == 0) {
        execv(path, argv);
        _exit(127);
    }
    return p;
}

static ssize_t run_child_capture(const char *path, char *const argv[],
                                 char *buf, size_t cap, int *status_out)
{
    int pp[2];
    if (pipe(pp) < 0)
        return -1;
    pid_t p = fork();
    if (p == 0) {
        close(pp[0]);
        if (dup2(pp[1], STDOUT_FILENO) < 0)
            _exit(127);
        if (pp[1] != STDOUT_FILENO)
            close(pp[1]);
        execv(path, argv);
        _exit(127);
    }
    close(pp[1]);
    size_t tot = 0;
    while (tot + 1 < cap) {
        ssize_t r = tracked_read(pp[0], buf + tot, cap - 1 - tot);
        if (r <= 0)
            break;
        tot += (size_t)r;
    }
    close(pp[0]);
    int st = 0;
    if (p > 0) {
        if (peek_child_status(p, &st) < 0)
            st = 0x7f; /* treat as abnormal */
    }
    buf[tot] = '\0';
    if (status_out)
        *status_out = st;
    return (ssize_t)tot;
}

/* Fork (no exec) a child that optionally does pre_bytes of read I/O first,
 * then reads /proc/self/io once and sends it to the parent over a pipe.
 * Parent reads the pipe (tracked) and peeks status with WNOWAIT. */
static ssize_t fork_child_read_io(size_t pre_bytes, char *cbuf, size_t cap,
                                  int *status_out)
{
    int pp[2];
    if (pipe(pp) < 0)
        return -1;
    pid_t p = fork();
    if (p == 0) {
        close(pp[0]);
        if (pre_bytes) {
            char *b = malloc(pre_bytes);
            int z = open("/dev/zero", O_RDONLY | O_CLOEXEC);
            if (!b || z < 0)
                _exit(2);
            ssize_t r = read(z, b, pre_bytes);
            close(z);
            free(b);
            if (r != (ssize_t)pre_bytes)
                _exit(2);
        }
        char ib[1024];
        int fd = open("/proc/self/io", O_RDONLY | O_CLOEXEC);
        ssize_t n = -1;
        if (fd >= 0) {
            n = read(fd, ib, sizeof(ib));
            close(fd);
        }
        if (n > 0) {
            ssize_t off = 0;
            while (off < n) {
                ssize_t w = write(pp[1], ib + off, (size_t)(n - off));
                if (w <= 0)
                    break;
                off += w;
            }
        }
        close(pp[1]);
        _exit(n > 0 ? 0 : 2);
    }
    close(pp[1]);
    size_t tot = 0;
    if (p > 0) {
        while (tot + 1 < cap) {
            ssize_t r = tracked_read(pp[0], cbuf + tot, cap - 1 - tot);
            if (r <= 0)
                break;
            tot += (size_t)r;
        }
    }
    close(pp[0]);
    int st = 0;
    if (p > 0) {
        if (peek_child_status(p, &st) < 0)
            st = 0x7f;
    }
    cbuf[tot] = '\0';
    if (status_out)
        *status_out = st;
    return (ssize_t)tot;
}

static void check_F(struct sbuf *b)
{
    const char *tag = "F";
    int st = 0;
    char ws[128];

    /* F1: fork + exec /bin/true */
    {
        char *argv[] = { (char *)"true", NULL };
        pid_t p = spawn_exec("/bin/true", argv);
        if (p < 0)
            check_fail(b, tag, "fork for /bin/true failed: %s", strerror(errno));
        else {
            if (peek_child_status(p, &st) < 0)
                st = 0x7f;
            fmt_wait(st, ws, sizeof(ws));
            if (WIFEXITED(st) && WEXITSTATUS(st) == 0)
                check_pass(b, tag, "child exec /bin/true: %s", ws);
            else
                check_fail(b, tag, "child exec /bin/true: %s", ws);
        }
    }

    /* F2: fork + exec /proc/self/exe --child */
    {
        char *argv[] = { (char *)"scprobe", (char *)"--child", NULL };
        pid_t p = spawn_exec("/proc/self/exe", argv);
        if (p < 0)
            check_fail(b, tag, "fork for /proc/self/exe --child failed: %s", strerror(errno));
        else {
            if (peek_child_status(p, &st) < 0)
                st = 0x7f;
            fmt_wait(st, ws, sizeof(ws));
            if (WIFEXITED(st) && WEXITSTATUS(st) == 0)
                check_pass(b, tag, "child exec /proc/self/exe --child: %s", ws);
            else
                check_fail(b, tag, "child exec /proc/self/exe --child: %s", ws);
        }
    }

    /* F3: fork + exec non-target helper "scchild": real io values, not fake */
    {
        char helper[PATH_MAX + 32];
        snprintf(helper, sizeof(helper), "%s/scchild", g_exe_dir);
        char *argv[] = { (char *)"scchild", NULL };
        char cbuf[4096];
        int cst = 0;
        ssize_t total = run_child_capture(helper, argv, cbuf, sizeof(cbuf), &cst);
        struct io_stats stt;
        memset(&stt, 0, sizeof(stt));
        char got[512];
        int pok = (total > 0) ? parse_io_buf(cbuf, total, &stt) : -1;
        fmt_stats(got, sizeof(got), &stt);
        fmt_wait(cst, ws, sizeof(ws));
        int ok = (pok == 0 && WIFEXITED(cst) && WEXITSTATUS(cst) == 0 &&
                  stt.v[0] >= 100000 && stt.v[2] >= 1 &&
                  !(stt.v[0] == 4096 && stt.v[2] == 8));
        if (ok)
            check_pass(b, tag, "child exec scchild (comm=scchild, non-target): %s len=%zd %s (real values)",
                       ws, total, got);
        else
            check_fail(b, tag, "child exec scchild: wait=%s len=%zd parse=%d %s (expected real rchar>=100000 syscr>=1)",
                       ws, total, pok, got);
    }

    /* F4: fork without exec (comm stays scprobe).
     *   pre=0      first read has zero real I/O -> real output len 90 < fake
     *              text len 92, BPF length guard skips the rewrite (finding).
     *   pre=200000 after known I/O real output is long enough -> rewrite must
     *              fit and show fake base 4096/8 (confirms comm match works). */
    {
        const unsigned long long exp[7] = { 4096, 0, 8, 0, 0, 0, 0 };
        char fakefmt[256];
        int fake_text_len = snprintf(fakefmt, sizeof(fakefmt),
                                     "rchar: %llu\nwchar: %llu\nsyscr: %llu\nsyscw: %llu\n"
                                     "read_bytes: %llu\nwrite_bytes: %llu\ncancelled_write_bytes: %llu",
                                     exp[0], exp[1], exp[2], exp[3],
                                     exp[4], exp[5], exp[6]);
        for (int variant = 0; variant < 2; variant++) {
            size_t pre = variant == 0 ? 0 : 200000;
            char cbuf[2048], got[512], diff[256];
            int cst = 0;
            ssize_t tot = fork_child_read_io(pre, cbuf, sizeof(cbuf), &cst);
            struct io_stats stt;
            memset(&stt, 0, sizeof(stt));
            int pok = (tot > 0) ? parse_io_buf(cbuf, tot, &stt) : -1;
            fmt_stats(got, sizeof(got), &stt);
            fmt_wait(cst, ws, sizeof(ws));
            int eq = (pok == 0) && stats_equal(&stt, exp, diff, sizeof(diff));
            int child_ok = (WIFEXITED(cst) && WEXITSTATUS(cst) == 0);
            if (variant == 0) {
                if (eq && child_ok)
                    check_pass(b, "F4", "extra fork-without-exec zero-I/O first read len=%zd %s (fake fits)",
                               tot, got);
                else
                    check_fail(b, "F4", "extra fork-without-exec zero-I/O first read: wait=%s len=%zd parse=%d %s diff=%s (fake_text_len=%d >= len => BPF length guard skipped rewrite, real counters exposed)",
                               ws, tot, pok, got, diff, fake_text_len);
            } else {
                if (eq && child_ok)
                    check_pass(b, "F4b", "extra fork-without-exec pre-read=%zu then first io read len=%zd %s fake base (comm match works)",
                               pre, tot, got);
                else
                    check_fail(b, "F4b", "extra fork-without-exec pre-read=%zu first io read: wait=%s len=%zd parse=%d %s | exp 4096/8/0 | diff=%s",
                               pre, ws, tot, pok, got, diff);
            }
        }
    }
}

/* ------------------------------------------------------------------ */
/* G. maps traces                                                      */
/* ------------------------------------------------------------------ */
static void check_G(struct sbuf *b)
{
    const char *tag = "G";
    const size_t MAPSZ = 1 << 20;
    char *maps = malloc(MAPSZ);
    if (!maps) {
        check_fail(b, tag, "malloc maps buffer failed");
        return;
    }
    ssize_t n = read_file_tracked("/proc/self/maps", maps, MAPSZ - 1);
    if (n <= 0) {
        check_fail(b, tag, "read /proc/self/maps failed n=%zd errno=%d", n, errno);
        free(maps);
        return;
    }
    maps[n] = '\0';
    int forbidden = 0, self_exe_iohide = 0, memfd_maps = 0, ashmem_maps = 0, lines = 0;
    char first_bad[256] = "";
    char first_memfd[256] = "";
    char *save = NULL;
    for (char *line = strtok_r(maps, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        lines++;
        int has_iohide = (strstr(line, "iohide") != NULL ||
                          strstr(line, "zygisk") != NULL ||
                          strstr(line, "libqi") != NULL);
        int has_memfd = (strstr(line, "memfd:") != NULL);
        int has_ashmem = (strstr(line, "ashmem") != NULL);
        if (has_memfd) {
            memfd_maps++;
            if (!first_memfd[0])
                snprintf(first_memfd, sizeof(first_memfd), "%.240s", line);
        }
        if (has_ashmem)
            ashmem_maps++;
        if (has_iohide) {
            int is_self = (g_exe_path[0] && strstr(line, g_exe_path) != NULL);
            static const char *const hard[] = {
                "zygisk_iohide", "libqiiohide", "iohide.so",
                "iohide.bpf", "libiohide", "libzygisk"
            };
            int hard_hit = 0;
            for (size_t k = 0; k < sizeof(hard) / sizeof(hard[0]); k++) {
                if (strstr(line, hard[k]))
                    hard_hit = 1;
            }
            if (hard_hit || !is_self) {
                forbidden++;
                if (!first_bad[0])
                    snprintf(first_bad, sizeof(first_bad), "%.240s", line);
            } else {
                self_exe_iohide++;
            }
        }
    }
    if (forbidden == 0)
        check_pass(b, tag, "maps lines=%d: no iohide/zygisk/libqi mappings (self-exe workspace path matches excluded=%d; memfd=%d ashmem=%d)",
                   lines, self_exe_iohide, memfd_maps, ashmem_maps);
    else
        check_fail(b, tag, "maps lines=%d: %d forbidden entries, first: %s (self-exe excluded=%d)",
                   lines, forbidden, first_bad, self_exe_iohide);
    if (memfd_maps > 0)
        check_info(b, tag, "maps contains %d memfd mapping(s), first: %s",
                   memfd_maps, first_memfd);
    free(maps);
}

/* ------------------------------------------------------------------ */
/* H. timing                                                           */
/* ------------------------------------------------------------------ */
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

static void bench_one(struct sbuf *b, const char *kind, const char *path, int n)
{
    const char *tag = "H";
    uint64_t *samples = calloc((size_t)n, sizeof(*samples));
    char buf[1024];
    if (!samples) {
        check_fail(b, tag, "calloc samples failed");
        return;
    }
    uint64_t sum = 0;
    unsigned long long add_r = 0, add_s = 0;
    int ok = 0;
    for (int i = 0; i < n; i++) {
        uint64_t t0 = mono_ns();
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        ssize_t r = -1;
        if (fd >= 0) {
            r = read(fd, buf, sizeof(buf));
            close(fd);
        }
        uint64_t t1 = mono_ns();
        samples[i] = t1 - t0;
        sum += samples[i];
        if (fd >= 0) {
            ok++;
            add_s++;
            if (r > 0)
                add_r += (unsigned long long)r;
        }
    }
    tr_syscr += add_s;
    tr_rchar += add_r;
    qsort(samples, (size_t)n, sizeof(*samples), cmp_u64);
    check_info(b, tag, "%s %s N=%d ok=%d avg=%llu ns median=%llu ns p95=%llu ns min=%llu ns max=%llu ns",
               kind, path, n, ok,
               (unsigned long long)(ok ? sum / (uint64_t)ok : 0),
               (unsigned long long)samples[n / 2],
               (unsigned long long)samples[(n * 95) / 100],
               (unsigned long long)samples[0],
               (unsigned long long)samples[n - 1]);
    free(samples);
}

static void check_H(struct sbuf *b)
{
    const int N = 2000;
    bench_one(b, "target", "/proc/self/io", N);
    bench_one(b, "target", "/proc/self/status", N);

    char helper[PATH_MAX + 32];
    snprintf(helper, sizeof(helper), "%s/scchild", g_exe_dir);
    char *argv[] = { (char *)"scchild", (char *)"--bench", (char *)"2000", NULL };
    char cbuf[4096];
    int cst = 0;
    ssize_t total = run_child_capture(helper, argv, cbuf, sizeof(cbuf), &cst);
    char ws[128];
    fmt_wait(cst, ws, sizeof(ws));
    if (total > 0 && WIFEXITED(cst) && WEXITSTATUS(cst) == 0) {
        char *save = NULL;
        for (char *line = strtok_r(cbuf, "\n", &save); line;
             line = strtok_r(NULL, "\n", &save))
            check_info(b, "H", "non-target (scchild) %s", line);
    } else {
        check_info(b, "H", "non-target baseline scchild failed: %s bytes=%zd", ws, total);
    }
}

/* ------------------------------------------------------------------ */
/* I. fixed/dynamic cfg switch                                         */
/* ------------------------------------------------------------------ */
static int fixed_sscanf_check(const char *buf, ssize_t n,
                              const unsigned long long exp[7],
                              char *msg, size_t msg_sz)
{
    if (n <= 0 || buf[n - 1] != '\n') {
        snprintf(msg, msg_sz, "final newline missing (n=%zd)", n);
        return -1;
    }
    char *c1 = strndup(buf, (size_t)n);
    char *c2 = strndup(buf, (size_t)n);
    if (!c1 || !c2) {
        free(c1); free(c2);
        snprintf(msg, msg_sz, "oom");
        return -1;
    }
    unsigned long long v[7] = { 0 };
    int k = sscanf(c1,
                   "rchar: %llu\nwchar: %llu\nsyscr: %llu\nsyscw: %llu\n"
                   "read_bytes: %llu\nwrite_bytes: %llu\ncancelled_write_bytes: %llu",
                   &v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6]);
    int ok = (k == 7);
    char err[128] = "";
    if (!ok)
        snprintf(err, sizeof(err), "whole sscanf returned %d", k);
    for (int i = 0; i < 7 && ok; i++) {
        if (v[i] != exp[i]) {
            ok = 0;
            snprintf(err, sizeof(err), "sscanf %s=%llu exp %llu",
                     io_labels[i], v[i], exp[i]);
        }
    }

    int lines = 0;
    char *save = NULL;
    for (char *line = strtok_r(c2, "\n", &save); line;
         line = strtok_r(NULL, "\n", &save)) {
        if (lines >= 7) {
            ok = 0;
            snprintf(err, sizeof(err), "more than 7 lines");
            break;
        }
        char label[64] = { 0 };
        unsigned long long lv = 0;
        int lk = sscanf(line, " %63[^:]: %llu", label, &lv);
        if (lk != 2) {
            ok = 0;
            snprintf(err, sizeof(err), "line %d sscanf returned %d", lines + 1, lk);
            break;
        }
        if (strcmp(label, io_labels[lines]) != 0 || lv != exp[lines]) {
            ok = 0;
            snprintf(err, sizeof(err), "line %d label=%s val=%llu exp %s=%llu",
                     lines + 1, label, lv, io_labels[lines], exp[lines]);
            break;
        }
        lines++;
    }
    if (lines != 7 && ok) {
        ok = 0;
        snprintf(err, sizeof(err), "line sscanf parsed %d lines", lines);
    }
    int tsp = 0;
    for (ssize_t p = n - 2; p >= 0 && (buf[p] == ' ' || buf[p] == '\t'); p--)
        tsp++;
    snprintf(msg, msg_sz, "whole_sscanf=%d line_sscanf_lines=%d final_nl=%d trailing_spaces=%d%s%s",
             k, lines, buf[n - 1] == '\n', tsp,
             ok ? "" : " err=", ok ? "" : err);
    free(c1);
    free(c2);
    return ok ? 0 : -1;
}

static void check_I(struct sbuf *b)
{
    const char *tag = "I";
    if (g_no_load) {
        check_skip(b, tag, "--no-load: cfg_map not owned by probe; fixed/dynamic switch skipped (run without --no-load)");
        return;
    }
    const unsigned long long fexp[7] = { 123456, 0, 77, 0, 0, 0, 0 };
    char buf[1024], got[512], want[512], diff[256], smsg[256];

    /* switch to fixed */
    g_cfg.io_mode = 1;
    g_cfg.epoch = 2;
    g_cfg.base_rchar = 123456;
    g_cfg.base_syscr = 77;
    int uerr = 0;
    if (update_cfg_map(&uerr) != 0) {
        check_fail(b, tag, "cfg_map update fixed failed errno=%d (%s)", uerr, strerror(uerr));
        return;
    }
    for (int r = 1; r <= 2; r++) {
        ssize_t n = read_file_tracked("/proc/self/io", buf, sizeof(buf));
        struct io_stats st;
        int pok = (n > 0) ? parse_io_buf(buf, n, &st) : -1;
        fmt_stats(got, sizeof(got), &st);
        fmt_exp(want, sizeof(want), fexp);
        int eq = (pok == 0) && stats_equal(&st, fexp, diff, sizeof(diff));
        if (eq)
            check_pass(b, tag, "fixed mode read #%d len=%zd: %s", r, n, got);
        else
            check_fail(b, tag, "fixed mode read #%d len=%zd parse=%d: %s | exp %s | diff: %s",
                       r, n, pok, got, want, diff);

        int sok = fixed_sscanf_check(buf, n, fexp, smsg, sizeof(smsg));
        if (sok == 0)
            check_pass(b, tag, "fixed mode read #%d sscanf 7 lines: %s", r, smsg);
        else
            check_fail(b, tag, "fixed mode read #%d sscanf: %s", r, smsg);
    }

    /* switch back to dynamic (baseline map must persist) */
    g_cfg.io_mode = 0;
    g_cfg.epoch = 3;
    g_cfg.base_rchar = 4096;
    g_cfg.base_syscr = 8;
    uerr = 0;
    if (update_cfg_map(&uerr) != 0) {
        check_fail(b, tag, "cfg_map update dynamic failed errno=%d (%s)", uerr, strerror(uerr));
        return;
    }
    unsigned long long exp[7];
    expected_dynamic(exp, 0, 0, 0, 0);
    ssize_t n = read_file_tracked("/proc/self/io", buf, sizeof(buf));
    struct io_stats st;
    memset(&st, 0, sizeof(st));
    int pok = (n > 0) ? parse_io_buf(buf, n, &st) : -1;
    fmt_stats(got, sizeof(got), &st);
    fmt_exp(want, sizeof(want), exp);
    int eq = (pok == 0) && stats_equal(&st, exp, diff, sizeof(diff));
    if (eq)
        check_pass(b, tag, "dynamic after new epoch (baseline persisted) len=%zd: %s", n, got);
    else
        check_fail(b, tag, "dynamic after new epoch: len=%zd parse=%d %s | exp %s | diff: %s",
                   n, pok, got, want, diff);

    /* dynamic continues to track known I/O after epoch change */
    const size_t N = 7777;
    static char zbuf[7777];
    int fz = open("/dev/zero", O_RDONLY | O_CLOEXEC);
    ssize_t nr = -1;
    if (fz >= 0) {
        nr = tracked_read(fz, zbuf, N);
        close(fz);
    }
    expected_dynamic(exp, 0, 0, 0, 0);
    n = read_file_tracked("/proc/self/io", buf, sizeof(buf));
    pok = (n > 0) ? parse_io_buf(buf, n, &st) : -1;
    fmt_stats(got, sizeof(got), &st);
    fmt_exp(want, sizeof(want), exp);
    eq = (pok == 0) && stats_equal(&st, exp, diff, sizeof(diff));
    if (nr == (ssize_t)N && eq)
        check_pass(b, tag, "dynamic increment after known read=%zd len=%zd: %s", nr, n, got);
    else
        check_fail(b, tag, "dynamic increment after known read=%zd len=%zd parse=%d %s | exp %s | diff: %s",
                   nr, n, pok, got, want, diff);
}

/* ------------------------------------------------------------------ */
/* J. output completeness / final value syntax                         */
/* ------------------------------------------------------------------ */
static void check_J(struct sbuf *b)
{
    const char *tag = "J";
    if (g_a2_len <= 0) {
        check_fail(b, tag, "no saved /proc/self/io output from check A");
        return;
    }
    const struct io_stats *st = &g_a2_st;
    char recon[256];
    int rlen = snprintf(recon, sizeof(recon),
                        "rchar: %llu\nwchar: %llu\nsyscr: %llu\nsyscw: %llu\n"
                        "read_bytes: %llu\nwrite_bytes: %llu\ncancelled_write_bytes: %llu",
                        st->v[0], st->v[1], st->v[2], st->v[3],
                        st->v[4], st->v[5], st->v[6]);
    int prefix_ok = (g_a2_len >= rlen && memcmp(g_a2_buf, recon, (size_t)rlen) == 0);
    int spaces_ok = 1;
    int spaces = 0;
    if (g_a2_len >= rlen + 1) {
        spaces = (int)(g_a2_len - rlen - 1);
        for (ssize_t i = rlen; i < g_a2_len - 1; i++) {
            if (g_a2_buf[i] != ' ') {
                spaces_ok = 0;
                break;
            }
        }
    } else {
        spaces_ok = 0;
        spaces = -1;
    }
    int final_nl = (g_a2_len > 0 && g_a2_buf[g_a2_len - 1] == '\n');
    int ok = (st->ok && st->lines == 7 && st->nul_count == 0 &&
              st->v[6] == 0 && prefix_ok && spaces_ok && final_nl &&
              g_a2_len >= rlen + 1);
    if (ok)
        check_pass(b, tag, "complete 7 lines: len=%zd recon_len=%d pad_spaces=%d final_nl=%d last(cancelled_write_bytes)=%llu nul=0",
                   g_a2_len, rlen, spaces, final_nl, st->v[6]);
    else
        check_fail(b, tag, "len=%zd recon_len=%d prefix_ok=%d pad_spaces=%d spaces_ok=%d final_nl=%d lines=%d nul=%d last=%llu",
                   g_a2_len, rlen, prefix_ok, spaces, spaces_ok, final_nl,
                   st->lines, st->nul_count, st->v[6]);
}

/* ------------------------------------------------------------------ */
/* main                                                                */
/* ------------------------------------------------------------------ */
static void get_exe_info(void)
{
    ssize_t n = readlink("/proc/self/exe", g_exe_path, sizeof(g_exe_path) - 1);
    if (n < 0) {
        snprintf(g_exe_path, sizeof(g_exe_path), "scprobe");
    } else {
        g_exe_path[n] = '\0';
    }
    snprintf(g_exe_dir, sizeof(g_exe_dir), "%s", g_exe_path);
    char *slash = strrchr(g_exe_dir, '/');
    if (slash)
        *slash = '\0';
    else
        snprintf(g_exe_dir, sizeof(g_exe_dir), ".");
}

static void write_all(int fd, const char *p, size_t n)
{
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, p + off, n - off);
        if (w <= 0) {
            if (w < 0 && errno == EINTR)
                continue;
            break;
        }
        off += (size_t)w;
    }
}

int main(int argc, char **argv)
{
    int child_mode = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--no-load") == 0)
            g_no_load = 1;
        else if (strcmp(argv[i], "--child") == 0)
            child_mode = 1;
        else if (strcmp(argv[i], "--help") == 0) {
            const char *u = "usage: scprobe [--no-load] [--child]\n";
            write_all(STDOUT_FILENO, u, strlen(u));
            return 0;
        }
    }
    if (child_mode)
        return 0;

    get_exe_info();
    struct sbuf out = { 0 };
    char comm[17] = { 0 };
    prctl(PR_GET_NAME, (unsigned long)comm, 0, 0, 0);

    check_info(&out, "INIT", "scprobe pid=%d comm=\"%s\" exe=%s sizeof(iohide_cfg)=%zu",
               (int)getpid(), comm, g_exe_path, sizeof(struct iohide_cfg));
    if (sizeof(struct iohide_cfg) != 800)
        check_info(&out, "INIT", "WARNING sizeof(iohide_cfg)=%zu != 800 expected by updated ABI",
                   sizeof(struct iohide_cfg));

    if (read_status_raw("/proc/self/status", &g_status_boot) < 0)
        check_fail(&out, "INIT", "raw read /proc/self/status failed: %s", strerror(errno));

    int load_ok = 1;
    if (!g_no_load) {
        libbpf_set_print(libbpf_print_fn);
        g_obj = bpf_object__open_file(bpf_obj_path(), NULL);
        if (!g_obj) {
            check_fail(&out, "LOAD", "bpf_object__open_file(%s) failed: %s",
                       bpf_obj_path(), strerror(errno));
            load_ok = 0;
        } else if (bpf_object__load(g_obj)) {
            check_fail(&out, "LOAD", "bpf_object__load failed: %s", strerror(errno));
            load_ok = 0;
        } else {
            g_cfg_fd = bpf_object__find_map_fd_by_name(g_obj, "cfg_map");
            if (g_cfg_fd < 0) {
                check_fail(&out, "LOAD", "cfg_map not found in object");
                load_ok = 0;
            } else {
                fill_cfg(&g_cfg);
                int uerr = 0;
                if (update_cfg_map(&uerr) != 0) {
                    check_fail(&out, "LOAD", "cfg_map initial update failed errno=%d (%s)",
                               uerr, strerror(uerr));
                    load_ok = 0;
                }
            }
            if (load_ok) {
                struct bpf_program *p;
                bpf_object__for_each_program(p, g_obj) {
                    struct bpf_link *l = bpf_program__attach(p);
                    if (!l) {
                        check_fail(&out, "LOAD", "attach %s failed: %s",
                                   bpf_program__name(p), strerror(errno));
                        load_ok = 0;
                        break;
                    }
                    if (g_nlinks < (int)(sizeof(g_links) / sizeof(g_links[0])))
                        g_links[g_nlinks++] = l;
                    check_info(&out, "LOAD", "attached %s", bpf_program__name(p));
                }
                check_info(&out, "LOAD", "loaded %s target=scprobe name_len=7 io_mode=dynamic base_rchar=4096 base_syscr=8",
                           bpf_obj_path());
            }
        }
        if (!load_ok)
            check_fail(&out, "LOAD", "BPF load/attach incomplete; remaining fake-output checks will likely fail");
    } else {
        check_info(&out, "LOAD", "--no-load: not loading BPF; expecting external daemon already attached for comm=\"scprobe\"");
    }

    if (read_status_raw("/proc/self/status", &g_status_attach) < 0)
        check_fail(&out, "INIT", "post-attach raw read /proc/self/status failed: %s", strerror(errno));

    if (load_ok) {
        tr_rchar = tr_wchar = tr_syscr = tr_syscw = 0;
        g_track_enabled = 1;

        check_A(&out);
        check_B(&out);
        check_C(&out);
        check_D(&out);
        check_K(&out);
        check_E(&out);
        check_F(&out);
        check_G(&out);
        check_H(&out);
        check_I(&out);
        check_J(&out);

        g_track_enabled = 0;
        reap_deferred();
    }

    if (g_libbpf_log.len > 0) {
        sb_add(&out, "\n--- libbpf messages ---\n");
        sb_reserve(&out, g_libbpf_log.len + 32);
        memcpy(out.p + out.len, g_libbpf_log.p, g_libbpf_log.len);
        out.len += g_libbpf_log.len;
        if (out.p[out.len - 1] != '\n')
            sb_add(&out, "\n");
        sb_add(&out, "--- end libbpf ---\n");
    }
    sb_add(&out, "\nSUMMARY: pass=%d fail=%d skip=%d info=%d\n",
           g_pass, g_fail, g_skip, g_info);

    write_all(STDOUT_FILENO, out.p ? out.p : "", out.len);
    free(out.p);
    free(g_libbpf_log.p);
    return g_fail ? 1 : 0;
}
