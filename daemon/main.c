#define _GNU_SOURCE
#include "common.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define IOHIDE_DAEMON_VERSION "v3.2.0-ebpf"

#define DEFAULT_CONFIG_PATH "/data/adb/modules/zygisk_iohide/config.conf"
#define DEFAULT_BPF_PATH    "/data/adb/modules/zygisk_iohide/etc/iohide.bpf.o"
#define DEFAULT_LOG_PATH    "/data/adb/modules/zygisk_iohide/iohide.log"
#define DEFAULT_PID_PATH    "/data/adb/modules/zygisk_iohide/iohide.pid"
#define DEFAULT_BTF_PATH    "/sys/kernel/btf/vmlinux"

#define EXIT_OK          0
#define EXIT_USAGE       2
#define EXIT_BPF_ERROR   3
#define EXIT_CONFIG_ERROR 4
#define EXIT_BTF_ERROR   5

struct opts {
    const char *config_path;
    const char *bpf_path;
    const char *log_path;
    const char *pid_path;
    const char *btf_path;
    int daemonize;
    int pid_path_explicit;
    int have_ioac, have_leader, have_signal, have_signal_ioac, have_thread_group;
    int have_fields;
    uint32_t ioac_off, leader_off, signal_off, signal_ioac_off, thread_group_off;
    uint32_t field_off[7];
};

static volatile sig_atomic_t g_stop;
static volatile sig_atomic_t g_reload;

static void on_term_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

static void on_hup_signal(int sig)
{
    (void)sig;
    g_reload = 1;
}

static void usage(FILE *f)
{
    fprintf(f,
        "Usage: iohide_daemon [options]\n"
        "  -c <config.conf>   config path (default %s)\n"
        "  -b <iohide.bpf.o>  BPF ELF object path (default %s)\n"
        "  -l <logfile>       log file path (default %s)\n"
        "  -p <pidfile>       pid file path (default %s; written with -d or when given)\n"
        "  -d                 daemonize (fork + setsid + stdio -> /dev/null)\n"
        "  -f                 run in foreground (default)\n"
        "  -h, --help         show this help\n"
        "  --version          show version\n"
        "  --btf <path>       kernel BTF path (default %s)\n"
        "  --ioac-off <n>     override task_struct.ioac offset\n"
        "  --leader-off <n>   override task_struct.group_leader offset\n"
        "  --signal-off <n>   override task_struct.signal offset\n"
        "  --signal-ioac-off <n> override signal_struct.ioac offset\n"
        "  --thread-group-off <n> override task_struct.thread_group offset\n"
        "  --fields a,b,c,d,e,f,g override task_io_accounting field offsets\n",
        DEFAULT_CONFIG_PATH, DEFAULT_BPF_PATH, DEFAULT_LOG_PATH,
        DEFAULT_PID_PATH, DEFAULT_BTF_PATH);
}

static int parse_u32_arg(const char *s, uint32_t *out)
{
    char *end;
    unsigned long v;

    if (!s || !*s || *s == '-')
        return -1;
    errno = 0;
    v = strtoul(s, &end, 0);
    if (errno || end == s || *end != '\0' || v > 0xffffffffUL)
        return -1;
    *out = (uint32_t)v;
    return 0;
}

static int parse_fields_arg(const char *s, uint32_t out[7])
{
    char buf[256];
    char *p, *save = NULL;
    int n = 0;

    if (strlen(s) >= sizeof(buf))
        return -1;
    strcpy(buf, s);
    for (p = strtok_r(buf, ",", &save); p; p = strtok_r(NULL, ",", &save)) {
        uint32_t v;
        if (n >= 7 || parse_u32_arg(p, &v) < 0)
            return -1;
        out[n++] = v;
    }
    return n == 7 ? 0 : -1;
}

static int parse_args(int argc, char **argv, struct opts *o)
{
    int i;

    memset(o, 0, sizeof(*o));
    o->config_path = DEFAULT_CONFIG_PATH;
    o->bpf_path = DEFAULT_BPF_PATH;
    o->log_path = DEFAULT_LOG_PATH;
    o->pid_path = DEFAULT_PID_PATH;
    o->btf_path = DEFAULT_BTF_PATH;
    o->daemonize = 0;

    for (i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "-c")) {
            if (++i >= argc) return -1;
            o->config_path = argv[i];
        } else if (!strcmp(a, "-b")) {
            if (++i >= argc) return -1;
            o->bpf_path = argv[i];
        } else if (!strcmp(a, "-l")) {
            if (++i >= argc) return -1;
            o->log_path = argv[i];
        } else if (!strcmp(a, "-p")) {
            if (++i >= argc) return -1;
            o->pid_path = argv[i];
            o->pid_path_explicit = 1;
        } else if (!strcmp(a, "-d")) {
            o->daemonize = 1;
        } else if (!strcmp(a, "-f")) {
            o->daemonize = 0;
        } else if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
            usage(stdout);
            exit(EXIT_OK);
        } else if (!strcmp(a, "--version")) {
            printf("iohide_daemon %s\n", IOHIDE_DAEMON_VERSION);
            exit(EXIT_OK);
        } else if (!strcmp(a, "--btf")) {
            if (++i >= argc) return -1;
            o->btf_path = argv[i];
        } else if (!strcmp(a, "--ioac-off")) {
            if (++i >= argc || parse_u32_arg(argv[i], &o->ioac_off) < 0) return -1;
            o->have_ioac = 1;
        } else if (!strcmp(a, "--leader-off")) {
            if (++i >= argc || parse_u32_arg(argv[i], &o->leader_off) < 0) return -1;
            o->have_leader = 1;
        } else if (!strcmp(a, "--signal-off")) {
            if (++i >= argc || parse_u32_arg(argv[i], &o->signal_off) < 0) return -1;
            o->have_signal = 1;
        } else if (!strcmp(a, "--signal-ioac-off")) {
            if (++i >= argc || parse_u32_arg(argv[i], &o->signal_ioac_off) < 0) return -1;
            o->have_signal_ioac = 1;
        } else if (!strcmp(a, "--thread-group-off")) {
            if (++i >= argc || parse_u32_arg(argv[i], &o->thread_group_off) < 0) return -1;
            o->have_thread_group = 1;
        } else if (!strcmp(a, "--fields")) {
            if (++i >= argc || parse_fields_arg(argv[i], o->field_off) < 0) return -1;
            o->have_fields = 1;
        } else {
            return -1;
        }
    }
    return 0;
}

static void append_fmt(char *buf, size_t bufsz, size_t *used, const char *fmt, ...)
{
    va_list ap;
    int n;

    if (*used >= bufsz)
        return;
    va_start(ap, fmt);
    n = vsnprintf(buf + *used, bufsz - *used, fmt, ap);
    va_end(ap);
    if (n < 0) {
        buf[bufsz - 1] = '\0';
        *used = bufsz;
        return;
    }
    if ((size_t)n >= bufsz - *used)
        *used = bufsz;
    else
        *used += (size_t)n;
}

static void format_cfg_summary(const struct iohide_cfg *cfg, char *buf, size_t bufsz)
{
    size_t used = 0;
    uint32_t i;

    buf[0] = '\0';
    append_fmt(buf, bufsz, &used,
               "epoch=%u enabled=%u io_mode=%s match_isolated=%u match_exact=%u match_child=%u ntargets=%u base_rchar=%llu base_syscr=%llu targets=[",
               cfg->epoch, cfg->enabled, cfg->io_mode ? "fixed" : "dynamic",
               cfg->match_isolated, cfg->match_exact, cfg->match_child,
               cfg->ntargets,
               (unsigned long long)cfg->base_rchar,
               (unsigned long long)cfg->base_syscr);
    for (i = 0; i < cfg->ntargets && i < IOHIDE_MAX_TARGETS; i++) {
        uint32_t l = cfg->targets[i].name_len;
        if (l > IOHIDE_NAME_LEN - 1)
            l = IOHIDE_NAME_LEN - 1;
        append_fmt(buf, bufsz, &used, "%s%.*s", i ? "," : "", (int)l,
                   cfg->targets[i].name);
    }
    append_fmt(buf, bufsz, &used, "]");
}

static void log_cfg_offsets(const struct iohide_cfg *cfg)
{
    log_msg(LOG_INFO,
            "cfg offsets: ioac_off=%u group_leader_off=%u signal_off=%u signal_ioac_off=%u thread_group_off=%u field_off=[%u,%u,%u,%u,%u,%u,%u]",
            cfg->ioac_off, cfg->group_leader_off, cfg->signal_off,
            cfg->signal_ioac_off, cfg->thread_group_off,
            cfg->field_off[0], cfg->field_off[1], cfg->field_off[2],
            cfg->field_off[3], cfg->field_off[4], cfg->field_off[5],
            cfg->field_off[6]);
}

static int write_pidfile(const char *path, pid_t pid)
{
    char buf[64];
    int fd, len;
    size_t off = 0;

    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0)
        return -1;
    len = snprintf(buf, sizeof(buf), "%ld\n", (long)pid);
    while (off < (size_t)len) {
        ssize_t n = write(fd, buf + off, (size_t)len - off);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return -1;
        }
        off += (size_t)n;
    }
    if (close(fd) < 0)
        return -1;
    return 0;
}

int main(int argc, char **argv)
{
    struct opts opts;
    char err[512];
    struct btf_offsets off;
    struct iohide_cfg cfg;
    struct config_meta meta;
    struct iohide_loader ld;
    struct config_sig good_sig, bad_sig;
    struct stat st;
    uint32_t cur_epoch = 1;
    int btf_ok;
    int complete_cli;
    int pidfile_wrote = 0;
    int missing_warned = 0;
    struct sigaction sa;
    char summary[1024];

    memset(&off, 0, sizeof(off));
    memset(&cfg, 0, sizeof(cfg));
    memset(&meta, 0, sizeof(meta));
    memset(&good_sig, 0, sizeof(good_sig));
    memset(&bad_sig, 0, sizeof(bad_sig));
    loader_init(&ld);

    if (parse_args(argc, argv, &opts) < 0) {
        fprintf(stderr, "iohide_daemon: invalid arguments\n");
        usage(stderr);
        return EXIT_USAGE;
    }

    g_foreground = 1;
    if (log_open_file(opts.log_path) < 0) {
        fprintf(stderr, "iohide_daemon: cannot open log '%s': %s\n",
                opts.log_path, strerror(errno));
        return EXIT_BPF_ERROR;
    }

    log_msg(LOG_INFO, "iohide_daemon %s starting (pid=%d): config=%s bpf=%s log=%s pidfile=%s daemonize=%d",
            IOHIDE_DAEMON_VERSION, (int)getpid(), opts.config_path,
            opts.bpf_path, opts.log_path, opts.pid_path, opts.daemonize);

    /* 1. Resolve kernel BTF offsets. */
    btf_ok = (btf_resolve_offsets(opts.btf_path, &off, err, sizeof(err)) == 0);
    complete_cli = opts.have_ioac && opts.have_leader && opts.have_signal &&
                   opts.have_signal_ioac && opts.have_thread_group &&
                   opts.have_fields;
    if (btf_ok) {
        log_msg(LOG_INFO,
                "BTF %s parsed: task_struct#%u ioac=%u group_leader=%u signal=%u thread_group=%u; signal_struct#%u ioac=%u; task_io_accounting#%u fields=[%u,%u,%u,%u,%u,%u,%u]",
                opts.btf_path, off.task_tid, off.ioac_off, off.group_leader_off,
                off.signal_off, off.thread_group_off, off.signal_tid,
                off.signal_ioac_off, off.ioac_tid,
                off.field_off[0], off.field_off[1], off.field_off[2],
                off.field_off[3], off.field_off[4], off.field_off[5],
                off.field_off[6]);
        if (opts.have_ioac) off.ioac_off = opts.ioac_off;
        if (opts.have_leader) off.group_leader_off = opts.leader_off;
        if (opts.have_signal) off.signal_off = opts.signal_off;
        if (opts.have_signal_ioac) off.signal_ioac_off = opts.signal_ioac_off;
        if (opts.have_thread_group) off.thread_group_off = opts.thread_group_off;
        if (opts.have_fields)
            memcpy(off.field_off, opts.field_off, sizeof(off.field_off));
        if (opts.have_ioac || opts.have_leader || opts.have_signal ||
            opts.have_signal_ioac || opts.have_thread_group || opts.have_fields) {
            log_msg(LOG_INFO,
                    "CLI offset overrides applied: ioac=%u leader=%u signal=%u signal_ioac=%u thread_group=%u fields=[%u,%u,%u,%u,%u,%u,%u]",
                    off.ioac_off, off.group_leader_off, off.signal_off,
                    off.signal_ioac_off, off.thread_group_off,
                    off.field_off[0], off.field_off[1], off.field_off[2],
                    off.field_off[3], off.field_off[4], off.field_off[5],
                    off.field_off[6]);
        }
    } else if (complete_cli) {
        log_msg(LOG_WARN, "BTF parse failed (%s); using complete CLI offset overrides", err);
        off.ioac_off = opts.ioac_off;
        off.group_leader_off = opts.leader_off;
        off.signal_off = opts.signal_off;
        off.signal_ioac_off = opts.signal_ioac_off;
        off.thread_group_off = opts.thread_group_off;
        memcpy(off.field_off, opts.field_off, sizeof(off.field_off));
    } else {
        log_msg(LOG_WARN,
                "BTF unavailable (%s); continuing without BTF (seq_printf capture mode)",
                err);
        memset(&off, 0, sizeof(off));
    }

    /* 2. Parse initial config (epoch 1). */
    if (stat(opts.config_path, &st) == 0)
        config_sig_from_stat(&st, &good_sig);
    if (config_parse_file(opts.config_path, &off, cur_epoch, &cfg, &meta,
                          err, sizeof(err)) < 0) {
        log_msg(LOG_ERR, "initial config parse failed: %s", err);
        log_close_file();
        return EXIT_CONFIG_ERROR;
    }
    g_verbose = meta.log ? 1 : 0;
    cfg.use_btf = btf_ok ? 1U : 0U;
    format_cfg_summary(&cfg, summary, sizeof(summary));
    log_msg(LOG_INFO, "initial config loaded (%s): %s", opts.config_path, summary);
    log_msg(LOG_INFO,
            "config legacy keys accepted and ignored by eBPF backend: hide_status=%d hide_fdmeta=%d hide_sigquery=%d log=%d (log controls verbose debug logging)",
            meta.hide_status, meta.hide_fdmeta, meta.hide_sigquery, meta.log);
    log_cfg_offsets(&cfg);

    /* 3. Load native ELF64 eBPF object (no libbpf/libelf). */
    if (loader_load(opts.bpf_path, &ld, err, sizeof(err)) < 0) {
        log_msg(LOG_ERR, "BPF object load failed: %s", err);
        log_close_file();
        return EXIT_BPF_ERROR;
    }

    /* 4. Initial cfg_map population before attaching. */
    if (loader_update_cfg(&ld, &cfg, err, sizeof(err)) < 0) {
        log_msg(LOG_ERR, "initial cfg_map update failed: %s", err);
        loader_close(&ld);
        log_close_file();
        return EXIT_BPF_ERROR;
    }
    log_msg(LOG_INFO, "cfg_map initialized: %s", summary);

    /* 5. Attach kprobes via perf_event_open kprobe PMU + BPF link/ioctl. */
    ld.skip_printf_probe = btf_ok ? 1 : 0;
    log_msg(LOG_INFO, "capture mode: %s",
            btf_ok ? "BTF primary (task_struct offsets); seq_printf fallback probe disabled"
                   : "seq_printf fallback (no BTF available)");
    if (loader_attach(&ld, err, sizeof(err)) < 0) {
        log_msg(LOG_ERR, "kprobe attach failed: %s", err);
        loader_close(&ld);
        log_close_file();
        return EXIT_BPF_ERROR;
    }
    log_msg(LOG_INFO, "all %d program(s) attached", ld.nattached);

    /* Install signal handlers before daemonizing. */
    memset(&sa, 0, sizeof(sa));
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = on_term_signal;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sa.sa_handler = on_hup_signal;
    sigaction(SIGHUP, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    /* 6. Optional daemonize. */
    if (opts.daemonize) {
        pid_t pid = fork();
        if (pid < 0) {
            log_msg(LOG_ERR, "fork failed: %s", strerror(errno));
            loader_close(&ld);
            log_close_file();
            return EXIT_BPF_ERROR;
        }
        if (pid > 0) {
            /* Parent exits successfully; child keeps fds and log open. */
            _exit(EXIT_OK);
        }
        if (setsid() < 0) {
            log_msg(LOG_ERR, "setsid failed: %s", strerror(errno));
            loader_close(&ld);
            log_close_file();
            _exit(EXIT_BPF_ERROR);
        }
        {
            int nullfd = open("/dev/null", O_RDWR | O_CLOEXEC);
            if (nullfd >= 0) {
                dup2(nullfd, STDIN_FILENO);
                dup2(nullfd, STDOUT_FILENO);
                dup2(nullfd, STDERR_FILENO);
                if (nullfd > STDERR_FILENO)
                    close(nullfd);
            } else {
                log_msg(LOG_WARN, "open /dev/null failed: %s", strerror(errno));
            }
        }
        g_foreground = 0;
        log_msg(LOG_INFO, "daemonized: pid=%d sid=%d", (int)getpid(), (int)getsid(0));
    }

    if (opts.daemonize || opts.pid_path_explicit) {
        if (write_pidfile(opts.pid_path, getpid()) == 0) {
            pidfile_wrote = 1;
            log_msg(LOG_INFO, "pidfile written: %s (pid=%d)", opts.pid_path, (int)getpid());
        } else {
            log_msg(LOG_WARN, "pidfile write failed: %s: %s",
                    opts.pid_path, strerror(errno));
        }
    }

    /* 7. Main loop: poll config stat every 0.5s, reload on change/SIGHUP. */
    while (!g_stop) {
        struct timespec ts = { 0, 500000000L };
        struct stat cst;
        int force_reload = 0;

        if (g_reload) {
            g_reload = 0;
            force_reload = 1;
            log_msg(LOG_INFO, "SIGHUP received: forcing config reload");
        }

        if (stat(opts.config_path, &cst) != 0) {
            if (!missing_warned) {
                log_msg(LOG_WARN, "stat config %s failed: %s (keeping epoch=%u)",
                        opts.config_path, strerror(errno), cur_epoch);
                missing_warned = 1;
            }
        } else {
            struct config_sig sig;

            missing_warned = 0;
            config_sig_from_stat(&cst, &sig);
            if (force_reload ||
                (!config_sig_equal(&sig, &good_sig) &&
                 !config_sig_equal(&sig, &bad_sig))) {
                uint32_t next_epoch = (cur_epoch == 0xffffffffU) ? 1 : cur_epoch + 1;
                struct iohide_cfg newcfg;
                struct config_meta newmeta;
                struct config_sig sig_before = sig;
                char rerr[256];
                int parsed = 0;
                int attempt;

                log_msg(LOG_INFO,
                        "config change detected: %s mtime=%lld.%09ld size=%lld (attempting epoch=%u)",
                        opts.config_path, (long long)cst.st_mtim.tv_sec,
                        (long)cst.st_mtim.tv_nsec, (long long)cst.st_size, next_epoch);
                for (attempt = 0; attempt < 2 && !parsed; attempt++) {
                    if (config_parse_file(opts.config_path, &off, next_epoch,
                                          &newcfg, &newmeta, rerr, sizeof(rerr)) == 0) {
                        parsed = 1;
                        break;
                    }
                    if (attempt == 0) {
                        struct timespec rts = { 0, 200000000L };
                        log_msg(LOG_WARN,
                                "config reload parse attempt failed: %s; retrying after 200ms",
                                rerr);
                        nanosleep(&rts, NULL);
                    }
                }
                if (!parsed) {
                    log_msg(LOG_ERR,
                            "config reload failed after retry: %s; keeping epoch=%u",
                            rerr, cur_epoch);
                    if (stat(opts.config_path, &cst) == 0)
                        config_sig_from_stat(&cst, &bad_sig);
                    else
                        bad_sig.valid = 0;
                } else {
                    newcfg.use_btf = btf_ok ? 1U : 0U;
                    if (loader_update_cfg(&ld, &newcfg, rerr, sizeof(rerr)) < 0) {
                        log_msg(LOG_ERR,
                                "cfg_map update failed on reload: %s; keeping epoch=%u",
                                rerr, cur_epoch);
                        if (stat(opts.config_path, &cst) == 0)
                            config_sig_from_stat(&cst, &bad_sig);
                        else
                            bad_sig.valid = 0;
                    } else {
                        cfg = newcfg;
                        meta = newmeta;
                        cur_epoch = next_epoch;
                        g_verbose = meta.log ? 1 : 0;
                        /* Store the stat captured before parsing: if the file changed
                         * again while we were parsing, the next poll will see a
                         * different signature and reload once more. */
                        good_sig = sig_before;
                        bad_sig.valid = 0;
                        format_cfg_summary(&cfg, summary, sizeof(summary));
                        log_msg(LOG_INFO, "config reloaded: %s", summary);
                        log_msg(LOG_INFO,
                                "config reload legacy keys ignored: hide_status=%d hide_fdmeta=%d hide_sigquery=%d log=%d",
                                meta.hide_status, meta.hide_fdmeta,
                                meta.hide_sigquery, meta.log);
                        log_cfg_offsets(&cfg);
                    }
                }
            }
        }

        if (g_stop)
            break;
        nanosleep(&ts, NULL);
    }

    log_msg(LOG_INFO, "shutdown signal received: detaching kprobes and exiting");
    loader_close(&ld);
    if (pidfile_wrote) {
        if (unlink(opts.pid_path) == 0)
            log_msg(LOG_INFO, "pidfile removed: %s", opts.pid_path);
        else
            log_msg(LOG_WARN, "pidfile remove failed: %s: %s",
                    opts.pid_path, strerror(errno));
    }
    log_msg(LOG_INFO, "iohide_daemon stopped");
    log_close_file();
    return EXIT_OK;
}
