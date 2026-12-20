#ifndef IOHIDE_COMMON_H
#define IOHIDE_COMMON_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <linux/types.h>
#include "iohide_abi.h"

/* Log levels (higher = more verbose). */
enum {
    LOG_ERR = 0,
    LOG_WARN = 1,
    LOG_INFO = 2,
    LOG_DEBUG = 3,
};

extern int g_log_fd;
extern int g_foreground;
extern int g_verbose;

void log_msg(int level, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));
void log_multiline(int level, const char *prefix, const char *text);
int log_open_file(const char *path);
void log_close_file(void);

void util_set_err(char *err, size_t errsz, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
int util_read_file(const char *path, unsigned char **out, size_t *outlen,
                   size_t max_len, char *err, size_t errsz);

#define IOHIDE_OFF_IOAC        0
#define IOHIDE_OFF_GROUP_LEADER 1
#define IOHIDE_OFF_SIGNAL      2
#define IOHIDE_OFF_SIGNAL_IOAC 3
#define IOHIDE_OFF_THREAD_GROUP 4

struct btf_offsets {
    uint32_t ioac_off;
    uint32_t group_leader_off;
    uint32_t signal_off;
    uint32_t signal_ioac_off;
    uint32_t thread_group_off;
    uint32_t field_off[7];
    uint32_t task_tid;
    uint32_t signal_tid;
    uint32_t ioac_tid;
};

int btf_resolve_offsets(const char *path, struct btf_offsets *out,
                        char *err, size_t errsz);

struct config_meta {
    int hide_status;
    int hide_fdmeta;
    int hide_sigquery;
    int log;
    int saw_targets_key;
    int line_count;
};

struct config_sig {
    int valid;
    dev_t dev;
    ino_t ino;
    off_t size;
    long long mtime_sec;
    long mtime_nsec;
};

struct stat;
void config_sig_from_stat(const struct stat *st, struct config_sig *sig);
int config_sig_equal(const struct config_sig *a, const struct config_sig *b);

int config_parse_file(const char *path, const struct btf_offsets *off,
                      uint32_t epoch, struct iohide_cfg *out,
                      struct config_meta *meta, char *err, size_t errsz);

#define IOHIDE_MAX_PROGS 16

struct loaded_prog {
    char sec_name[96];
    char func_name[80];
    char sym_name[80];
    int is_retprobe;
    int prog_fd;
    int link_fd;
    int perf_fd;
    int attach_mode; /* 0 = none, 1 = bpf_link, 2 = perf ioctl */
};

struct iohide_loader {
    int cfg_fd;
    int target_cache_fd;
    int pending_fd;
    int baseline_fd;
    int captured_fd;
    int scratch_fd;
    int rodata_fd;
    size_t rodata_size;
    int nprogs;
    int nattached;
    int skip_printf_probe; /* 1 = primary BTF mode, skip fallback seq_printf kprobe */
    struct loaded_prog progs[IOHIDE_MAX_PROGS];
};

void loader_init(struct iohide_loader *ld);
int loader_load(const char *obj_path, struct iohide_loader *ld,
                char *err, size_t errsz);
int loader_update_cfg(struct iohide_loader *ld, const struct iohide_cfg *cfg,
                      char *err, size_t errsz);
int loader_attach(struct iohide_loader *ld, char *err, size_t errsz);
void loader_close(struct iohide_loader *ld);

#endif /* IOHIDE_COMMON_H */
