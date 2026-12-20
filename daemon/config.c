#define _GNU_SOURCE
#include "common.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <strings.h>

#define CONFIG_MAX_SIZE (256U * 1024U)

static char *trim_ws(char *s)
{
    char *end;

    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')
        s++;
    end = s + strlen(s);
    while (end > s &&
           (end[-1] == ' ' || end[-1] == '\t' ||
            end[-1] == '\r' || end[-1] == '\n'))
        end--;
    *end = '\0';
    return s;
}

static int parse_bool(const char *s, int *out)
{
    if (!strcasecmp(s, "1") || !strcasecmp(s, "true") ||
        !strcasecmp(s, "yes") || !strcasecmp(s, "on")) {
        *out = 1;
        return 0;
    }
    if (!strcasecmp(s, "0") || !strcasecmp(s, "false") ||
        !strcasecmp(s, "no") || !strcasecmp(s, "off")) {
        *out = 0;
        return 0;
    }
    return -1;
}

static int parse_u64(const char *s, uint64_t *out)
{
    unsigned long long v;
    char *end;
    int base = 10;
    const char *p = s;

    if (*p == '\0' || *p == '-' || *p == '+')
        return -1;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        base = 16;
        p += 2;
        if (*p == '\0')
            return -1;
    }
    errno = 0;
    v = strtoull(p, &end, base);
    if (errno == ERANGE || end == p || *end != '\0')
        return -1;
    *out = (uint64_t)v;
    return 0;
}

static int parse_io_mode(const char *s, uint32_t *out)
{
    if (!strcasecmp(s, "dynamic") || !strcmp(s, "0")) {
        *out = 0;
        return 0;
    }
    if (!strcasecmp(s, "fixed") || !strcmp(s, "1")) {
        *out = 1;
        return 0;
    }
    return -1;
}

static int parse_targets(const char *value, char targets[][IOHIDE_NAME_LEN],
                         int *ntargets, char *err, size_t errsz)
{
    const char *p = value;
    int n = 0;

    while (*p) {
        const char *start;
        size_t len;

        while (*p && (*p == ',' || isspace((unsigned char)*p)))
            p++;
        if (!*p)
            break;
        start = p;
        while (*p && *p != ',' && !isspace((unsigned char)*p))
            p++;
        len = (size_t)(p - start);
        if (len == 0)
            continue;
        if (len >= IOHIDE_NAME_LEN) {
            util_set_err(err, errsz,
                         "target name too long (%zu bytes, max %d): '%.*s'",
                         len, IOHIDE_NAME_LEN - 1, (int)(len > 80 ? 80 : len), start);
            return -1;
        }
        if (n >= IOHIDE_MAX_TARGETS) {
            util_set_err(err, errsz,
                         "too many targets (max %d): extra '%.*s'",
                         IOHIDE_MAX_TARGETS, (int)len, start);
            return -1;
        }
        if (memchr(start, '\0', len)) {
            util_set_err(err, errsz, "target name contains NUL");
            return -1;
        }
        memcpy(targets[n], start, len);
        targets[n][len] = '\0';
        n++;
    }
    *ntargets = n;
    return 0;
}

static void fill_target(struct iohide_target *t, const char *name, size_t len)
{
    memset(t, 0, sizeof(*t));
    t->name_len = (uint32_t)len;
    memcpy(t->name, name, len);
    if (len > sizeof(t->comm) - 1)
        len = sizeof(t->comm) - 1;
    memcpy(t->comm, name, len);
}

static int is_delim(char c)
{
    return c == ';';
}

int config_parse_file(const char *path, const struct btf_offsets *off,
                      uint32_t epoch, struct iohide_cfg *out,
                      struct config_meta *meta, char *err, size_t errsz)
{
    unsigned char *buf = NULL;
    size_t len = 0;
    char *p, *end;
    struct iohide_cfg cfg;
    struct config_meta m;
    char targets[IOHIDE_MAX_TARGETS][IOHIDE_NAME_LEN];
    int ntargets = 0;
    int saw_targets = 0;
    int line_no = 0;
    int i;

    memset(&cfg, 0, sizeof(cfg));
    memset(&m, 0, sizeof(m));
    memset(targets, 0, sizeof(targets));
    m.log = 1;
    cfg.enabled = 0;
    cfg.io_mode = 0;
    cfg.base_rchar = 4096;
    cfg.base_syscr = 8;
    cfg.epoch = epoch;
    cfg.ioac_off = off->ioac_off;
    cfg.group_leader_off = off->group_leader_off;
    cfg.signal_off = off->signal_off;
    cfg.signal_ioac_off = off->signal_ioac_off;
    cfg.thread_group_off = off->thread_group_off;
    for (i = 0; i < 7; i++)
        cfg.field_off[i] = off->field_off[i];

    if (util_read_file(path, &buf, &len, CONFIG_MAX_SIZE, err, errsz) < 0)
        return -1;

    p = (char *)buf;
    end = p + len;
    while (p < end) {
        char *line = p;
        char *nl = memchr(p, '\n', (size_t)(end - p));
        char *eq, *key, *value, *hash;
        int bval;
        uint64_t uval;

        line_no++;
        if (nl) {
            *nl = '\0';
            p = nl + 1;
        } else {
            p = end;
        }
        line = trim_ws(line);
        if (*line == '\0' || *line == '#' || is_delim(*line))
            continue;
        hash = strchr(line, '#');
        if (hash) {
            *hash = '\0';
            line = trim_ws(line);
            if (*line == '\0')
                continue;
        }
        eq = strchr(line, '=');
        if (!eq) {
            util_set_err(err, errsz, "%s:%d: missing '=' in line: %s",
                         path, line_no, line);
            free(buf);
            return -1;
        }
        *eq = '\0';
        key = trim_ws(line);
        value = trim_ws(eq + 1);
        if (*key == '\0') {
            util_set_err(err, errsz, "%s:%d: empty key", path, line_no);
            free(buf);
            return -1;
        }

        if (!strcmp(key, "enabled")) {
            if (parse_bool(value, &bval) < 0) {
                util_set_err(err, errsz, "%s:%d: invalid enabled value '%s'",
                             path, line_no, value);
                free(buf);
                return -1;
            }
            cfg.enabled = (uint32_t)bval;
        } else if (!strcmp(key, "io_mode")) {
            if (parse_io_mode(value, &cfg.io_mode) < 0) {
                util_set_err(err, errsz, "%s:%d: invalid io_mode value '%s' (expected dynamic or fixed)",
                             path, line_no, value);
                free(buf);
                return -1;
            }
        } else if (!strcmp(key, "match_exact")) {
            if (parse_bool(value, &bval) < 0) {
                util_set_err(err, errsz, "%s:%d: invalid match_exact value '%s'",
                             path, line_no, value);
                free(buf);
                return -1;
            }
            cfg.match_exact = (uint32_t)bval;
        } else if (!strcmp(key, "match_isolated")) {
            if (parse_bool(value, &bval) < 0) {
                util_set_err(err, errsz, "%s:%d: invalid match_isolated value '%s'",
                             path, line_no, value);
                free(buf);
                return -1;
            }
            cfg.match_isolated = (uint32_t)bval;
        } else if (!strcmp(key, "match_child")) {
            if (parse_bool(value, &bval) < 0) {
                util_set_err(err, errsz, "%s:%d: invalid match_child value '%s'",
                             path, line_no, value);
                free(buf);
                return -1;
            }
            cfg.match_child = (uint32_t)bval;
        } else if (!strcmp(key, "base_rchar")) {
            if (parse_u64(value, &uval) < 0) {
                util_set_err(err, errsz, "%s:%d: invalid base_rchar value '%s'",
                             path, line_no, value);
                free(buf);
                return -1;
            }
            cfg.base_rchar = uval;
        } else if (!strcmp(key, "base_syscr")) {
            if (parse_u64(value, &uval) < 0) {
                util_set_err(err, errsz, "%s:%d: invalid base_syscr value '%s'",
                             path, line_no, value);
                free(buf);
                return -1;
            }
            cfg.base_syscr = uval;
        } else if (!strcmp(key, "targets")) {
            int n = 0;
            memset(targets, 0, sizeof(targets));
            if (parse_targets(value, targets, &n, err, errsz) < 0) {
                char tmp[256];
                snprintf(tmp, sizeof(tmp), "%s:%d: ", path, line_no);
                if (err && errsz) {
                    char old[256];
                    snprintf(old, sizeof(old), "%s", err);
                    snprintf(err, errsz, "%s%s", tmp, old);
                }
                free(buf);
                return -1;
            }
            ntargets = n;
            saw_targets = 1;
        } else if (!strcmp(key, "hide_status")) {
            if (parse_bool(value, &bval) < 0) {
                util_set_err(err, errsz, "%s:%d: invalid hide_status value '%s'",
                             path, line_no, value);
                free(buf);
                return -1;
            }
            m.hide_status = bval;
        } else if (!strcmp(key, "hide_fdmeta")) {
            if (parse_bool(value, &bval) < 0) {
                util_set_err(err, errsz, "%s:%d: invalid hide_fdmeta value '%s'",
                             path, line_no, value);
                free(buf);
                return -1;
            }
            m.hide_fdmeta = bval;
        } else if (!strcmp(key, "hide_sigquery")) {
            if (parse_bool(value, &bval) < 0) {
                util_set_err(err, errsz, "%s:%d: invalid hide_sigquery value '%s'",
                             path, line_no, value);
                free(buf);
                return -1;
            }
            m.hide_sigquery = bval;
        } else if (!strcmp(key, "log")) {
            if (parse_bool(value, &bval) < 0) {
                util_set_err(err, errsz, "%s:%d: invalid log value '%s'",
                             path, line_no, value);
                free(buf);
                return -1;
            }
            m.log = bval;
        } else {
            log_msg(LOG_WARN, "config %s:%d: unknown key '%s' ignored",
                    path, line_no, key);
        }
    }

    if (!saw_targets) {
        const char *def = "com.chunqiunativecheck";
        size_t l = strlen(def);
        memcpy(targets[0], def, l + 1);
        ntargets = 1;
    }

    for (i = 0; i < ntargets; i++) {
        size_t l = strlen(targets[i]);
        fill_target(&cfg.targets[i], targets[i], l);
    }
    cfg.ntargets = (uint32_t)ntargets;
    m.saw_targets_key = saw_targets;
    m.line_count = line_no;

    memcpy(out, &cfg, sizeof(cfg));
    if (meta)
        *meta = m;
    free(buf);
    return 0;
}

void config_sig_from_stat(const struct stat *st, struct config_sig *sig)
{
    memset(sig, 0, sizeof(*sig));
    sig->valid = 1;
    sig->dev = st->st_dev;
    sig->ino = st->st_ino;
    sig->size = st->st_size;
    sig->mtime_sec = (long long)st->st_mtim.tv_sec;
    sig->mtime_nsec = (long)st->st_mtim.tv_nsec;
}

int config_sig_equal(const struct config_sig *a, const struct config_sig *b)
{
    if (!a->valid || !b->valid)
        return 0;
    return a->dev == b->dev && a->ino == b->ino && a->size == b->size &&
           a->mtime_sec == b->mtime_sec && a->mtime_nsec == b->mtime_nsec;
}
