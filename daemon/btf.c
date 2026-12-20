#define _GNU_SOURCE
#include "common.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BTF_MAGIC 0xeb9f

struct btf_header_local {
    uint16_t magic;
    uint8_t version;
    uint8_t flags;
    uint32_t hdr_len;
    uint32_t type_off;
    uint32_t type_len;
    uint32_t str_off;
    uint32_t str_len;
};

enum {
    BTF_KIND_UNKN = 0,
    BTF_KIND_INT = 1,
    BTF_KIND_PTR = 2,
    BTF_KIND_ARRAY = 3,
    BTF_KIND_STRUCT = 4,
    BTF_KIND_UNION = 5,
    BTF_KIND_ENUM = 6,
    BTF_KIND_FWD = 7,
    BTF_KIND_TYPEDEF = 8,
    BTF_KIND_VOLATILE = 9,
    BTF_KIND_CONST = 10,
    BTF_KIND_RESTRICT = 11,
    BTF_KIND_FUNC = 12,
    BTF_KIND_FUNC_PROTO = 13,
    BTF_KIND_VAR = 14,
    BTF_KIND_DATASEC = 15,
    BTF_KIND_FLOAT = 16,
    BTF_KIND_DECL_TAG = 17,
    BTF_KIND_TYPE_TAG = 18,
    BTF_KIND_ENUM64 = 19,
};

struct btf_member_local {
    uint32_t name_off;
    uint32_t type;
    uint32_t offset;
};

struct btf_resolver {
    const unsigned char *strs;
    uint32_t str_len;
    int have_task;
    uint32_t task_tid;
    uint32_t ioac, leader, signal, thread_group;
    int have_signal;
    uint32_t signal_tid;
    uint32_t signal_ioac;
    int have_ioac;
    uint32_t ioac_tid;
    uint32_t fields[7];
};

static int btf_name_eq(const struct btf_resolver *r, uint32_t off,
                       const char *lit)
{
    const char *p;
    size_t lit_len, n;

    if (off >= r->str_len)
        return 0;
    p = (const char *)(r->strs + off);
    n = r->str_len - off;
    {
        const char *nul = memchr(p, '\0', n);
        if (!nul)
            return 0;
        lit_len = strlen(lit);
        if ((size_t)(nul - p) != lit_len)
            return 0;
        return memcmp(p, lit, lit_len) == 0;
    }
}

static uint32_t btf_extra_size(uint32_t kind, uint32_t vlen, int *ok)
{
    *ok = 1;
    switch (kind) {
    case BTF_KIND_UNKN:
    case BTF_KIND_PTR:
    case BTF_KIND_FWD:
    case BTF_KIND_TYPEDEF:
    case BTF_KIND_VOLATILE:
    case BTF_KIND_CONST:
    case BTF_KIND_RESTRICT:
    case BTF_KIND_FUNC:
    case BTF_KIND_FLOAT:
    case BTF_KIND_TYPE_TAG:
        return 0;
    case BTF_KIND_INT:
    case BTF_KIND_VAR:
    case BTF_KIND_DECL_TAG:
        return 4;
    case BTF_KIND_ARRAY:
        return 12;
    case BTF_KIND_STRUCT:
    case BTF_KIND_UNION:
    case BTF_KIND_DATASEC:
    case BTF_KIND_ENUM64:
        return (uint32_t)((uint64_t)vlen * 12);
    case BTF_KIND_ENUM:
    case BTF_KIND_FUNC_PROTO:
        return (uint32_t)((uint64_t)vlen * 8);
    default:
        *ok = 0;
        return 0;
    }
}

static int resolve_struct_type(const unsigned char *type_data, uint32_t type_len,
                               size_t pos, uint32_t vlen, uint32_t kflag,
                               uint32_t tid, struct btf_resolver *r)
{
    static const char *task_names[4] = {
        "ioac", "group_leader", "signal", "thread_group"
    };
    static const char *ioac_names[7] = {
        "rchar", "wchar", "syscr", "syscw",
        "read_bytes", "write_bytes", "cancelled_write_bytes"
    };
    uint32_t name_off, info, size_type;
    uint32_t found_task[4] = {0};
    uint32_t found_ioac[7] = {0};
    int ntask = 0, nioac = 0;
    int is_task_struct = 0, is_signal_struct = 0, is_task_ioac = 0;
    uint32_t signal_ioac = 0;
    int have_signal_ioac = 0;
    uint32_t i;

    (void)type_len;
    memcpy(&name_off, type_data + pos, 4);
    memcpy(&info, type_data + pos + 4, 4);
    memcpy(&size_type, type_data + pos + 8, 4);
    (void)info;
    (void)kflag;

    is_task_struct = btf_name_eq(r, name_off, "task_struct");
    is_signal_struct = btf_name_eq(r, name_off, "signal_struct");
    is_task_ioac = btf_name_eq(r, name_off, "task_io_accounting");
    if (!is_task_struct && !is_signal_struct && !is_task_ioac)
        return 0;
    if (size_type == 0)
        return 0;

    for (i = 0; i < vlen; i++) {
        struct btf_member_local m;
        uint32_t bit_off, byte_off;
        size_t mpos = pos + 12 + (size_t)i * 12;

        memcpy(&m, type_data + mpos, sizeof(m));
        bit_off = m.offset & 0xffffffU;
        byte_off = bit_off / 8;

        if (is_task_struct) {
            int j;
            for (j = 0; j < 4; j++) {
                if (btf_name_eq(r, m.name_off, task_names[j])) {
                    if ((bit_off % 8) == 0 &&
                        (uint64_t)byte_off + 8 <= (uint64_t)size_type) {
                        found_task[j] = byte_off;
                        ntask++;
                    }
                }
            }
        } else if (is_signal_struct) {
            if (btf_name_eq(r, m.name_off, "ioac")) {
                if ((bit_off % 8) == 0 &&
                    (uint64_t)byte_off + 8 <= (uint64_t)size_type) {
                    signal_ioac = byte_off;
                    have_signal_ioac = 1;
                }
            }
        } else if (is_task_ioac) {
            int j;
            for (j = 0; j < 7; j++) {
                if (btf_name_eq(r, m.name_off, ioac_names[j])) {
                    if ((bit_off % 8) == 0 &&
                        (uint64_t)byte_off + 8 <= (uint64_t)size_type) {
                        found_ioac[j] = byte_off;
                        nioac++;
                    }
                }
            }
        }
    }

    if (is_task_struct && ntask == 4 && !r->have_task) {
        r->have_task = 1;
        r->task_tid = tid;
        r->ioac = found_task[0];
        r->leader = found_task[1];
        r->signal = found_task[2];
        r->thread_group = found_task[3];
    } else if (is_signal_struct && have_signal_ioac && !r->have_signal) {
        r->have_signal = 1;
        r->signal_tid = tid;
        r->signal_ioac = signal_ioac;
    } else if (is_task_ioac && nioac == 7 && !r->have_ioac) {
        int j;
        r->have_ioac = 1;
        r->ioac_tid = tid;
        for (j = 0; j < 7; j++)
            r->fields[j] = found_ioac[j];
    }
    return 0;
}

int btf_resolve_offsets(const char *path, struct btf_offsets *out,
                        char *err, size_t errsz)
{
    unsigned char *buf = NULL;
    size_t len = 0;
    struct btf_header_local hdr;
    const unsigned char *type_data, *str_data;
    size_t pos = 0;
    uint32_t tid = 1;
    struct btf_resolver r;
    int ok;

    memset(&r, 0, sizeof(r));
    if (util_read_file(path, &buf, &len, 256U * 1024U * 1024U, err, errsz) < 0)
        return -1;
    if (len < sizeof(hdr)) {
        util_set_err(err, errsz, "BTF %s too small (%zu bytes)", path, len);
        free(buf);
        return -1;
    }
    memcpy(&hdr, buf, sizeof(hdr));
    if (hdr.magic != BTF_MAGIC) {
        util_set_err(err, errsz, "BTF %s bad magic 0x%x", path, hdr.magic);
        free(buf);
        return -1;
    }
    if (hdr.version != 1) {
        util_set_err(err, errsz, "BTF %s unsupported version %u", path, hdr.version);
        free(buf);
        return -1;
    }
    if (hdr.hdr_len < sizeof(hdr) || hdr.hdr_len > len ||
        (uint64_t)hdr.hdr_len + hdr.type_off + hdr.type_len > len ||
        (uint64_t)hdr.hdr_len + hdr.str_off + hdr.str_len > len) {
        util_set_err(err, errsz, "BTF %s invalid section bounds", path);
        free(buf);
        return -1;
    }
    type_data = buf + hdr.hdr_len + hdr.type_off;
    str_data = buf + hdr.hdr_len + hdr.str_off;
    r.strs = str_data;
    r.str_len = hdr.str_len;

    while (pos < hdr.type_len) {
        uint32_t name_off, info, size_type, kind, vlen;
        int kflag;
        uint32_t extra;

        if (hdr.type_len - pos < 12) {
            util_set_err(err, errsz, "BTF %s truncated type header at type %u", path, tid);
            free(buf);
            return -1;
        }
        memcpy(&name_off, type_data + pos, 4);
        memcpy(&info, type_data + pos + 4, 4);
        memcpy(&size_type, type_data + pos + 8, 4);
        kind = (info >> 24) & 0x1f;
        vlen = info & 0xffff;
        kflag = (int)(info >> 31);
        extra = btf_extra_size(kind, vlen, &ok);
        if (!ok) {
            util_set_err(err, errsz, "BTF %s unsupported kind %u at type %u",
                         path, kind, tid);
            free(buf);
            return -1;
        }
        if ((uint64_t)extra > (uint64_t)hdr.type_len - pos - 12) {
            util_set_err(err, errsz, "BTF %s truncated type %u (kind %u)", path, tid, kind);
            free(buf);
            return -1;
        }
        if (kind == BTF_KIND_STRUCT) {
            resolve_struct_type(type_data, hdr.type_len, pos, vlen,
                                (uint32_t)kflag, tid, &r);
        }
        pos += 12 + extra;
        tid++;
    }
    if (pos != hdr.type_len) {
        util_set_err(err, errsz, "BTF %s trailing type bytes", path);
        free(buf);
        return -1;
    }

    if (!r.have_task || !r.have_signal || !r.have_ioac) {
        util_set_err(err, errsz,
                     "BTF %s missing required structs: task_struct=%s signal_struct=%s task_io_accounting=%s",
                     path, r.have_task ? "ok" : "missing",
                     r.have_signal ? "ok" : "missing",
                     r.have_ioac ? "ok" : "missing");
        free(buf);
        return -1;
    }

    memset(out, 0, sizeof(*out));
    out->ioac_off = r.ioac;
    out->group_leader_off = r.leader;
    out->signal_off = r.signal;
    out->signal_ioac_off = r.signal_ioac;
    out->thread_group_off = r.thread_group;
    memcpy(out->field_off, r.fields, sizeof(out->field_off));
    out->task_tid = r.task_tid;
    out->signal_tid = r.signal_tid;
    out->ioac_tid = r.ioac_tid;
    free(buf);
    return 0;
}
