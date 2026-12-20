#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "iohide_abi.h"

char LICENSE[] SEC("license") = "GPL";

const char iohide_fmt[] = "rchar: %llu\nwchar: %llu\nsyscr: %llu\nsyscw: %llu\nread_bytes: %llu\nwrite_bytes: %llu\ncancelled_write_bytes: %llu";

/* Compact fallback used only when the real file is at its minimum length. */
const char iohide_fmt_compact[] = "rchar:%llu\nwchar:%llu\nsyscr:%llu\nsyscw:%llu\nread_bytes:%llu\nwrite_bytes:%llu\ncancelled_write_bytes:%llu";

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct iohide_cfg);
    __uint(max_entries, 1);
} cfg_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u64);
    __type(value, struct iohide_cache);
    __uint(max_entries, 16384);
} target_cache SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u64);
    __type(value, __u64);
    __uint(max_entries, 32768);
} pending SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u64);
    __type(value, struct iohide_base);
    __uint(max_entries, 8192);
} baseline SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u64);
    __type(value, struct iohide_base);
    __uint(max_entries, 8192);
} captured SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct iohide_scratch);
    __uint(max_entries, 1);
} scratch_map SEC(".maps");

static __always_inline int match_comm(struct iohide_cfg *cfg, char *comm)
{
    __u32 clen = 16;
#pragma unroll
    for (int i = 0; i < 16; i++) {
        if (i < (int)clen && comm[i] == 0)
            clen = i;
    }
    if (clen == 0)
        return 0;

#pragma unroll
    for (int t = 0; t < IOHIDE_MAX_TARGETS; t++) {
        if ((__u32)t < cfg->ntargets) {
            struct iohide_target *tg = &cfg->targets[t];
            __u32 L = tg->name_len;
            if (L == 0 || L > IOHIDE_NAME_LEN)
                continue;
            if (L <= 15) {
                int eq = 1;
                int iso = 1;
#pragma unroll
                for (int i = 0; i < 15; i++) {
                    if ((__u32)i < L) {
                        if (comm[i] != tg->name[i]) {
                            eq = 0;
                            iso = 0;
                        }
                    }
                }
                if (eq && clen == L && (cfg->match_exact || cfg->match_child))
                    return 1;
                if (iso && clen > L && (cfg->match_isolated || cfg->match_child)) {
                    char ch = 0;
#pragma unroll
                    for (int i = 0; i < 16; i++) {
                        if ((__u32)i == L)
                            ch = comm[i];
                    }
                    if (ch == ':')
                        return 1;
                }
            } else {
                int pref = 1;
#pragma unroll
                for (int i = 0; i < 15; i++) {
                    if (comm[i] != tg->name[i])
                        pref = 0;
                }
                if (pref && (cfg->match_exact || cfg->match_isolated || cfg->match_child))
                    return 1;
            }
        }
    }
    return 0;
}

/*
 * Capture the seven counters printed by do_io_accounting() without relying on
 * BTF or task_struct offsets.
 *
 * seq_printf(m, "rchar: %llu\nwchar: %llu\nsyscr: %llu\nsyscw: %llu\n"
 *            "read_bytes: %llu\nwrite_bytes: %llu\ncancelled_write_bytes: %llu\n",
 *            rchar, wchar, syscr, syscw, read_bytes, write_bytes,
 *            cancelled_write_bytes);
 *
 * arm64 ABI: x0=m, x1=fmt, x2..x7 = first six counters, seventh on stack.
 * The format string check restricts capture to /proc/self/io output.
 */
SEC("kprobe/seq_printf")
int BPF_KPROBE(seq_printf_entry)
{
    __u32 zero = 0;
    struct iohide_cfg *cfg = bpf_map_lookup_elem(&cfg_map, &zero);
    if (!cfg || !cfg->enabled || cfg->use_btf)
        return 0;

    struct user_pt_regs *r = (struct user_pt_regs *)ctx;
    __u64 fmt = 0;
    bpf_probe_read_kernel(&fmt, sizeof(fmt), (void *)&r->regs[1]);
    if (!fmt)
        return 0;

    /* "rchar: %" + "llu\nwcha" (16 bytes) */
    __u64 h0 = 0, h1 = 0;
    bpf_probe_read_kernel(&h0, sizeof(h0), (void *)fmt);
    if (h0 != 0x25203a7261686372ULL)
        return 0;
    bpf_probe_read_kernel(&h1, sizeof(h1), (void *)(fmt + 8));
    if (h1 != 0x616863770a756c6cULL)
        return 0;

    struct iohide_base nb = {};
    bpf_probe_read_kernel(&nb.v[0], sizeof(__u64), (void *)&r->regs[2]);
    bpf_probe_read_kernel(&nb.v[1], sizeof(__u64), (void *)&r->regs[3]);
    bpf_probe_read_kernel(&nb.v[2], sizeof(__u64), (void *)&r->regs[4]);
    bpf_probe_read_kernel(&nb.v[3], sizeof(__u64), (void *)&r->regs[5]);
    bpf_probe_read_kernel(&nb.v[4], sizeof(__u64), (void *)&r->regs[6]);
    bpf_probe_read_kernel(&nb.v[5], sizeof(__u64), (void *)&r->regs[7]);
    bpf_probe_read_kernel(&nb.v[6], sizeof(__u64), (void *)r->sp);

    __u64 key = bpf_get_current_pid_tgid();
    bpf_map_update_elem(&captured, &key, &nb, BPF_ANY);
    return 0;
}

SEC("kprobe/seq_read")
int BPF_KPROBE(seq_read_entry, struct file *file, char *buf, size_t size, loff_t *ppos)
{
    __u32 zero = 0;
    __u64 pidtgid = bpf_get_current_pid_tgid();
    __u64 tgid = pidtgid >> 32;
    __u64 task = (__u64)bpf_get_current_task();
    /* Key by task pointer + tgid so pid or task_struct reuse cannot collide. */
    __u64 ckey = (task * 0x9E3779B97F4A7C15ULL) ^ (tgid * 0xC2B2AE3D27D4EB4FULL);
    struct iohide_cfg *cfg = bpf_map_lookup_elem(&cfg_map, &zero);
    if (!cfg || !cfg->enabled)
        return 0;

    struct iohide_cache *c = bpf_map_lookup_elem(&target_cache, &ckey);
    if (c && c->epoch == cfg->epoch) {
        if (!c->matched)
            return 0;
    } else {
        struct iohide_scratch *s = bpf_map_lookup_elem(&scratch_map, &zero);
        if (!s)
            return 0;
        bpf_get_current_comm(s->comm, 16);
        int matched = match_comm(cfg, s->comm);
        struct iohide_cache nc = {};
        nc.epoch = cfg->epoch;
        nc.matched = matched ? 1 : 0;
        bpf_map_update_elem(&target_cache, &ckey, &nc, BPF_ANY);
        if (!matched)
            return 0;
    }

    __u64 bp = (__u64)buf;
    bpf_map_update_elem(&pending, &pidtgid, &bp, BPF_ANY);
    return 0;
}

static __always_inline int is_io_head(char *head)
{
    return head[0] == 'r' && head[1] == 'c' && head[2] == 'h' &&
           head[3] == 'a' && head[4] == 'r' && head[5] == ':';
}

SEC("kretprobe/seq_read")
int BPF_KRETPROBE(seq_read_ret, long ret)
{
    __u32 zero = 0;
    __u64 pidtgid = bpf_get_current_pid_tgid();
    __u64 *bpp = bpf_map_lookup_elem(&pending, &pidtgid);
    if (!bpp)
        return 0;
    __u64 bufptr = *bpp;
    bpf_map_delete_elem(&pending, &pidtgid);
    if (ret <= 0)
        return 0;

    __u32 len = ret > IOHIDE_MAX_READ ? IOHIDE_MAX_READ : (__u32)ret;
    struct iohide_scratch *s = bpf_map_lookup_elem(&scratch_map, &zero);
    if (!s)
        return 0;

    char head[8] = {};
    if (bpf_probe_read_user(head, sizeof(head), (void *)bufptr) < 0)
        return 0;
    if (!is_io_head(head))
        return 0;

    if (bpf_probe_read_user(s->buf, len, (void *)bufptr) < 0)
        return 0;

    struct iohide_cfg *cfg = bpf_map_lookup_elem(&cfg_map, &zero);
    if (!cfg || !cfg->enabled)
        return 0;

    if (cfg->use_btf) {
        /* Primary path: BTF offsets -> do_io_accounting(whole=1) sum. */
        __u64 task = bpf_get_current_task();
        __u64 leader = task;
        if (cfg->group_leader_off) {
            __u64 gl = 0;
            bpf_probe_read_kernel(&gl, sizeof(gl), (void *)(task + cfg->group_leader_off));
            if (gl)
                leader = gl;
        }
#pragma unroll
        for (int i = 0; i < IOHIDE_NFIELDS; i++)
            s->vals[i] = 0;

        if (cfg->signal_off && cfg->signal_ioac_off) {
            __u64 sig = 0;
            bpf_probe_read_kernel(&sig, sizeof(sig), (void *)(leader + cfg->signal_off));
            if (sig) {
#pragma unroll
                for (int i = 0; i < IOHIDE_NFIELDS; i++) {
                    __u64 v = 0;
                    bpf_probe_read_kernel(&v, sizeof(v),
                        (void *)(sig + cfg->signal_ioac_off + cfg->field_off[i]));
                    s->vals[i] += v;
                }
            }
        }

        __u64 grp_head = leader + cfg->thread_group_off;
        __u64 cur = leader;
        for (int it = 0; it < 64; it++) {
            if (!cur)
                break;
#pragma unroll
            for (int i = 0; i < IOHIDE_NFIELDS; i++) {
                __u64 v = 0;
                bpf_probe_read_kernel(&v, sizeof(v),
                    (void *)(cur + cfg->ioac_off + cfg->field_off[i]));
                s->vals[i] += v;
            }
            if (!cfg->thread_group_off)
                break;
            __u64 next = 0;
            bpf_probe_read_kernel(&next, sizeof(next), (void *)(cur + cfg->thread_group_off));
            if (!next || next == grp_head)
                break;
            cur = next - cfg->thread_group_off;
        }
    } else {
        /* Fallback path (no BTF): values captured from seq_printf. */
        struct iohide_base *cap = bpf_map_lookup_elem(&captured, &pidtgid);
        if (!cap)
            return 0;
#pragma unroll
        for (int i = 0; i < IOHIDE_NFIELDS; i++)
            s->vals[i] = cap->v[i];
        bpf_map_delete_elem(&captured, &pidtgid);
    }

    __u32 mode = cfg->io_mode;
    if (mode == 0) {
        struct iohide_base *b = bpf_map_lookup_elem(&baseline, &pidtgid);
        if (b) {
#pragma unroll
            for (int i = 0; i < IOHIDE_NFIELDS; i++)
                s->base[i] = b->v[i];
        } else {
            struct iohide_base nb = {};
#pragma unroll
            for (int i = 0; i < IOHIDE_NFIELDS; i++) {
                s->base[i] = s->vals[i];
                nb.v[i] = s->vals[i];
            }
            bpf_map_update_elem(&baseline, &pidtgid, &nb, BPF_NOEXIST);
        }
#pragma unroll
        for (int i = 0; i < IOHIDE_NFIELDS; i++)
            s->fake[i] = s->vals[i] > s->base[i] ? s->vals[i] - s->base[i] : 0;
        s->fake[0] += cfg->base_rchar;
        s->fake[2] += cfg->base_syscr;
    } else {
#pragma unroll
        for (int i = 0; i < IOHIDE_NFIELDS; i++)
            s->fake[i] = 0;
        s->fake[0] = cfg->base_rchar;
        s->fake[2] = cfg->base_syscr;
    }

    long n = bpf_snprintf(s->buf, IOHIDE_MAX_READ, iohide_fmt, s->fake,
                          IOHIDE_NFIELDS * sizeof(__u64));
    if (n <= 1)
        return 0;
    __u32 text_len = (__u32)n - 1; /* n includes the trailing NUL */
    if (text_len >= len) {
        /* Very early read: the real file may be at its minimum length (90).
         * Retry without the space after each colon (still sscanf-compatible). */
        n = bpf_snprintf(s->buf, IOHIDE_MAX_READ, iohide_fmt_compact, s->fake,
                         IOHIDE_NFIELDS * sizeof(__u64));
        if (n <= 1)
            return 0;
        text_len = (__u32)n - 1;
        if (text_len >= len) {
            /* Last resort: single-digit values with the compact format. */
#pragma unroll
            for (int i = 0; i < IOHIDE_NFIELDS; i++)
                s->fake[i] = 0;
            s->fake[0] = cfg->base_rchar > 9 ? 9 : cfg->base_rchar;
            s->fake[2] = cfg->base_syscr > 9 ? 9 : cfg->base_syscr;
            n = bpf_snprintf(s->buf, IOHIDE_MAX_READ, iohide_fmt_compact, s->fake,
                             IOHIDE_NFIELDS * sizeof(__u64));
            if (n <= 1)
                return 0;
            text_len = (__u32)n - 1;
            if (text_len >= len)
                return 0;
        }
    }

    for (int j = 0; j < IOHIDE_MAX_READ; j++) {
        __u32 p = text_len + (__u32)j;
        if (p >= len - 1)
            break;
        s->buf[p & (IOHIDE_MAX_READ - 1)] = ' ';
    }
    s->buf[(len - 1) & (IOHIDE_MAX_READ - 1)] = '\n';

    bpf_probe_write_user((void *)bufptr, s->buf, len);
    return 0;
}
