#define _GNU_SOURCE
#include "common.h"

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/bpf.h>
#include <linux/perf_event.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <unistd.h>

#ifndef EM_BPF
#define EM_BPF 247
#endif
#ifndef R_BPF_64_64
#define R_BPF_64_64 1
#endif

_Static_assert(sizeof(struct iohide_target) == 88, "iohide_target ABI mismatch");
_Static_assert(sizeof(struct iohide_cfg) == 800, "iohide_cfg ABI mismatch");
_Static_assert(sizeof(struct iohide_cache) == 8, "iohide_cache ABI mismatch");
_Static_assert(sizeof(struct iohide_base) == 56, "iohide_base ABI mismatch");
_Static_assert(sizeof(struct iohide_scratch) == 440, "iohide_scratch ABI mismatch");

struct map_spec {
    const char *name;
    uint32_t type;
    uint32_t key_size;
    uint32_t value_size;
    uint32_t max_entries;
    uint32_t flags;
};

static const struct map_spec known_maps[] = {
    { "cfg_map", BPF_MAP_TYPE_ARRAY, 4, sizeof(struct iohide_cfg), 1, 0 },
    { "target_cache", BPF_MAP_TYPE_LRU_HASH, 8, sizeof(struct iohide_cache), 16384, 0 },
    { "pending", BPF_MAP_TYPE_HASH, 8, 8, 32768, 0 },
    { "baseline", BPF_MAP_TYPE_LRU_HASH, 8, sizeof(struct iohide_base), 8192, 0 },
    { "captured", BPF_MAP_TYPE_LRU_HASH, 8, sizeof(struct iohide_base), 8192, 0 },
    { "scratch_map", BPF_MAP_TYPE_PERCPU_ARRAY, 4, sizeof(struct iohide_scratch), 1, 0 },
};
#define N_KNOWN_MAPS (sizeof(known_maps) / sizeof(known_maps[0]))

struct prog_desc {
    int shndx;
    Elf64_Shdr sh;
    char sec_name[96];
    char func_name[80];
    char sym_name[80];
    int is_retprobe;
};

struct elf_file {
    const unsigned char *buf;
    size_t len;
    Elf64_Ehdr eh;
    size_t shdr_entsize;
    Elf64_Shdr shstr;
};

static int bpf_call(enum bpf_cmd cmd, union bpf_attr *attr)
{
    return (int)syscall(__NR_bpf, cmd, attr, sizeof(*attr));
}

static int map_create_one(const char *name, uint32_t type, uint32_t key_size,
                          uint32_t value_size, uint32_t max_entries,
                          uint32_t flags, int *out_fd,
                          char *err, size_t errsz)
{
    union bpf_attr attr;
    int fd;

    memset(&attr, 0, sizeof(attr));
    attr.map_type = type;
    attr.key_size = key_size;
    attr.value_size = value_size;
    attr.max_entries = max_entries;
    attr.map_flags = flags;
    if (name)
        snprintf(attr.map_name, sizeof(attr.map_name), "%s", name);
    fd = bpf_call(BPF_MAP_CREATE, &attr);
    if (fd < 0) {
        util_set_err(err, errsz, "BPF_MAP_CREATE(%s) failed: %s",
                     name ? name : "?", strerror(errno));
        return -1;
    }
    *out_fd = fd;
    return 0;
}

static int map_update_one(int fd, const void *key, const void *value,
                          uint64_t flags, char *err, size_t errsz)
{
    union bpf_attr attr;

    memset(&attr, 0, sizeof(attr));
    attr.map_fd = (uint32_t)fd;
    attr.key = (uint64_t)(uintptr_t)key;
    attr.value = (uint64_t)(uintptr_t)value;
    attr.flags = flags;
    if (bpf_call(BPF_MAP_UPDATE_ELEM, &attr) < 0) {
        util_set_err(err, errsz, "BPF_MAP_UPDATE_ELEM(fd=%d) failed: %s",
                     fd, strerror(errno));
        return -1;
    }
    return 0;
}

static int map_freeze_one(int fd, char *err, size_t errsz)
{
    union bpf_attr attr;

    memset(&attr, 0, sizeof(attr));
    attr.map_fd = (uint32_t)fd;
    if (bpf_call(BPF_MAP_FREEZE, &attr) < 0) {
        util_set_err(err, errsz, "BPF_MAP_FREEZE(fd=%d) failed: %s",
                     fd, strerror(errno));
        return -1;
    }
    return 0;
}

static void verify_map_info(int fd, const char *name, uint32_t type,
                            uint32_t key_size, uint32_t value_size,
                            uint32_t max_entries)
{
    struct bpf_map_info info;
    union bpf_attr attr;
    int rc;

    memset(&info, 0, sizeof(info));
    memset(&attr, 0, sizeof(attr));
    attr.info.bpf_fd = (uint32_t)fd;
    attr.info.info_len = sizeof(info);
    attr.info.info = (uint64_t)(uintptr_t)&info;
    rc = bpf_call(BPF_OBJ_GET_INFO_BY_FD, &attr);
    if (rc < 0) {
        log_msg(LOG_DEBUG, "map %s fd=%d info query failed: %s",
                name, fd, strerror(errno));
        return;
    }
    if (info.type != type || info.key_size != key_size ||
        info.value_size != value_size || info.max_entries != max_entries) {
        log_msg(LOG_WARN,
                "map %s fd=%d info mismatch: got type=%u key=%u value=%u max=%u (expected %u/%u/%u/%u)",
                name, fd, info.type, info.key_size, info.value_size,
                info.max_entries, type, key_size, value_size, max_entries);
    } else {
        log_msg(LOG_DEBUG,
                "map %s fd=%d verified: type=%u key=%u value=%u max=%u flags=0x%x",
                name, fd, info.type, info.key_size, info.value_size,
                info.max_entries, info.map_flags);
    }
}

static uint32_t kernel_version_code(void)
{
    struct utsname u;
    unsigned int maj = 0, min = 0, pat = 0;

    if (uname(&u) == 0)
        sscanf(u.release, "%u.%u.%u", &maj, &min, &pat);
    return (maj << 16) | (min << 8) | (pat & 0xff);
}

static void sanitize_prog_name(char *dst, size_t dstsz, const char *src)
{
    size_t i;

    if (dstsz == 0)
        return;
    for (i = 0; i + 1 < dstsz && src && src[i]; i++) {
        unsigned char c = (unsigned char)src[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '_')
            dst[i] = (char)c;
        else
            dst[i] = '_';
    }
    dst[i] = '\0';
}

static int load_bpf_program(const unsigned char *insn_bytes, size_t insn_size,
                            const char *prog_name, const char *license,
                            const char *sec_name, int *fd_out,
                            char *err, size_t errsz)
{
    union bpf_attr attr;
    char *log_buf = NULL;
    const size_t log_size = 1U << 20;
    uint32_t insn_cnt;
    int fd, saved_errno, retry_errno = 0;

    if (insn_size == 0 || (insn_size % 8) != 0) {
        util_set_err(err, errsz, "%s: invalid program size %zu", sec_name, insn_size);
        return -1;
    }
    if (insn_size / 8 > 0xffffffffU) {
        util_set_err(err, errsz, "%s: too many instructions", sec_name);
        return -1;
    }
    insn_cnt = (uint32_t)(insn_size / 8);

    memset(&attr, 0, sizeof(attr));
    attr.prog_type = BPF_PROG_TYPE_KPROBE;
    attr.insn_cnt = insn_cnt;
    attr.insns = (uint64_t)(uintptr_t)insn_bytes;
    attr.license = (uint64_t)(uintptr_t)license;
    attr.kern_version = kernel_version_code();
    attr.prog_flags = 0;
    attr.expected_attach_type = 0;
    snprintf(attr.prog_name, sizeof(attr.prog_name), "%s", prog_name);

    /* Fast path without verifier log. */
    fd = bpf_call(BPF_PROG_LOAD, &attr);
    if (fd >= 0) {
        log_msg(LOG_INFO, "loaded program %s fd=%d insns=%u prog_name=%s license=%s",
                sec_name, fd, insn_cnt, prog_name, license);
        *fd_out = fd;
        return 0;
    }
    saved_errno = errno;

    /* Retry with verifier log on failure, as required. */
    log_buf = malloc(log_size);
    if (!log_buf) {
        util_set_err(err, errsz,
                     "%s: BPF_PROG_LOAD failed: %s (log alloc failed)",
                     sec_name, strerror(saved_errno));
        return -1;
    }
    log_buf[0] = '\0';
    attr.log_level = 1;
    attr.log_size = (uint32_t)log_size;
    attr.log_buf = (uint64_t)(uintptr_t)log_buf;
    fd = bpf_call(BPF_PROG_LOAD, &attr);
    if (fd >= 0) {
        log_msg(LOG_INFO,
                "loaded program %s fd=%d insns=%u prog_name=%s license=%s (after verifier-log retry)",
                sec_name, fd, insn_cnt, prog_name, license);
        free(log_buf);
        *fd_out = fd;
        return 0;
    }
    retry_errno = errno;
    log_buf[log_size - 1] = '\0';
    log_msg(LOG_ERR,
            "BPF_PROG_LOAD %s failed: first=%s retry(log_level=1)=%s",
            sec_name, strerror(saved_errno), strerror(retry_errno));
    if (log_buf[0])
        log_multiline(LOG_ERR, "verifier: ", log_buf);
    else
        log_msg(LOG_ERR, "verifier: (empty log buffer)");
    util_set_err(err, errsz, "%s: BPF_PROG_LOAD failed: %s (verifier log in daemon log)",
                 sec_name, strerror(saved_errno));
    free(log_buf);
    return -1;
}

/* ---- ELF64 parsing helpers ---- */

static int ef_get_shdr(const struct elf_file *ef, int idx, Elf64_Shdr *out)
{
    size_t off;

    if (idx < 0 || idx >= ef->eh.e_shnum)
        return -1;
    off = (size_t)ef->eh.e_shoff + (size_t)idx * ef->shdr_entsize;
    if (off + sizeof(Elf64_Shdr) > ef->len)
        return -1;
    memcpy(out, ef->buf + off, sizeof(Elf64_Shdr));
    return 0;
}

static int ef_sec_valid(const struct elf_file *ef, const Elf64_Shdr *sh)
{
    if (sh->sh_type == SHT_NOBITS)
        return 0;
    if (sh->sh_offset > ef->len || sh->sh_size > ef->len - sh->sh_offset)
        return 0;
    return 1;
}

static const char *ef_sec_name(const struct elf_file *ef, const Elf64_Shdr *sh,
                               uint32_t name_off)
{
    const char *base;
    size_t rem;

    if (name_off >= sh->sh_size)
        return NULL;
    base = (const char *)(ef->buf + sh->sh_offset) + name_off;
    rem = (size_t)sh->sh_size - name_off;
    if (!memchr(base, '\0', rem))
        return NULL;
    return base;
}

static int ef_sym_count(const struct elf_file *ef, const Elf64_Shdr *symtab)
{
    size_t entsize = symtab->sh_entsize ? symtab->sh_entsize : sizeof(Elf64_Sym);

    (void)ef;
    if (entsize < sizeof(Elf64_Sym) || (symtab->sh_size % entsize) != 0)
        return -1;
    return (int)(symtab->sh_size / entsize);
}

static int ef_sym_at(const struct elf_file *ef, const Elf64_Shdr *symtab,
                     uint32_t idx, Elf64_Sym *out)
{
    size_t entsize = symtab->sh_entsize ? symtab->sh_entsize : sizeof(Elf64_Sym);
    size_t off;
    int cnt = ef_sym_count(ef, symtab);

    if (cnt < 0 || idx >= (uint32_t)cnt)
        return -1;
    off = (size_t)symtab->sh_offset + (size_t)idx * entsize;
    if (off + sizeof(Elf64_Sym) > ef->len)
        return -1;
    memcpy(out, ef->buf + off, sizeof(Elf64_Sym));
    return 0;
}

static const char *ef_sym_name(const struct elf_file *ef,
                               const Elf64_Shdr *symtab,
                               const Elf64_Shdr *strtab, uint32_t symidx,
                               Elf64_Sym *sym_out)
{
    Elf64_Sym sym;
    const char *base;
    size_t rem;

    if (!ef_sec_valid(ef, symtab) || !ef_sec_valid(ef, strtab))
        return NULL;
    if (ef_sym_at(ef, symtab, symidx, &sym) < 0)
        return NULL;
    if (sym_out)
        *sym_out = sym;
    if (sym.st_name >= strtab->sh_size)
        return NULL;
    base = (const char *)(ef->buf + strtab->sh_offset) + sym.st_name;
    rem = (size_t)strtab->sh_size - sym.st_name;
    if (!memchr(base, '\0', rem))
        return NULL;
    return base;
}

static int find_func_symbol(const struct elf_file *ef,
                            const Elf64_Shdr *symtab,
                            const Elf64_Shdr *strtab,
                            int shndx, char *out, size_t outsz)
{
    int cnt = ef_sym_count(ef, symtab);
    int i;

    if (cnt < 0)
        return -1;
    for (i = 0; i < cnt; i++) {
        Elf64_Sym sym;
        if (ef_sym_at(ef, symtab, (uint32_t)i, &sym) < 0)
            continue;
        if ((int)sym.st_shndx != shndx)
            continue;
        if (ELF64_ST_TYPE(sym.st_info) != STT_FUNC)
            continue;
        if (sym.st_value != 0)
            continue;
        {
            const char *name = ef_sym_name(ef, symtab, strtab, (uint32_t)i, NULL);
            if (name) {
                snprintf(out, outsz, "%s", name);
                return 0;
            }
        }
    }
    return -1;
}

static int loader_map_fd(const struct iohide_loader *ld, const char *name)
{
    if (!strcmp(name, "cfg_map"))
        return ld->cfg_fd;
    if (!strcmp(name, "target_cache"))
        return ld->target_cache_fd;
    if (!strcmp(name, "pending"))
        return ld->pending_fd;
    if (!strcmp(name, "baseline"))
        return ld->baseline_fd;
    if (!strcmp(name, "captured"))
        return ld->captured_fd;
    if (!strcmp(name, "scratch_map"))
        return ld->scratch_fd;
    return -1;
}

static int apply_relocations(const struct elf_file *ef, int prog_idx,
                             const Elf64_Shdr *prog_sh,
                             unsigned char *prog_bytes, size_t prog_size,
                             const Elf64_Shdr *symtab, const Elf64_Shdr *strtab,
                             int rodata_idx, size_t rodata_size, int rodata_fd,
                             const struct iohide_loader *ld,
                             const char *sec_name, int *nrel_out,
                             char *err, size_t errsz)
{
    int rsec_idx;
    int nrel = 0;

    (void)prog_sh;
    for (rsec_idx = 0; rsec_idx < ef->eh.e_shnum; rsec_idx++) {
        Elf64_Shdr rel_sh;
        size_t entsize, nent, i;

        if (ef_get_shdr(ef, rsec_idx, &rel_sh) < 0)
            continue;
        if ((int)rel_sh.sh_info != prog_idx)
            continue;
        if (rel_sh.sh_type == SHT_RELA) {
            util_set_err(err, errsz,
                         "%s: SHT_RELA relocation section (index %d) unsupported",
                         sec_name, rsec_idx);
            return -1;
        }
        if (rel_sh.sh_type != SHT_REL)
            continue;
        if (!ef_sec_valid(ef, &rel_sh)) {
            util_set_err(err, errsz, "%s: relocation section out of file bounds", sec_name);
            return -1;
        }
        entsize = rel_sh.sh_entsize ? rel_sh.sh_entsize : sizeof(Elf64_Rel);
        if (entsize < sizeof(Elf64_Rel) || (rel_sh.sh_size % entsize) != 0) {
            util_set_err(err, errsz, "%s: bad relocation entry size %zu", sec_name, entsize);
            return -1;
        }
        nent = rel_sh.sh_size / entsize;
        for (i = 0; i < nent; i++) {
            Elf64_Rel rel;
            Elf64_Sym sym;
            const char *symname;
            uint32_t rtype, symidx;
            struct bpf_insn i0, i1;
            uint64_t off;
            int fd;
            int is_value = 0;
            uint32_t value_offset = 0;

            memcpy(&rel, ef->buf + rel_sh.sh_offset + i * entsize, sizeof(rel));
            rtype = ELF64_R_TYPE(rel.r_info);
            symidx = ELF64_R_SYM(rel.r_info);
            if (rtype != R_BPF_64_64) {
                util_set_err(err, errsz,
                             "%s: unsupported relocation type %u at offset 0x%llx",
                             sec_name, rtype, (unsigned long long)rel.r_offset);
                return -1;
            }
            symname = ef_sym_name(ef, symtab, strtab, symidx, &sym);
            if (!symname) {
                util_set_err(err, errsz,
                             "%s: cannot resolve symbol index %u at offset 0x%llx",
                             sec_name, symidx, (unsigned long long)rel.r_offset);
                return -1;
            }
            fd = loader_map_fd(ld, symname);
            if (fd < 0) {
                if (rodata_idx >= 0 && sym.st_shndx != SHN_UNDEF &&
                    (int)sym.st_shndx == rodata_idx) {
                    if (rodata_fd < 0) {
                        util_set_err(err, errsz,
                                     "%s: rodata symbol '%s' referenced but no rodata map",
                                     sec_name, symname);
                        return -1;
                    }
                    if (sym.st_value >= rodata_size ||
                        (sym.st_size != 0 &&
                         sym.st_value > rodata_size - sym.st_size)) {
                        util_set_err(err, errsz,
                                     "%s: rodata symbol '%s' offset 0x%llx size %llu outside .rodata (%zu bytes)",
                                     sec_name, symname,
                                     (unsigned long long)sym.st_value,
                                     (unsigned long long)sym.st_size, rodata_size);
                        return -1;
                    }
                    if (sym.st_value > INT32_MAX) {
                        util_set_err(err, errsz, "%s: rodata symbol '%s' offset too large",
                                     sec_name, symname);
                        return -1;
                    }
                    fd = rodata_fd;
                    is_value = 1;
                    value_offset = (uint32_t)sym.st_value;
                } else {
                    util_set_err(err, errsz,
                                 "%s: unknown relocation symbol '%s' (shndx=%u) at offset 0x%llx",
                                 sec_name, symname, (unsigned)sym.st_shndx,
                                 (unsigned long long)rel.r_offset);
                    return -1;
                }
            }

            off = rel.r_offset;
            if ((off % 8) != 0 || off + 16 > prog_size) {
                util_set_err(err, errsz,
                             "%s: invalid relocation offset 0x%llx (prog size 0x%zx)",
                             sec_name, (unsigned long long)off, prog_size);
                return -1;
            }
            memcpy(&i0, prog_bytes + off, sizeof(i0));
            memcpy(&i1, prog_bytes + off + 8, sizeof(i1));
            if (i0.code != (BPF_LD | BPF_DW | BPF_IMM) || i1.code != 0) {
                util_set_err(err, errsz,
                             "%s: relocation at 0x%llx does not target ld_imm64 (codes 0x%02x/0x%02x)",
                             sec_name, (unsigned long long)off, i0.code, i1.code);
                return -1;
            }
            if (i0.src_reg != 0) {
                util_set_err(err, errsz,
                             "%s: relocation at 0x%llx targets already-patched ld_imm64 (src_reg=%u)",
                             sec_name, (unsigned long long)off, i0.src_reg);
                return -1;
            }
            if (is_value) {
                i0.src_reg = BPF_PSEUDO_MAP_VALUE;
                i0.imm = fd;
                i1.imm = (int32_t)value_offset;
                log_msg(LOG_DEBUG,
                        "reloc %s+0x%llx: %s -> .rodata map fd=%d offset=%u",
                        sec_name, (unsigned long long)off, symname, fd, value_offset);
            } else {
                i0.src_reg = BPF_PSEUDO_MAP_FD;
                i0.imm = fd;
                i1.imm = 0;
                log_msg(LOG_DEBUG,
                        "reloc %s+0x%llx: %s -> map fd=%d",
                        sec_name, (unsigned long long)off, symname, fd);
            }
            memcpy(prog_bytes + off, &i0, sizeof(i0));
            memcpy(prog_bytes + off + 8, &i1, sizeof(i1));
            nrel++;
        }
    }
    *nrel_out = nrel;
    return 0;
}

void loader_init(struct iohide_loader *ld)
{
    int i;

    memset(ld, 0, sizeof(*ld));
    ld->cfg_fd = ld->target_cache_fd = ld->pending_fd = -1;
    ld->baseline_fd = ld->captured_fd = ld->scratch_fd = ld->rodata_fd = -1;
    for (i = 0; i < IOHIDE_MAX_PROGS; i++) {
        ld->progs[i].prog_fd = -1;
        ld->progs[i].link_fd = -1;
        ld->progs[i].perf_fd = -1;
    }
}

void loader_close(struct iohide_loader *ld)
{
    int i;

    if (!ld)
        return;
    for (i = 0; i < IOHIDE_MAX_PROGS; i++) {
        if (ld->progs[i].link_fd >= 0) {
            close(ld->progs[i].link_fd);
            ld->progs[i].link_fd = -1;
        }
        if (ld->progs[i].perf_fd >= 0) {
            close(ld->progs[i].perf_fd);
            ld->progs[i].perf_fd = -1;
        }
        if (ld->progs[i].prog_fd >= 0) {
            close(ld->progs[i].prog_fd);
            ld->progs[i].prog_fd = -1;
        }
    }
    if (ld->rodata_fd >= 0) { close(ld->rodata_fd); ld->rodata_fd = -1; }
    if (ld->scratch_fd >= 0) { close(ld->scratch_fd); ld->scratch_fd = -1; }
    if (ld->baseline_fd >= 0) { close(ld->baseline_fd); ld->baseline_fd = -1; }
    if (ld->captured_fd >= 0) { close(ld->captured_fd); ld->captured_fd = -1; }
    if (ld->pending_fd >= 0) { close(ld->pending_fd); ld->pending_fd = -1; }
    if (ld->target_cache_fd >= 0) { close(ld->target_cache_fd); ld->target_cache_fd = -1; }
    if (ld->cfg_fd >= 0) { close(ld->cfg_fd); ld->cfg_fd = -1; }
    ld->nprogs = 0;
}

int loader_update_cfg(struct iohide_loader *ld, const struct iohide_cfg *cfg,
                      char *err, size_t errsz)
{
    uint32_t zero = 0;

    if (ld->cfg_fd < 0) {
        util_set_err(err, errsz, "cfg_map not loaded");
        return -1;
    }
    return map_update_one(ld->cfg_fd, &zero, cfg, BPF_ANY, err, errsz);
}

int loader_load(const char *obj_path, struct iohide_loader *ld,
                char *err, size_t errsz)
{
    unsigned char *buf = NULL;
    size_t len = 0;
    struct elf_file ef;
    int i;
    int license_idx = -1, rodata_idx = -1, symtab_idx = -1;
    Elf64_Shdr symtab_sh, strtab_sh, rodata_sh;
    const unsigned char *rodata_ptr = NULL;
    size_t rodata_size = 0;
    char *license = NULL;
    struct prog_desc progs[IOHIDE_MAX_PROGS];
    int nprogs = 0;
    int lic_len;

    loader_init(ld);
    memset(&ef, 0, sizeof(ef));
    memset(&symtab_sh, 0, sizeof(symtab_sh));
    memset(&strtab_sh, 0, sizeof(strtab_sh));
    memset(&rodata_sh, 0, sizeof(rodata_sh));

    if (util_read_file(obj_path, &buf, &len, 64U * 1024U * 1024U, err, errsz) < 0)
        return -1;

    if (len < sizeof(Elf64_Ehdr)) {
        util_set_err(err, errsz, "BPF object %s too small", obj_path);
        goto fail;
    }
    memcpy(&ef.eh, buf, sizeof(ef.eh));
    ef.buf = buf;
    ef.len = len;
    if (memcmp(ef.eh.e_ident, ELFMAG, SELFMAG) != 0 ||
        ef.eh.e_ident[EI_CLASS] != ELFCLASS64 ||
        ef.eh.e_ident[EI_DATA] != ELFDATA2LSB ||
        ef.eh.e_type != ET_REL || ef.eh.e_machine != EM_BPF) {
        util_set_err(err, errsz,
                     "%s: not an ELF64 little-endian EM_BPF relocatable object (machine=%u)",
                     obj_path, ef.eh.e_machine);
        goto fail;
    }
    if (ef.eh.e_shentsize < sizeof(Elf64_Shdr) || ef.eh.e_shnum == 0 ||
        ef.eh.e_shoff > len ||
        (uint64_t)ef.eh.e_shnum * ef.eh.e_shentsize > len - ef.eh.e_shoff) {
        util_set_err(err, errsz, "%s: invalid section header table", obj_path);
        goto fail;
    }
    ef.shdr_entsize = ef.eh.e_shentsize;
    if (ef.eh.e_shstrndx == SHN_UNDEF || ef.eh.e_shstrndx >= ef.eh.e_shnum) {
        util_set_err(err, errsz, "%s: invalid section string table index %u",
                     obj_path, ef.eh.e_shstrndx);
        goto fail;
    }
    if (ef_get_shdr(&ef, ef.eh.e_shstrndx, &ef.shstr) < 0 ||
        !ef_sec_valid(&ef, &ef.shstr) || ef.shstr.sh_type != SHT_STRTAB) {
        util_set_err(err, errsz, "%s: invalid section string table", obj_path);
        goto fail;
    }

    for (i = 0; i < ef.eh.e_shnum; i++) {
        Elf64_Shdr sh;
        const char *name;

        if (ef_get_shdr(&ef, i, &sh) < 0) {
            util_set_err(err, errsz, "%s: cannot read section %d", obj_path, i);
            goto fail;
        }
        name = ef_sec_name(&ef, &ef.shstr, sh.sh_name);
        if (!name) {
            if (i == 0)
                continue;
            util_set_err(err, errsz, "%s: invalid section name at section %d", obj_path, i);
            goto fail;
        }
        if (!strcmp(name, "license") || !strcmp(name, ".license")) {
            if (license_idx < 0) {
                license_idx = i;
                /* store only index; sh re-fetch later */
            }
        } else if (!strcmp(name, ".rodata") || !strcmp(name, "rodata")) {
            if (rodata_idx < 0) {
                rodata_idx = i;
                rodata_sh = sh;
            } else {
                log_msg(LOG_WARN, "%s: multiple .rodata-like sections, using first", obj_path);
            }
        } else if (sh.sh_type == SHT_SYMTAB) {
            if (symtab_idx < 0) {
                symtab_idx = i;
                symtab_sh = sh;
            }
        }
        if (!strncmp(name, "kprobe/", 7) || !strncmp(name, "kretprobe/", 10)) {
            int is_ret = !strncmp(name, "kretprobe/", 10);
            const char *fn = name + (is_ret ? 10 : 7);

            if (sh.sh_type != SHT_PROGBITS || sh.sh_size == 0 ||
                (sh.sh_size % 8) != 0 || !ef_sec_valid(&ef, &sh)) {
                util_set_err(err, errsz,
                             "%s: invalid program section '%s' (type=%u size=%llu)",
                             obj_path, name, sh.sh_type,
                             (unsigned long long)sh.sh_size);
                goto fail;
            }
            if (*fn == '\0' || strlen(fn) >= sizeof(progs[0].func_name)) {
                util_set_err(err, errsz, "%s: bad function name in section '%s'",
                             obj_path, name);
                goto fail;
            }
            if (nprogs >= IOHIDE_MAX_PROGS) {
                util_set_err(err, errsz, "%s: too many programs (max %d)",
                             obj_path, IOHIDE_MAX_PROGS);
                goto fail;
            }
            memset(&progs[nprogs], 0, sizeof(progs[nprogs]));
            progs[nprogs].shndx = i;
            progs[nprogs].sh = sh;
            snprintf(progs[nprogs].sec_name, sizeof(progs[nprogs].sec_name), "%s", name);
            snprintf(progs[nprogs].func_name, sizeof(progs[nprogs].func_name), "%s", fn);
            progs[nprogs].is_retprobe = is_ret;
            nprogs++;
        }
    }

    if (nprogs == 0) {
        util_set_err(err, errsz, "%s: no kprobe/kretprobe program sections found", obj_path);
        goto fail;
    }
    if (symtab_idx < 0) {
        util_set_err(err, errsz, "%s: no SHT_SYMTAB section found", obj_path);
        goto fail;
    }
    if (!ef_sec_valid(&ef, &symtab_sh) || symtab_sh.sh_link >= ef.eh.e_shnum) {
        util_set_err(err, errsz, "%s: invalid symbol table", obj_path);
        goto fail;
    }
    if (ef_get_shdr(&ef, (int)symtab_sh.sh_link, &strtab_sh) < 0 ||
        strtab_sh.sh_type != SHT_STRTAB || !ef_sec_valid(&ef, &strtab_sh)) {
        util_set_err(err, errsz, "%s: invalid symbol string table", obj_path);
        goto fail;
    }
    if (ef_sym_count(&ef, &symtab_sh) < 0) {
        util_set_err(err, errsz, "%s: malformed symbol table entries", obj_path);
        goto fail;
    }

    if (license_idx < 0) {
        util_set_err(err, errsz, "%s: missing 'license' section", obj_path);
        goto fail;
    }
    {
        Elf64_Shdr lsh;
        if (ef_get_shdr(&ef, license_idx, &lsh) < 0 ||
            !ef_sec_valid(&ef, &lsh) || lsh.sh_size == 0) {
            util_set_err(err, errsz, "%s: invalid license section", obj_path);
            goto fail;
        }
        lic_len = lsh.sh_size > 255 ? 255 : (int)lsh.sh_size;
        license = calloc((size_t)lic_len + 1, 1);
        if (!license) {
            util_set_err(err, errsz, "out of memory reading license");
            goto fail;
        }
        memcpy(license, buf + lsh.sh_offset, (size_t)lic_len);
        license[lic_len] = '\0';
        log_msg(LOG_INFO, "%s: license='%s' (section size %llu)", obj_path,
                license, (unsigned long long)lsh.sh_size);
    }

    if (rodata_idx >= 0) {
        if (!ef_sec_valid(&ef, &rodata_sh) || rodata_sh.sh_type != SHT_PROGBITS) {
            util_set_err(err, errsz, "%s: invalid .rodata section", obj_path);
            goto fail;
        }
        rodata_ptr = buf + rodata_sh.sh_offset;
        rodata_size = (size_t)rodata_sh.sh_size;
    }

    /* Create all known maps first. */
    for (i = 0; i < (int)N_KNOWN_MAPS; i++) {
        const struct map_spec *ms = &known_maps[i];
        int *fd_slot = NULL;

        if (!strcmp(ms->name, "cfg_map"))
            fd_slot = &ld->cfg_fd;
        else if (!strcmp(ms->name, "target_cache"))
            fd_slot = &ld->target_cache_fd;
        else if (!strcmp(ms->name, "pending"))
            fd_slot = &ld->pending_fd;
        else if (!strcmp(ms->name, "baseline"))
            fd_slot = &ld->baseline_fd;
        else if (!strcmp(ms->name, "captured"))
            fd_slot = &ld->captured_fd;
        else if (!strcmp(ms->name, "scratch_map"))
            fd_slot = &ld->scratch_fd;
        if (!fd_slot) {
            util_set_err(err, errsz, "internal map table error");
            goto fail;
        }
        if (map_create_one(ms->name, ms->type, ms->key_size, ms->value_size,
                           ms->max_entries, ms->flags, fd_slot, err, errsz) < 0)
            goto fail;
        log_msg(LOG_INFO, "created map %s fd=%d type=%u key=%u value=%u max=%u flags=0x%x",
                ms->name, *fd_slot, ms->type, ms->key_size, ms->value_size,
                ms->max_entries, ms->flags);
        verify_map_info(*fd_slot, ms->name, ms->type, ms->key_size,
                        ms->value_size, ms->max_entries);
    }

    /* .rodata as read-only array map: populate then freeze before loading programs. */
    if (rodata_idx >= 0) {
        uint32_t zero = 0;

        if (rodata_size == 0) {
            util_set_err(err, errsz, "%s: empty .rodata section", obj_path);
            goto fail;
        }
        if (map_create_one("rodata", BPF_MAP_TYPE_ARRAY, 4, (uint32_t)rodata_size,
                           1, BPF_F_RDONLY_PROG, &ld->rodata_fd, err, errsz) < 0)
            goto fail;
        ld->rodata_size = rodata_size;
        log_msg(LOG_INFO,
                "created map rodata fd=%d type=ARRAY key=4 value=%zu max=1 flags=BPF_F_RDONLY_PROG",
                ld->rodata_fd, rodata_size);
        verify_map_info(ld->rodata_fd, "rodata", BPF_MAP_TYPE_ARRAY, 4,
                        (uint32_t)rodata_size, 1);
        if (map_update_one(ld->rodata_fd, &zero, rodata_ptr, BPF_ANY, err, errsz) < 0)
            goto fail;
        if (map_freeze_one(ld->rodata_fd, err, errsz) < 0)
            goto fail;
        log_msg(LOG_INFO, "rodata map updated with %zu bytes and frozen before program load",
                rodata_size);
    } else {
        log_msg(LOG_INFO, "%s: no .rodata section (rodata relocations would fail)", obj_path);
    }

    /* Load each program section with relocations applied. */
    for (i = 0; i < nprogs; i++) {
        struct prog_desc *pd = &progs[i];
        unsigned char *insns;
        int prog_fd = -1;
        int nrel = 0;
        char pname[16];

        if (rodata_idx >= 0) {
            find_func_symbol(&ef, &symtab_sh, &strtab_sh, pd->shndx,
                             pd->sym_name, sizeof(pd->sym_name));
        } else {
            pd->sym_name[0] = '\0';
        }
        if (pd->sym_name[0]) {
            sanitize_prog_name(pname, sizeof(pname), pd->sym_name);
        } else {
            sanitize_prog_name(pname, sizeof(pname), pd->func_name);
        }

        insns = malloc((size_t)pd->sh.sh_size);
        if (!insns) {
            util_set_err(err, errsz, "out of memory reading program %s", pd->sec_name);
            goto fail;
        }
        memcpy(insns, buf + pd->sh.sh_offset, (size_t)pd->sh.sh_size);
        if (apply_relocations(&ef, pd->shndx, &pd->sh, insns,
                              (size_t)pd->sh.sh_size, &symtab_sh, &strtab_sh,
                              rodata_idx, rodata_size, ld->rodata_fd, ld,
                              pd->sec_name, &nrel, err, errsz) < 0) {
            free(insns);
            goto fail;
        }
        if (load_bpf_program(insns, (size_t)pd->sh.sh_size, pname, license,
                             pd->sec_name, &prog_fd, err, errsz) < 0) {
            free(insns);
            goto fail;
        }
        free(insns);

        {
            struct loaded_prog *lp = &ld->progs[ld->nprogs];
            memset(lp, 0, sizeof(*lp));
            snprintf(lp->sec_name, sizeof(lp->sec_name), "%s", pd->sec_name);
            snprintf(lp->func_name, sizeof(lp->func_name), "%s", pd->func_name);
            snprintf(lp->sym_name, sizeof(lp->sym_name), "%s", pd->sym_name);
            lp->is_retprobe = pd->is_retprobe;
            lp->prog_fd = prog_fd;
            lp->link_fd = -1;
            lp->perf_fd = -1;
            lp->attach_mode = 0;
            ld->nprogs++;
            log_msg(LOG_INFO,
                    "program %d: section=%s function=%s retprobe=%d prog_fd=%d insns=%llu relocations=%d",
                    ld->nprogs - 1, lp->sec_name, lp->func_name,
                    lp->is_retprobe, lp->prog_fd,
                    (unsigned long long)(pd->sh.sh_size / 8), nrel);
        }
    }

    free(license);
    free(buf);
    return 0;

fail:
    free(license);
    free(buf);
    loader_close(ld);
    return -1;
}

static int parse_retprobe_mask(const char *text, uint64_t *mask,
                               char *err, size_t errsz)
{
    const char *p = strstr(text, "config:");
    char *ep;
    unsigned long start, end;

    if (!p) {
        util_set_err(err, errsz, "retprobe format missing 'config:': '%s'", text);
        return -1;
    }
    p += 7;
    while (*p == ' ' || *p == '\t')
        p++;
    errno = 0;
    start = strtoul(p, &ep, 10);
    if (ep == p || errno) {
        util_set_err(err, errsz, "cannot parse retprobe config bit from '%s'", text);
        return -1;
    }
    end = start;
    if (*ep == '-') {
        p = ep + 1;
        errno = 0;
        end = strtoul(p, &ep, 10);
        if (ep == p || errno) {
            util_set_err(err, errsz, "cannot parse retprobe config range from '%s'", text);
            return -1;
        }
    } else if (*ep != '\0' && *ep != '\n' && *ep != '\r' &&
               *ep != ' ' && *ep != '\t') {
        util_set_err(err, errsz, "trailing junk in retprobe format: '%s'", text);
        return -1;
    }
    while (*ep == ' ' || *ep == '\t' || *ep == '\r' || *ep == '\n')
        ep++;
    if (*ep != '\0') {
        util_set_err(err, errsz, "trailing junk in retprobe format: '%s'", text);
        return -1;
    }
    if (start > end || end >= 64) {
        util_set_err(err, errsz, "invalid retprobe bit range %lu-%lu", start, end);
        return -1;
    }
    {
        unsigned int width = (unsigned int)(end - start + 1);
        if (width >= 64)
            *mask = ~(uint64_t)0;
        else
            *mask = (((uint64_t)1 << width) - 1) << start;
    }
    return 0;
}

int loader_attach(struct iohide_loader *ld, char *err, size_t errsz)
{
    unsigned char *tbuf = NULL, *fbuf = NULL;
    size_t tlen = 0, flen = 0;
    long kprobe_type;
    uint64_t retprobe_mask = 0;
    char *ep;
    int i;

    if (ld->nprogs <= 0) {
        util_set_err(err, errsz, "no programs loaded to attach");
        return -1;
    }
    if (util_read_file("/sys/bus/event_source/devices/kprobe/type",
                       &tbuf, &tlen, 1024, err, errsz) < 0)
        return -1;
    errno = 0;
    kprobe_type = strtol((char *)tbuf, &ep, 10);
    if (ep == (char *)tbuf || errno || kprobe_type <= 0 || kprobe_type > INT_MAX) {
        util_set_err(err, errsz, "invalid kprobe PMU type '%s'", (char *)tbuf);
        free(tbuf);
        return -1;
    }
    while (*ep == ' ' || *ep == '\t' || *ep == '\r' || *ep == '\n')
        ep++;
    if (*ep != '\0') {
        util_set_err(err, errsz, "trailing junk in kprobe type '%s'", (char *)tbuf);
        free(tbuf);
        return -1;
    }
    free(tbuf);
    tbuf = NULL;

    if (util_read_file("/sys/bus/event_source/devices/kprobe/format/retprobe",
                       &fbuf, &flen, 1024, err, errsz) < 0)
        return -1;
    if (parse_retprobe_mask((char *)fbuf, &retprobe_mask, err, errsz) < 0) {
        free(fbuf);
        return -1;
    }
    {
        char fmt_disp[64];
        size_t fl = strlen((char *)fbuf);
        while (fl > 0 && (fbuf[fl - 1] == '\n' || fbuf[fl - 1] == '\r' ||
                          fbuf[fl - 1] == ' ' || fbuf[fl - 1] == '\t'))
            fl--;
        if (fl >= sizeof(fmt_disp))
            fl = sizeof(fmt_disp) - 1;
        memcpy(fmt_disp, fbuf, fl);
        fmt_disp[fl] = '\0';
        log_msg(LOG_INFO, "kprobe PMU: type=%ld retprobe_mask=0x%llx (format='%s')",
                kprobe_type, (unsigned long long)retprobe_mask, fmt_disp);
    }
    free(fbuf);

    for (i = 0; i < ld->nprogs; i++) {
        struct loaded_prog *p = &ld->progs[i];
        struct perf_event_attr attr;
        long pfd;
        union bpf_attr la;
        int link_fd;

        if (ld->skip_printf_probe && !strcmp(p->func_name, "seq_printf")) {
            log_msg(LOG_INFO,
                    "fallback probe seq_printf skipped (BTF primary mode)");
            continue;
        }
        memset(&attr, 0, sizeof(attr));
        attr.type = (uint32_t)kprobe_type;
        attr.size = sizeof(attr);
        attr.config = p->is_retprobe ? retprobe_mask : 0;
        attr.config1 = (uint64_t)(uintptr_t)p->func_name;
        attr.config2 = 0;
        pfd = syscall(__NR_perf_event_open, &attr, -1, 0, -1,
                      (unsigned long)PERF_FLAG_FD_CLOEXEC);
        if (pfd < 0) {
            util_set_err(err, errsz,
                         "perf_event_open(kprobe '%s', retprobe=%d) failed: %s",
                         p->func_name, p->is_retprobe, strerror(errno));
            return -1;
        }
        p->perf_fd = (int)pfd;
        log_msg(LOG_DEBUG,
                "perf_event_open %s: perf_fd=%d attr.size=%zu config=0x%llx config1=%s",
                p->func_name, p->perf_fd, sizeof(attr),
                (unsigned long long)attr.config, p->func_name);

        memset(&la, 0, sizeof(la));
        la.link_create.prog_fd = (uint32_t)p->prog_fd;
        la.link_create.target_fd = (uint32_t)p->perf_fd;
        la.link_create.attach_type = BPF_PERF_EVENT;
        la.link_create.flags = 0;
        link_fd = bpf_call(BPF_LINK_CREATE, &la);
        if (link_fd >= 0) {
            p->link_fd = link_fd;
            p->attach_mode = 1;
            if (ioctl(p->perf_fd, PERF_EVENT_IOC_ENABLE, 0) < 0) {
                log_msg(LOG_WARN,
                        "PERF_EVENT_IOC_ENABLE after BPF_LINK_CREATE failed for %s: %s",
                        p->func_name, strerror(errno));
            }
            log_msg(LOG_INFO,
                    "attached %s: section=%s func='%s' retprobe=%d via BPF_LINK_CREATE link_fd=%d perf_fd=%d",
                    p->sym_name[0] ? p->sym_name : p->sec_name, p->sec_name,
                    p->func_name, p->is_retprobe, p->link_fd, p->perf_fd);
        } else {
            int link_errno = errno;
            log_msg(LOG_INFO,
                    "BPF_LINK_CREATE for %s failed (%s), trying PERF_EVENT_IOC_SET_BPF fallback",
                    p->func_name, strerror(link_errno));
            if (ioctl(p->perf_fd, PERF_EVENT_IOC_SET_BPF, (unsigned long)p->prog_fd) < 0) {
                int e1 = errno;
                util_set_err(err, errsz,
                             "BPF_LINK_CREATE failed (%s) and PERF_EVENT_IOC_SET_BPF failed (%s) for %s",
                             strerror(link_errno), strerror(e1), p->func_name);
                return -1;
            }
            if (ioctl(p->perf_fd, PERF_EVENT_IOC_ENABLE, 0) < 0) {
                int e2 = errno;
                util_set_err(err, errsz,
                             "PERF_EVENT_IOC_ENABLE failed (%s) for %s after SET_BPF",
                             strerror(e2), p->func_name);
                return -1;
            }
            p->link_fd = -1;
            p->attach_mode = 2;
            log_msg(LOG_INFO,
                    "attached %s: section=%s func='%s' retprobe=%d via PERF_EVENT_IOC_SET_BPF+ENABLE perf_fd=%d",
                    p->sym_name[0] ? p->sym_name : p->sec_name, p->sec_name,
                    p->func_name, p->is_retprobe, p->perf_fd);
        }
        ld->nattached++;
    }
    return 0;
}

