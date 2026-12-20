#ifndef IOHIDE_ABI_H
#define IOHIDE_ABI_H

#define IOHIDE_MAX_TARGETS 8
#define IOHIDE_NAME_LEN 64
#define IOHIDE_NFIELDS 7
#define IOHIDE_MAX_READ 256

struct iohide_target {
    __u32 name_len;
    __u32 flags;
    char name[IOHIDE_NAME_LEN];
    char comm[16];
};

struct iohide_cfg {
    __u32 enabled;
    __u32 io_mode;        /* 0 = dynamic, 1 = fixed */
    __u32 match_exact;
    __u32 match_isolated;
    __u32 match_child;
    __u32 ntargets;
    __u32 epoch;
    __u32 ioac_off;          /* task_struct.ioac byte offset */
    __u32 group_leader_off;  /* task_struct.group_leader byte offset (0 = keep current) */
    __u32 signal_off;        /* task_struct.signal byte offset */
    __u32 signal_ioac_off;   /* signal_struct.ioac byte offset */
    __u32 thread_group_off;  /* task_struct.thread_group byte offset */
    __u32 use_btf;          /* 1 = primary BTF task_struct path, 0 = seq_printf fallback */
    __u32 field_off[IOHIDE_NFIELDS]; /* offsets inside task_io_accounting */
    __u64 base_rchar;
    __u64 base_syscr;
    struct iohide_target targets[IOHIDE_MAX_TARGETS];
};

struct iohide_cache {
    __u32 epoch;
    __u32 matched;
};

struct iohide_base {
    __u64 v[IOHIDE_NFIELDS];
};

struct iohide_scratch {
    char buf[IOHIDE_MAX_READ];
    char comm[16];
    __u64 vals[IOHIDE_NFIELDS];
    __u64 base[IOHIDE_NFIELDS];
    __u64 fake[IOHIDE_NFIELDS];
};

#endif
