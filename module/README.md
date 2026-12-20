# zygisk_iohide v3.2.0 — Module Guide

This module hides `/proc/self/io` counters for selected Android processes using
an eBPF kprobe. It uses **no system mount/overlay**: all files live under
`/data/adb/modules/zygisk_iohide/`. BTF (`task_struct` offsets) is the primary
path; when `/sys/kernel/btf/vmlinux` is unavailable, it falls back to a
`seq_printf` capture probe. It does not use Zygisk injection, seccomp, SIGSYS
handlers, memfd, or userspace hooks.

## Installation

1. Install `zygisk_iohide-v3.2.0.zip` in Magisk, KernelSU, or APatch.
2. Reboot the device.
3. `service.sh` starts `$MODDIR/bin/iohide_daemon` in the background (no `system/` mount; BTF is optional).

Installed paths:

| Path | Purpose |
| --- | --- |
| `/data/adb/modules/zygisk_iohide/bin/iohide_daemon` | Static aarch64 daemon |
| `/data/adb/modules/zygisk_iohide/etc/iohide.bpf.o` | eBPF object |
| `/data/adb/modules/zygisk_iohide/config.conf` | Runtime configuration |
| `/data/adb/modules/zygisk_iohide/iohide.log` | Daemon log |
| `/data/adb/modules/zygisk_iohide/webroot/index.html` | KernelSU/APatch WebUI |

## Requirements

- arm64 Android with root (Magisk, KernelSU, or APatch)
- Kernel support for BPF syscalls, kprobes, kprobe perf events
- `/sys/bus/event_source/devices/kprobe/type`
- BTF at `/sys/kernel/btf/vmlinux` is **optional**: when present it is the
  primary path; when absent the daemon uses an out-of-line `seq_printf`
  symbol as fallback
- SELinux permission to load BPF programs and open kprobe perf events

Quick check:

```sh
su -c 'ls -l /sys/bus/event_source/devices/kprobe/type'
su -c 'zcat /proc/config.gz 2>/dev/null | grep -E "CONFIG_(BPF_SYSCALL|KPROBES|KPROBE_EVENTS|PERF_EVENTS)="'
su -c 'grep -w seq_printf /proc/kallsyms'
```

## Configuration

Edit `/data/adb/modules/zygisk_iohide/config.conf` or use the WebUI. Changes
are reloaded by the daemon within about one second.

Key options:

- `enabled`: global on/off switch
- `targets`: comma-separated process names (matched by 15-byte `comm`)
- `match_isolated`, `match_exact`, `match_child`: matching modes
- `io_mode`: `dynamic` or `fixed`
- `base_rchar`, `base_syscr`: base values
- `hide_status`, `hide_fdmeta`, `hide_sigquery`: legacy keys, accepted and ignored

See the repository root `README.md` for full details.

## WebUI and logs

KernelSU and APatch can open `webroot/index.html` as a module WebUI. It edits
`config.conf`, shows daemon status, and displays the last 80 log lines.

Manual checks:

```sh
su -c 'pidof iohide_daemon || pgrep -f /data/adb/modules/zygisk_iohide/bin/iohide_daemon'
su -c 'tail -n 50 /data/adb/modules/zygisk_iohide/iohide.log'
```

## Troubleshooting

- **Daemon not running**: check `iohide.log` for missing files, BPF load
  errors, or `perf_event_open` failures. A missing BTF file is non-fatal and
  switches to the `seq_printf` fallback.
- **SELinux denials**: check `dmesg | grep avc`; allow the daemon domain to
  use `bpf` and `perf_event`.
- **Target not affected**: verify the process `comm` with
  `cat /proc/<pid>/comm` (15-byte limit) and the `targets`/`match_*` settings.
- **Very early read**: reads shorter than the generated text are left
  unchanged; see the root README for details.
- **Kprobe PMU missing**: the kernel must expose
  `/sys/bus/event_source/devices/kprobe/type`; otherwise the daemon cannot
  attach the probes.

## Uninstall

Disable or remove the module in Magisk/KernelSU/APatch and reboot. To stop it
manually first:

```sh
su -c 'pkill -f /data/adb/modules/zygisk_iohide/bin/iohide_daemon'
```

## License

Author: **ymceric**. Thanks to original `zygisk_iohide` author
**MONTAGEM JeTeeZnTmax**. Licensed under **GPL-3.0**; see `LICENSE`.
