# zygisk_iohide v3.2.0

eBPF kprobe module for Android that hides per-process `/proc/self/io` counters
from selected apps.

v3.2.0 keeps the no-mount layout and adds a no-BTF fallback: BTF is the primary path, and `/sys/kernel/btf/vmlinux` is optional. All files live under `/data/adb/modules/zygisk_iohide/`. It is a rewrite of the original `zygisk_iohide` (v3.0.0 was the first eBPF kprobe release; v3.1.0 removed the system mount). It removes the Zygisk
injection, seccomp-BPF/SIGSYS trapping, memfd spoofing, and userspace syscall
hooks used by v2, eliminating the associated side channels.

## How it works

- A root daemon loads a small eBPF object and attaches `kprobe`/`kretprobe`
  to `seq_read`.
- **Primary path (BTF available):** the `seq_read` kretprobe reads the real
  task/thread I/O accounting through `task_struct` offsets resolved from BTF
  (the same aggregation as `do_io_accounting(whole=1)`).
- **Fallback path (BTF unavailable):** the daemon also attaches a
  `kprobe/seq_printf`; it captures the seven counters from the kernel's print
  call for `/proc/self/io` and the kretprobe uses those values instead.
- The kretprobe replaces the returned text with generated counters while
  preserving the original read length.
- No seccomp filter, SIGSYS handler, `no_new_privs`, memfd, or shared library
  is added to the target process. File descriptors and paths remain native
  procfs objects, and `/proc/self/status` and signal state remain unmodified.
- `dynamic` mode reports delta counters since the first read plus the
  configured base values; `fixed` mode reports constant base values.
- The captured values are exactly what the kernel computed for the requested
  `/proc/<pid>/io` (including thread-group aggregation).
- The daemon reloads `config.conf` within about one second.

## Requirements

- arm64 Android device with root (Magisk, KernelSU, or APatch)
- Kernel support for: `CONFIG_BPF_SYSCALL`, `CONFIG_KPROBES`,
  `CONFIG_KPROBE_EVENTS`, `CONFIG_PERF_EVENTS`
- `/sys/bus/event_source/devices/kprobe/type`
- Only for the no-BTF fallback: an out-of-line kernel `seq_printf` symbol
  (checked with `grep -w seq_printf /proc/kallsyms`) using the standard
  `/proc/self/io` format string
- BPF helpers `bpf_snprintf`, `bpf_probe_read_user`,
  `bpf_probe_write_user`, `bpf_probe_read_kernel`
- BTF (`/sys/kernel/btf/vmlinux`) is optional; without it the `seq_printf` fallback is used
- SELinux policy allowing the daemon to load BPF programs, create/update BPF
  maps, and open kprobe perf events

## Install

1. Download `zygisk_iohide-v3.2.0.zip` from the v3.2.0 release.
2. Install it with Magisk, KernelSU, or APatch.
3. Reboot. `service.sh` starts `/data/adb/modules/zygisk_iohide/bin/iohide_daemon`; no `system/` files are mounted and BTF is optional.
4. Edit `/data/adb/modules/zygisk_iohide/config.conf`, or use the module WebUI
   in KernelSU/APatch.

No-mount module layout:

```text
/data/adb/modules/zygisk_iohide/
├── bin/iohide_daemon
├── etc/iohide.bpf.o
├── config.conf
├── service.sh
├── webroot/index.html
└── iohide.log          (runtime)
```

Verify the daemon is running:

```sh
su -c 'pidof iohide_daemon || pgrep -f /data/adb/modules/zygisk_iohide/bin/iohide_daemon'
su -c 'tail -n 30 /data/adb/modules/zygisk_iohide/iohide.log'
```

## Configuration

Default path: `/data/adb/modules/zygisk_iohide/config.conf`

| Key | Default | Description |
| --- | --- | --- |
| `enabled` | `1` | Enable/disable interception. |
| `targets` | `com.chunqiunativecheck` | Comma-separated process names, up to 8 entries. Matching uses the 15-byte `comm`. |
| `match_isolated` | `1` | Match `name:<suffix>` processes when the full name is 15 bytes or shorter. |
| `match_exact` | `0` | Match the exact process name when it fits in 15 bytes. |
| `match_child` | `1` | Also relax exact/isolated matching; for names longer than 15 bytes, prefix matches are used. |
| `io_mode` | `dynamic` | `dynamic` (delta + base) or `fixed` (constant base). |
| `base_rchar` | `4096` | Base `rchar` value. |
| `base_syscr` | `8` | Base `syscr` value. |
| `log` | `1` | Increase daemon log verbosity. |
| `hide_status`, `hide_fdmeta`, `hide_sigquery` | `1` | Legacy compatibility keys; accepted but ignored. v3 has no seccomp, memfd, or SIGSYS handler to hide. |

## Build

From the repository root:

```sh
mkdir -p build
clang -O2 -g -target bpf -D__TARGET_ARCH_arm64 \
  -Isrc -c src/iohide.bpf.c -o build/iohide.bpf.o
sh daemon/build.sh
bash pack.sh
```

Output: `dist/zygisk_iohide-v3.2.0.zip`.

`pack.sh` requires `build/iohide_daemon` and `build/iohide.bpf.o`, injects them as
`bin/iohide_daemon` and `etc/iohide.bpf.o`, and excludes `module/README.md` from
the module zip.

## Repository layout

```text
src/       eBPF program and shared ABI header
daemon/    Static aarch64 loader/daemon (no libbpf runtime dependency)
module/    Module scripts, config, WebUI, and docs (bin/ and etc/ injected by pack.sh)
tests/     End-to-end and side-channel verification tools
pack.sh    Builds the module zip
dist/      Module and source archives
```

## Tests

- `daemon/run_tests.sh`: daemon end-to-end tests (71 checks).
- `tests/sidechannel/run_probe.sh`: side-channel/consistency probe (37 checks);
  `./run_probe.sh --daemon` tests the same flow through the daemon.

## Limitations

- Process matching uses Linux `comm`, limited to 15 bytes. Names longer than
  15 bytes cannot distinguish the main process from `name:suffix` processes.
- The rewrite must fit inside the original read length. Very short reads use a
  compact fallback; reads smaller than 90 bytes (partial or byte-by-byte
  reads) are not rewritten.
- Only `seq_read` is hooked. `readv`, `pread`, `splice`, and `io_uring` paths
  are not covered.
- Primary BTF path depends on valid `/sys/kernel/btf/vmlinux` offsets. The
  fallback depends on the kernel calling an out-of-line `seq_printf` with the
  standard `/proc/self/io` format; an inlined or reformatted print path is not
  captured. If BTF is present but offsets are invalid, no runtime switch to
  the fallback is made.
- The kprobes add a small measurable timing overhead.
- A missing daemon or unsupported kernel configuration disables hiding.
- Root-level or kernel-level inspection remains outside the threat model.

## Credits and license

- Author: **ymceric**
- Original `zygisk_iohide` author: **MONTAGEM JeTeeZnTmax**
- License: **GPL-3.0** (see `LICENSE`)

This project is a GPL-3.0 derivative of the original `zygisk_iohide` and thanks
its author for the original implementation and configuration interface.
