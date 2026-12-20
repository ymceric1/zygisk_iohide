# iohide v3 side-channel / consistency probe

Tests the pure-eBPF `seq_read` rewrite backend (`iohide.bpf.o`, cfg=800) from a
user-space target named **`scprobe`** (comm length 7, matches the configured
target).

## Files

| file | purpose |
| --- | --- |
| `scprobe.c` | main verifier; `scprobe` binary name is required for comm matching |
| `scchild.c` | non-target helper (`comm=scchild`) for real-I/O and baseline timing |
| `run_probe.sh` | builds both binaries and runs the probe, saving full stdout to `last_run.log` / `last_run_noload.log` |
| `daemon_scprobe.conf` | daemon config with the same target/parameters (`targets=scprobe`, dynamic, 4096/8) |
| `last_run.log` | full output of the in-process libbpf loader run |
| `last_run_noload.log` | optional full output of the daemon + `--no-load` run |

## Build / run

Requires `gcc`, `libbpf-dev`, kernel BTF `/sys/kernel/btf/vmlinux`, root with
`CAP_BPF`/`CAP_PERFMON` (and `CAP_SYS_ADMIN`).

```bash
cd tests/sidechannel
./run_probe.sh              # loads BPF in-process via libbpf, logs to last_run.log
./run_probe.sh --daemon     # starts build/iohide_daemon, runs scprobe --no-load, stops daemon
./run_probe.sh --no-load    # external daemon must already be running
```

Diagnostic builds are also directly possible:

```bash
gcc -O2 -g -Wall -Wextra -I../../src -o scprobe scprobe.c -lbpf -lpthread
gcc -O2 -g -Wall -Wextra -o scchild scchild.c
./scprobe                 # in-process load+attach
./scprobe --no-load       # assume external daemon already attached
./scprobe --child         # internal helper for exec test (exits 0)
```

`--no-load` assumes an external daemon/loader already attached the same BPF
program with target `scprobe`, dynamic mode, base 4096/8. Check **I** (cfg
switching) is `SKIP` in that mode because the probe does not own `cfg_map`.

## Test matrix

All output is buffered in memory and written once at exit so the probe's own
stdout writes do not perturb `/proc/self/io` accounting between reads. After
the first dynamic read, every read/write is accounted in `tr_*`; the expected
dynamic value is `base + real delta` (4096/8 + tracked reads/writes + joined
thread I/O + folded signal->ioac). Child reaping is deferred with
`waitid(WNOWAIT)` until after all checks because Linux folds a **reaped**
child's `signal->ioac` into the parent's `/proc/self/io` (`waitpid` transfers
it; merely exiting does not). This matches kernel `whole=1` semantics.

| check | what is verified | PASS criteria |
| --- | --- | --- |
| **A** | first `/proc/self/io` read; read(32768 from `/dev/zero`) + write(12345 to `/dev/null`) then second read | first: rchar=4096, syscr=8, other counters 0; second: rchar=4096+len1+32768, wchar=12345, syscr=10, syscw=1, bytes=0 |
| **B** | object identity of fd | `fstatfs` f_type=PROC_SUPER_MAGIC(0x9fa0); `statx(AT_EMPTY_PATH)` dev/ino == `stat("/proc/self/io")`; `mmap` fails; `fcntl(F_GET_SEALS)` fails; `lseek(SEEK_END)` matches `/proc/self/status`; `/proc/self/fdinfo/<fd>` has `mnt_id`, no memfd/ashmem; `readlinkat` -> `/proc/<pid>/io` |
| **C** | `dup` and fd reuse | dup fd has same procfs type/dev/ino/link; after closing both, opening a temp file reuses the fd number and reports the temp filesystem (ext4 0xef53) and temp inode/link |
| **D** | path independence | `/proc/self/io`, `/proc/./self/io`, `/proc//self/io`, `/proc/<pid>/io`, relative `io` after `chdir("/proc/self")` all produce the expected fake series (dynamic deltas), same procfs inode and object type |
| **K** | multithread summation | a live pthread does 20000-byte read + 7777-byte write; main read includes thread's rchar/wchar/syscr/syscw; after `pthread_join`, the thread's I/O remains included via `signal->ioac` (post-join consistency) |
| **E** | seccomp/signal baseline | `/proc/self/status` Seccomp/Seccomp_filters/NoNewPrivs unchanged before/after attach; `prctl(PR_GET_SECCOMP)` / `PR_GET_NO_NEW_PRIVS` match status; own `SIGSYS` SA_SIGINFO handler is never called; restored SigCgt matches |
| **F** | exec / child behavior | child exec `/bin/true` exits 0; child exec `/proc/self/exe --child` exits 0; child exec non-target `scchild` gets real io (rchar>=100000, syscr>=1) and exit 0; no SIGSYS kill |
| **F4** (extra, not in required A–J list) | fork **without** exec (comm stays `scprobe`), zero-I/O child's first read | expected fake 4096/8; **currently FAIL** — see "Known edge case" below |
| **F4b** (extra) | fork without exec, child first reads 200000 bytes from `/dev/zero`, then reads `/proc/self/io` | real output is long enough for fake text, rewrite must fit; PASS confirms post-fork comm match and that F4 is only the length guard |
| **G** | `/proc/self/maps` traces | no `zygisk_iohide`/`libqiiohide`/`iohide.so`/`iohide.bpf`/`memfd:` injection; the probe's own executable mapping path is excluded because its workspace directory name contains `iohide`; memfd/ashmem mapping counts reported |
| **H** | timing (N=2000 open+read+close) | reports avg/median/p95/min/max ns for target `/proc/self/io`, target `/proc/self/status`, and non-target `scchild` baseline for both; informational only, no PASS/FAIL threshold |
| **I** | fixed ↔ dynamic switch | fixed (123456/77) read #1/#2 yield exact fixed values and **both pass `sscanf`**: whole-buffer 7 conversions + line-by-line 7 lines, final newline present, trailing spaces tolerated; switching back to dynamic (epoch 3) preserves baseline and subsequent known 7777-byte read is included exactly |
| **J** | output completeness / final line | saved second read from A: 7 complete lines, reconstructed text matches parsed values, padding is spaces only, final byte is `\n`, NUL count 0, last line `cancelled_write_bytes` parses to 0 |

The fixed-mode `sscanf` check accepts padding before the final newline, e.g.
`cancelled_write_bytes: 0` followed by spaces and `\n`. Both whole-buffer
`sscanf` (`%llu` ×7) and per-line `sscanf("%63[^:]: %llu")` are validated.

## Known edge case found by extra check F4

A freshly forked child without exec has `comm=scprobe` and all-zero real
counters, so the real `/proc/self/io` output length is **90 bytes**
(7 label lines with single-digit zeros). The fake text for base 4096/8 is **92
bytes** (before the final newline). The BPF rewrite has

```c
if (text_len >= len) return 0;
```

so when the original return length is shorter than the formatted fake text,
the rewrite is skipped entirely and the target sees the **real zero values**
(`rchar=0 wchar=0 syscr=0 ...`) instead of 4096/8. Extra check **F4b**
confirms the mechanism: the same forked child, after a 200000-byte read, has
real output length 95 (>92) and the rewrite correctly yields 4096/8. The
required F checks (exec /bin/true, exec self, non-target helper) all PASS.
Fixing F4 would require a truncating/partial-line strategy or another length
policy; per instructions the BPF program was not modified.

## Latest observed notes

- Host container already has a seccomp filter baseline (`Seccomp=2`,
  `Seccomp_filters=1`, `NoNewPrivs=0`); the probe verifies consistency and that
  attaching the BPF program adds **no** seccomp filter and changes no fields.
- Target `scprobe` baseline `SigCgt=0x0000000100000000` is unchanged by
  load/attach; installing our own `SIGSYS` SA_SIGINFO handler triggers count 0
  and restoring it returns `SigCgt` to the same value.
- BPF maps are process-scoped (libbpf links owned by `scprobe`, or daemon that
  is stopped after the run); no persistent state is left by `run_probe.sh`.
- `run_probe.sh` exits non-zero while extra check F4 is failing; the required
  A–J checks (plus multithread K and extra F4b) all pass in loaded mode. In
  `--no-load` mode check I is SKIP and the remaining required checks pass.
