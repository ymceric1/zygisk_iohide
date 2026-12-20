# zygisk_iohide v3.0.0 — eBPF kprobe 重构

> **模块产物**：`dist/zygisk_iohide-v3.0.0.zip`
> （由 `pack.sh` 生成；解压后即模块目录内容，安装到 `/data/adb/modules/zygisk_iohide/`）
>
> 模块 ID 保持 `zygisk_iohide`，版本 `v3.0.0`，`versionCode=30`。
> 模块安装与配置详见 [`module/README.md`](module/README.md)。

---

## 1. 为什么重构：旧版 v2.0.1 的侧信道与 v3 的对应解法

旧版 `zygisk_iohide v2.0.1` 用 **Zygisk 注入 + seccomp-BPF（SECCOMP_RET_TRAP → SIGSYS）+ memfd** 实现隐藏。
它为了掩盖拦截行为，不得不继续伪造 `/proc/self/status`、fd 元数据、`rt_sigaction` 查询等，
这些「补丁」本身就构成了可检测的侧信道与不一致面：

| 旧版侧信道 / 弱点 | v2.0.1 的表现 | v3.0.0 的处理 |
| --- | --- | --- |
| seccomp filter 可见 | 进程带 seccomp filter，`/proc/self/status` 出现 `Seccomp: 2`、`Seccomp_filters: 1` | **完全不用 seccomp**，真实 `status`，无需伪造 |
| SIGSYS handler 可见 | 安装 SIGSYS handler，`SigCgt` 位与 `rt_sigaction` 查询暴露陷阱处理函数 | **无 SIGSYS / 无信号陷阱**，真实信号状态 |
| 用户态注入 | 通过 Zygisk 把 `.so` 注入每个目标进程，`maps` 中出现注入库与 Zygisk 痕迹 | **零用户态注入**，目标进程无任何额外映射 |
| memfd 伪文件 | `/proc/self/io` 实为 memfd/伪文件，`readlink`/`maps` 可发现 `memfd:` 与伪造对象 | **真实 procfs 文件**，fd 与路径都是内核原生对象 |
| fd 元数据不一致 | `fstat` / `readlinkat` 结果与实际 fd 可能矛盾（时间戳、inode、路径） | **不拦截 fd 系统调用**，元数据天然真实一致 |
| 路径语义 | 拦截 `readlinkat` 后路径行为与真实 procfs 不同 | `/proc/self/fd/*`、`/proc/self/io` 路径语义完全真实 |
| 内容动态一致性 | 用户态 hook 读取/重构计数，跨调用容易与真实计数器、增量不一致 | 内核态直接读真实 `task_io_accounting` 计数字段计算，增量自洽 |
| 验证调用面 | 大量 syscall 被拦截，可通过时序/调用约定探测 | 只有 eBPF kprobe 挂在 `seq_read`，无系统调用拦截 |
| 配置生效 | 每个进程 fork 时读取配置，修改后需重启目标 App | daemon 轮询 `config.conf`，**≤1s 自动热重载**，epoch 刷新缓存 |
| 依赖 | 需要 Zygisk（Magisk）或兼容实现 | 任意 root 方案（Magisk / KernelSU / APatch）+ 支持 BPF/kprobe 的内核 |

v3 的思路是**把伪造下沉到唯一、最终的输出点**：内核 `seq_read()` 已经生成真实的 `/proc/self/io` 文本后，
kretprobe 在同一读缓冲里将其改写为隐藏后的数值。因此进程的 seccomp、信号、fd、路径、maps、status
全部保持真实，只有「读到的 `/proc/self/io` 文本」被替换。

---

## 2. 架构

```text
                       Android 用户态（目标进程）
                 open("/proc/self/io"); read(fd, buf, n)
                                │
                                ▼
┌──────────────────────────── 内核 ─────────────────────────────┐
│  seq_read()  生成真实 "rchar: ...\nwchar: ...\n..."            │
│     │                                                          │
│     ├─ kprobe 入口 (iohide.bpf.o: kprobe/seq_read)             │
│     │    · 读取 current->comm（最多 15 字节）                  │
│     │    · 按 cfg_map 的 targets + match_* 判定是否目标        │
│     │    · 命中则把用户 read 缓冲指针记入 pending[pid_tgid]    │
│     │                                                          │
│     ├─ seq_read() 正常拷贝真实 procfs 文本到用户缓冲           │
│     │                                                          │
│     └─ kretprobe 返回 (kretprobe/seq_read)                     │
│          · 校验返回缓冲以 "rchar:" 开头，且 ret > 0            │
│          · 按 BTF 偏移读取 task_struct 的 ioac 计数字段        │
│          · dynamic: fake = real - baseline + base_rchar/syscr  │
│            fixed  : fake = base_rchar / base_syscr             │
│          · bpf_snprintf 生成新文本（太长时先试紧凑格式/个位数） │
│          · 长度足够时用空格补齐并 bpf_probe_write_user() 改写     │
└────────────────────────────────────────────────────────────────┘
                                │
                                ▼
                     read() 拿到隐藏后的 I/O 计数文本

    控制面：
┌───────────────────────────────────────────────────────────────┐
│ /system/bin/iohide_daemon（静态 aarch64，root 常驻）           │
│  · 读取 /sys/kernel/btf/vmlinux，解析 task_struct.ioac、       │
│    group_leader 及各计数字段偏移                              │
│  · 加载 /system/etc/iohide/iohide.bpf.o（kprobe + kretprobe） │
│  · 将配置写入 cfg_map；监视 config.conf 变更，≤1s 热重载      │
│    （epoch++ 使 target_cache 失效）                           │
│  · 日志 → /data/adb/modules/zygisk_iohide/iohide.log           │
│                                                               │
│ WebUI（KernelSU / APatch）⇄ /data/adb/modules/.../config.conf │
│ service.sh：开机等待就绪 → 清理旧实例 → 启动 daemon -d        │
└───────────────────────────────────────────────────────────────┘
```

组件职责：

- **`iohide.bpf.o`**：两个探针——`kprobe/seq_read`（匹配目标、记录缓冲指针）和
  `kretprobe/seq_read`（改写输出）。状态保存在 `cfg_map`、`target_cache`（LRU，按 `hash(task*, tgid)` 缓存匹配结果）、
  `pending`（pid_tgid → 缓冲指针）、`baseline`（dynamic 首次读取基线，LRU，按线程 pid_tgid）和 per-CPU `scratch_map`。
- **`iohide_daemon`**：加载 BPF、解析 BTF、管理配置和热重载、写日志。
  命令行接口：`iohide_daemon -c <config.conf> -b <iohide.bpf.o> -l <iohide.log> [-d|-f]`。
- **`service.sh`**：开机启动脚本（POSIX sh），等待 `sys.boot_completed`（最多 20s，不阻塞死等），
  停止旧实例后以 `-d` 后台启动 daemon。
- **`webroot/index.html`**：KernelSU / APatch 本地 WebUI，读写配置、显示 daemon 状态与日志。

---

## 3. 目录结构（``）

```text
v3/
├── src/                     # eBPF 源码与 ABI（只读参考）
│   ├── iohide.bpf.c
│   ├── iohide_abi.h
│   └── vmlinux.h -> ../../vmlinux.h
├── daemon/                  # daemon 源码与构建脚本（输出 build/iohide_daemon）
├── build/
│   ├── iohide.bpf.o         # eBPF 对象（打包输入）
│   └── iohide_daemon        # 静态 aarch64 daemon（打包输入）
├── module/                  # 模块静态文件（由 pack.sh 组装，不含占位二进制）
│   ├── module.prop
│   ├── customize.sh
│   ├── service.sh
│   ├── config.conf
│   ├── webroot/index.html
│   ├── README.md            # 仓库文档（不打入模块 zip）
│   └── LICENSE
├── pack.sh                  # 组装 staging、注入二进制、生成 zip 并校验
├── dist/
│   ├── stage/               # 每次打包重建的 staging 目录
│   └── zygisk_iohide-v3.0.0.zip
└── README.md                # 本文件
```

---

## 4. 构建步骤

### 4.1 eBPF 对象（`build/iohide.bpf.o`）

需要支持 BPF target 的 clang（LLVM）和 libbpf 头文件；`vmlinux.h` 位于 `src/vmlinux.h`。

```sh
cd .
clang -O2 -g -target bpf -D__TARGET_ARCH_arm64 \
  -Isrc -c src/iohide.bpf.c -o build/iohide.bpf.o
```

产物为 ELF 64-bit relocatable, eBPF（`e_machine = EM_BPF`）。

### 4.2 daemon（`build/iohide_daemon`）

`iohide_daemon` 是静态链接的 aarch64（arm64）可执行文件，源码与具体交叉编译命令位于 `daemon/`
（使用 musl 工具链静态链接），构建产物必须落在：

```text
build/iohide_daemon
```

`pack.sh` 会校验其存在、非空、为 ELF，并提示是否 AArch64。

### 4.3 打包模块

```sh
bash pack.sh
```

`pack.sh` 的行为：

1. 检查 `build/iohide_daemon`、`build/iohide.bpf.o` 存在、非空、为 ELF；
2. 检查 `module/` 所需静态文件齐全，且 `module/` 中不含占位二进制；
3. 清空并重建 `dist/stage/`，复制 `module/**`，再注入：
   - `system/bin/iohide_daemon`（0755）
   - `system/etc/iohide/iohide.bpf.o`（0644）
4. 用 `zip` 打包（无 `zip` 时回退到 Python `zipfile`，再回退 `7z`），保留 Unix 权限位；
5. 校验 zip 完整性与必需条目权限，输出 zip 内文件列表（权限/大小/路径）与 SHA-256。

输出：

```text
dist/zygisk_iohide-v3.0.0.zip
```

> 构建产物尚未生成时，`pack.sh` 会以清晰的中文错误信息退出（缺哪个文件就报哪个），不会生成残缺 zip。

---

## 5. 部署与使用

1. 将 `dist/zygisk_iohide-v3.0.0.zip` 通过 Magisk / KernelSU / APatch 管理器安装并重启。
2. 模块落盘位置：`/data/adb/modules/zygisk_iohide/`。
3. 开机后 `service.sh` 启动 `/system/bin/iohide_daemon`，日志写入模块目录 `iohide.log`。
4. 默认目标：`com.chunqiunativecheck`（`enabled=1`、`io_mode=dynamic`、`base_rchar=4096`、`base_syscr=8`、
   `match_isolated=1`、`match_child=1`、`match_exact=0`）。
5. 编辑配置：
   - KernelSU / APatch：打开模块 WebUI；
   - Magisk：直接编辑 `/data/adb/modules/zygisk_iohide/config.conf`；
   - 修改保存后 daemon 在 **≤1 秒内自动热重载**，无需重启目标 App。
6. 检查运行状态：

```sh
su -c 'pidof iohide_daemon || pgrep -f /system/bin/iohide_daemon'
su -c 'tail -n 50 /data/adb/modules/zygisk_iohide/iohide.log'
```

部署前置条件与故障排查见 [`module/README.md`](module/README.md)：
aarch64、root（Magisk/KernelSU/APatch）、`CONFIG_BPF_SYSCALL`、`CONFIG_KPROBES`、
`CONFIG_KPROBE_EVENTS`、`CONFIG_PERF_EVENTS`、`CONFIG_DEBUG_INFO_BTF`、
`/sys/kernel/btf/vmlinux`、`/sys/bus/event_source/devices/kprobe/type`，以及 SELinux 对
bpf/perf_event 的放行。

---

## 6. 配置与旧版兼容性

`config.conf` 与 v2.0.1 保持键名兼容：

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `enabled` | `1` | 总开关 |
| `targets` | `com.chunqiunativecheck` | 包名/comm，逗号分隔，最多 8 个，单个名称最长 64 字符 |
| `match_isolated` | `1` | 命中 `名:后缀` 形式 comm |
| `match_exact` | `0` | 命中与目标完全相同的 comm |
| `match_child` | `1` | 同时启用精确与 `:后缀`；对 >15 字节长名按前 15 字节前缀匹配 |
| `io_mode` | `dynamic` | `dynamic` 差分 + base；`fixed` 固定 base |
| `base_rchar` | `4096` | `rchar` 基础值 |
| `base_syscr` | `8` | `syscr` 基础值 |
| `log` | `1` | daemon 日志开关 |
| `hide_status` | `1` | **v2 兼容键；接受但忽略**（真实 status） |
| `hide_fdmeta` | `1` | **v2 兼容键；接受但忽略**（真实 fd/路径） |
| `hide_sigquery` | `1` | **v2 兼容键；接受但忽略**（无 SIGSYS handler） |

旧版 `config.conf` 可原样沿用。`customize.sh` 会清理旧版遗留的 `zygisk/`、`targets.txt`、`profile.txt`，
但不会改动 `config.conf`。模块路径仍为 `/data/adb/modules/zygisk_iohide`。

匹配规则（由 eBPF 实现，依据 `current->comm`）：

- 目标名 `name_len ≤ 15`：
  - comm 等于目标名，且 `clen == name_len`：`match_exact || match_child` 时命中；
  - comm 以 `目标名:` 开头（第 `name_len` 字节为 `:`，comm 更长）：`match_isolated || match_child` 时命中。
- 目标名 `name_len > 15`：只比较前 15 字节，相等即命中（`match_exact || match_isolated || match_child`
  任一开启）。默认目标 `com.chunqiunativecheck`（22 字节）即走此分支，前 15 字节为 `com.chunqiunati`。

---

## 7. 限制与残余风险

1. **comm 15 字节截断（核心限制）**
   Linux 进程 `comm` 最长 15 字节（`TASK_COMM_LEN=16` 含结尾 NUL）。因此：
   - 超过 15 字节的包名/进程名只能按前 15 字节匹配，**无法区分主进程与 `包名:后缀` 隔离进程**；
     同一 15 字节前缀的其他进程也会被误命中（例如默认目标的 `com.chunqiunati` 前缀）。
   - 对 ≤15 字节的短名，隔离进程依靠第 `name_len` 字节是否为 `:` 判断，仍可能被同名伪造 comm 的进程误命中。
   - `targets` 最多 8 个，目标名称缓冲区 64 字节；超过 8 个或 64 字符会被忽略/截断（WebUI 会提示）。

2. **改写受真实返回长度约束**
   `bpf_snprintf` 生成的伪造文本必须能放进本次真实 `/proc/self/io` 返回长度
   （需为末尾空格补齐与换行留空间；单次处理上限 256 字节）。处理策略：
   - 正常情况使用标准格式 `name: value\n`，不足部分用空格补齐、末字节写 `\n`；
   - 若真实文本很短（如进程极早期、7 个计数都是 1 位数，最小长度 90 字节）导致伪造文本太长，
     先改用「冒号后不带空格」的紧凑格式（如 `rchar:4096`，仍可被 `sscanf`/`strtoull` 解析）；
   - 若仍太长，再退回「紧凑格式 + 个位数」的保底输出（如 `rchar:9`、`syscr:8`）；
   - 只有真实返回长度小于 90 字节（如调用方用很小的缓冲区做部分 `read()`）时，才会放弃改写返回真实值。
   因此极早期读取不再泄漏真实全零计数，但部分小缓冲读取/流式逐字读取仍是残余绕过面。

3. **作用域依据「谁在读」与缓冲区内容，而非文件路径**
   探针以**当前任务（调用者）的 comm** 判定目标，并检查返回缓冲是否以 `rchar:` 开头。
   因此：
   - 被匹配的进程读取其它进程的 `/proc/<pid>/io` 时也会被改写，但写入的是**当前进程自己**的
     整线程组计数（不区分打开的是 `/proc/self/io`、`/proc/self/task/<tid>/io` 还是别的 pid）；
   - 其它进程（comm 不匹配）读取目标进程的 `/proc/<pid>/io` 看到真实值；
   - 仅影响 `seq_read` 且文本头为 `rchar:` 的输出，不影响 `/proc/self/status` 等其它文件；
   - `readv`/`pread`/`splice`/`io_uring` 等非 `seq_read` 路径不在拦截范围。

4. **eBPF kprobe 的性能开销**
   `seq_read` 是 procfs/sysfs 等 seq_file 的通用读路径。所有进程的 `seq_read` 都会触发 kprobe 入口
   （读取 `cfg_map`、按 `hash(task*, tgid)` 查 `target_cache`，未命中即返回）；命中目标时 kretprobe
   还会遍历线程组读取计数（最多 64 个线程）、格式化并调用 `bpf_probe_write_user`。开销微小但并非为零；
   `target_cache`/`pending`/`baseline` 容量有限（16384 / 32768 / 8192，LRU），高进程周转时可能重新匹配或
   在 dynamic 模式下重置基线。线程数超过 64 的进程会被截断统计。

5. **内核与系统依赖**
   需要 root（Magisk/KernelSU/APatch）、aarch64、内核开启 BPF syscall、kprobe PMU（`perf_event_open`）、
   perf events 与 BTF；`/sys/kernel/btf/vmlinux` 与 `/sys/bus/event_source/devices/kprobe/type` 必须存在。
   部分厂商内核裁剪这些配置或不支持 `bpf_probe_write_user`/`bpf_snprintf` 时无法工作。
   SELinux 若拒绝 `bpf` / `perf_event` 相关操作，需要为运行 daemon 的域放行策略。

6. **daemon 必须存活**
   隐藏完全依赖常驻的 `iohide_daemon` 及其加载的 BPF 程序；daemon 被杀死、内核不支持或加载失败时
   隐藏立即失效（日志记录原因）。修改配置由 daemon 热重载（≤1s），不会自动重启 daemon。

7. **可检测性并非「隐身」**
   虽然消除了 v2 的 seccomp/SIGSYS/注入/memfd/伪 fd 等用户态侧信道，但 root 环境本身、内核加载的
   kprobe 程序、以及 `/proc/self/io` 与真实 syscall 计数的间接对比（如部分小缓冲读取、非 `seq_read`
   路径、读取 `/proc/self/task/<tid>/io` 等仍可能看到真实/不一致值）仍可能被高阶检测发现。
   本模块的目标是消除 v2 的用户态痕迹，不承诺对内核级/特权级检测不可见。

8. **热重载语义**
   配置变更后 epoch 递增，已有 `target_cache` 条目在下一次 `seq_read` 时重新匹配；
   `baseline` 中的 dynamic 基线不会被重置（同一线程 pid_tgid 会沿用旧基线；新线程获得新基线）。
   `enabled=0` 时探针立即不生效。

---

## 8. 与原版 v2.0.1 对比

| 维度 | v2.0.1（Zygisk + seccomp/SIGSYS + memfd） | v3.0.0（eBPF kprobe） |
| --- | --- | --- |
| 核心机制 | 用户态 Zygisk 注入；seccomp-BPF 拦截系统调用，SIGSYS 处理器改写结果；memfd 伪造 `/proc/self/io` | 内核 eBPF kprobe/kretprobe 挂在 `seq_read`，返回后改写同一读缓冲 |
| 注入 | 需要 Zygisk 注入每个目标进程 | 无注入，目标进程无额外代码/映射 |
| seccomp / SIGSYS | 有（需伪造 status 与信号处理器） | 无，真实状态 |
| `/proc/self/status` | 需要伪造 Seccomp/SigCgt/NoNewPrivs 字段 | 真实，无需伪造 |
| fd 与路径 | 需要 fstat/readlinkat hook | 真实 procfs 对象与路径 |
| memfd | 使用 | 不使用 |
| maps 痕迹 | 注入库 / memfd 可见 | 无模块相关映射 |
| 数据一致性 | 用户态 hook 重构，跨调用一致性风险 | 从真实 `task_io_accounting` 计算，增量自洽 |
| 目标识别 | Zygisk 进程上下文 + 配置 | 内核 `current->comm`（≤15 字节） |
| 配置生效 | 每进程 fork 时读取，改完需重启目标 App | daemon 轮询，≤1s 热重载 |
| 依赖 | Zygisk 环境 | root + 内核 BPF/kprobe PMU/BTF；Magisk/KernelSU/APatch 均可 |
| 支持架构 | arm64-v8a | aarch64（arm64） |
| 主要限制 | 侧信道/可检测性高 | 15 字节 comm、返回长度约束、kprobe 开销、内核对齐要求 |
| 配置兼容 | — | 兼容旧键；`hide_status`/`hide_fdmeta`/`hide_sigquery` 接受但忽略 |

---

## 9. 模块 zip 内容

```text
module.prop                         # id=zygisk_iohide, v3.0.0, versionCode=30
customize.sh                        # 安装脚本（权限、清理旧版遗留，保留 config.conf）
service.sh                          # 开机启动 daemon（后台 -d，失败写 iohide.log）
config.conf                         # 默认配置（兼容 v2 键）
LICENSE                             # GPL-3.0
webroot/index.html                  # KernelSU/APatch WebUI（配置、状态、日志）
system/bin/iohide_daemon            # 静态 aarch64 daemon（0755，pack.sh 注入）
system/etc/iohide/iohide.bpf.o      # eBPF kprobe 对象（0644，pack.sh 注入）
```

`module/` 源码目录中**不包含**任何占位二进制；两个二进制只由 `pack.sh` 在 staging 阶段从
`build/iohide_daemon` 与 `build/iohide.bpf.o` 注入。`module/README.md` 仅作为仓库文档保留，
`pack.sh` 不会把它打入模块 zip（保持简化版模块包结构）。

---

## 10. 验证清单

- [ ] `bash pack.sh` 成功，打印 9 个文件（含两个二进制）与 SHA-256；
- [ ] `unzip -l dist/zygisk_iohide-v3.0.0.zip` 包含 `system/bin/iohide_daemon` 与
      `system/etc/iohide/iohide.bpf.o`，权限分别为 0755 / 0644；
- [ ] 安装重启后 `pidof iohide_daemon` 有输出，`iohide.log` 无 ERROR；
- [ ] 目标进程读取 `/proc/self/io` 得到 `base_rchar`/`base_syscr` 起始的隐藏值，且多次读取增量自洽；
- [ ] 非目标进程读取 `/proc/self/io` 为真实值；目标进程的 `status`/`maps`/fd 均无异常；
- [ ] 修改 `config.conf` 后 ≤1s 生效（可通过 WebUI 或直接编辑验证）。

---

## 11. 许可证与致谢

本项目由 **ymceric** 基于原 `zygisk_iohide`（作者 **MONTAGEM JeTeeZnTmax**，GPL-3.0）的接口与配置语义重构为 eBPF kprobe 方案，并感谢原作者的贡献。
本项目遵循 **GPL-3.0**，完整许可证见 [`module/LICENSE`](module/LICENSE)。
