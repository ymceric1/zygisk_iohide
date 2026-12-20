# zygisk_iohide v3.0.0（eBPF kprobe 模块说明）

本模块在**内核态**通过 eBPF kprobe 改写目标进程读取 `/proc/self/io` 时返回的文本，
用于隐藏读写计数（`rchar`、`wchar`、`syscr`、`syscw`、`read_bytes`、`write_bytes`、
`cancelled_write_bytes`）。

v3 与旧版 v2 的关键区别：

- 不再使用 **Zygisk** 注入；
- 不再使用 **seccomp-BPF + SIGSYS** 拦截；
- 不再使用 **memfd** 或用户态 hook（`fstat` / `readlinkat` / `prctl` / `rt_sigaction`）；
- `system/bin/iohide_daemon` 常驻守护进程负责加载 eBPF 对象、解析 BTF 偏移、匹配目标并维护配置；
- 目标进程看到的是**真实 procfs 对象**、真实 `status`、真实信号状态，仅 `/proc/self/io` 的读缓冲被改写。

模块打包产物：`../dist/zygisk_iohide-v3.0.0.zip`（由 `../pack.sh` 生成，见仓库顶层 `README.md`）。

---

## 1. 安装与启用

1. 构建并打包得到 `zygisk_iohide-v3.0.0.zip`（见顶层 `README.md` 的「构建」章节）。
2. 在 Magisk / KernelSU / APatch 管理器中「从本地安装」该 zip（或通过 `adb push` 后使用管理器安装）。
   模块会解压到 `/data/adb/modules/zygisk_iohide/`。
3. 重启设备。开机后 `service.sh` 作为 late_start service 启动：
   `/system/bin/iohide_daemon -c <config> -b /system/etc/iohide/iohide.bpf.o -l <iohide.log> -d`
4. 确认 daemon 在运行：
   ```sh
   su -c 'pidof iohide_daemon'          # 或 pgrep -f /system/bin/iohide_daemon
   su -c 'tail -n 30 /data/adb/modules/zygisk_iohide/iohide.log'
   ```
5. 在 KernelSU / APatch 管理器中打开模块 WebUI（Magisk 无内置 WebUI，可直接编辑 `config.conf`）。
   修改 `config.conf` 后 daemon 会在 ≤1 秒内自动热重载，无需重启目标 App。

> 模块 ID 保持 `zygisk_iohide`，因此配置路径仍为
> `/data/adb/modules/zygisk_iohide/config.conf`，与旧版路径兼容。

---

## 2. 依赖条件

| 项目 | 要求 |
| --- | --- |
| 架构 | **aarch64（arm64）** Android 设备；daemon 与 eBPF 对象均按 aarch64 构建 |
| root 方案 | Magisk / KernelSU / APatch（支持模块与 `service.sh`） |
| 内核 BPF | `CONFIG_BPF_SYSCALL=y`、`CONFIG_BPF_JIT`（推荐） |
| kprobe PMU | `CONFIG_KPROBES=y`、`CONFIG_KPROBE_EVENTS=y`、`CONFIG_PERF_EVENTS=y`，且存在 `/sys/bus/event_source/devices/kprobe/type` |
| 内核 BTF | `CONFIG_DEBUG_INFO_BTF=y`，且 `/sys/kernel/btf/vmlinux` 可读 |
| 其他 | 内核需支持 `bpf_probe_write_user`、`bpf_snprintf` 等 helper（常见于 5.4+ 且启用上述配置，具体取决于厂商内核） |
| SELinux | 运行 daemon 的域需允许 BPF 程序加载、map 操作、`perf_event_open`（kprobe）。若被拒绝需放行策略（见「故障排查」） |

可用以下命令快速自检：

```sh
su -c 'zcat /proc/config.gz 2>/dev/null | grep -E "CONFIG_(BPF_SYSCALL|KPROBES|KPROBE_EVENTS|PERF_EVENTS|DEBUG_INFO_BTF)="'
su -c 'ls -l /sys/kernel/btf/vmlinux /sys/bus/event_source/devices/kprobe/type'
```

---

## 3. 模块内文件与安装后路径

zip 解压后的模块目录（`/data/adb/modules/zygisk_iohide/`）：

| 模块内路径 | 安装后可见路径 / 作用 |
| --- | --- |
| `module.prop` | 模块信息（id `zygisk_iohide`，v3.0.0，versionCode 30） |
| `customize.sh` | 安装脚本：设置权限、清理旧版 `zygisk/`、`targets.txt`、`profile.txt`，保留 `config.conf` |
| `service.sh` | 开机 late_start service：等待系统就绪、停止旧实例、后台启动 daemon |
| `config.conf` | 运行配置（WebUI 与手动编辑均可） |
| `webroot/index.html` | KernelSU / APatch WebUI：配置、运行状态、日志（最近 80 行） |
| `system/bin/iohide_daemon` | 由 `pack.sh` 从 `build/iohide_daemon` 注入；开机后位于 `/system/bin/iohide_daemon`（0755） |
| `system/etc/iohide/iohide.bpf.o` | 由 `pack.sh` 从 `build/iohide.bpf.o` 注入；开机后位于 `/system/etc/iohide/iohide.bpf.o`（0644） |
| `README.md` | 本文件 |
| `LICENSE` | GPL-3.0 许可证全文 |

运行时文件：

| 路径 | 说明 |
| --- | --- |
| `/data/adb/modules/zygisk_iohide/config.conf` | 配置 |
| `/data/adb/modules/zygisk_iohide/iohide.log` | daemon 与 service.sh 日志 |
| `/data/adb/modules/zygisk_iohide/disable` | 若存在则由管理器禁用模块（标准机制） |

> `module/` 源码目录不包含占位二进制；`pack.sh` 在打包时校验并注入上面两个构建产物。

---

## 4. 配置说明（`config.conf`）

配置为 `key=value` 文本，`#` 开头为注释。保存后 daemon 自动热重载（≤1 秒）；
热重载会刷新目标缓存并让已缓存的进程重新匹配。

| 键 | 默认值 | 说明 |
| --- | --- | --- |
| `enabled` | `1` | `1` 启用改写；`0` 时对所有进程都不生效 |
| `targets` | `com.chunqiunativecheck` | 目标包名/进程名，逗号分隔；**最多 8 个**，单个名称最长 64 字符 |
| `match_isolated` | `1` | 命中 `pkg:任意后缀` 形式的 comm（隔离进程/子进程） |
| `match_exact` | `0` | 命中与目标完全相同的 comm（主进程） |
| `match_child` | `1` | 同时放宽精确名与 `:后缀` 匹配；对超过 15 字节的长名按前 15 字节前缀匹配 |
| `io_mode` | `dynamic` | `dynamic`：首次读取为基线，之后返回「真实增量 + base」；`fixed`：固定返回 base 值 |
| `base_rchar` | `4096` | `dynamic` 下加到 `rchar` 增量的基础值，或 `fixed` 下的固定 `rchar` |
| `base_syscr` | `8` | `dynamic` 下加到 `syscr` 增量的基础值，或 `fixed` 下的固定 `syscr` |
| `log` | `1` | daemon 是否写运行日志 |
| `hide_status` | `1` | **旧版兼容键，解析器接受但忽略** |
| `hide_fdmeta` | `1` | **旧版兼容键，解析器接受但忽略** |
| `hide_sigquery` | `1` | **旧版兼容键，解析器接受但忽略** |

兼容性说明：

- 旧版 `hide_status` / `hide_fdmeta` / `hide_sigquery` 在新架构下不需要开启：
  v3 没有 seccomp filter（`/proc/self/status` 的 Seccomp 字段真实）、没有 memfd 与用户态 fd hook
  （fd 与路径真实）、没有 SIGSYS handler（信号状态真实）。daemon 接受这些键但直接忽略。
- 目标匹配依据内核 `current->comm`，**最多 15 字节**（`TASK_COMM_LEN` 含结尾 NUL 为 16 字节）。
  超过 15 字节的包名/进程名只能按前 15 字节匹配，因此**无法区分主进程与 `名:后缀` 隔离进程**
  （对长名只要 `targets` 前 15 字节相同，且 `match_exact`/`match_isolated`/`match_child` 任一开启即命中）。
  这是内核 comm 截断带来的固有限制。

---

## 5. WebUI 与日志

- WebUI 通过 `window.ksu.exec` 读写以下固定路径：
  - 配置：`/data/adb/modules/zygisk_iohide/config.conf`
  - 模块信息：`/data/adb/modules/zygisk_iohide/module.prop`
  - 日志：`/data/adb/modules/zygisk_iohide/iohide.log`
- WebUI 可修改 `enabled`、`targets`、`match_isolated`、`match_exact`、`match_child`、
  `io_mode`、`base_rchar`、`base_syscr`、`log`；
  `hide_status` / `hide_fdmeta` / `hide_sigquery` 显示为只读兼容项。
- 日志区读取 `iohide.log` 最近 80 行；保存配置使用 `base64 -d` 覆写 `config.conf`。
- 修改配置后 daemon 会在 ≤1 秒内自动热重载，无需重启目标 App，也无需手动重启 daemon。
- 若 daemon 未运行，请重启设备，或在 root shell 中执行：
  ```sh
  su -c 'sh /data/adb/modules/zygisk_iohide/service.sh'
  ```
- 在 Magisk 环境（无 WebUI）下可直接编辑 `config.conf`，保存后同样会自动热重载。

手动查看日志：

```sh
su -c 'tail -n 80 /data/adb/modules/zygisk_iohide/iohide.log'
```

---

## 6. 故障排查

### 6.1 模块已安装但 daemon 未运行

1. 查看日志是否为空或出现 `ERROR`：
   ```sh
   su -c 'cat /data/adb/modules/zygisk_iohide/iohide.log'
   ```
2. 确认注入文件存在且可执行（需重启后 magic mount 生效）：
   ```sh
   su -c 'ls -l /system/bin/iohide_daemon /system/etc/iohide/iohide.bpf.o'
   ```
3. 手动前台运行 daemon 观察输出（`-f` 前台，`Ctrl-C` 结束）：
   ```sh
   su -c '/system/bin/iohide_daemon -c /data/adb/modules/zygisk_iohide/config.conf \
     -b /system/etc/iohide/iohide.bpf.o \
     -l /data/adb/modules/zygisk_iohide/iohide.log -f'
   ```
4. 确认模块未被管理器禁用（模块目录下不应有 `disable` 文件）。

### 6.2 kprobe PMU 不可用

若 `/sys/bus/event_source/devices/kprobe/type` 不存在，说明内核缺少 kprobe PMU
（通常是 `CONFIG_KPROBES` / `CONFIG_KPROBE_EVENTS` / `CONFIG_PERF_EVENTS` 未开启）。
eBPF 无法附加 kprobe，daemon 会加载失败并写入日志；模块无法通过配置修复，需要换用支持的内核。

### 6.3 BTF 不可用

若 `/sys/kernel/btf/vmlinux` 不存在或不可读，daemon 无法解析
`task_struct.ioac`、`group_leader` 和各计数字段偏移，会在日志中报错。
需要内核开启 `CONFIG_DEBUG_INFO_BTF=y` 并在配置中保留 BTF。

### 6.4 SELinux 拒绝（avc denied）

检查内核审计与 logcat：

```sh
su -c 'dmesg | grep -i avc | tail -n 30'
su -c 'logcat -d | grep -iE "avc|iohide" | tail -n 50'
```

若出现针对 `iohide_daemon` 的 `bpf` / `perf_event` / `map_create` 等拒绝，需要放行相应权限
（允许运行 daemon 的域加载 BPF 程序、创建/更新 map、打开 kprobe perf event）。
不同 root 方案下的域与策略不同，可使用现成的 SELinux 策略工具为
`/system/bin/iohide_daemon` 生成并加载允许规则。

### 6.5 目标进程没有被隐藏

- 确认 `targets` 与实际 `comm` 一致：`su -c 'cat /proc/<pid>/comm'`（最多 15 字节，超长名被截断）。
- 确认 `enabled=1`，且对应匹配开关已开（主进程精确名需 `match_exact=1` 或 `match_child=1`）。
- 在目标进程内实际读取 `/proc/self/io` 验证；在 shell 中 `cat /proc/self/io` 的 `comm` 是 `cat`，
  不会被匹配（没有配置 `cat` 作为目标）。
- 若首次读取返回的真实文本长度过短，而伪造文本更长，eBPF 会先用紧凑格式（冒号后无空格）
  或个位数保底格式改写；只有真实返回长度 < 90 字节（小缓冲部分读取）时才放弃改写（见顶层 README「限制」）。
- 查看日志是否有 daemon 报错。

### 6.6 配置文件兼容

旧版 v2.0.1 的 `config.conf` 可直接沿用；旧键 `hide_status`、`hide_fdmeta`、`hide_sigquery`
被接受并忽略，其它键语义保持一致（`match_child` 在 v3 中同时放宽长名前缀匹配）。
`customize.sh` 会清理旧版遗留的 `zygisk/`、`targets.txt`、`profile.txt`，不会覆盖 `config.conf`。

---

## 7. 卸载

1. 在 Magisk / KernelSU / APatch 管理器中禁用或卸载模块，重启设备。
2. 卸载后 daemon 不再随开机启动；模块目录 `/data/adb/modules/zygisk_iohide` 按管理器卸载流程移除。
3. 如手动删除，请先停掉进程：`su -c 'pkill -f /system/bin/iohide_daemon'`，再删除模块目录并重启。

---

## 8. 许可证

本项目由 **ymceric** 重构，感谢原 `zygisk_iohide` 作者 **MONTAGEM JeTeeZnTmax**。
本项目遵循 **GPL-3.0**，完整许可证见模块内 `LICENSE` 文件。
