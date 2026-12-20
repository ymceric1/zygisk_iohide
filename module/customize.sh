#!/system/bin/sh
# KernelSU / APatch / Magisk installer (POSIX sh)
# zygisk_iohide v3.0.0 (eBPF kprobe redesign)

if [ -z "$MODPATH" ]; then MODPATH="$PWD"; fi

ui() {
  if command -v ui_print >/dev/null 2>&1; then
    ui_print "$1"
  else
    echo "$1"
  fi
}

ui "- zygisk_iohide v3.0.0 (eBPF kprobe, no Zygisk/seccomp/SIGSYS/memfd)"
ui "- 内核需支持 BPF syscall、kprobe PMU 与 BTF（详见模块内 README.md）"

# 权限：daemon 0755，其余 0644
chmod 0755 "$MODPATH/system/bin/iohide_daemon" 2>/dev/null
chmod 0644 "$MODPATH/system/etc/iohide/iohide.bpf.o" 2>/dev/null
chmod 0755 "$MODPATH/customize.sh" "$MODPATH/service.sh" 2>/dev/null
chmod 0644 "$MODPATH/module.prop" "$MODPATH/config.conf" "$MODPATH/LICENSE" "$MODPATH/README.md" "$MODPATH/webroot/index.html" 2>/dev/null

# 清理旧版 Zygisk / seccomp 方案遗留（配置 config.conf 保持不动）
rm -rf "$MODPATH/zygisk" 2>/dev/null
rm -f "$MODPATH/targets.txt" "$MODPATH/profile.txt" 2>/dev/null

ui "- 已清理旧版 Zygisk/seccomp 遗留文件；config.conf 保留（旧键自动兼容）"
