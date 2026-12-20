#!/system/bin/sh
# KernelSU / APatch / Magisk installer (POSIX sh)
# zygisk_iohide v3.2.0 (eBPF kprobe, no-mount, no-BTF)

if [ -z "$MODPATH" ]; then MODPATH="$PWD"; fi

ui() {
  if command -v ui_print >/dev/null 2>&1; then
    ui_print "$1"
  else
    echo "$1"
  fi
}

ui "- zygisk_iohide v3.2.0 (eBPF kprobe, no-mount, no-BTF: no Zygisk/seccomp/SIGSYS/memfd/system mount/BTF)"
ui "- 内核需支持 BPF syscall、kprobe PMU 与 seq_printf 符号（不需要 BTF/vmlinux）"

# 权限：daemon 0755，其余 0644
chmod 0755 "$MODPATH/bin/iohide_daemon" 2>/dev/null
chmod 0644 "$MODPATH/etc/iohide.bpf.o" 2>/dev/null
chmod 0755 "$MODPATH/customize.sh" "$MODPATH/service.sh" 2>/dev/null
chmod 0644 "$MODPATH/module.prop" "$MODPATH/config.conf" "$MODPATH/LICENSE" "$MODPATH/README.md" "$MODPATH/webroot/index.html" 2>/dev/null

# 清理旧版 Zygisk / seccomp / system 挂载方案遗留（配置 config.conf 保持不动）
rm -rf "$MODPATH/zygisk" "$MODPATH/system" 2>/dev/null
rm -f "$MODPATH/targets.txt" "$MODPATH/profile.txt" 2>/dev/null

ui "- 已清理旧版 Zygisk/seccomp/system 遗留；config.conf 保留（旧键自动兼容）；无 system 挂载"
