#!/usr/bin/env bash
# zygisk_iohide v3.0.0 modular packager
# 用法: bash pack.sh
#
# 输入:
#   <v3>/build/iohide_daemon     -> 模块内 system/bin/iohide_daemon      (0755)
#   <v3>/build/iohide.bpf.o      -> 模块内 system/etc/iohide/iohide.bpf.o (0644)
#   <v3>/module/**               -> 模块静态文件（module.prop、service.sh、webroot 等；
#                                    module/README.md 仅作仓库文档，不打入模块 zip）
# 输出:
#   <v3>/dist/zygisk_iohide-v3.0.0.zip
#   <v3>/dist/stage/             （staging 目录，每次运行重建）
#
# 可用环境变量覆盖: IOHIDE_DAEMON / IOHIDE_BPF（默认指向 build/ 下产物）

set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
BUILD_DIR="$ROOT/build"
MODULE_SRC="$ROOT/module"
DIST_DIR="$ROOT/dist"
STAGE="$DIST_DIR/stage"
ZIP="$DIST_DIR/zygisk_iohide-v3.0.0.zip"
DAEMON_SRC="${IOHIDE_DAEMON:-$BUILD_DIR/iohide_daemon}"
BPF_SRC="${IOHIDE_BPF:-$BUILD_DIR/iohide.bpf.o}"

fail() {
  printf 'pack.sh: ERROR: %s\n' "$*" >&2
  exit 1
}

warn() {
  printf 'pack.sh: WARN: %s\n' "$*" >&2
}

# ---------- 1. 检查构建产物 ----------
[ -f "$DAEMON_SRC" ] || fail "缺少 daemon 构建产物: $DAEMON_SRC（请先构建 iohide_daemon）"
[ -s "$DAEMON_SRC" ] || fail "daemon 构建产物为空: $DAEMON_SRC"
[ -r "$DAEMON_SRC" ] || fail "daemon 构建产物不可读: $DAEMON_SRC"

[ -f "$BPF_SRC" ] || fail "缺少 eBPF 对象: $BPF_SRC（请先编译 iohide.bpf.c -> iohide.bpf.o）"
[ -s "$BPF_SRC" ] || fail "eBPF 对象为空: $BPF_SRC"
[ -r "$BPF_SRC" ] || fail "eBPF 对象不可读: $BPF_SRC"

# ELF 魔数检查，防止把占位文本/编译失败产物打进去
elf_magic() {
  head -c 4 "$1" 2>/dev/null | od -An -tx1 2>/dev/null | tr -d ' \n\r'
}
[ "$(elf_magic "$DAEMON_SRC")" = "7f454c46" ] || fail "不是 ELF 文件: $DAEMON_SRC"
[ "$(elf_magic "$BPF_SRC")" = "7f454c46" ] || fail "不是 ELF 文件: $BPF_SRC"

# 架构提示（仅警告，不阻止打包）
elf_machine() {
  od -An -j 18 -N 2 -tx1 "$1" 2>/dev/null | tr -d ' \n\r'
}
DAEMON_MACH="$(elf_machine "$DAEMON_SRC")"
BPF_MACH="$(elf_machine "$BPF_SRC")"
[ "$DAEMON_MACH" = "b700" ] || warn "iohide_daemon 的 ELF e_machine=$DAEMON_MACH，不是 AArch64 (b700)"
[ "$BPF_MACH" = "f700" ] || warn "iohide.bpf.o 的 ELF e_machine=$BPF_MACH，不是 eBPF (f700)"

# ---------- 2. 检查模块静态文件 ----------
[ -d "$MODULE_SRC" ] || fail "缺少模块目录: $MODULE_SRC"

REQUIRED_FILES="
module.prop
customize.sh
service.sh
config.conf
webroot/index.html
LICENSE
"
for rel in $REQUIRED_FILES; do
  [ -s "$MODULE_SRC/$rel" ] || fail "模块文件缺失或为空: $MODULE_SRC/$rel"
done

# 模块源目录不得放占位二进制，二进制品只由本脚本从 build/ 注入
if [ -e "$MODULE_SRC/system/bin/iohide_daemon" ] || [ -e "$MODULE_SRC/system/etc/iohide/iohide.bpf.o" ]; then
  fail "module/ 中不得包含 system/bin/iohide_daemon 或 system/etc/iohide/iohide.bpf.o（由 pack.sh 注入）"
fi

# ---------- 3. 组装 staging ----------
rm -rf "$STAGE" "$ZIP"
mkdir -p "$STAGE"
cp -a "$MODULE_SRC/." "$STAGE/"
rm -f "$STAGE/README.md"

mkdir -p "$STAGE/system/bin" "$STAGE/system/etc/iohide"
cp "$DAEMON_SRC" "$STAGE/system/bin/iohide_daemon"
cp "$BPF_SRC" "$STAGE/system/etc/iohide/iohide.bpf.o"

# 权限：脚本/daemon 0755，其余 0644
chmod 0755 "$STAGE/system/bin/iohide_daemon" \
           "$STAGE/customize.sh" \
           "$STAGE/service.sh"
chmod 0644 "$STAGE/system/etc/iohide/iohide.bpf.o" \
           "$STAGE/module.prop" \
           "$STAGE/config.conf" \
           "$STAGE/LICENSE" \
           "$STAGE/webroot/index.html"

# ---------- 4. 打包 zip ----------
mkdir -p "$DIST_DIR"

if command -v zip >/dev/null 2>&1; then
  ( cd "$STAGE" && zip -q -r -X "$ZIP" . )
elif command -v python3 >/dev/null 2>&1; then
  python3 - "$STAGE" "$ZIP" <<'PY'
import os, stat, sys, zipfile

stage, out = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
    for cur, dirs, files in os.walk(stage):
        dirs.sort()
        files.sort()
        for name in dirs:
            full = os.path.join(cur, name)
            rel = os.path.relpath(full, stage).replace(os.sep, "/") + "/"
            zi = zipfile.ZipInfo(rel)
            zi.external_attr = ((stat.S_IFDIR | 0o755) & 0xFFFF) << 16 | 0x10
            zi.compress_type = zipfile.ZIP_STORED
            zf.writestr(zi, b"")
        for name in files:
            full = os.path.join(cur, name)
            rel = os.path.relpath(full, stage).replace(os.sep, "/")
            mode = stat.S_IMODE(os.stat(full).st_mode)
            zi = zipfile.ZipInfo.from_file(full, rel)
            zi.external_attr = ((stat.S_IFREG | mode) & 0xFFFF) << 16
            zi.compress_type = zipfile.ZIP_DEFLATED
            with open(full, "rb") as f:
                zf.writestr(zi, f.read())
PY
elif command -v 7z >/dev/null 2>&1; then
  ( cd "$STAGE" && 7z a -tzip -bd "$ZIP" . >/dev/null )
else
  fail "无法打包：缺少 zip、python3、7z"
fi

[ -s "$ZIP" ] || fail "zip 生成失败: $ZIP"

# ---------- 5. 校验并输出 zip 内容列表 + sha256 ----------
if command -v python3 >/dev/null 2>&1; then
  python3 - "$ZIP" <<'PY'
import hashlib, sys, zipfile

out = sys.argv[1]
required = {
    "module.prop": 0o644,
    "customize.sh": 0o755,
    "service.sh": 0o755,
    "config.conf": 0o644,
    "LICENSE": 0o644,
    "webroot/index.html": 0o644,
    "system/bin/iohide_daemon": 0o755,
    "system/etc/iohide/iohide.bpf.o": 0o644,
}
with zipfile.ZipFile(out) as z:
    bad = z.testzip()
    if bad:
        sys.exit("pack.sh: ERROR: zip CRC 校验失败: %s" % bad)
    names = set(z.namelist())
    missing = sorted(n for n in required if n not in names)
    if missing:
        sys.exit("pack.sh: ERROR: zip 缺少条目: %s" % ", ".join(missing))

    print("zip 内容 (%s):" % out)
    for info in z.infolist():
        if info.is_dir() or info.filename.endswith("/"):
            continue
        mode = (info.external_attr >> 16) & 0o777
        print("  %04o %9d  %s" % (mode, info.file_size, info.filename))

    bad_modes = []
    for name, want in required.items():
        got = (z.getinfo(name).external_attr >> 16) & 0o777
        if got != want:
            bad_modes.append("%s: %04o != %04o" % (name, got, want))
    if bad_modes:
        sys.exit("pack.sh: ERROR: zip 权限不符: %s" % "; ".join(bad_modes))

h = hashlib.sha256()
with open(out, "rb") as f:
    for chunk in iter(lambda: f.read(1 << 20), b""):
        h.update(chunk)
print("SHA-256: %s" % h.hexdigest())
print("pack.sh: OK -> %s" % out)
PY
else
  printf 'zip 内容 (%s):\n' "$ZIP"
  if command -v unzip >/dev/null 2>&1; then
    unzip -l "$ZIP"
  elif command -v zipinfo >/dev/null 2>&1; then
    zipinfo -l "$ZIP"
  else
    echo "  (缺少 unzip/zipinfo，无法列出内容)"
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$ZIP"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$ZIP"
  else
    echo "  (缺少 sha256sum/shasum，无法计算 SHA-256)"
  fi
  printf 'pack.sh: OK -> %s\n' "$ZIP"
fi

printf 'staging: %s\n' "$STAGE"
