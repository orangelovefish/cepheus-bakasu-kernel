#!/usr/bin/env bash
# =============================================================
# r9 tree patcher: BakaSU v4.2.0-rc3 (SUSFS inline-hook mode)
#                  + SUSFS gap fixes for the OxygenNG 4.14 tree
#
# The kernel tree ships SUSFS v2.3.0, but it was only ever built
# against the vendor KernelSU driver. BakaSU rc3 needs interfaces
# that tree does not provide, plus the syscall hooks in SUSFS form.
#
# All edits live in support/susfs-bakasu-r9.patch; this script only
# applies it and then runs context-scoped semantic assertions.
# Idempotent: re-running makes no further changes.
# =============================================================
set -euo pipefail

K="${KERNEL_DIR:-kernel}"
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$K"

fail() { echo "::error::$*"; exit 1; }
note() { echo "==   $*"; }

# Two independent patches on purpose:
#   susfs-bakasu-r9.patch        BakaSU/SUSFS integration (11 files)
#   patches/wlan-debugfs-nonfatal.patch
#                                qcacld debugfs tolerance (1 file, WLAN only)
# Keeping the WLAN fix separate means it can be reverted or rebased without
# touching the BakaSU baseline.
PATCH_MAIN="$HERE/susfs-bakasu-r9.patch"
PATCH_WLAN="$HERE/patches/wlan-debugfs-nonfatal.patch"
PATCH_AVC="$HERE/patches/susfs-uapi6-avc-stubs.patch"
PATCH_UIDF="$HERE/patches/susfs-uapi6-uidfilter-stubs.patch"
[ -f "$PATCH_MAIN" ] || fail "patch file missing: $PATCH_MAIN"
[ -f "$PATCH_WLAN" ] || fail "patch file missing: $PATCH_WLAN"
[ -f "$PATCH_AVC" ] || fail "patch file missing: $PATCH_AVC"
[ -f "$PATCH_UIDF" ] || fail "patch file missing: $PATCH_UIDF"

if grep -q 'is_su_session' fs/exec.c; then
    note "BakaSU patch already applied, skipping"
else
    note "applying $PATCH_MAIN"
    git apply --verbose "$PATCH_MAIN" || fail "git apply failed: $PATCH_MAIN"
fi

if grep -q 'IS_ERR_OR_NULL(qdf_debugfs_root)' \
        drivers/staging/qca-wifi-host-cmn/qdf/linux/src/qdf_debugfs.c 2>/dev/null; then
    note "WLAN debugfs patch already applied, skipping"
else
    note "applying $PATCH_WLAN"
    git apply --verbose "$PATCH_WLAN" || fail "git apply failed: $PATCH_WLAN"
fi

# BakaSU >= ee6f4c6d9 records AVC rules it never reads back; this tree's
# SUSFS generation has no such helpers, so two no-op stubs keep the link
# intact without adding allocations on the policy-load path.
if grep -q 'int susfs_add_sus_type' fs/susfs.c 2>/dev/null; then
    note "SUSFS UAPI-6 AVC stubs already applied, skipping"
else
    note "applying $PATCH_AVC"
    git apply --verbose "$PATCH_AVC" || fail "git apply failed: $PATCH_AVC"
fi

# BakaSU >= ee6f4c6d9 sends CMD_SUSFS_SET_SUS_PATH_UID_FILTER, which this
# SUSFS generation neither defines nor implements. The handler's result is
# discarded by dispatch.c and nothing reads the filter back.
if grep -q 'susfs_set_sus_path_uid_filter' fs/susfs.c 2>/dev/null; then
    note "SUSFS UAPI-6 uid-filter stubs already applied, skipping"
else
    note "applying $PATCH_UIDF"
    git apply --verbose "$PATCH_UIDF" || fail "git apply failed: $PATCH_UIDF"
fi

# ------------------------------------------------------------------
# Semantic assertions: function-scope, not bare grep -F
# ------------------------------------------------------------------
python3 - <<'PYEOF'
import re
import sys

errs = []

def read(p):
    try:
        with open(p, encoding="utf-8", errors="surrogateescape") as f:
            return f.read()
    except OSError as e:
        errs.append("cannot read %s: %s" % (p, e))
        return ""

def fn_body(src, sig):
    i = src.find(sig)
    if i < 0:
        return None
    j = src.index("{", i)
    d = 0
    for k in range(j, len(src)):
        if src[k] == "{":
            d += 1
        elif src[k] == "}":
            d -= 1
            if d == 0:
                return src[j:k]
    return None

# ---- fs/exec.c -------------------------------------------------------
src = read("fs/exec.c")
b = fn_body(src, "static int __do_execve_file(int fd, struct filename *filename,")
if b is None:
    errs.append("fs/exec.c: __do_execve_file body not found")
else:
    i_err = b.find("if (IS_ERR(filename))")
    i_pre = [x for x in (b.find("ksu_handle_execveat_sucompat(&fd"),
                         b.find("ksu_handle_execveat(&fd")) if x >= 0]
    i_post = b.find("ksu_handle_post_execveat_sucompat(&fd")
    i_ok = b.find("/* execve succeeded */")

    if not i_pre:
        errs.append("fs/exec.c: pre-hook missing inside __do_execve_file")
    elif i_err < 0 or min(i_pre) < i_err:
        errs.append("fs/exec.c: pre-hook is not after the IS_ERR guard")
    if i_post < 0:
        errs.append("fs/exec.c: post-hook missing inside __do_execve_file")
    elif i_ok < 0 or i_post > i_ok:
        errs.append("fs/exec.c: post-hook is not on the execve success path")
if "ksu_handle_execveat((int *)AT_FDCWD" in src:
    errs.append("fs/exec.c: legacy do_execve() hook still present")
if "ksu_execveat_hook" in src:
    errs.append("fs/exec.c: incompatible ksu_execveat_hook present")

# ---- fs/read_write.c / drivers/input/input.c -------------------------
for path, bad, good in (("fs/read_write.c", "ksu_init_rc_hook", "ksu_is_init_rc_hook_enabled"),
                        ("drivers/input/input.c", "ksu_input_hook", "ksu_is_input_hook_enabled")):
    t = read(path)
    if bad in t:
        errs.append("%s: stale %s reference" % (path, bad))
    if good not in t:
        errs.append("%s: missing %s" % (path, good))

# ---- fs/stat.c -------------------------------------------------------
st = read("fs/stat.c")
if "ksu_handle_vfs_fstat" not in st:
    errs.append("fs/stat.c: missing ksu_handle_vfs_fstat")
if "struct filename **filename, int *flags);" not in st:
    errs.append("fs/stat.c: ksu_handle_stat not in SUSFS form")
if st.count("susfs_generic_fillattr_spoofer(inode, stat, STATX_SUS_KSTAT)") != 2:
    errs.append("fs/stat.c: spoofer call sites not 3-arg")
if "ksu_init_rc_hook" in st:
    errs.append("fs/stat.c: incompatible ksu_init_rc_hook present")

# ---- fs/open.c -------------------------------------------------------
op = read("fs/open.c")
if "ksu_handle_faccessat(&dfd, &fname, &mode, NULL)" not in op:
    errs.append("fs/open.c: faccessat not in SUSFS form")
if "filename_lookup(dfd, fname" not in op:
    errs.append("fs/open.c: faccessat bypasses filename_lookup")

# ---- fs/namei.c ------------------------------------------------------
nm = read("fs/namei.c")
if "\nstatic int filename_lookup(int dfd" in nm:
    errs.append("fs/namei.c: filename_lookup still static")

# ---- fs/susfs.c ------------------------------------------------------
su = read("fs/susfs.c")
if "extern bool susfs_is_avc_log_spoofing_enabled;" not in su:
    errs.append("fs/susfs.c: avc log symbol must stay extern")
# the definition is owned by security/selinux/avc.c; defining it twice
# breaks the link with "duplicate symbol"
avc = read("security/selinux/avc.c")
if "bool susfs_is_avc_log_spoofing_enabled" not in avc:
    errs.append("security/selinux/avc.c: avc log symbol definition missing")

# ---- security/inode.c ------------------------------------------------
ino = read("security/inode.c")
if "strchrnul(p, ',')" not in ino:
    errs.append("security/inode.c: lsm_read does not filter ksu")
if "if (!lsm_names)" not in ino:
    errs.append("security/inode.c: lsm_read lacks the NULL guard")
if "n + (n ? 1 : 0) + len >= sizeof(tmp)" not in ino:
    errs.append("security/inode.c: lsm_read separator bound is not checked")

# ---- fs/exec.c: the usermode-helper path passes filename == NULL ------
ex = read("fs/exec.c")
if "if (!filename)" not in ex:
    errs.append("fs/exec.c: missing NULL guard before the KSU execve hooks")
else:
    # it must sit after the IS_ERR() guard and before the hook call
    i_null = ex.find("if (!filename)")
    i_err = ex.find("if (IS_ERR(filename))")
    i_hook = ex.find("ksu_handle_execveat_sucompat(&fd")
    if i_err < 0 or i_null < i_err:
        errs.append("fs/exec.c: NULL guard is not after the IS_ERR check")
    if i_hook < 0 or i_null > i_hook:
        errs.append("fs/exec.c: NULL guard is not before the KSU hook")

# ---- WLAN debugfs must tolerate an unmounted debugfs ------------------
qdf = read("drivers/staging/qca-wifi-host-cmn/qdf/linux/src/qdf_debugfs.c")
if "IS_ERR_OR_NULL(qdf_debugfs_root)" not in qdf:
    errs.append("qdf_debugfs.c: qdf_debugfs_init still fails when debugfs is absent")
if "return QDF_STATUS_E_FAILURE;" in qdf.split("qdf_debugfs_exit")[0]:
    errs.append("qdf_debugfs.c: qdf_debugfs_init still returns E_FAILURE")

# ---- no dead stubs: the sdcard key must not be re-introduced ----------
# BakaSU rc3 only mentions it inside a comment, so defining it would be an
# unused static key invented purely to satisfy the linker.
if "susfs_is_sdcard_android_data_not_decrypted" in read("fs/susfs.c"):
    errs.append("fs/susfs.c: dead sdcard static key was re-introduced")

# ---- fs/namespace.c --------------------------------------------------
ns = read("fs/namespace.c")
if "#include <linux/susfs_def.h>" not in ns:
    errs.append("fs/namespace.c: susfs_def.h not included")
# DEFAULT_KSU_MNT_ID is needed by the SUS_KSTAT helpers too, so the include
# must sit under CONFIG_KSU_SUSFS, not under CONFIG_KSU_SUSFS_SUS_MOUNT.
guard = ns.find("#include <linux/susfs_def.h>")
if guard > 0 and "CONFIG_KSU_SUSFS_SUS_MOUNT" in ns[max(0, guard-160):guard]:
    errs.append("fs/namespace.c: susfs_def.h still guarded by SUS_MOUNT")

# ---- inline_hook_check.mk rejected anchors --------------------------
for path, bad in (("fs/read_write.c", "ksu_vfs_read_hook"),
                  ("fs/exec.c", "ksu_execveat_hook"),
                  ("fs/stat.c", "ksu_init_rc_hook"),
                  ("drivers/input/input.c", "ksu_input_hook"),
                  ("fs/read_write.c", "ksu_init_rc_hook")):
    if bad in read(path):
        errs.append("%s: incompatible anchor %s" % (path, bad))

# ---- required anchors -----------------------------------------------
for path, need in (("kernel/sys.c", "ksu_handle_setresuid"),
                   ("fs/exec.c", "ksu_handle_execveat"),
                   ("fs/open.c", "ksu_handle_faccessat"),
                   ("fs/read_write.c", "ksu_handle_sys_read"),
                   ("fs/stat.c", "ksu_handle_stat"),
                   ("kernel/reboot.c", "ksu_handle_sys_reboot"),
                   ("drivers/input/input.c", "ksu_handle_input_handle_event")):
    if need not in read(path):
        errs.append("%s: missing required anchor %s" % (path, need))

# ---- declaration ordering: every hook symbol must be declared before use
DECLCHK = {
    "fs/stat.c": ["ksu_handle_stat", "ksu_handle_vfs_fstat", "filename_lookup",
                  "ksu_su_compat_enabled", "__ksu_is_allow_uid_for_current",
                  "susfs_generic_fillattr_spoofer"],
    "fs/open.c": ["ksu_handle_faccessat", "filename_lookup", "ksu_su_compat_enabled"],
    "fs/exec.c": ["ksu_handle_execveat_sucompat", "ksu_handle_post_execveat_sucompat"],
}
for path, syms in DECLCHK.items():
    src = read(path)
    for sym in syms:
        d = [m.start() for m in re.finditer(r"extern[^;]*\b" + sym + r"\b[^;]*;", src)]
        u = [m.start() for m in re.finditer(r"\b" + sym + r"\b", src)]
        if not d or not u:
            errs.append("%s: %s not declared or not used" % (path, sym))
        elif min(d) > min(u):
            errs.append("%s: %s used before its extern declaration" % (path, sym))

# ---- r17: ksu_handle_sys_read must keep the real 3-arg prototype -----
# BakaSU defines ksu_handle_sys_read(fd, buf_ptr, count_ptr). Declaring it
# with a single argument compiles, but it is C-level UB and would break the
# moment LTO or a BakaSU update starts reading the extra pointers.
rw = read("fs/read_write.c")
PROTO_RW = ("extern int ksu_handle_sys_read(unsigned int fd,\n"
            "\t\t\t\tchar __user **buf_ptr, size_t *count_ptr);")
if PROTO_RW not in rw:
    errs.append("fs/read_write.c: ksu_handle_sys_read prototype is not 3-arg")
if "ksu_handle_sys_read(fd, &buf, &count);" not in rw:
    errs.append("fs/read_write.c: ksu_handle_sys_read call is not 3-arg")

# ---- r17: exec.c pre-hook must be NULL-guarded -----------------------
ex = read("fs/exec.c")
if "if (likely(filename) && static_branch_likely(&ksu_su_compat_enabled))" not in ex:
    errs.append("fs/exec.c: pre-hook lacks the filename NULL guard")

# ---- r17: kallsyms filter must cover every symbol prefix we found ----
kk = read("kernel/kallsyms.c")
for pfx in ("anon_ksu_", "do_ksu_", "is_ksud_", "is_task_ksu_",
            "setup_ksu_", "__initcall_kernelsu"):
    if 'susfs_starts_with(iter->name, "%s")' % pfx not in kk:
        errs.append("kernel/kallsyms.c: filter missing prefix %s" % pfx)

# ---- r17: copy_config_to_buf must NUL-terminate ----------------------
su2 = read("fs/susfs.c")
if "buf_ptr[tmp_size] = '\\0';" not in su2:
    errs.append("fs/susfs.c: copy_config_to_buf does not NUL-terminate")

if errs:
    for e in errs:
        print("::error::" + e)
    sys.exit(1)
print("semantic assertions: all passed")
PYEOF

# CONFIG_KSU_MANUAL_HOOK must not appear in the patched files: it would
# trip BakaSU's inline_hook_check manual-guard warning.
if grep -rn 'CONFIG_KSU_MANUAL_HOOK' fs/open.c fs/stat.c fs/exec.c \
        fs/read_write.c kernel/sys.c kernel/reboot.c drivers/input/input.c >/dev/null 2>&1; then
    fail "CONFIG_KSU_MANUAL_HOOK guard still present in a hooked file"
fi
note "no manual-hook guards in hooked files"

# ---- r25: 滤除 qcacld 的编译期调试宏 --------------------------------
# r24 实机 dmesg 开头：
#   wlan: Loading driver v5.2.022.12B +TIMER_MANAGER +MEMORY_DEBUG +PANIC_ON_BUG
# 该横幅由 core/hdd/src/wlan_hdd_main.c:201-216 的
#   #ifdef TIMER_MANAGER / MEMORY_DEBUG / PANIC_ON_BUG
# 三段拼接而成，证明这三个宏在 r24 中确实被定义。它们不受 .config 控制：
#   Kbuild:2437  ifeq ($(CONFIG_LEAK_DETECTION), y)  -> -DMEMORY_DEBUG
#                                                    -> -DTIMER_MANAGER
#   Kbuild:2521  cppflags-$(PANIC_ON_BUG)            -> -DPANIC_ON_BUG
# 因此 override.config 关不掉它们，只能在 Kbuild 侧滤除。
#
# Kbuild:3305 只有一处消费：KBUILD_CPPFLAGS += $(cppflags-y)
# 在文件末尾追加 filter-out 即可精确剔除这三个宏，其余调试旗标保持原样。
# 关键风险：PANIC_ON_BUG 会让驱动每一条 QDF_BUG 断言变成 panic，
#           属独立于采样锁之外的第二条重启通路，必须一并关掉。
QD_KBLD="drivers/staging/qcacld-3.0/Kbuild"
if [ -f "$QD_KBLD" ]; then
    grep -q 'r25: strip qcacld debug cppflags' "$QD_KBLD" || cat >> "$QD_KBLD" <<'KBEOF'

# r25: strip qcacld debug cppflags that turn diagnostics into panics
KBUILD_CPPFLAGS := $(filter-out -DMEMORY_DEBUG -DTIMER_MANAGER -DPANIC_ON_BUG,$(KBUILD_CPPFLAGS))
KBEOF
    grep -q 'filter-out -DMEMORY_DEBUG' "$QD_KBLD" \
        || fail "r25 cppflags strip not applied to $QD_KBLD"
    note "qcacld debug cppflags stripped (MEMORY_DEBUG/TIMER_MANAGER/PANIC_ON_BUG)"
else
    fail "$QD_KBLD missing"
fi

echo "== tree patching OK"