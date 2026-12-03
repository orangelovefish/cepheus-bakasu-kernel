#!/usr/bin/env bash
# =============================================================
# BakaSU manual-hook integration into Xiaomi sm8150 4.14 tree
#   - fs/stat.c   : add ksu_handle_newfstat_ret / ksu_handle_fstat64_ret
#   - fs/exec.c   : move execve hook from do_execve() wrapper into
#                   __do_execve_file() (Android 17 QPR2+ requirement)
# Idempotent: re-running makes no further changes.
# =============================================================
set -euo pipefail

K="${KERNEL_DIR:-kernel}"
cd "$K"

fail() { echo "::error::$*"; exit 1; }

# -------------------------------------------------------------
# 1. fs/stat.c  ->  fstat 返回值钩子 (init.rc 长度欺骗)
# -------------------------------------------------------------
S=fs/stat.c
[ -f "$S" ] || fail "fs/stat.c not found"

if grep -q 'ksu_handle_newfstat_ret' "$S"; then
    echo "== fs/stat.c: already patched"
else
    echo "== fs/stat.c: applying fstat return hooks"
    awk '
    /^SYSCALL_DEFINE2\(newfstat, unsigned int, fd, struct stat __user \*, statbuf\)/ {
        if (!decl_new) {
            print "#ifdef CONFIG_KSU"
            print "extern void ksu_handle_newfstat_ret(unsigned int *fd, struct stat __user **statbuf_ptr);"
            print "#endif"
            print ""
            decl_new = 1
        }
        in_new = 1
    }
    /^SYSCALL_DEFINE2\(fstat64, unsigned long, fd, struct stat64 __user \*, statbuf\)/ {
        if (!decl_64) {
            print "#if defined(__ARCH_WANT_STAT64) || defined(__ARCH_WANT_COMPAT_STAT64)"
            print "#ifdef CONFIG_KSU"
            print "extern void ksu_handle_fstat64_ret(unsigned long *fd, struct stat64 __user **statbuf_ptr);"
            print "#endif"
            print "#endif"
            print ""
            decl_64 = 1
        }
        in_64 = 1
    }
    in_new && !done_new && /^\treturn error;$/ {
        print "#ifdef CONFIG_KSU"
        print "\tksu_handle_newfstat_ret(&fd, &statbuf);"
        print "#endif"
        print ""
        done_new = 1
    }
    in_64 && !done_64 && /^\treturn error;$/ {
        print "#if defined(__ARCH_WANT_STAT64) || defined(__ARCH_WANT_COMPAT_STAT64)"
        print "#ifdef CONFIG_KSU"
        print "\tksu_handle_fstat64_ret(&fd, &statbuf);"
        print "#endif"
        print "#endif"
        print ""
        done_64 = 1
    }
    { print }
    ' "$S" > "$S.new"
    mv "$S.new" "$S"
fi

grep -q 'ksu_handle_newfstat_ret' "$S" || fail "ksu_handle_newfstat_ret missing in fs/stat.c"
grep -q 'ksu_handle_fstat64_ret' "$S" || fail "ksu_handle_fstat64_ret missing in fs/stat.c"

# -------------------------------------------------------------
# 2. fs/exec.c  ->  钩子下移到 __do_execve_file()
# -------------------------------------------------------------
E=fs/exec.c
[ -f "$E" ] || fail "fs/exec.c not found"

if grep -q 'ksu_handle_post_execveat' "$E"; then
    echo "== fs/exec.c: already patched"
else
    echo "== fs/exec.c: moving execve hooks into __do_execve_file"

    # 2a. 声明 post hook：插在 include 区之后（必须早于 __do_execve_file 使用处）
    awk '
    !decl_done && /^#include <linux\/binfmts.h>$/ {
        print
        print ""
        print "#ifdef CONFIG_KSU"
        print "extern int ksu_handle_execveat(int *fd, struct filename **filename_ptr,"
        print "\t\t\t\tvoid *argv, void *envp, int *flags);"
        print "extern int ksu_handle_post_execveat(int *fd, struct filename **filename_ptr,"
        print "\t\t\t\tvoid *argv, void *envp, int *flags, int *retval);"
        print "#endif"
        decl_done = 1
        next
    }
    { print }
    ' "$E" > "$E.new"
    mv "$E.new" "$E"

    # 2a2. 删除文件后段重复的旧 execveat 声明块（锚点: 紧跟 do_execve_file 之后）
    awk '
    BEGIN { st = 0 }
    st == 0 && /^int do_execve_file\(struct file \*file, void \*__argv, void \*__envp\)$/ { st = 1; print; next }
    st == 1 && /^}$/ { st = 2; print; next }
    st == 2 && /^#ifdef CONFIG_KSU$/ { st = 3; next }
    st == 3 && /^#endif$/ { st = 0; next }
    st == 3 { next }
    { print }
    ' "$E" > "$E.new"
    mv "$E.new" "$E"

    # 2b. 整块移除 do_execve()/compat_do_execve() 里的旧钩子调用
    awk '
    BEGIN { st = 0; buf = "" }
    st == 0 && /^#ifdef CONFIG_KSU$/ { st = 1; buf = $0 ORS; next }
    st == 1 {
        if ($0 ~ /ksu_handle_execveat\(\(int \*\)AT_FDCWD/) { buf = buf $0 ORS; next }
        if ($0 == "#endif") { st = 0; buf = ""; next }
        printf "%s", buf; buf = ""; st = 0; print; next
    }
    { print }
    ' "$E" > "$E.new"
    mv "$E.new" "$E"

    # 2c. 在 __do_execve_file() 入口（IS_ERR 检查之后）挂 pre hook
    awk '
    /^\tif \(IS_ERR\(filename\)\)$/ { iserr = 1 }
    iserr && /^\t\treturn PTR_ERR\(filename\);$/ && !done_pre {
        print
        print "#ifdef CONFIG_KSU"
        print "\tif (filename)"
        print "\t\tksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);"
        print "#endif"
        print ""
        done_pre = 1
        iserr = 0
        next
    }
    { print }
    ' "$E" > "$E.new"
    mv "$E.new" "$E"

    # 2d. out_ret 处挂 post hook
    awk '
    /^out_ret:$/ && !done_post {
        print
        print "#ifdef CONFIG_KSU"
        print "\tif (filename)"
        print "\t\tksu_handle_post_execveat(&fd, &filename, &argv, &envp, &flags, &retval);"
        print "#endif"
        print ""
        done_post = 1
        next
    }
    { print }
    ' "$E" > "$E.new"
    mv "$E.new" "$E"
fi

grep -q 'ksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);' "$E" \
    || fail "pre-execve hook not installed in __do_execve_file"
grep -q 'ksu_handle_post_execveat(&fd, &filename, &argv, &envp, &flags, &retval);' "$E" \
    || fail "post-execve hook not installed at out_ret"
if grep -q 'ksu_handle_execveat((int \*)AT_FDCWD, &filename' "$E"; then
    fail "legacy do_execve() hook still present"
fi

# -------------------------------------------------------------
# 3. 统一硬断言：BakaSU manual_hook_check.mk 要求的全部锚点
# -------------------------------------------------------------
echo "== asserting BakaSU manual-hook anchors"
check() { grep -q -F "$2" "$1" || fail "anchor missing: $2 in $1"; }
check fs/exec.c     'ksu_handle_execveat'
check fs/open.c     'ksu_handle_faccessat'
check fs/stat.c     'ksu_handle_stat'
check fs/stat.c     'ksu_handle_newfstat_ret'
check fs/stat.c     'ksu_handle_fstat64_ret'
check fs/read_write.c 'ksu_handle_sys_read'
check kernel/sys.c  'ksu_handle_setresuid'
check drivers/input/input.c 'ksu_handle_input_handle_event'
check kernel/reboot.c 'ksu_handle_sys_reboot'

# 反向断言
if grep -q -w 'ksu_vfs_read_hook' fs/read_write.c; then
    fail "fs/read_write.c uses incompatible ksu_vfs_read_hook"
fi
if grep -q -w 'is_ksu_transition' security/selinux/hooks.c; then
    fail "security/selinux/hooks.c has incompatible is_ksu_transition"
fi

echo "== tree patching OK"
