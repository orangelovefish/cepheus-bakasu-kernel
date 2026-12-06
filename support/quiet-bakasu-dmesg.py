#!/usr/bin/env python3
"""r17: silence BakaSU's bare pr_info() so dmesg no longer advertises
"KernelSU: do_execveat_common su found", "mark no sucompat checks",
"unmounting", "KEY_VOLUMEDOWN" etc. to any kmsg consumer.

Only BakaSU's private klog.h is rewritten -- the kernel-wide printk macros
are never touched.  pr_err / pr_warn stay active so genuine failures remain
visible.  no_printk() is used instead of deleting the calls, which keeps the
format-string type checking (-Wformat*) and avoids -Wunused-variable noise.

Usage: quiet-bakasu-dmesg.py <path/to/BakaSU/kernel/include/klog.h>
Idempotent: re-running is a no-op once the KSU_R17_QUIET_PRINFO marker exists.
"""
import sys

MARKER = "KSU_R17_QUIET_PRINFO"

BLOCK = """
/* %s: no CONFIG_KSU_DEBUG => keep dmesg free of the
 * "KernelSU:" banner lines that detectors grep for. no_printk() is used
 * instead of deleting the call so format strings stay type-checked. */
#ifndef CONFIG_KSU_DEBUG
#undef pr_info
#define pr_info(fmt, ...) no_printk(fmt, ##__VA_ARGS__)
#endif
""" % MARKER


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: quiet-bakasu-dmesg.py <klog.h>", file=sys.stderr)
        return 2
    path = sys.argv[1]
    try:
        src = open(path, encoding="utf-8").read()
    except OSError as exc:
        print("cannot read %s: %s" % (path, exc), file=sys.stderr)
        return 1

    if MARKER in src:
        print("klog.h: already quieted (%s present)" % MARKER)
        return 0

    anchor = "#endif\n"
    idx = src.rfind(anchor)
    if idx <= 0:
        print("klog.h: final #endif not found", file=sys.stderr)
        return 1

    open(path, "w", encoding="utf-8").write(src[:idx] + BLOCK + src[idx:])
    print("klog.h: pr_info redirected to no_printk (%s)" % MARKER)
    return 0


if __name__ == "__main__":
    sys.exit(main())
