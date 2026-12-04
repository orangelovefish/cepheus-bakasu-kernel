import os, re, sys

ROOT = sys.argv[1] if len(sys.argv) > 1 else "kernel"
Baka = sys.argv[2] if len(sys.argv) > 2 else "BakaSU/kernel"

exp = re.compile(r"extern[^;]*\b(susfs_[a-z_0-9]+|ksu_[a-z_0-9]+)\b")
refs = set()
for dirpath, _, files in os.walk(Baka):
    for f in files:
        if f.endswith((".c", ".h")):
            p = os.path.join(dirpath, f)
            if os.path.getsize(p) > 400000:
                continue
            src = open(p, encoding="utf-8", errors="surrogateescape").read()
            refs |= {m.group(1) for m in exp.finditer(src)}

inline = set()
for hdr in ("include/linux/susfs_def.h", "include/linux/susfs.h"):
    p = os.path.join(ROOT, hdr)
    if not os.path.exists(p):
        continue
    src = open(p, encoding="utf-8", errors="surrogateescape").read()
    inline |= set(re.findall(r"static inline [^(\n]*\b(susfs_[a-z_0-9]+)\s*\(", src))
    inline |= set(re.findall(r"extern[^;]*\b(susfs_[a-z_0-9]+)\b", src))

defs = set()
for sub in ("fs", "kernel", "security", "drivers"):
    for dirpath, _, files in os.walk(os.path.join(ROOT, sub)):
        for f in files:
            if not f.endswith((".c", ".h")):
                continue
            p = os.path.join(dirpath, f)
            if os.path.getsize(p) > 400000:
                continue
            src = open(p, encoding="utf-8", errors="surrogateescape").read()
            defs |= set(re.findall(r"DEFINE_STATIC_KEY_TRUE\((susfs_[a-z_0-9]+)\)", src))
            defs |= set(re.findall(r"^bool (susfs_[a-z_0-9]+)", src, re.M))
            defs |= set(re.findall(r"^int (susfs_[a-z_0-9]+)\s*\(", src, re.M))
            defs |= set(re.findall(r"^void (susfs_[a-z_0-9]+)\s*\(", src, re.M))
            defs |= set(re.findall(r"^struct [a-z_ ]+\*?\s*(susfs_[a-z_0-9]+)\s*\(", src, re.M))
            defs |= set(re.findall(r"^const [a-z_ ]+(susfs_[a-z_0-9]+)\s*\(", src, re.M))
            defs |= set(re.findall(r"^struct [a-z_ ]+ (susfs_[a-z_0-9]+)[;=]", src, re.M))

missing = sorted(s for s in refs if s.startswith("susfs_") and s not in inline and s not in defs)
total = len([r for r in refs if r.startswith("susfs_")])
if missing:
    for m in missing:
        print("::error::kernel tree does not provide %s (referenced by BakaSU)" % m)
    sys.exit(1)
print("symbol check: %d susfs symbols referenced by BakaSU, all provided" % total)
