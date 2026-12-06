import os,re,sys
ROOT=sys.argv[1]; Baka=sys.argv[2]
exp=re.compile(r"extern[^;]*\b(susfs_[a-z_0-9]+)\b")
refs=set()
for d,_,fs in os.walk(Baka):
    for f in fs:
        if f.endswith(('.c','.h')):
            p=os.path.join(d,f)
            if os.path.getsize(p)>4*1024*1024: continue  # skip only truly huge generated blobs
            refs|={m.group(1) for m in exp.finditer(open(p,encoding='utf-8',errors='surrogateescape').read())}
inline=set()
for h in ("include/linux/susfs_def.h","include/linux/susfs.h"):
    p=os.path.join(ROOT,h)
    if not os.path.exists(p): continue
    s=open(p,encoding='utf-8',errors='surrogateescape').read()
    inline|=set(re.findall(r"static inline [^(\n]*\b(susfs_[a-z_0-9]+)\s*\(",s))
    inline|=set(re.findall(r"extern[^;]*\b(susfs_[a-z_0-9]+)\b",s))
defs=set()
for sub in ("fs","kernel","security","drivers"):
    for d,_,fs in os.walk(os.path.join(ROOT,sub)):
        for f in fs:
            if not f.endswith(('.c','.h')): continue
            p=os.path.join(d,f)
            if os.path.getsize(p)>4*1024*1024: continue  # skip only truly huge generated blobs
            s=open(p,encoding='utf-8',errors='surrogateescape').read()
            defs|=set(re.findall(r"DEFINE_STATIC_KEY_TRUE\((susfs_[a-z_0-9]+)\)",s))
            defs|=set(re.findall(r"^bool (susfs_[a-z_0-9]+)",s,re.M))
            defs|=set(re.findall(r"^int (susfs_[a-z_0-9]+)\s*\(",s,re.M))
            defs|=set(re.findall(r"^void (susfs_[a-z_0-9]+)\s*\(",s,re.M))
            defs|=set(re.findall(r"^struct [a-z_ ]+\*?\s*(susfs_[a-z_0-9]+)\s*\(",s,re.M))
            defs|=set(re.findall(r"^struct [a-z_ ]+ (susfs_[a-z_0-9]+)[;=]",s,re.M))
miss=sorted(x for x in refs if x not in inline and x not in defs)
print("referenced:",len(refs),"| inline:",len(inline),"| defined:",len(defs))
if miss:
    for m in miss: print("  MISSING:",m)
    sys.exit(1)
print("all susfs symbols BakaSU needs are provided")
