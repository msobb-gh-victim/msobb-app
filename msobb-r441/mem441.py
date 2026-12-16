import os,re,sys
job=sys.argv[1]
pids=[p for p in os.listdir('/proc') if p.isdigit()]
tgt=[]
for p in pids:
    try:
        c=open(f'/proc/{p}/cmdline','rb').read()
        if b'Agent.Worker' in c: tgt.append(p)
    except Exception: pass
print(f'R441M|{job}|worker_pids={tgt}')
pat=re.compile(rb'RepositoryIds.{0,48}',re.S)
red=re.compile(rb'(ghs_|gho_|ghp_|ghu_)[A-Za-z0-9_]{6,}|eyJ[A-Za-z0-9_\-\.]{20,}')
seen={}
for p in tgt:
    try:
        maps=open(f'/proc/{p}/maps').read().splitlines(); mem=open(f'/proc/{p}/mem','rb',0)
    except Exception as e: print(f'R441M|{job}|err {e}'); continue
    for l in maps:
        a,perm=l.split()[:2]
        if 'r' not in perm: continue
        s,e=[int(x,16) for x in a.split('-')]
        if e-s>512*1024*1024: continue
        try: mem.seek(s); b=mem.read(e-s)
        except Exception: continue
        for enc,bb in (('a',b),('u16',None)):
            if enc=='u16':
                bb=b.replace(b'\x00',b'') if b'R\x00e\x00p\x00o\x00s\x00i\x00t\x00o\x00r\x00y\x00I\x00d\x00s' in b else None
            if not bb: continue
            for m in pat.finditer(bb):
                ctx=red.sub(b'<redacted>',m.group(0)).decode('latin1')
                ctx=re.sub(r'[^\x20-\x7e]','.',ctx)
                seen[(enc,ctx)]=seen.get((enc,ctx),0)+1
for (enc,ctx),n in sorted(seen.items(),key=lambda x:-x[1])[:25]:
    print(f'R441M|{job}|{enc}|x{n}|{ctx}')
print(f'R441M|{job}|distinct={len(seen)}')
