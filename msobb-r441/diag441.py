import glob,os,re,sys,hashlib
job=sys.argv[1]
roots=set()
for env in ('AGENT_HOMEDIRECTORY',):
    if os.environ.get(env): roots.add(os.environ[env])
roots|=set(glob.glob('/home/vsts/agents/*'))
files=[]
for r in roots: files+=glob.glob(r+'/_diag/*.log')
print(f'R441D|{job}|diagfiles={len(files)}')
seen=set()
for f in files:
    try: t=open(f,errors='replace').read()
    except Exception as e: print(f'R441D|{job}|err {os.path.basename(f)} {type(e).__name__}'); continue
    for m in re.finditer(r'RepositoryIds',t,re.I):
        s=t[max(0,m.start()-40):m.end()+40].replace('\n',' ')
        s=re.sub(r'(ghs_|gho_|ghp_)[A-Za-z0-9_]+','<tok>',s)
        if s in seen: continue
        seen.add(s); print(f'R441D|{job}|{os.path.basename(f)}|{s}')
    for k in ('"scheme"','InstallationToken'):
        print(f'R441D|{job}|{os.path.basename(f)}|count {k}={t.count(k)}')
