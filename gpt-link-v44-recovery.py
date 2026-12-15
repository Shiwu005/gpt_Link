#!/usr/bin/python3
import datetime as dt, fcntl, grp, hashlib, ipaddress, json, os, pathlib, re, resource, runpy, shutil, sqlite3, subprocess, sys, tarfile, tempfile, time
D=pathlib.Path('/var/lib/gpt-link-shield')
ROOT=pathlib.Path('/opt/gpt-link')
TZ=dt.timezone(dt.timedelta(hours=8))
UNITS=('gpt-link.service','gpt-link-tunnel.service','sing-box.service','gpt-link-traffic.timer','gpt-link-monitor.timer','gpt-link-network.timer','gpt-link-policy.timer','gpt-link-turbo.timer')
PARAMS={'mtu':'net.ipv4.tcp_mtu_probing','tfo':'net.ipv4.tcp_fastopen'}
# Explicit backup inventory: no entire /etc, private SSH keys, or raw journals.
ROOT_FILES='panel.py node.py tunnel.py traffic.py monitor.py network.py route41.py policy42.py turbo43.py shield44.py region.json node-ip ngrok-domain ngrok-agent.yml'.split()
STATE_FILES={
 'gpt-link-traffic':['snapshot.json','interface','state.json'],
 'gpt-link-network':['snapshot.json','state.json','probes.json','policies.json','dns-change.json'],
 'gpt-link-policy':['state.json','keys.json'],
 'gpt-link-turbo':['nodes.json'],
 'gpt-link-monitor':['state.json'],
 'gpt-link-shield':['recipient','tuning.json']}
def load(p,default):
    try: return json.loads(p.read_text())
    except FileNotFoundError: return default
def read(p):
    try: return pathlib.Path(p).read_text().strip()
    except OSError: return None
def save(p,value,public=False):
    fd,tmp=tempfile.mkstemp(dir=p.parent)
    try:
        with os.fdopen(fd,'w') as f:
            json.dump(value,f,ensure_ascii=False,separators=(',',':')); f.write('\n'); f.flush(); os.fsync(f.fileno())
        if public: os.chown(tmp,0,grp.getgrnam('gpt-link').gr_gid)
        os.chmod(tmp,0o640 if public else 0o600); os.replace(tmp,p)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
def cmd(args,timeout=10):
    try:
        p=subprocess.run(args,capture_output=True,text=True,timeout=timeout)
        return p.stdout.strip() if p.returncode==0 else None
    except (OSError,subprocess.SubprocessError): return None
def active(u): return cmd(['systemctl','is-active',u])=='active'
def health():
    return cmd(['curl','-q','--noproxy','*','--proxy','','-fsS','--max-time','3','http://127.0.0.1:8443/health'])=='ok'
def sysval(k): return read('/proc/sys/'+k.replace('.','/'))
def setval(k,v):
    if cmd(['sysctl','-w',k+'='+str(v)]) is None or sysval(k)!=str(v): raise ValueError('内核参数写入失败')
def listening():
    raw=cmd(['ss','-H','-lntu'])
    if raw is None: return None
    rows=[]
    for line in raw.splitlines():
        v=line.split()
        if len(v)<5: continue
        addr=v[4]
        if ':' not in addr: continue
        host,port=addr.rsplit(':',1)
        if not port.isdigit(): continue
        host=host.strip('[]').split('%')[0]
        try: loop=ipaddress.ip_address(host).is_loopback
        except ValueError: loop=False
        rows.append(dict(protocol=v[0],port=int(port),loopback=loop))
    return rows
def diagnostics():
    now=int(time.time()); c=load(pathlib.Path('/opt/sing-box/config.json'),{})
    ins=c.get('inbounds',[])
    nodes={i.get('listen_port') for i in ins if isinstance(i.get('listen_port'),int) and i.get('listen') not in ('127.0.0.1','::1')}
    rows=listening(); other=[]; panel='unknown'
    if rows is not None:
        panel='loopback' if any(r['port']==8443 and r['loopback'] for r in rows) and not any(r['port']==8443 and not r['loopback'] for r in rows) else 'check'
        other=sorted({str(r['port'])+'/'+r['protocol'] for r in rows if not r['loopback'] and r['port'] not in nodes})
    files=sorted((D/'exports').glob('gpt-link-*.tar.age'))
    last=files[-1] if files else None
    recipient=read(D/'recipient')
    notes=[]
    if panel!='loopback': notes.append('管理服务监听状态需检查；没有自动修改防火墙')
    if other: notes.append('发现非已知节点的非回环监听端口；可能包含SSH、系统服务，需人工确认')
    if not recipient: notes.append('加密备份未配置：请在可信设备生成age密钥并仅导入公钥')
    if recipient and not shutil.which('age'): notes.append('未安装age加密工具')
    if last: notes.append('已有本地加密备份；请复制至VPS以外并妥善保管私钥')
    if len(files)>=14 or sum(p.stat().st_size for p in files)>=128*1024*1024: notes.append('本地备份已达上限；转存后清理旧归档以继续每日备份')
    if sysval('net.ipv4.tcp_congestion_control')=='bbr': notes.append('已启用BBR；仅凭算法名称无法判定v1/v3')
    state=dict(at=now,mode='safe',kernel=os.uname().release,bbr=sysval('net.ipv4.tcp_congestion_control'),
      qdisc=sysval('net.core.default_qdisc'),mtu_probing=sysval(PARAMS['mtu']),tfo=sysval(PARAMS['tfo']),
      panel=panel,panel_health=health(),units={u:active(u) for u in UNITS},other_ports=other,
      backup=dict(configured=bool(recipient),age_available=bool(shutil.which('age')),count=len(files),latest=last.name if last else None,latest_at=int(last.stat().st_mtime) if last else None,bytes=last.stat().st_size if last else 0),
      tuning=load(D/'tuning.json',{}),notes=notes)
    save(D/'snapshot.json',state,True)
    return state
def validate_recipient(v):
    return isinstance(v,str) and bool(re.fullmatch(r'age1[023456789acdefghjklmnpqrstuvwxyz]{58}',v))
def safe_copy(src,dst):
    if not src.exists(): return False
    if src.is_symlink() or not src.is_file(): raise ValueError('备份源不是普通文件')
    if src.stat().st_size>32*1024*1024: raise ValueError('备份源超出大小限制')
    dst.parent.mkdir(parents=True,exist_ok=True)
    shutil.copyfile(src,dst); dst.chmod(0o600)
    return True
def private_policy(src,dst):
    st=load(src,None)
    if st is None: return
    # Do not export usage-derived observations or decisions based only on them.
    st.pop('observed',None); st.pop('last_collect',None)
    st['audit_enabled']=False; st['observed_review']=False
    for d,x in list(st.get('candidates',{}).items()):
        x.get('sources',{}).pop('observed',None)
        if not x.get('sources'):
            st['candidates'].pop(d,None); st.get('decisions',{}).pop(d,None)
    dst.parent.mkdir(parents=True,exist_ok=True); save(dst,st)
    # Rebuild rule sets from the sanitized policy rather than copying usage-derived grants.
    policy=runpy.run_path(str(ROOT/'policy42.py'))
    a,b=policy['rules'](st,int(time.time()))
    save(dst.parent/'allow.json',a); save(dst.parent/'deny.json',b)
def backup():
    recipient=read(D/'recipient')
    if not validate_recipient(recipient) or not shutil.which('age'): raise ValueError('需要有效age公钥及age工具')
    if shutil.disk_usage(D).free<512*1024*1024: raise ValueError('剩余磁盘不足512MB')
    files=list((D/'exports').glob('gpt-link-*.tar.age'))
    if len(files)>=14 or sum(p.stat().st_size for p in files)>=128*1024*1024: raise ValueError('本地备份已达14份或128MB；请先安全转存并清理旧备份')
    stamp=dt.datetime.now(TZ).strftime('%Y%m%d-%H%M%S')
    dest=D/'exports'/('gpt-link-'+stamp+'.tar.age')
    if dest.exists(): raise ValueError('同名备份已存在')
    # Use private temporary staging, then stream tar to public-key encryption.
    with tempfile.TemporaryDirectory(prefix='.backup-',dir=D) as td:
        temp=pathlib.Path(td); tree=temp/'tree'; tree.mkdir(mode=0o700)
        def cp(p):
            p=pathlib.Path(p); safe_copy(p,tree/str(p).lstrip('/'))
        with (ROOT/'node.lock').open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            db=tree/'var/lib/gpt-link/accounts.sqlite3'; db.parent.mkdir(parents=True)
            a=sqlite3.connect('file:/var/lib/gpt-link/accounts.sqlite3?mode=ro',uri=True,timeout=5)
            b=sqlite3.connect(db)
            try:
                a.backup(b,pages=128,sleep=0.05)
                if b.execute('PRAGMA quick_check').fetchone()[0]!='ok': raise ValueError('数据库校验失败')
            finally: b.close(); a.close()
            db.chmod(0o600)
            cp('/opt/sing-box/config.json')
            for name in ROOT_FILES: cp(ROOT/name)
        for directory,names in STATE_FILES.items():
            for name in names:
                p=pathlib.Path('/var/lib')/directory/name
                if directory=='gpt-link-policy' and name=='state.json':
                    private_policy(p,tree/str(p).lstrip('/')); continue
                cp(p)
        for u in UNITS+('gpt-link-shield.service','gpt-link-shield.timer','gpt-link-traffic.service','gpt-link-monitor.service','gpt-link-network.service','gpt-link-policy.service','gpt-link-turbo.service'):
            cp('/etc/systemd/system/'+u)
        cp('/etc/systemd/system/gpt-link-tunnel.service.d/90-gpt-link-ngrok.conf')
        cp('/etc/sudoers.d/gpt-link')
        for name in ('gpt-url','gpt-status','gpt-renew','gpt-restart','gpt-stop','gpt-start','gpt-backup','gpt-traffic','gpt-region','gpt-monitor','gpt-network','gpt-route','gpt-policy','gpt-turbo','gpt-shield'):
            cp('/usr/local/bin/'+name)
        manifest={}
        for p in tree.rglob('*'):
            if p.is_file(): manifest[str(p.relative_to(tree))]=dict(sha256=hashlib.sha256(p.read_bytes()).hexdigest(),size=p.stat().st_size)
        if 'opt/sing-box/config.json' not in manifest: raise ValueError('缺少核心配置')
        if sum(v['size'] for v in manifest.values())>64*1024*1024: raise ValueError('备份源总大小超过64MB；停止自动归档')
        save(tree/'manifest.json',dict(schema=1,created=stamp,files=manifest,notes='Sensitive configuration archive; staging only; verify paths, packages, service ownership, node address, credentials and network policy before restoring.'))
        encrypted=temp/'backup.age'
        with subprocess.Popen(['tar','-C',str(tree),'-cf','-','.'],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL) as t:
            try:
                p=subprocess.run(['age','-r',recipient,'-o',str(encrypted)],stdin=t.stdout,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=100)
            finally: t.stdout.close()
            rc=t.wait(timeout=15)
            if rc or p.returncode or not encrypted.is_file() or encrypted.stat().st_size<100: raise ValueError('加密备份失败')
        encrypted.chmod(0o600); os.replace(encrypted,dest)
    # No automatic deletion: stop at the local cap until the operator exports old archives.
    return dest
def safe_path(name):
    p=pathlib.PurePosixPath(name)
    return bool(not p.is_absolute() and '..' not in p.parts and all(part not in ('','.') for part in p.parts))
def verify_archive(archive,identity,dest):
    if not shutil.which('age'): raise ValueError('需要age')
    if dest.exists() or dest.is_symlink(): raise ValueError('恢复目录必须尚不存在')
    if not archive.is_file() or archive.stat().st_size>256*1024*1024: raise ValueError('归档无效或过大')
    dest.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.restore-',dir=dest.parent) as td:
        temp=pathlib.Path(td); tar=temp/'archive.tar'; tree=temp/'tree'; tree.mkdir(mode=0o700)
        def limit(): resource.setrlimit(resource.RLIMIT_FSIZE,(256*1024*1024,256*1024*1024))
        subprocess.run(['age','-d','-i',str(identity),'-o',str(tar),str(archive)],check=True,timeout=120,stdout=subprocess.DEVNULL,preexec_fn=limit)
        if tar.stat().st_size>256*1024*1024: raise ValueError('解密归档过大')
        total=0; seen=set()
        with tarfile.open(tar,'r:') as f:
            for m in f:
                if m.name in ('.','./'): continue
                n=m.name.removeprefix('./')
                if not safe_path(n) or n in seen or not (m.isdir() or m.isfile()): raise ValueError('不安全的归档路径或文件类型')
                seen.add(n)
                if len(seen)>512: raise ValueError('归档文件数量超限')
                p=tree/n
                if m.isdir(): p.mkdir(parents=True,exist_ok=True); continue
                total+=m.size
                if total>256*1024*1024 or m.size>32*1024*1024: raise ValueError('归档大小超限')
                p.parent.mkdir(parents=True,exist_ok=True)
                with f.extractfile(m) as src,p.open('xb') as out: shutil.copyfileobj(src,out)
                p.chmod(0o600)
        man=load(tree/'manifest.json',None)
        if not isinstance(man,dict) or man.get('schema')!=1: raise ValueError('备份版本不支持')
        actual={str(p.relative_to(tree)) for p in tree.rglob('*') if p.is_file()}-{'manifest.json'}
        if actual!=set(man['files']): raise ValueError('归档清单不一致')
        for n,meta in man['files'].items():
            p=tree/n
            if p.stat().st_size!=meta['size'] or hashlib.sha256(p.read_bytes()).hexdigest()!=meta['sha256']: raise ValueError('备份完整性校验失败')
        db=sqlite3.connect('file:'+str(tree/'var/lib/gpt-link/accounts.sqlite3')+'?mode=ro',uri=True)
        try:
            if db.execute('PRAGMA quick_check').fetchone()[0]!='ok': raise ValueError('恢复数据库校验失败')
        finally: db.close()
        os.replace(tree,dest)
    print('已解密并校验到独立目录：'+str(dest)+'；没有覆盖任何在线服务。')
def tune(kind,undo=False):
    if kind not in PARAMS: raise ValueError('仅支持mtu或tfo')
    key=PARAMS[kind]; before=sysval(key)
    if before is None or not before.isdigit(): raise ValueError('内核不支持此参数')
    st=load(D/'tuning.json',{})
    boot=read('/proc/sys/kernel/random/boot_id')
    if kind in st and st[kind].get('boot')!=boot:
        if before!=st[kind]['old']: raise ValueError('重启后参数不同于原值；需人工检查')
        del st[kind]; save(D/'tuning.json',st)
        if undo: print('重启已恢复原参数'); return
    if undo:
        r=st.get(kind)
        if not r or before!=r['new']: raise ValueError('没有匹配的调整记录或配置已被外部修改')
        setval(key,r['old']); del st[kind]; save(D/'tuning.json',st); return
    if kind in st: raise ValueError('已有调整记录，请先检查或撤销')
    if kind=='mtu':
        if before!='0': raise ValueError('MTU探测已启用或使用其他设置；保留原值')
        new='1'
    else:
        # Enable client and server kernel bits only, not listener-level TFO.
        new=str(int(before)|3)
        if new==before: raise ValueError('TCP Fast Open内核位已启用')
    print(key+': '+before+' -> '+new+'；仅本次开机有效。不会修改BBR、网卡队列或Sing-Box。')
    print('仅在确有PMTU黑洞或兼容性测试需要时启用；不保证加速。')
    if input('确认测试？输入 YES: ')!='YES': return
    if not active('sing-box.service') or not health(): raise ValueError('原服务不健康，停止')
    r=dict(old=before,new=new,boot=read('/proc/sys/kernel/random/boot_id'),at=int(time.time()))
    st[kind]=r; save(D/'tuning.json',st)
    try:
        setval(key,new)
        if not active('sing-box.service') or not health(): raise ValueError('健康检查未通过')
    except Exception:
        setval(key,before); del st[kind]; save(D/'tuning.json',st); raise

if __name__=='__main__':
    if len(sys.argv)!=4:
        print('Usage: python3 gpt-link-v44-recovery.py ARCHIVE IDENTITY NEW_DIRECTORY',file=sys.stderr); sys.exit(2)
    try: verify_archive(*map(pathlib.Path,sys.argv[1:]))
    except Exception as e:
        print('Recovery verification failed: '+type(e).__name__,file=sys.stderr); sys.exit(1)
