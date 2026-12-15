#!/usr/bin/env bash
# GPT-link V4.4 Turbo Shield: additive local diagnostics, opt-in tuning and encrypted recovery exports.
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
D=/opt/gpt-link
S=/var/lib/gpt-link-shield
P=$D/panel.py
fail(){ echo "错误：$*" >&2; exit 1; }
[[ $EUID == 0 ]] || fail '请使用root'
[[ -f $P && ! -L $P && $(stat -c %u "$P") == 0 && -d $D/backups && -f $D/turbo43.py && -f $D/policy42.py ]] || fail '需要先安装V4.3'
[[ $(curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:8443/health) == ok ]] || fail '原面板健康检查失败'
systemctl is-active --quiet sing-box.service || fail 'Sing-Box未运行；先修复原服务'
for f in "$S" "$D/shield44.py" /usr/local/bin/gpt-shield /etc/systemd/system/gpt-link-shield.service /etc/systemd/system/gpt-link-shield.timer; do
 [[ ! -e $f && ! -L $f ]] || fail "已有V4.4文件：$f；停止覆盖"
done
stage=$(mktemp -d "$D/.v44.XXXXXX")
backup=
changed=0
cleanup(){
 rc=$?
 trap - EXIT
 if (( changed )); then
   systemctl disable --now gpt-link-shield.timer >/dev/null 2>&1 || true
   systemctl stop gpt-link-shield.service || true
   install -m 0755 "$backup/panel.py" "$P" || rc=1
   rm -f "$D/shield44.py" /usr/local/bin/gpt-shield /etc/systemd/system/gpt-link-shield.service /etc/systemd/system/gpt-link-shield.timer
   rm -rf -- "$S"
   systemctl daemon-reload || rc=1
   systemctl restart gpt-link.service || rc=1
   systemctl start gpt-link-tunnel.service || rc=1
   echo '安装失败，已尝试恢复旧面板；未修改Sing-Box、内核或防火墙。' >&2
 fi
 rm -rf -- "$stage"; exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cat > "$stage/shield44.py" <<'PY'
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
        copied=0
        def cp(p):
            nonlocal copied
            p=pathlib.Path(p)
            if p.exists():
                copied+=p.stat().st_size
                if copied>64*1024*1024: raise ValueError('备份源总大小超过64MB')
            safe_copy(p,tree/str(p).lstrip('/'))
        with (ROOT/'node.lock').open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            cp('/opt/sing-box/config.json')
            for name in ROOT_FILES: cp(ROOT/name)
        # The online SQLite backup is independent of the short node-config lock.
        # Recovery is staged, not an atomic cross-service snapshot.
        source_db=pathlib.Path('/var/lib/gpt-link/accounts.sqlite3')
        if source_db.stat().st_size>32*1024*1024: raise ValueError('数据库过大，停止自动归档')
        db=tree/'var/lib/gpt-link/accounts.sqlite3'; db.parent.mkdir(parents=True)
        a=sqlite3.connect('file:/var/lib/gpt-link/accounts.sqlite3?mode=ro',uri=True,timeout=5)
        b=sqlite3.connect(db)
        try:
            a.backup(b,pages=128,sleep=0.05)
            if b.execute('PRAGMA quick_check').fetchone()[0]!='ok': raise ValueError('数据库校验失败')
        finally: b.close(); a.close()
        db.chmod(0o600)
        copied+=db.stat().st_size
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
        if encrypted.stat().st_size+sum(p.stat().st_size for p in files)>128*1024*1024: raise ValueError('归档将超过本地128MB预算')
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
def tests():
    assert not safe_path('../etc/passwd') and not safe_path('/etc/passwd') and safe_path('opt/gpt-link/panel.py')
    assert not validate_recipient('ssh-rsa test') and not validate_recipient('age1'+('a'*57))
    assert PARAMS['mtu']=='net.ipv4.tcp_mtu_probing' and int('1')|3==3
    print('恢复路径、备份公钥及参数白名单自检通过')
def main():
    args=sys.argv[1:]
    if args==['selftest']: tests(); return
    if len(args)==4 and args[0]=='stage-restore':
        verify_archive(*map(pathlib.Path,args[1:])); return
    if os.geteuid()!=0: raise ValueError('需要root')
    with (D/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if args in (['sample'],['tick']):
            diagnostics()
            if args==['tick'] and validate_recipient(read(D/'recipient')) and shutil.which('age'):
                today=dt.datetime.now(TZ).strftime('%Y%m%d')
                mon=load(pathlib.Path('/var/lib/gpt-link-monitor/snapshot.json'),{})
                busy=0<=time.time()-mon.get('at',0)<=150 and ((mon.get('cpu') or 0)>=75 or (mon.get('up') or 0)+(mon.get('down') or 0)>=5_000_000)
                if not busy and not list((D/'exports').glob('gpt-link-'+today+'-*.tar.age')):
                    # Backup once per day; no offsite upload or automatic removal.
                    try:
                        backup()
                    except Exception:
                        print('加密备份未完成，请检查磁盘、密钥及日志',file=sys.stderr)
                    diagnostics()
        elif args in ([],['show']): print(json.dumps(diagnostics(),ensure_ascii=False,indent=2))
        elif args==['backup-key']:
            if not shutil.which('age'): raise ValueError('请先安装Debian官方仓库的age')
            v=input('输入在可信设备生成的age公钥（age1...；不要输入私钥）：').strip()
            if not validate_recipient(v): raise ValueError('公钥格式不符')
            old=read(D/'recipient')
            if old and old!=v: raise ValueError('已配置不同公钥；不自动覆盖以免备份不可恢复')
            p=D/'recipient'
            if not old:
                with p.open('x') as f: f.write(v+'\n')
                p.chmod(0o600)
            diagnostics()
        elif args==['backup']: print(str(backup())); diagnostics()
        elif len(args)==2 and args[0] in ('tune','undo'):
            tune(args[1],args[0]=='undo'); diagnostics()
        else: raise ValueError('gpt-shield show | backup-key | backup | stage-restore ARCHIVE IDENTITY NEW_DIR | tune mtu|tfo | undo mtu|tfo')
if __name__=='__main__':
    try: main()
    except Exception as e:
        print('V4.4操作失败：'+(str(e) if isinstance(e,ValueError) else type(e).__name__),file=sys.stderr); sys.exit(1)
PY
python3 -I "$stage/shield44.py" selftest
cat > "$stage/patch.py" <<'PY'
import pathlib,sys
src,dst=sys.argv[1:]
s=pathlib.Path(src).read_text()
def replace(a,b):
    global s
    if s.count(a)!=1: raise SystemExit('面板版本不匹配：'+a[:90])
    s=s.replace(a,b,1)
helper=r'''
def shield_panel(a):
    if a['role']!='super': return ''
    try:
        x=json.loads(pathlib.Path('/var/lib/gpt-link-shield/snapshot.json').read_text())
        if not 0<=time.time()-x['at']<=1000: raise ValueError('stale')
    except (OSError,ValueError,KeyError,TypeError):
        return '<section><h2>V4.4 Turbo Shield</h2><p>安全与备份状态暂不可用。</p></section>'
    b='<section><h2>V4.4 Turbo Shield · 稳定增强</h2><p>不自动修改内核、防火墙、路由、节点或访问规则。</p><div class="metric-grid">'
    for n,v in [('内核',x['kernel']),('拥塞控制',x['bbr'] or '未知'),('默认队列',x['qdisc'] or '未知'),('管理端口',{'loopback':'仅回环','check':'需要检查'}.get(x['panel'],'未知'))]:
        b+='<div class="metric"><small>'+esc(n)+'</small><strong>'+esc(v)+'</strong></div>'
    b+='</div><p>MTU探测：'+esc(x['mtu_probing'])+' · TCP Fast Open：'+esc(x['tfo'])+'</p>'
    b+='<p>管理面板本地健康：'+('正常' if x['panel_health'] else '异常')+'</p>'
    if x['other_ports']: b+='<p>其他非回环监听（不等于公网可达）：'+esc(', '.join(x['other_ports']))+'</p>'
    for u,ok in x['units'].items():
        if not ok: b+='<p>'+esc(u)+'：未运行或待检查</p>'
    q=x['backup']
    b+='<h3>加密备份</h3><p>'+('公钥已配置' if q['configured'] else '未配置公钥')+' · '+esc(q['count'])+' 份本地加密文件</p>'
    if q['latest']: b+='<p>最近：'+esc(q['latest'])+'</p>'
    for n in x['notes']: b+='<p>'+esc(n)+'</p>'
    b+='<small>本地备份不等于异地备份。SSH：gpt-shield show / backup-key / backup。性能调整需要确认，不自动升级BBR。</small></section>'
    return b
'''
replace('def dashboard(s,a,csrf,msg):',helper+'\ndef dashboard(s,a,csrf,msg):')
replace("shared_traffic_panel()+monitor_panel()+network_panel()+policy_panel(a)+turbo_panel(a)+'</div>'","shared_traffic_panel()+monitor_panel()+network_panel()+policy_panel(a)+turbo_panel(a)+shield_panel(a)+'</div>'")
replace("(shared_traffic_panel()+monitor_panel()+network_panel()+policy_panel(a)+turbo_panel(a)).encode()","(shared_traffic_panel()+monitor_panel()+network_panel()+policy_panel(a)+turbo_panel(a)+shield_panel(a)).encode()")
replace('私人共享网络 · V4.3 Turbo','私人共享网络 · V4.4 Turbo Shield')
compile(s,src,'exec')
pathlib.Path(dst).write_text(s)
PY
python3 -I "$stage/patch.py" "$P" "$stage/panel.py"
cat > "$stage/shield.service" <<'UNIT'
[Unit]
Description=GPT-link V4.4 passive health and encrypted backup
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I /opt/gpt-link/shield44.py tick
TimeoutStartSec=240
UMask=0077
Nice=15
CPUQuota=10%
MemoryMax=192M
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/gpt-link-shield /opt/gpt-link/node.lock
# SQLite online backup may need access to an existing WAL shared-memory file.
ReadWritePaths=/var/lib/gpt-link
UNIT
cat > "$stage/shield.timer" <<'UNIT'
[Unit]
Description=GPT-link V4.4 local monitoring and daily backup
[Timer]
OnBootSec=150s
OnUnitActiveSec=600s
AccuracySec=30s
Unit=gpt-link-shield.service
[Install]
WantedBy=timers.target
UNIT
cat > "$stage/gpt-shield" <<'CMD'
#!/bin/bash
set -eu
exec /usr/bin/python3 -I /opt/gpt-link/shield44.py "$@"
CMD
bash -n "$stage/gpt-shield"
backup=$(mktemp -d "$D/backups/v44.XXXXXX")
cp -p "$P" "$backup/panel.py"
changed=1
install -d -o root -g gpt-link -m 0750 "$S"
install -d -m 0700 "$S/exports"
install -m 0755 "$stage/shield44.py" "$D/shield44.py"
install -m 0755 "$stage/gpt-shield" /usr/local/bin/gpt-shield
install -m 0644 "$stage/shield.service" /etc/systemd/system/gpt-link-shield.service
install -m 0644 "$stage/shield.timer" /etc/systemd/system/gpt-link-shield.timer
python3 -I "$D/shield44.py" sample
runuser -u gpt-link -- test -r "$S/snapshot.json"
systemctl daemon-reload
install -m 0755 "$stage/panel.py" "$P"
systemctl restart gpt-link.service
systemctl start gpt-link-tunnel.service
for ((i=0;i<20;i++)); do
 [[ $(curl --noproxy '*' -fsS --max-time 2 http://127.0.0.1:8443/health 2>/dev/null || true) == ok ]] && break
 sleep 1
done
[[ $(curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:8443/health 2>/dev/null || true) == ok ]] || fail '升级后面板健康检查失败'
systemctl is-active --quiet sing-box.service || fail '原Sing-Box服务未运行'
systemctl enable --now gpt-link-shield.timer
systemctl is-active --quiet gpt-link-shield.timer || fail '定时器未启动'
changed=0
echo "GPT-link V4.4 Turbo Shield 安装完成；原面板备份：$backup"
echo 'gpt-shield show 查看状态；安装未修改原BBR、Sing-Box、白名单、DNS、MTU或防火墙。'
echo '加密备份需要age和在其他可信设备生成的公钥；gpt-shield backup-key 配置，gpt-shield backup 立即生成。'
echo '本地加密备份需自行复制到服务器之外；stage-restore仅校验并提取至新目录，不覆盖在线服务。'
/usr/local/bin/gpt-url || true
