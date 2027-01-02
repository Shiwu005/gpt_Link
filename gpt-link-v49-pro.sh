#!/usr/bin/env bash
# GPT-link V4.9 Pro / V4.8 paired hosts. Upgrade peer first, then main.
# bash /root/v49.sh peer             on VPS-02
# bash /root/v49.sh main             on VPS-01
# --check | status | sync | --rollback | pause-recovery | resume-recovery | feeds
# This is an additive monitor. It never rewrites the sing-box config, firewall,
# traffic counters, audit settings, account DB, subscription cache or SSH keys.
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
unset CDPATH PYTHONPATH PYTHONHOME
fail(){ echo "已停止 · $*" >&2; exit 1; }
[[ $EUID == 0 ]] || fail '请在 root 终端执行'
[[ $# -le 1 ]] || fail '每次只接受一个操作'
action=${1:-install}
ROOT=/opt/gpt-link
D=$ROOT/dual47
P=/opt/gpt-link-peer47
C=/var/lib/gpt-link-dual47
U=/etc/systemd/system
T=gpt-link-pro49
PY=/usr/bin/python3
[[ -d /run/systemd/system && -x $PY ]] || fail '需要带 systemd 和 Python 3.8+ 的 Linux'
"$PY" -I -c 'import sys;sys.exit(sys.version_info<(3,8))' || fail 'Python 版本过低'
trusted(){
 [[ -e $1 && ! -L $1 && $(stat -c %u "$1") == 0 ]] && (( (8#$(stat -c %a "$1") & 022) == 0 ))
}
check_paths(){
 local f
 for f in "$@"; do trusted "$f" || fail "缺失或不可信的安装路径 $f"; done
}
absent(){ [[ ! -e $1 && ! -L $1 ]] || fail "已有同名文件，请核实 $1"; }
place(){
 local tmp
 tmp=$(mktemp "$(dirname "$2")/.swap49.XXXXXXXX") || return 1
 if ! install -m "$3" -- "$1" "$tmp" || ! mv -fT -- "$tmp" "$2"; then
    rm -f -- "$tmp"; return 1
 fi
}
panel_ok(){
 local n
 for n in {1..18}; do
    if [[ $(curl -q --noproxy '*' --proxy '' -fsS --max-time 2 http://127.0.0.1:8443/health 2>/dev/null || true) == ok ]]; then return 0; fi
    sleep 1
 done
 return 1
}
panel_start(){
 systemctl restart gpt-link.service && systemctl start gpt-link-tunnel.service &&
 panel_ok && systemctl is-active --quiet gpt-link-tunnel.service
}
exec 9>/run/gpt-link-dual47.lock
flock -n 9 || fail '另一项安装或配对尚未结束'
if trusted "$D" && trusted "$D/v48.base"; then
 role=main
 home=$D
 second=43
 condition=$D/active
 dependency=$D/pull48.py
 check_paths "$ROOT" "$ROOT/panel.py" "$D" "$C" "$D/"{candidate.py,main47.py,verified.sha256,pull48.py}
elif trusted "$P" && trusted "$P/state/v48.base"; then
 role=peer
 home=$P/state
 second=07
 condition=$P/state/prepared
 dependency=$P/report48.py
 check_paths "$P" "$P/peer47.py" "$home" "$P/report48.py"
else
 fail '需要已配对的 GPT-link V4.8。未改动。'
fi
case "$action" in
 main|peer) [[ $role == "$action" ]] || fail "当前机器角色为 $role，请切换到正确的终端"; action=install;;
 install|--check|--rollback|sync|status|pause-recovery|resume-recovery|feeds) ;;
 *) fail '用法为 peer / main / --check / status / sync / --rollback / pause-recovery / resume-recovery / feeds';;
esac
B48=$home/v48.base
R=$home/pro49
B=$R/backup
programs=(agent49.py metrics49.py policy49.py trend49.py)
validate48(){
 check_paths "$B48" "$B48/"{before,after}.sha256
 sha256sum -c --status "$B48/before.sha256" && sha256sum -c --status "$B48/after.sha256" || fail 'V4.8 的代码或备份被修改，保留现场'
 if [[ $role == main ]]; then
    (cd "$D" && sha256sum -c --status verified.sha256) || fail '双机文件校验未通过'
    if [[ -e $D/active ]]; then
       cmp -s "$D/candidate.py" "$ROOT/panel.py" || fail '线上面板有自定义修改，停止覆盖'
    else
       cmp -s "$D/original.py" "$ROOT/panel.py" || fail '请核对双机配对状态'
    fi
 fi
}
# Advance the V4.8 integrity chain only for files deliberately replaced here.
# Never approve a concurrent change to unrelated files.
publish_manifest(){
 "$PY" -I - "$B/after.sha256" "$stage/new.sha256" "$@" <<'PY'
import hashlib,pathlib,sys,re
src,dest,*args=sys.argv[1:]
changed=set(args)
lines=[]
for row in pathlib.Path(src).read_text().splitlines():
    old,sep,path=row.partition('  ')
    if not sep or not re.fullmatch('[a-f0-9]{64}',old) or not path.startswith('/'): sys.exit(1)
    if path in changed:
        old=hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()
        changed.remove(path)
    lines.append(old+'  '+path)
if changed: sys.exit('V4.8 清单缺项')
pathlib.Path(dest).write_text('\n'.join(lines)+'\n')
PY
 sha256sum -c --status "$stage/new.sha256"
 place "$stage/new.sha256" "$B48/after.sha256" 0600
}
timer(){
 cat >"$stage/$T.service" <<EOF
[Unit]
Description=GPT-link V4.9 Pro local monitoring ($role)
After=network-online.target sing-box.service
ConditionPathExists=$condition
ConditionPathExists=$dependency
ConditionPathExists=$R/enabled
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I $R/agent49.py $role tick
Nice=12
PrivateTmp=true
UMask=0077
TimeoutStartSec=110
LimitCORE=0
MemoryMax=144M
EOF
 cat >"$stage/$T.timer" <<EOF
[Unit]
Description=GPT-link V4.9 Pro non-overlapping samples
[Timer]
OnCalendar=*-*-* *:*:$second
AccuracySec=1s
Unit=$T.service
[Install]
WantedBy=timers.target
EOF
 place "$stage/$T.service" "$U/$T.service" 0644
 place "$stage/$T.timer" "$U/$T.timer" 0644
 systemctl daemon-reload
 systemctl enable --now "$T.timer"
 systemctl is-active --quiet "$T.timer"
}
check_backup(){
 (cd "$B" && sha256sum -c --status before.sha256)
}
restore(){
 local rc=0
 check_backup || return 1
 rm -f -- "$R/enabled" || return 1
 if [[ -e $U/$T.timer ]]; then systemctl disable --now "$T.timer" >/dev/null 2>&1 || return 1; fi
 if [[ -e $U/$T.service ]]; then systemctl stop "$T.service" >/dev/null 2>&1 || return 1; fi
 if [[ $role == peer ]]; then
    place "$B/peer47.py" "$P/peer47.py" 0755 || return 1
 else
    place "$B/candidate.py" "$D/candidate.py" 0600 || return 1
    place "$B/verified.sha256" "$D/verified.sha256" 0600 || return 1
    if [[ -e $D/active ]] && ! cmp -s "$B/candidate.py" "$ROOT/panel.py"; then
       place "$B/candidate.py" "$ROOT/panel.py" 0755 || return 1
       panel_start || rc=1
    fi
    rm -f -- "$C/board49.json" || return 1
 fi
 place "$B/after.sha256" "$B48/after.sha256" 0600 || return 1
 sha256sum -c --status "$B48/after.sha256" || return 1
 rm -f -- "$U/$T."{service,timer} || return 1
 systemctl daemon-reload || return 1
 ((rc==0)) || return 1
 mv -T -- "$R" "$R.restored.$(date +%s%N)" || return 1
}
stage=$(mktemp -d /run/gpt-link49.XXXXXXXX)
changed=0
finish(){
 local rc=$?
 trap - EXIT INT TERM
 set +e
 if ((changed==2)); then
    if restore; then echo '已恢复 V4.8，旧版订阅和统计保留。' >&2
    else echo "恢复未完成，请保留备份 $B 并检查服务状态。" >&2; fi
    rc=1
 elif ((changed==1)); then
    if [[ $role == main ]]; then rm -f -- "$C/board49.json"; fi
    mv -T -- "$R" "$R.uninstalled.$(date +%s%N)"
    rc=1
 fi
 rm -rf -- "$stage"
 exit "$rc"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
show(){
 systemctl is-active --quiet "$T.timer" || fail 'V4.9 采集定时器未运行'
 "$PY" -I "$R/agent49.py" "$role" status
 if [[ $role == peer && -e $R/state/pause ]]; then echo '副机自动恢复已暂停。'; fi
}
validate48
if [[ -e $R || -L $R ]]; then
 check_paths "$R" "$R/state" "$B" "$R/installed.sha256" "$B/before.sha256"
 check_backup && sha256sum -c --status "$R/installed.sha256" || fail '监控程序或备份有变化，停止覆盖'
 case "$action" in
   --rollback)
      restore || fail "回滚未完整结束，请检查 $B"
      echo '已恢复 V4.8。双机配对、原流量与域名记录均保留。';exit;;
   sync)
      [[ -e $condition ]] || fail '当前配对未启用'
      "$PY" -I "$R/agent49.py" "$role" prime;;
   pause-recovery|resume-recovery)
      [[ $role == peer ]] || fail '仅支持副机的 V4.9 恢复开关。主机沿用 V4.8 恢复机制。'
      if [[ $action == pause-recovery ]]; then touch "$R/state/pause"; else rm -f -- "$R/state/pause"; fi;;
   feeds)
      [[ $role == main ]] || fail '扩展接口位于主机'
      echo "扩展监控目录 $R/feeds.d，格式请查看 $R/feeds.d/README.txt";exit;;
   *) echo '已安装 GPT-link V4.9 Pro，未重复覆盖。';;
 esac
 show; exit
fi
[[ $action == install || $action == --check ]] || fail '本机未安装 V4.9 Pro'
for f in "$U/$T."{service,timer}; do absent "$f"; done
if [[ $role == main ]]; then
 check_paths "$D/active" "$D/known_hosts" "$D/server.json" "$D/pairkey" "$D/seed"
 absent "$C/board49.json"
 for u in gpt-link-dual47.timer gpt-link-reports48.timer gpt-link-tunnel.service; do
    systemctl is-active --quiet "$u" || fail "请先检查旧版服务 $u"
 done
 systemctl is-active --quiet gpt-link-monitor.timer || echo '提醒：主机原监控定时器未运行，主机自动恢复可能不可用。本次不会更改它的启停状态。'
 panel_ok || fail 'V4.8 面板未通过本机健康检查'
else
 for u in gpt-link-expire47.timer gpt-link-counters48.timer; do
    systemctl is-active --quiet "$u" || fail "请先检查旧版服务 $u"
 done
fi
[[ -x /usr/bin/curl ]] || fail '缺少 curl，请先核对系统环境'
cat > "$stage/metrics49.py" <<'PAYLOAD49'
"""Local-only, fixed-target health checks. Never publish raw process or configuration data."""
import concurrent.futures, fcntl, json, os, pathlib, re, runpy, shutil, stat, subprocess, tempfile, time

Path=pathlib.Path
PEER=Path('/opt/gpt-link-peer47')
CFG=Path('/opt/sing-box/config.json')
MAIN_NET=Path('/var/lib/gpt-link-network/snapshot.json')
MAIN_REC=Path('/var/lib/gpt-link-monitor/recovery.json')
BOOT=Path('/proc/sys/kernel/random/boot_id')
UNIT='sing-box.service'
SYSTEMCTL='/usr/bin/systemctl'
ENV={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'}
URLS={'ChatGPT':'https://chatgpt.com/', 'Gemini':'https://gemini.google.com/',
      'Claude':'https://claude.ai/', 'YouTube':'https://www.youtube.com/',
      'Google':'https://www.google.com/generate_204', 'Runway':'https://runwayml.com/',
      '可灵 AI':'https://klingai.com/'}

def read(path):
    try:
        if not path.is_symlink() and path.stat().st_size<=16*1024*1024:
            x=json.loads(path.read_bytes())
            if type(x)==dict: return x
    except (OSError,ValueError,RecursionError): pass
    return {}

def save(path,x):
    fd,tmp=tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd,'w') as fp:
            json.dump(x,fp,separators=(',',':'))
            fp.flush()
            os.fsync(fp.fileno())
        os.replace(tmp,path)
        d=os.open(path.parent,os.O_DIRECTORY)
        try: os.fsync(d)
        finally: os.close(d)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def run(args,timeout=1.5,env=ENV):
    try:
        return subprocess.run(args,timeout=timeout,env=env,stdin=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL,stdout=subprocess.PIPE,text=True)
    except (OSError,UnicodeError): return None

def output(args,timeout=1.5):
    try:
        x=run(args,timeout)
        if x and not x.returncode: return x.stdout.strip()
    except subprocess.TimeoutExpired: pass
    return ''

def probe(name):
    # HTTPS HEAD, no redirect, cookies, auth, file download, inherited proxy or curlrc.
    args=['/usr/bin/curl','-q','--silent','--proto','=https','--noproxy','*','--proxy','',
          '--connect-timeout','2','--max-time','4','--head','--output','/dev/null',
          '--write-out','%{http_code} %{time_total}',URLS[name]]
    try:
        p=run(args,5)
        if p and p.returncode and 0<p.returncode<=255:
            return dict(code=0,ms=None,rc=p.returncode)
        if p and p.returncode==0:
            code,seconds=p.stdout.split()
            code=int(code)
            ms=round(float(seconds)*1000)
            if 100<=code<=599 and 0<=ms<=30000: return dict(code=code,ms=ms,rc=0)
    except subprocess.TimeoutExpired: return dict(code=0,ms=None,rc=28)
    except (TypeError,ValueError,OverflowError): pass
    return dict(code=0,ms=None,rc=-1)

def clean(x):
    if type(x)!=dict: return None
    rc,code,ms=(x.get(k) for k in ('rc','code','ms'))
    if type(rc)==int:
        if rc==-1 or 0<rc<=255: return dict(code=0,ms=None,rc=rc)
        if rc==0 and type(code)==int and 100<=code<=599 and type(ms)==int and 0<=ms<=30000:
            return dict(code=code,ms=ms,rc=0)
    return None

def probes(role,now,prior):
    # Consume V4.x's direct *host* probe when fresh. Never reuse results from a proxy.
    net=read(MAIN_NET) if role=='main' else {}
    try: direct=net['routes']['host']['services']
    except (KeyError,TypeError): direct={}
    if type(direct)!=dict: direct={}
    if type(prior)!=dict: prior={}
    results={}
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        jobs={}
        for name in URLS:
            old=prior.get(name)
            if type(old)!=dict: old={}
            options=[(old.get('at'),old),(net.get('at'),direct.get(name))]
            for when,item in options:
                if type(when)!=int or not 0<=now-when<300: continue
                row=clean(item)
                if row and when>=results.get(name,{}).get('at',0):
                    results[name]=dict(row,at=when)
            if name not in results: jobs[name]=pool.submit(probe,name)
        for name,f in jobs.items(): results[name]=dict(f.result(),at=now)
    return results

def cpu():
    v=list(map(int,Path('/proc/stat').read_text().splitlines()[0].split()[1:9]))
    return [sum(v),v[3]+v[4]]

def pct(before,after):
    dt=after[0]-before[0]
    idle=after[1]-before[1]
    return round((dt-idle)*100/dt,1) if dt>0 and 0<=idle<=dt else None

def memory():
    data=dict(re.findall(r'^(MemTotal|MemAvailable):\s+(\d+)',Path('/proc/meminfo').read_text(),re.M))
    total,available=int(data['MemTotal']),int(data['MemAvailable'])
    if total>0 and 0<=available<=total: return round(100*(total-available)/total,1)

def disk():
    d=shutil.disk_usage('/')
    if d.total>0: return round(100*d.used/d.total,1)

def optional(fn,default=None):
    try: return fn()
    except (OSError,ValueError,TypeError,IndexError,KeyError,OverflowError,AttributeError): return default

def ports(role):
    prefix='gptpeer47-' if role=='peer' else 'gptlink-'
    wanted=[]
    for i in read(CFG)['inbounds']:
        if (i.get('type') in ('vless','vmess','trojan') and
                any(isinstance(u,dict) and str(u.get('name','')).startswith(prefix)
                    for u in i.get('users',[]))):
            port=i.get('listen_port')
            if type(port)!=int or not 1<=port<=65535: return None,None
            wanted.append(port)
    if not wanted: return None,0
    try: p=run(['ss','-H','-ltnp'])
    except subprocess.TimeoutExpired: p=None
    if not p or p.returncode: return None,len(wanted)
    found=set()
    for line in p.stdout.splitlines():
        fields=line.split()
        if len(fields)>=5 and '"sing-box"' in line:
            port=fields[3].rsplit(':',1)[-1]
            if port.isdigit(): found.add(int(port))
    return sum(port in found for port in wanted),len(wanted)

def state():
    value=output([SYSTEMCTL,'show','-p','ActiveState','--value',UNIT])
    return value if value in ('active','inactive','failed','activating') else 'unknown'

def trusted(path):
    s=path.lstat()
    return stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022

def permitted(folder,peer,core):
    if (os.path.lexists(folder/'pause') or not trusted(CFG)
            or not trusted(PEER/'state'/'owned.json')): return False
    owned=read(PEER/'state'/'owned.json')
    boot,seconds=peer['lease']()
    if (owned.get('pending') is not None or owned['boot']!=boot or
            not 20<owned['until']-seconds<=300 or not owned['active']['users']): return False
    return peer['owned'](peer['readcfg'](core),owned['active'])

def retry(folder,now):
    # Native systemd and V4.7 have priority. Never restart an active or stopped unit,
    # reset a start limit, change credentials or extend an expired lease.
    path=folder/'retry49.json'
    try:
        with (PEER/'state'/'lock').open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            if os.path.lexists(path):
                last=read(path).get(UNIT)
                if type(last)!=int or last<=0 or now-last<900: return
            if os.path.lexists(folder/'pause') or not trusted(PEER/'peer47.py'): return
            peer=runpy.run_path(str(PEER/'peer47.py'))
            peer['trusted']()
            core=runpy.run_path(str(PEER/'core.py'))
            if (core['CFG']!=CFG or core['UNIT']!=UNIT or not permitted(folder,peer,core)): return
            command=output([SYSTEMCTL,'show','-p','ExecStart','--value',UNIT])
            if not all(v in command for v in (core['BIN'],'-c '+str(CFG),'-D '+core['DATA'])): return
            if output([SYSTEMCTL,'is-enabled',UNIT]) not in ('enabled','enabled-runtime'): return
            if output([SYSTEMCTL,'is-active','gpt-link-expire47.timer'])!='active': return
            checked=run([core['BIN'],'check','-c',str(CFG),'-D',core['DATA']],3,core['ENV'])
            if not checked or checked.returncode: return
            if state()!='failed' or not permitted(folder,peer,core): return
            save(path,{UNIT:now})
            run([SYSTEMCTL,'start','--no-block',UNIT])
    except Exception:
        # Failure to establish ownership or persist the cooldown means no action.
        return

def sample(role,folder,now,recover=True):
    if role not in ('main','peer') or type(now)!=int: raise ValueError('role/time')
    path=folder/'metrics49.json'
    old=read(path)
    boot=optional(lambda:BOOT.read_text().strip())
    before=old.get('cpu')
    if (not boot or boot!=old.get('boot') or type(old.get('at'))!=int
            or not 1<=now-old['at']<=180 or type(before)!=list or len(before)!=2
            or any(type(n)!=int for n in before)):
        before=optional(cpu)
        time.sleep(.12)
    current=optional(cpu)
    service=state()
    if service=='failed' and role=='peer' and recover:
        retry(folder,now)
    recovery=read(MAIN_REC if role=='main' else folder/'retry49.json').get(UNIT,0)
    listening,expected=optional(lambda:ports(role),(None,None))
    readings=probes(role,now,old.get('probes'))
    save(path,dict(boot=boot,at=now,cpu=current,probes=readings))
    return dict(cpu=optional(lambda:pct(before,current)),memory=optional(memory),disk=optional(disk),
                load1=optional(lambda:round(os.getloadavg()[0],2)),cores=os.cpu_count() or 1,
                uptime=optional(lambda:int(float(Path('/proc/uptime').read_text().split()[0])),0),
                service=service,recovery=recovery if type(recovery)==int and 0<=recovery<=now else 0,
                listening=listening,expected=expected,probes_at=min(x['at'] for x in readings.values()),
                probes={name:clean(readings[name]) for name in URLS})
PAYLOAD49
cat > "$stage/policy49.py" <<'PAYLOAD49'
"""Read-only comparison of V4.7 managed configuration and detectable Linux controls."""
import fcntl, hashlib, json, os, pathlib, re, runpy, selectors, shlex, subprocess, time

Path=pathlib.Path
MAIN=Path('/opt/gpt-link')
PEER=Path('/opt/gpt-link-peer47')
CFG=Path('/opt/sing-box/config.json')
INTERFACE=Path('/var/lib/gpt-link-traffic/interface')
KEYS=('accounts','domains','speed','schedule')
CODES=('unknown','partial','different','absent')

def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()

def fingerprint(ids,strict,allow,deny):
    # Bind policy digests to the current group. No per-user hashes or domain
    # lists are exposed in the returned object, including for very small lists.
    accounts=digest(['accounts',sorted(ids)])
    domains=digest(['rules',accounts,strict,allow,deny]) if strict or deny else 'absent'
    return accounts,domains

def read(p):
    if p.is_symlink() or not p.is_file() or p.stat().st_size>16*1024**2: raise ValueError()
    return json.loads(p.read_bytes())

def module(p):
    return runpy.run_path(str(p))

def desired(cfg):
    api=module(MAIN/'dual47/main47.py')
    core=module(MAIN/'node.py')
    entries=core['eligible'](cfg)
    ports={i['listen_port'] for i,_ in entries}
    seed=(MAIN/'dual47/seed').read_bytes()
    if len(seed)!=32: raise ValueError()
    try:
        # The V4.7 reader cross-checks the on-disk config with enabled
        # accounts using an unprivileged read-only DB connection.
        ids,pol=api['source']()
    except api['Failure']:
        # The V4.7 source check also covers rules. Do not mistake a rule
        # mismatch for evidence of an account mismatch.
        try: api['policy'](cfg,sorted(i['tag'] for i,_ in entries))
        except api['Failure']: return ports,'unknown','different'
        return ports,'different','unknown'
    ids=[api['peer_id'](seed,k) for k in ids]
    def block(key): return {k:v for k,v in pol[key].items() if v}
    return (ports,)+fingerprint(ids,pol['strict'],block('allow'),block('deny'))

def applied(cfg):
    api=module(PEER/'peer47.py')
    core=module(PEER/'core.py')
    members=module(PEER/'links47.py')['safe_inbounds'](core,cfg)
    ports={i['listen_port'] for i,_ in members}
    bad=(ports,'different','unknown')
    state=read(PEER/'state/owned.json')
    boot,stamp=api['lease']()
    if state.get('pending'): return ports,'unknown','unknown'
    if state['boot']!=boot or not 0<state['until']-stamp<=300: return bad
    recipe=state['active']
    users=api['managed'](cfg)
    tags=sorted(i['tag'] for i,_ in members)
    if not tags or users!=recipe['users'] or sorted(users)!=tags: return bad
    ids=sorted(u['name'][len(core['PREFIX']):] for u in users[tags[0]])
    if not 1<=len(set(ids))==len(ids)<=200 or not all(map(core['valid_id'],ids)): return bad
    for i,flow in members:
        if users[i['tag']]!=[core['credential'](k,i['type'],flow) for k in ids]: return bad
    bad=(ports,digest(['accounts',ids]),'different')
    if not api['owned'](cfg,recipe): return bad
    rules=recipe['rules']
    # Recreate the exact canonical prefix, including tag and user scope,
    # action, inversion and order, rather than trusting the sidecar alone.
    if len(rules) not in (0,1,5,6): return bad
    strict=len(rules)>=5
    allow=dict(rules[-1]['rules'][-1]) if strict else {}
    if strict and (allow.pop('invert',None) is not True or not allow): return bad
    deny=rules[4 if strict else 0]['rules'][-1] if len(rules) in (1,6) else {}
    if api['prefix_rules'](ids,tags,(strict,allow,deny))!=rules: return bad
    return (ports,)+fingerprint(ids,strict,allow,deny)

def output(*args):
    # Fixed inspection commands only. Never retain command output in reports.
    raw=bytearray()
    deadline=time.monotonic()+2
    with subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,stdin=subprocess.DEVNULL,
                          env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'}) as process:
        try:
            with selectors.DefaultSelector() as poll:
                poll.register(process.stdout,selectors.EVENT_READ)
                while True:
                    left=deadline-time.monotonic()
                    if left<=0 or not poll.select(left): raise TimeoutError()
                    data=os.read(process.stdout.fileno(),65536)
                    if not data: break
                    raw.extend(data)
                    if len(raw)>2*1024**2: raise ValueError()
            if process.wait(timeout=max(0.01,deadline-time.monotonic())): raise ValueError()
        finally:
            if process.poll() is None: process.kill()
    return raw.decode('utf-8')

def rate(rows,classes):
    if type(rows)!=list or not rows: return 'unknown'
    roots=[r for r in rows if r.get('root') is True]
    if len(roots)!=1 or any(r.get('kind') in ('clsact','ingress') for r in rows): return 'partial'
    root=roots[0]
    kind=root.get('kind')
    opts=root.get('options') or {}
    def number(n):
        if type(n)!=int or n<=0: raise ValueError()
        return n
    # Unclassified queue trees and multi-class HTB may shape only a subset.
    # Never label a pair of these as a matching all-traffic policy.
    if any(q.get('kind') not in ('fq_codel','pfifo_fast','pfifo','bfifo','noqueue','codel','fq')
           for q in rows if q is not root): return 'partial'
    if any((q.get('options') or {}).get('maxrate') not in (None,0,2**32-1,2**64-1)
           for q in rows if q is not root): return 'partial'
    if kind=='tbf':
        return digest([kind,number(opts['rate']),opts.get('peakrate',0),opts.get('burst')])
    if kind=='cake':
        if opts.get('autorate'): return 'partial'
        if opts.get('bandwidth')==0: return 'absent'
        return digest([kind,number(opts['bandwidth'])])
    if kind=='htb':
        h=[c for c in classes() if c.get('kind')=='htb']
        if len(h)!=1 or not h[0].get('root') or not opts.get('default'): return 'partial'
        if int(h[0]['handle'].split(':')[1],16)!=int(str(opts['default']),0): return 'partial'
        o=h[0]['options']
        return digest([kind,number(o['rate']),number(o['ceil'])])
    if kind=='fq':
        n=opts.get('maxrate')
        return 'absent' if n in (None,0,2**32-1,2**64-1) else digest([kind,number(n)])
    if kind in ('fq_codel','pfifo_fast','pfifo','bfifo','noqueue','mq','codel'): return 'absent'
    return 'partial'

def speed(role):
    iface=INTERFACE.read_text().strip() if role=='main' else read(PEER/'state/traffic48.json')['iface']
    if not re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}',iface) or iface=='lo': return 'unknown'
    def tc(what): return json.loads(output('tc','-j',what,'show','dev',iface))
    return rate(tc('qdisc'),lambda:tc('class'))

def coverage(ports,rows):
    if not rows: return 'absent'
    # Servers can use unrelated inbound ports and have different counts.
    # Only compare schedules that cover every managed TCP port identically.
    by_port=[[v for selected,v in rows if p in selected] for p in sorted(ports)]
    if not by_port or not by_port[0] or any(x!=by_port[0] for x in by_port): return 'partial'
    return digest(by_port[0])

def nft_schedule(ports,doc):
    items=doc['nftables']
    def key(x,k): return x['family'],x['table'],x[k]
    inputs={key(c,'name') for c in (r.get('chain',{}) for r in items)
            if c.get('hook')=='input' and c.get('family') in ('ip','inet')}
    rows=[]
    for item in items:
        r=item.get('rule',{})
        if r.get('family') not in ('ip','inet'): continue
        when=[]; selected=set(); end=None; other=False
        for expr in r.get('expr',[]):
            cond=expr.get('match',{})
            left=cond.get('left',{})
            left=left if type(left)==dict else {}
            meta=left.get('meta',{}).get('key')
            payload=left.get('payload',{})
            if meta in ('day','hour','time'):
                when.append(cond)
            elif payload.get('protocol')=='tcp' and payload.get('field')=='dport' and cond.get('op') in ('==','in'):
                right=cond['right']
                if type(right)==int: selected.add(right)
                elif type(right)==dict and 'set' in right and all(type(p)==int for p in right['set']):
                    selected.update(right['set'])
                else: other=True
            elif 'drop' in expr or 'reject' in expr: end='drop' if 'drop' in expr else 'reject'
            elif 'counter' in expr: pass
            elif expr.get('xt',{}).get('name')=='time': return 'partial'
            else: other=True
        if not when or selected and selected.isdisjoint(ports): continue
        if not selected or key(r,'chain') not in inputs or other or not end: return 'partial'
        rows.append((selected,['nft',time.strftime('%z'),when,end]))
    return coverage(ports,rows)

def ipt_schedule(ports,text):
    rows=[]
    table=None
    for line in text.splitlines():
        if line.startswith('*'): table=line[1:].strip()
        if not line.startswith('-A ') or '-m time' not in line: continue
        a=shlex.split(line)
        if a[:2]!=['-A','INPUT'] or table!='filter': return 'partial'
        opts={};i=2
        while i<len(a):
            k=a[i]
            if k=='--utc': i+=1;continue
            if k=='--contiguous': opts[k]=1;i+=1;continue
            if k not in ('-p','-m','--dport','--dports','--timestart','--timestop','--weekdays','--datestart',
                         '--datestop','--monthdays','-j','--reject-with'): return 'partial'
            v=a[i+1];i+=2
            if k=='-m':
                if v not in ('time','multiport','tcp'): return 'partial'
                continue
            if k in opts: return 'partial'
            opts[k]=v
        if opts.get('-p')!='tcp' or opts.get('-j') not in ('REJECT','DROP'): return 'partial'
        parts=(opts.pop('--dports',None) or opts.pop('--dport','')).split(',')
        if not all(x.isdigit() for x in parts): return 'partial'
        selected=set(map(int,parts))
        if selected.intersection(ports): rows.append((selected,['ipt',opts]))
    return coverage(ports,rows)

def schedule(ports):
    if not ports: return 'unknown'
    readings=[]
    for fn,args in ((lambda x:nft_schedule(ports,json.loads(x)),('nft','-n','-j','list','ruleset')),
                    (lambda x:ipt_schedule(ports,x),('iptables-save',))):
        try: readings.append(fn(output(*args)))
        except FileNotFoundError: pass
        except Exception: readings.append('unknown')
    if not readings or 'unknown' in readings: return 'unknown'
    if 'partial' in readings: return 'partial'
    found=[r for r in readings if r!='absent']
    return 'partial' if len(found)>1 else found[0] if found else 'absent'

def sample(role,folder,now):
    values=dict.fromkeys(KEYS,'unknown')
    if role not in ('main','peer'): return values
    ports=set()
    try:
        p=MAIN/'node.lock' if role=='main' else PEER/'state/lock'
        with p.open('rb') as lock:
            fcntl.flock(lock,fcntl.LOCK_SH|fcntl.LOCK_NB)
            cfg=read(CFG)
            stamp=CFG.stat()
            if role=='peer': ports,values['accounts'],values['domains']=applied(cfg)
        if role=='main':
            # V4.7 manages its own lock and releases it before its SQLite
            # check. Never hold another node lock across the database read.
            snapshot=desired(cfg)
            if CFG.stat()==stamp:
                ports,values['accounts'],values['domains']=snapshot
    except Exception: pass
    try: values['speed']=speed(role)
    except Exception: pass
    try: values['schedule']=schedule(ports)
    except Exception: pass
    return values

def compare(main,peer):
    def item(x,k):
        v=x.get(k) if type(x)==dict else None
        return v if type(v)==str and (v in CODES or re.fullmatch('[a-f0-9]{64}',v)) else 'unknown'
    result={}
    for key in KEYS:
        a,b=item(main,key),item(peer,key)
        if 'unknown' in (a,b): status='unknown'
        elif 'different' in (a,b): status='different'
        elif 'partial' in (a,b): status='partial'
        elif key=='domains' and result['accounts']!='match': status='unknown'
        elif a==b: status='absent' if a=='absent' else 'match'
        else: status='different'
        result[key]=status
    return result
PAYLOAD49
cat > "$stage/trend49.py" <<'PAYLOAD49'
"""UTC+8 daily volumes from V4.8 cumulative byte counters. File I/O is owned by the caller."""
import datetime as dt

TZ=dt.timezone(dt.timedelta(hours=8))
DAY=86400
def day(at):
    return dt.datetime.fromtimestamp(at,TZ).date()

def integer(n,minimum=0):
    return type(n)==int and minimum<=n<2**64

def period(at):
    date=day(at)
    if date.day<16: date-=dt.timedelta(days=16)
    start=date.replace(day=16)
    end=(start+dt.timedelta(days=31)).replace(day=16)
    return start.isoformat(),int(dt.datetime.combine(end,dt.time(),TZ).timestamp())

def historic(seed,at):
    out={}
    for age in range(29,-1,-1):
        k=day(at-age*DAY).isoformat()
        row=seed.get(k)
        # V4.8's old monitor marks midnight crossings partial. Preserve that
        # caveat; never use imported partial days for the 7-day prediction.
        if type(row)==dict and all(integer(row.get(i)) for i in ('up','down')):
            out[k]=[row['up']+row['down'],True]
    return out

def advance(old,x,now,seed=None):
    """Accept only fresh, monotonically advancing V4.8 samples. Prior affects remaining only."""
    at=x['at']
    if not integer(at,1) or not -30<=now-at<=150: raise ValueError('stale')
    start,expire=period(at)
    if x['start']!=start or x['expire']!=expire or now>=expire: raise ValueError('period')
    up,down,quota=x['up'],x['down'],x['quota']
    gaps,prior=x.get('gaps',0),x.get('prior',0)
    if not all(map(integer,(up,down,gaps,prior))) or not integer(quota,1): raise ValueError('counters')
    rows={}
    prev=old.get('prev')
    if prev:
        if prev['at']>at: raise ValueError('clock')
        for k,v in old['rows'].items():
            delta=(day(at)-dt.date.fromisoformat(k)).days
            if 0<=delta<30 and integer(v[0]) and type(v[1])==bool: rows[k]=v[:2]
    else:
        rows=historic(seed or {},at)
    key=day(at).isoformat()
    if not prev:
        rows.setdefault(key,[0,(at+8*3600)%DAY>150 or gaps>0])
    elif prev['at']<at:
        past=day(prev['at']).isoformat()
        reset=prev['start']!=start
        delta=up+down if reset else (up+down-prev['up']-prev['down'])
        backwards=not reset and (up<prev['up'] or down<prev['down'])
        gap=(at-prev['at']>180 or (gaps>0 if reset else gaps!=prev['gaps']) or backwards)
        if past!=key and gap and past in rows: rows[past][1]=True
        row=rows.setdefault(key,[0,False])
        row[1]=row[1] or gap
        # As in V4.8, attribute a short crossing interval to its end day.
        # Do not turn an offline multi-day increment into a one-day spike.
        if not backwards and not (gap and past!=key): row[0]+=delta
    elif (prev['up'],prev['down'])!=(up,down):
        # A simultaneous resample (e.g. 'prior' or 'quota') can advance counters.
        row=rows.setdefault(key,[0,True])
        if up>=prev['up'] and down>=prev['down']:
            row[0]+=up+down-prev['up']-prev['down']
        else: row[1]=True
    state=dict(prev=dict(at=at,up=up,down=down,start=start,gaps=gaps),rows=rows)
    days=[[k,v[0],bool(v[1] or k==key)] for k,v in sorted(rows.items())]
    full=[n for k,n,part in days if not part and 1<=(day(at)-dt.date.fromisoformat(k)).days<=7]
    remain=max(0,quota-up-down-prior)
    daily=round(sum(full)/len(full)) if len(full)>=2 else None
    exhaust=None
    if not remain: exhaust=at
    elif daily:
        when=at+(remain*DAY+daily-1)//daily
        if when<expire: exhaust=when
    budget=remain//max(1,(day(expire)-day(at)).days)
    trend=dict(at=at,days=days,daily=daily,exhaust=exhaust,expire=expire,
               remaining=remain,quota=quota,samples=len(full),estimated=bool(gaps or x.get('partial')),budget=budget)
    return state,trend
PAYLOAD49
cat > "$stage/agent49.py" <<'PAYLOAD49'
#!/usr/bin/python3 -I
"""One-shot V4.9 monitor. The web process never opens an SSH connection."""
import fcntl,json,math,os,pathlib,re,runpy,stat,sys,time,datetime as dt

Path=pathlib.Path
HERE=Path(__file__).resolve().parent
ROOT=Path('/opt/gpt-link')
D=ROOT/'dual47'
P=Path('/opt/gpt-link-peer47')
C=Path('/var/lib/gpt-link-dual47')
BOARD=C/'board49.json'
PRIMARY=Path('/var/lib/gpt-link-traffic/snapshot.json')
MON=Path('/var/lib/gpt-link-monitor/snapshot.json')
S=HERE/'state'
NAMES=('ChatGPT','Gemini','Claude','YouTube','Google','Runway','可灵 AI')
POL=('accounts','domains','speed','schedule')
TZ=dt.timezone(dt.timedelta(hours=8))

def load(file,limit=131072):
    try:
        st=file.lstat()
        if stat.S_ISREG(st.st_mode) and st.st_size<=limit:
            value=json.loads(file.read_bytes())
            if type(value)==dict: return value
    except (OSError,ValueError,RecursionError): pass
    return {}

def module(name):
    return runpy.run_path(str(HERE/(name+'.py')))

def num(x,maximum,integer=True):
    if type(x)==int and 0<=x<=maximum: return x
    if not integer and type(x)==float and math.isfinite(x) and 0<=x<=maximum:
        return round(x,2)
    return None

def trend(x,at):
    if type(x)!=dict or not x: return None
    when=num(x.get('at'),at+30)
    if not when or at-when>150: return None
    out={}
    for k in ('at','expire','remaining','quota','samples','daily','budget','exhaust'):
        out[k]=num(x.get(k),2**64)
    if (not out['quota'] or out['remaining'] is None or out['remaining']>out['quota'] or
        not out['expire'] or not when<out['expire']<=when+32*86400 or
        out['samples'] is None or out['samples']>7): return None
    if out['exhaust'] and not when<=out['exhaust']<out['expire']: return None
    out['estimated']=x.get('estimated') is not False
    days=x.get('days')
    if type(days)!=list or len(days)>30: return None
    today=dt.datetime.fromtimestamp(when,TZ).date()
    clean=[]
    for row in days:
        if (type(row)!=list or len(row)!=3 or type(row[0])!=str or
                not re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}',row[0]) or
                num(row[1],2**64) is None or type(row[2])!=bool): return None
        try: age=(today-dt.date.fromisoformat(row[0])).days
        except ValueError: return None
        if not 0<=age<30 or (clean and row[0]<=clean[-1][0]): return None
        clean.append(row)
    out['days']=clean
    return out

def safe(x,now):
    # Explicit publication allowlist. No URLs, interface IDs, users, rule text,
    # server addresses or local settings ever go into the web cache.
    if type(x)!=dict or x.get('version')!=49: raise ValueError('schema')
    at=num(x.get('at'),now+30)
    if not at or now-at>180: raise ValueError('expired')
    out={'version':49,'at':at}
    for k in ('cpu','memory','disk','load1'):
        out[k]=num(x.get(k),100000 if k=='load1' else 100,False)
    for k in ('listening','expected','cores','uptime','recovery','probes_at'):
        out[k]=num(x.get(k),at if k in ('recovery','probes_at','uptime') else 65535)
    out['service']=x.get('service') if x.get('service') in (
                'active','inactive','failed','activating') else 'unknown'
    probes=x.get('probes')
    out['probes']={}
    if type(probes)==dict and out.get('probes_at'):
        for name in NAMES:
            raw=probes.get(name)
            if type(raw)!=dict: continue
            rc,code,ms=raw.get('rc'),num(raw.get('code'),599),num(raw.get('ms'),30000)
            if type(rc)!=int or not -1<=rc<=255: continue
            if rc==0 and (not code or code<100 or ms is None): continue
            out['probes'][name]=dict(rc=rc,code=0 if rc else code,ms=None if rc else ms)
    out['trend']=trend(x.get('trend'),at)
    pol=x.get('policy')
    out['policy']={}
    for k in POL:
        v=pol.get(k) if type(pol)==dict else None
        out['policy'][k]=(v if type(v)==str and (v in ('unknown','different','absent','partial') or
                                           re.fullmatch('[a-f0-9]{64}',v)) else 'unknown')
    return out

def sample(role,recover):
    now=int(time.time())
    metrics=module('metrics49')
    store=metrics['save']
    snap={'version':49,'at':now}
    x=load(PRIMARY if role=='main' else P/'state'/'traffic48.json')
    advance=module('trend49')['advance']
    file=S/'history.json'
    state=load(file)
    try:
        seed=load(MON).get('days') if role=='main' and not state else None
        data,snap['trend']=advance(state,x,now,seed)
        store(file,data)
    except Exception:
        print('本机流量样本不可用，暂不预测。',file=sys.stderr)
    try:
        snap.update(metrics['sample'](role,S,now,recover=recover))
    except Exception:
        print('本机健康采样未完成。',file=sys.stderr)
    try:
        snap['policy']=module('policy49')['sample'](role,S,int(time.time()))
    except Exception:
        print('策略暂时无法核对。',file=sys.stderr)
    clean=safe(snap,int(time.time()))
    store(S/'local.json',clean)
    return clean

def label(text):
    if (type(text)!=str or not 1<=len(text)<=48 or not text.isprintable() or
            set(text).intersection('<>#@/?%&=:\\|')): raise ValueError('label')
    return text

def slots(root):
    # Reserved local adapter interface. A future root-owned paired agent may
    # publish {label, sample} atomically. No executable adapters or URL inputs.
    for i in range(3,9):
        slot='%02d'%i
        file=root/(slot+'.json')
        try:
            st=file.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o077: continue
            obj=load(file,24576)
            yield slot,label(obj.get('label')),obj.get('sample')
        except (OSError,ValueError): continue

def visible(slot,name,value):
    return dict({k:v for k,v in value.items() if k not in ('policy','version')},
                id=slot,label=name,offline=False)

def board(one,two,server,paired,now,compare,old,extensions=()):
    out=dict(version=49,at=now,servers=[visible('01','主机',one)],policy={k:'unknown' for k in POL},peer=paired)
    if two:
        out['servers'].append(visible('02',server,two))
        try:
            results=compare(one['policy'],two['policy'])
            for k in POL:
                if results.get(k) in ('match','different','unknown','absent','partial'):
                    out['policy'][k]=results[k]
        except Exception: pass
    else:
        previous={}
        if old.get('peer')==paired:
            for row in old.get('servers',[])[:8]:
                if row.get('id')=='02': previous=row;break
        # Keep a timestamp for the last contact. Never recommend stale results.
        last=num(previous.get('at'),now+30) or 0
        out['servers'].append(dict(id='02',label=server,at=last,offline=True))
    for slot,name,raw in extensions:
        try: out['servers'].append(visible(slot,name,safe(raw,now)))
        except (TypeError,ValueError,OverflowError):
            out['servers'].append(dict(id=slot,label=name,at=0,offline=True))
    return out

def paired_api():
    return runpy.run_path(str(D/'main47.py')),runpy.run_path(str(D/'pull48.py'))

def fetch(api,pair):
    # The same pinned key, peer host key, strict argv and bounded SSH transport
    # as V4.7. The fixed operation reads a small precomputed snapshot only.
    with pair['lock'](D/'lock',fcntl.LOCK_SH):
        ident=pair['identity']()
        if not ident: raise ValueError('pair')
        conf=load(D/'server.json')
        name=label(conf['label'])
    try:
        raw=api['remote'](conf,dict(v=1,op='health49'))
        peer=safe(raw,int(time.time()))
    except Exception: peer=None
    return ident,name,peer

def tick(role,action):
    if action=='check':
        if role=='main':
            api,pair=paired_api()
            if not fetch(api,pair)[2]: raise ValueError('peer')
        print('V4.9 Pro 预检通过。')
        return
    with (S/'worker.lock').open('a') as f:
        fcntl.flock(f,fcntl.LOCK_EX)
        local=sample(role,action=='tick')
        if role=='peer': return
        api,pair=paired_api()
        ident,name,peer=fetch(api,pair)
        if action=='prime' and not peer: raise ValueError('peer')
        out=board(local,peer,name,ident,int(time.time()),module('policy49')['compare'],
                  load(BOARD),slots(HERE/'feeds.d'))
        with pair['lock'](D/'lock',fcntl.LOCK_SH):
            if ident!=pair['identity'](): raise ValueError('pair changed')
            api['save'](BOARD,out,True)
        if not peer: print('副机遥测未更新，V4.8 流量和账号同步独立运行。',file=sys.stderr)

def status(role):
    now=int(time.time())
    cache=load(BOARD if role=='main' else S/'local.json')
    age=now-cache.get('at',0)
    if cache.get('version')!=49 or not -30<=age<=180:
        raise SystemExit('V4.9 Pro 暂无新鲜样本，请检查采集定时器。')
    rows=cache['servers'] if role=='main' else [dict(cache,id='02')]
    print('V4.9 Pro · '+('主机' if role=='main' else '副机')+' · 采样距今 %d 秒'%max(0,age))
    for x in rows:
        if x.get('offline') or now-x.get('at',0)>180:
            print('VPS-'+x['id']+' 监控数据暂未更新')
        else:
            print('VPS-%s · 节点服务 %s · 网站检测 %d 项 · 预测样本 %d 天'%(
                x['id'],x.get('service','unknown'),len(x.get('probes',{})),(x.get('trend') or {}).get('samples',0)))

if __name__=='__main__':
    try:
        os.umask(0o077)
        role,op=sys.argv[1:]
        if os.geteuid()!=0 or role not in ('main','peer'): raise ValueError()
        if op=='status': status(role)
        elif op in ('check','prime','tick'): tick(role,op)
        else: raise ValueError()
    except Exception as exc:
        raise SystemExit('V4.9 采集检查失败，请核对双机时间、定时器及副机版本。'+type(exc).__name__) from None
PAYLOAD49
cat > "$stage/patch49.py" <<'PAYLOAD49'
"""Add a read-only, argument-free operation to the paired forced command."""
from pathlib import Path
import sys
ADD="""        if type(req)==dict and req.get('op')=='health49':
            require(set(req)=={'v','op'} and type(req['v'])==int and req['v']==1)
            trusted()
            path=ROOT/'state'/'pro49'/'state'/'local.json'
            st=path.lstat()
            require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o077 and st.st_size<=24576)
            buf=path.read_bytes()
            require(len(buf)<=24576)
            reply=json.loads(buf,object_pairs_hook=unique)
            require(type(reply)==dict and reply.get('version')==49)
            # Reuse V4.7's bounded response envelope. No commands, arguments,
            # website requests or searches are ever executed by this operation.
            return {'ok':True,'nodes':reply}
"""
def patch(src):
    anchor="        if type(req)==dict and req.get('op')=='report48':"
    if src.count(anchor)!=1 or 'health49' in src: raise ValueError('需要原版 V4.8 副机')
    out=src.replace(anchor,ADD+anchor)
    compile(out,'peer47.py','exec')
    return out
if __name__=='__main__':
    src=Path(sys.argv[2]).read_text()
    (Path(sys.argv[1])/'peer47.py').write_text(patch(src))
PAYLOAD49
cat > "$stage/panel49.py" <<'PAYLOAD49'
"""Patch only the authenticated read-only dashboard and its styles and scripts."""
CSS='''
.pro49{font-variant-numeric:tabular-nums}
.pro49 h2 small{font-size:12px;display:inline-block;vertical-align:middle;margin-left:10px;font-weight:500}
.pro49 small{line-height:1.65}
.pro49 .box49{background:#0e1725;border:1px solid #2b3c51;border-radius:12px;padding:14px;min-width:0}
.pro49 .box49 h3{margin:0 0 9px;color:#96c7ff;font-size:15px}
.pro49 .box49:nth-child(2) h3,.teal49{color:#5eead4}
.blue49{color:#96c7ff}
.pro49 .box49 small{display:block}
.pro49 p{margin:5px 0;font-size:14px;line-height:1.7}
.pro49 table{border-collapse:collapse;width:100%;table-layout:fixed;font-size:15px}
.pro49 td,.pro49 th{font-weight:500;text-align:right;padding:10px 4px;border-bottom:1px solid #29374b}
.pro49 th:first-child{width:26%;text-align:left}
.pro49 thead th{font-size:13px;color:#a7bbd3}
.pro49 thead th:nth-child(2){color:#96c7ff}
.pro49 thead th:nth-child(3){color:#5eead4}
.pro49 .fast49{font-weight:700;background:#153338;color:#86efcf}
.pro49 .fast49::after{content:" · 快";font-size:12px;white-space:nowrap}
.pro49 .grid49{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;margin:10px 0}
.pro49 .gauges49{display:flex;gap:10px;justify-content:space-between;margin:12px 0}
.gauges49 div{flex:1}
.gauges49 progress{width:100%;display:block;margin-top:6px;height:5px}
.gauges49 b{font-size:17px}
.box49:nth-child(2) progress{accent-color:#5eead4}
.pro49 .statusline{font-size:14px}
.pro49 .statusline b{text-align:right}
#plot49{background:#0e1725;padding:12px 14px;border:1px solid #2b3c51;border-radius:12px}
#plot49 select{font-size:14px;margin:0;padding:5px 8px}
#plot49 .statusline{border:0;padding:0 0 6px;flex-wrap:wrap}
#plot49 svg{width:100%;display:block;height:145px;touch-action:pan-y;cursor:crosshair}
#plot49 input{width:100%;display:block;accent-color:#96c7ff;padding:0;cursor:pointer;margin:2px 0 6px}
#plot49 output{display:flex;flex-wrap:wrap;gap:6px 12px;font-size:14px}
#plot49 .axis49{display:flex;justify-content:space-between;margin-bottom:7px}
.pro49 .muted49{color:#9fb4cb}
.bad49{color:#ff9da6!important}
@media(max-width:660px){
 .pro49 .grid49{grid-template-columns:1fr}
 .pro49 table{font-size:13px}
 .pro49 th:first-child{width:24%}
 .pro49 td,.pro49 th{padding:9px 2px}
 .pro49 .fast49::after{content:""}
 .pro49 h2 small{margin-left:6px}
 #plot49{padding:10px}
}
'''

JS=r'''
;(()=>{
 const cur=()=>document.getElementById("plot49");
 if(!cur())return;
 function draw49(day){
  const box=cur();if(!box)return;
  const span=Number(box.querySelector("select").value);
  const svg=box.querySelector("svg"),slider=box.querySelector("input");
  const data=JSON.parse(box.dataset.rows).slice(-span);
  const last=data.length-1;
  if(last<1)return;
  let index=data.findIndex(r=>r[0]===day);
  if(index<0)index=last;
  slider.max=last;slider.value=index;
  const max=Math.max(1,...data.map(r=>Math.max(r[1]?.[0]||0,r[2]?.[0]||0)));
  const x=i=>8+624*i/last;
  const gb=n=>n===null?"无记录":(n[0]/1e9).toFixed(3)+" GB"+(n[1]?" *":"");
  const plot=(tag,attrs)=>{
   const el=document.createElementNS("http://www.w3.org/2000/svg",tag);
   for(const [k,v] of Object.entries(attrs))el.setAttribute(k,v);
   svg.appendChild(el);
  };
  svg.textContent="";
  for(const y of [8,50,92,134])plot("path",{d:"M8 "+y+"H632",stroke:"#263850"});
  let sum=0;
  for(const [key,color] of [[1,"#82baff"],[2,"#5eead4"]]){
   let path="",join=false;
   data.forEach((r,i)=>{
    const value=r[key];if(!value){join=false;return;}
    sum++;
    const y=134-value[0]/max*126;
    path+=(join?"L":"M")+x(i)+" "+y;join=true;
    plot("circle",{cx:x(i),cy:y,r:i===index?5:3,fill:value[1]?"#0e1725":color,stroke:color,"stroke-width":2});
   });
   plot("path",{d:path,stroke:color,fill:"none","stroke-width":2,"vector-effect":"non-scaling-stroke"});
  }
  plot("path",{d:"M"+x(index)+" 2v138",stroke:"#dae7fa","stroke-dasharray":"3 4"});
  box.querySelector(".peak49").textContent=sum?"单日最高 "+(max/1e9).toFixed(3)+" GB":"等待首日数据";
  const date=data[index][0];
  box.dataset.day=date;
  box.querySelector(".axis49 small").textContent=data[0][0].slice(5);
  const cells=box.querySelectorAll("output span");
  cells[0].textContent=date;
  for(const k of [1,2])cells[k].textContent="VPS-0"+k+"  "+gb(data[index][k]);
  slider.setAttribute("aria-valuetext",Array.from(cells,c=>c.textContent).join("，"));
 }
 document.addEventListener("input",e=>{
  const box=cur();if(!box||!box.contains(e.target))return;
  if(e.target.tagName==="INPUT"){
    const rows=JSON.parse(box.dataset.rows).slice(-Number(box.querySelector("select").value));
    draw49(rows[Number(e.target.value)][0]);
  }else draw49(box.dataset.day);
 });
 document.addEventListener("click",e=>{
  const box=cur();if(!box)return;
  const svg=box.querySelector("svg");
  if(!svg.contains(e.target))return;
  const rect=svg.getBoundingClientRect(),rows=JSON.parse(box.dataset.rows).slice(-Number(box.querySelector("select").value));
  const px=((e.clientX-rect.left)/rect.width*640-8)/624;
  draw49(rows[Math.round(Math.max(0,Math.min(1,px))*(rows.length-1))][0]);
 });
 window.swapPlot49=(old,next)=>{
   const box=cur();
   if(!box||!old.contains(box)){old.innerHTML=next.innerHTML;return;}
   const f=box.contains(document.activeElement)?document.activeElement.tagName:null;
   const span=box.querySelector("select").value;
   const slider=box.querySelector("input");
   const day=String(slider.value)===String(slider.max)?null:box.dataset.day;
   old.innerHTML=next.innerHTML;
   if(cur()){
    cur().querySelector("select").value=span;
    draw49(day);
    if(f==="SELECT"||f==="INPUT")cur().querySelector(f.toLowerCase()).focus({preventScroll:true});
   }
 };
 draw49();
})();
'''


BODY=r'''
def low49(q,remaining):
    if q<=0 or remaining*100>30*q: return ''
    level=next(p for p in (5,15,30) if remaining*100<=p*q)
    warning='额度已用完' if not remaining else '剩余额度不超过 '+str(level)+'%'
    return '<small class="'+('bad49' if level==5 else 'warning')+'">'+warning+'，仅提醒，不停用。</small>'

def board49(a):
    import datetime as dt
    now=int(time.time())
    tz=dt.timezone(dt.timedelta(hours=8))
    today=dt.datetime.fromtimestamp(now,tz).date()
    def date(t): return dt.datetime.fromtimestamp(t,tz).strftime('%m-%d %H:%M')
    def valid(x,limit=10**20):
        return type(x) in (int,float) and 0<=x<=limit
    def timestamp(x): return type(x)==int and 0<x<=now+30
    def fresh(x,t=180): return timestamp(x) and now-x<=t
    def obj(x): return x if type(x)==dict else {}
    def gb(x): return f'{x/1e9:,.3f} GB'
    def section(title,body,badge='',warn=False):
        tag='<small class="'+('warning' if warn else 'muted49')+'">'+esc(badge)+'</small>' if badge else ''
        return '<section class="pro49"><h2>'+title+tag+'</h2>'+body+'</section>'
    def pair(label,value,cls=''):
        return '<div class="statusline"><span>'+esc(label)+'</span><b class="'+cls+'">'+esc(value)+'</b></div>'
    def box(key,content):
        return '<div class="box49"><h3>'+names[key]+'</h3>'+content+'</div>'
    board=read48(DUAL47/'board49.json')
    records=board.get('servers')
    servers={'01':{},'02':{}}
    if type(records)==list:
        for row in records[:8]:
            key=obj(row).get('id')
            if type(key)==str and re.fullmatch('0[1-8]',key): servers[key]=row
    traffic48=read48(DUAL47/'traffic48.json')
    # Following a new V4.7 pairing, wait for a matching V4.8 identity.
    # A missing secondary may not inherit the previous server's readings.
    if board.get('peer') and traffic48.get('peer')!=board['peer']:
        servers['02']={}
    names=names48(traffic48)
    for key,x in servers.items():
        label=x.get('label')
        if type(label)==str and label.strip(): names[key]='VPS-'+key+' · '+label[:48]
        names[key]=esc(names.get(key,'VPS-'+key))
    live={k:bool(fresh(board.get('at')) and fresh(x.get('at')) and x.get('offline') is False) for k,x in servers.items()}
    panels=[];issues=0
    for k,x in servers.items():
        at=x.get('at')
        if not live[k]:
            b='<p class="warning">'+('同步中断' if x.get('offline') else '数据已过期' if timestamp(at) else '等待首次采样')+'</p>'
            if timestamp(at): b+='<small>上次采样 '+date(at)+'</small>'
            issues+=1
        else:
            service=x.get('service')
            up,xp=x.get('listening'),x.get('expected')
            count=type(xp)==int and 0<xp<=999 and type(up)==int and 0<=up<=xp
            good=service=='active'
            if not good or not count or up!=xp: issues+=1
            state={'active':'运行中','failed':'失败','inactive':'已停止','activating':'启动中'}.get(str(service),'待核对')
            b=pair('Sing-box',state,'healthy' if good else 'warning')
            b+=pair('本地监听',str(up)+' / '+str(xp) if count else '未确认','healthy' if count and up==xp else 'warning')
            b+='<div class="gauges49">'
            for label,field in [('CPU','cpu'),('内存','memory'),('磁盘','disk')]:
                value=x.get(field)
                b+='<div><small>'+label+'</small>'
                if valid(value,100):
                    b+=f'<b>{value:.1f}%</b><progress aria-label="{label}" max="100" value="{value}"></progress>'
                else: b+='<b>—</b>'
                b+='</div>'
            load,cores,uptime=x.get('load1'),x.get('cores'),x.get('uptime')
            b+='</div><p>1 分钟负载 '+(f'{load:.2f}' if valid(load) else '—')+' · '+(str(cores)+' 核' if type(cores)==int and 1<=cores<=4096 else '核心数未知')+'</p>'
            if type(uptime)==int and 0<=uptime<10**11:
                b+=f'<small>已运行 {uptime//86400} 天 {uptime//3600%24} 时 {uptime//60%60} 分</small>'
            b+='<small>采样 '+date(at)+'</small>'
            if timestamp(x.get('recovery')): b+='<small>上次尝试恢复节点 '+date(x['recovery'])+'</small>'
        panels.append(box(k,b))
    out=section('服务器健康','<div class="grid49">'+''.join(panels)+'</div><small>显示每台服务器的节点服务状态和本机端口监听数。实际连接请用客户端验证。时间均为 UTC+8。</small>',
                str(issues)+' 台待核对' if issues else str(len(servers))+' 台运行中',issues)
    def probe(k,site):
        x=servers[k]
        if not live[k]: return '暂无数据',None
        stamp=x.get('probes_at')
        if not timestamp(stamp): return '待采样',None
        if not fresh(stamp,900): return '已过期',None
        r=obj(obj(x.get('probes')).get(site))
        code,ms,rc=r.get('code'),r.get('ms'),r.get('rc')
        if type(rc)!=int or rc<0: return '待核对',None
        if rc: return {6:'DNS 失败',7:'连接失败',28:'超时',35:'TLS 失败',60:'证书异常'}.get(rc,'请求失败'),None
        if type(code)!=int or not 100<=code<=599: return '无响应',None
        if not 200<=code<400: return 'HTTP '+str(code),None
        if type(ms)!=int or not 0<=ms<=120000: return '无耗时',None
        return str(ms)+' ms'+(' ↗' if code>=300 else ''),ms
    b='<table><thead><tr><th scope="col">服务</th>'
    for k in ('01','02'):
        at=servers[k].get('probes_at')
        b+='<th scope="col">'+names[k]+('<br><small>'+date(at)+'</small>' if timestamp(at) else '')+'</th>'
    b+='</tr></thead><tbody>'
    compared=0
    for site in ('ChatGPT','Gemini','Claude','YouTube','Google','Runway','可灵 AI'):
        row=[probe(k,site) for k in ('01','02')]
        times=[ms for _,ms in row if ms is not None]
        comparable=len(times)==2
        compared+=int(comparable)
        b+='<tr><th scope="row">'+site+'</th>'
        for desc,ms in row:
            fast=comparable and min(times)<max(times) and ms==min(times)
            color='warning' if ms is None else 'fast49' if fast else ''
            b+='<td class="'+color+'">'+desc+'</td>'
        b+='</tr>'
    b+='</tbody></table><p>约每 5 分钟检测一次服务器出口至网站的 HTTPS 响应。绿色为本轮较快的一侧，↗ 表示重定向。</p>'
    b+='<small>仅比较 HTTP 2xx 或 3xx 响应。其他状态码可能与站点限制或请求方式有关。此处不测客户端延迟，也不验证登录或具体功能。</small>'
    out+=section('AI 与网站响应',b,str(compared)+' / 7 可对比')
    history={}; forecasts=[]; risks=0
    for k,x in servers.items():
        t=obj(x.get('trend'))
        days={}
        rows=t.get('days')
        if type(rows)==list:
            for row in rows[-30:]:
                if (type(row)==list and len(row)==3 and type(row[0])==str and
                    type(row[1])==int and valid(row[1]) and type(row[2])==bool):
                    days[row[0]]=row[1:]
        history[k]=days
        exp=t.get('expire')
        count=t.get('samples')
        daily=t.get('daily')
        if not live[k] or not fresh(t.get('at')) or type(exp)!=int or not now<exp<=now+32*86400:
            b='<p class="warning">暂无本期预测，等候最新流量样本。</p>'
        else:
            left=t.get('remaining')
            exhaust=t.get('exhaust')
            forecast=(type(count)==int and 2<=count<=7 and valid(daily))
            if left==0: b='<p class="bad49">本期额度已用完</p>';risks+=1
            elif not forecast: b='<p>积累 2 个完整日后预测</p>'
            elif type(exhaust)==int and now-180<=exhaust<exp:
                b='<p class="warning">预计 '+date(exhaust)+' 用完</p>';risks+=1
            else: b='<p class="healthy">预计可用至 '+date(exp)[:5]+' 刷新</p>'
            if forecast: b+='<small>'+str(count)+' 个完整日平均 '+gb(daily)+'</small>'
            if valid(t.get('budget')): b+='<small>至刷新日均可用 '+gb(t['budget'])+'</small>'
            if t.get('estimated'): b+='<small class="warning">本期计量不完整，预测可能偏高或偏低。</small>'
        forecasts.append(box(k,b))
    chart=[]
    for ago in range(29,-1,-1):
        d=(today-dt.timedelta(days=ago)).isoformat()
        chart.append([d,history['01'].get(d),history['02'].get(d)])
    b='<div class="grid49">'+''.join(forecasts)+'</div>'
    b+='<div id="plot49" data-rows="'+esc(json.dumps(chart,separators=(',',':')))+'">'
    b+='<div class="statusline"><small class="peak49">每日流量</small><select aria-label="显示天数"><option value="7">近 7 天</option><option value="30">近 30 天</option></select></div>'
    b+='<svg role="img" aria-label="主副机每日流量曲线" viewBox="0 0 640 144" preserveAspectRatio="none"></svg><input type="range" aria-label="查看日期" min="0" step="1">'
    b+='<div class="axis49"><small></small><small>今天</small></div><output><span></span><span class="blue49"></span><span class="teal49"></span></output></div>'
    b+='<p>点击曲线或拖动滑块查看两台 VPS 每日出入站总量。空心点和 * 表示当天数据不完整，断开处无记录。</p>'
    b+='<small>按近 7 天内有完整记录的日均用量估算，不含今天。仅供参考，不自动限速或停用。</small>'
    out+=section('流量趋势与预测',b,str(risks)+' 台额度预警' if risks else '7 天 / 30 天',risks)
    if a['role']=='super':
        states={'match':'配置相符','different':'配置不同','unknown':'无法核对','absent':'未发现相关规则','partial':'覆盖范围不确定'}
        b='<p>'+names['01']+' · '+names['02']+'</p>';issues=0
        for field,title in [('accounts','受管账号'),('domains','域名规则'),('speed','出口限速'),('schedule','使用时段')]:
            state=str(obj(board.get('policy')).get(field)) if live['01'] and live['02'] else 'unknown'
            if state!='match': issues+=1
            b+=pair(title,states.get(state,states['unknown']),'healthy' if state=='match' else 'bad49' if state=='different' else 'warning')
        b+='<p>只读核对双机受管账号、域名配置、出口网卡 tc 限速和节点 IPv4 TCP 端口的防火墙时段规则。</p>'
        b+='<small>未检测到规则时仍可能有其他限制。配置相符不能保证所有连接都受控。</small>'
        out+=section('双机策略核对',b,str(issues)+' 项待核对' if issues else '4 项相符',issues)
    return out

def safe49(a):
    try: return board49(a)
    except (TypeError,ValueError,KeyError,OSError,AttributeError,OverflowError,RecursionError):
        return '<section class="pro49"><h2>服务器健康</h2><p>统计暂不可用，稍后会自动重试。</p></section>'

'''


def patch(src):
    def once(a,b):
        nonlocal src
        if src.count(a)!=1: raise ValueError('不兼容的 V4.8 面板，已停止升级')
        src=src.replace(a,b,1)
    once('私人共享网络 · V4.8 双机统计','私人共享网络 · V4.9 Pro')
    once('            if not stale and remain<=q/5:\n                b+=\'<small class="error">\'+(\'额度已用完\' if not remain else \'剩余额度不超过 20%\')+\'，仅提醒，不停用。</small>\'','            if not stale: b+=low49(q,remain)')
    once('if(old.innerHTML!==newer.innerHTML)old.innerHTML=newer.innerHTML;',
         'if(old.innerHTML!==newer.innerHTML){if(window.swapPlot49)window.swapPlot49(old,newer);else old.innerHTML=newer.innerHTML;}')
    once('def _live46(a):\n    return \'<div id="live-monitor">\'+_fold46(monitor_panel()+',
         BODY+'\nSTYLE+='+repr(CSS)+'\nJS+='+repr(JS)+'\ndef _live46(a):\n    return \'<div id="live-monitor">\'+_fold46(safe49(a)+monitor_panel()+')
    if 'if left<=20:' in src: once('if left<=20:','if left<=30:')
    compile(src,'panel.py','exec')
    return src

def verify(code,stage):
    import pathlib,tempfile,json,time,types
    m=types.ModuleType('ui49')
    exec(compile(code,'panel.py','exec'),m.__dict__)
    with tempfile.TemporaryDirectory(dir=stage) as tmp:
        m.DUAL47=pathlib.Path(tmp)
        p=m.DUAL47/'board49.json'
        now=int(time.time())
        node=dict(at=now,offline=False,service='active',listening=3,expected=3,cpu=0,
                  probes_at=now,trend=dict(at=now,expire=now+600,samples=3,daily=10**9,exhaust=now+300))
        p.write_text(json.dumps(dict(at=now,servers=[dict(node,id='01',label='<b>'),dict(node,id='02',label='Sample',probes={'Claude':dict(ms=42,rc=0,code=200)})],policy=dict(accounts='match'))))
        for role in ('super','manager','user'):
            b=m._fold46(m.board49(dict(role=role)))
            assert ('双机策略核对' in b)==(role=='super')
            assert '<b>' not in b.split('<h3>')[1].split('</h3>')[0]
            assert '42 ms' in b and '用完' in b and '0.0%' in b and 'plot49' in b
            assert 'class="fold46" open' not in b
        assert '5%' in m.low49(100,5) and not m.low49(100,31)
        p.write_text('bad')
        assert '等待首次采样' in m.board49({'role':'user'})

if __name__=='__main__':
    import pathlib,sys
    stage=pathlib.Path(sys.argv[1])
    code=patch(pathlib.Path(sys.argv[2]).read_text())
    verify(code,stage)
    (stage/'candidate.py').write_text(code)
PAYLOAD49
"$PY" -I - "$stage" <<'PY'
import pathlib,sys,runpy
for f in pathlib.Path(sys.argv[1]).glob('*.py'):
    compile(f.read_bytes(),f.name,'exec')
    runpy.run_path(str(f))
PY
if [[ $role == main ]]; then
 "$PY" -I "$stage/panel49.py" "$stage" "$D/candidate.py"
 "$PY" -I "$stage/agent49.py" main check || fail '请先在副机升级 V4.9 Pro，确认近 3 分钟内有采样，再升级主机'
else
 "$PY" -I "$stage/patch49.py" "$stage" "$P/peer47.py"
fi
[[ $action != --check ]] || { echo '主程序未更改。';exit; }
mkdir -m 0700 "$R"
changed=1
mkdir -m 0700 "$B" "$R/state" "$R/feeds.d"
for f in "${programs[@]}"; do install -m 0600 "$stage/$f" "$R/$f"; done
cp -p -- "$B48/after.sha256" "$B/after.sha256"
if [[ $role == main ]]; then
 cp -p -- "$D/"{candidate.py,verified.sha256} "$B/"
 cat >"$R/feeds.d/README.txt" <<'FEEDS'
V4.9 Pro 本机只读监控接口
主机可读取 03.json 至 08.json。每台一个文件，必须 root 所有、权限 0600，不接受软链接。
对象格式为 {"label":"服务器显示名","sample":{...}}。sample 使用与 state/local.json 同样的字段，
version 为 49，at 为真实采样的 Unix 秒。可选数据包括 cpu、memory、disk、load1、cores、uptime、
service、listening、expected、trend。不要写入域名日志、凭据或原始配置。超过 180 秒视为失联。
请由可信的本地适配程序将临时文件原子替换为目标文件。系统不会从 JSON 读取命令或网址。
此接口仅显示扩展机器的健康与预测。账号、域名策略、双机曲线和订阅仍针对 VPS-01 和 VPS-02。
FEEDS
else
 cp -p -- "$P/peer47.py" "$B/"
fi
(cd "$B" && sha256sum *.py *.sha256 > "$stage/before.sha256")
install -m 0600 "$stage/before.sha256" "$B/before.sha256"
check_backup
echo '正在采集本机健康和网站响应数据，首次采样可能需要几十秒。'
"$PY" -I "$R/agent49.py" "$role" prime
validate48
changed=2
if [[ $role == peer ]]; then
 place "$stage/peer47.py" "$P/peer47.py" 0755
 publish_manifest "$P/peer47.py"
 printf '{"v":1,"op":"health49"}\n' | runuser -u gptlink47 -- /usr/bin/sudo -n -- "$P/peer47.py" |
   "$PY" -I -c 'import json,sys;x=json.load(sys.stdin);assert x["ok"] and x["nodes"]["version"]==49' || fail '副机健康数据读取自检未通过'
 printf '{"v":1,"op":"report48","since":0}\n' | runuser -u gptlink47 -- /usr/bin/sudo -n -- "$P/peer47.py" |
   "$PY" -I -c 'import json,sys;x=json.load(sys.stdin);assert x["ok"] and x["traffic"]["quota"]>0 and x["visits"]["status"]=="off"' || fail 'V4.8 流量自检未通过'
else
 cmp -s "$ROOT/panel.py" "$B/candidate.py" || fail '原面板发生了变化'
 place "$stage/candidate.py" "$D/candidate.py" 0600
 (cd "$D" && sha256sum original.py candidate.py main47.py links47.py) > "$stage/verified.sha256"
 place "$stage/verified.sha256" "$D/verified.sha256" 0600
 place "$D/candidate.py" "$ROOT/panel.py" 0755
 publish_manifest "$D/candidate.py" "$D/verified.sha256"
 panel_start || fail '更新后的面板没有通过健康检查'
fi
validate48
timer
files=("$U/$T.service" "$U/$T.timer")
for f in "${programs[@]}"; do files+=("$R/$f"); done
sha256sum "${files[@]}" >"$R/installed.sha256"
touch "$R/enabled"
show
changed=0
if [[ $role == peer ]]; then
 echo 'GPT-link V4.9 Pro 副机升级完成。现在可以升级主机。'
else
 echo 'GPT-link V4.9 Pro 主机升级完成。请重新登录原面板查看新功能。'
fi
echo '使用 bash /root/v49.sh status 检查状态。需要回滚时先主机后副机执行 bash /root/v49.sh --rollback。'
