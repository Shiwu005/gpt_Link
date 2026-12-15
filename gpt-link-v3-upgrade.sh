#!/usr/bin/env bash
# GPT-link V3.0: incremental monitoring, UI, backup and conservative recovery.
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
D=/opt/gpt-link
M=/var/lib/gpt-link-monitor
P=$D/panel.py
fail(){ printf '错误：%s\n' "$*" >&2; exit 1; }
[[ $EUID == 0 ]] || fail '请使用 root。'
[[ -f $P && ! -L $P && $(stat -c %u "$P") == 0 && -d $D/backups ]] || fail '原面板不存在。'
[[ -f /var/lib/gpt-link/accounts.sqlite3 && -f /var/lib/gpt-link-traffic/snapshot.json && -f /var/lib/gpt-link-traffic/interface && -f $D/region.json ]] || fail '请先完成共享流量和地区升级。'
[[ $(curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:8443/health) == ok ]] || fail '面板健康检查失败。'
for f in "$M" "$D/monitor.py" /usr/local/bin/gpt-monitor /etc/systemd/system/gpt-link-monitor.service /etc/systemd/system/gpt-link-monitor.timer; do
  [[ ! -e $f && ! -L $f ]] || fail "已有监控模块：$f，停止覆盖。"
done
stage=$(mktemp -d "$D/.v3-stage.XXXXXX")
backup=
changed=0
cleanup(){
  rc=$?
  trap - EXIT
  if (( changed )); then
    echo '安装验证失败，恢复原面板。' >&2
    systemctl disable --now gpt-link-monitor.timer >/dev/null 2>&1 || true
    systemctl stop gpt-link-monitor.service || true
    install -m 0755 "$backup/panel.py" "$P" || rc=1
    rm -f "$D/monitor.py" /usr/local/bin/gpt-monitor /etc/systemd/system/gpt-link-monitor.service /etc/systemd/system/gpt-link-monitor.timer
    # Retain any backup files produced; never delete user data.
    systemctl daemon-reload || rc=1
    systemctl restart gpt-link.service || rc=1
    systemctl start gpt-link-tunnel.service || rc=1
    echo "原面板备份：$backup；新增监控目录如有残留，请先核对再重试。" >&2
  fi
  rm -rf "$stage"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cat > "$stage/monitor.py" <<'PY'
#!/usr/bin/python3
import datetime as dt, fcntl, json, os, pathlib, re, shutil, sqlite3, subprocess, sys, tempfile, time
D=pathlib.Path('/var/lib/gpt-link-monitor')
ROOT=pathlib.Path('/opt/gpt-link')
T=pathlib.Path('/var/lib/gpt-link-traffic')
TZ=dt.timezone(dt.timedelta(hours=8))
UNITS=('gpt-link.service','gpt-link-tunnel.service','sing-box.service','gpt-link-traffic.timer')
def read(p): return pathlib.Path(p).read_text()
def load(p,default=None):
    try: return json.loads(read(p))
    except (OSError,ValueError): return default
def atomic(p,x,mode=0o644):
    fd,tmp=tempfile.mkstemp(dir=p.parent)
    try:
        with os.fdopen(fd,'w') as f:
            json.dump(x,f,ensure_ascii=False,separators=(',',':')); f.flush(); os.fsync(f.fileno())
        os.chmod(tmp,mode); os.replace(tmp,p)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
def cmd(args,timeout=8):
    try: return subprocess.run(args,capture_output=True,text=True,timeout=timeout,check=False)
    except (OSError,subprocess.TimeoutExpired): return None
def state(unit):
    r=cmd(['systemctl','show','-p','ActiveState','--value',unit])
    return r.stdout.strip() if r and r.returncode==0 else 'unknown'
def cpu():
    v=list(map(int,read('/proc/stat').splitlines()[0].split()[1:9]))
    return [sum(v),v[3]+v[4]]
def cpu_pct(a,b):
    total=b[0]-a[0]; idle=b[1]-a[1]
    return round(100*(total-idle)/total,1) if total>0 and 0<=idle<=total else None
def speed(old,new):
    if not old or old['boot']!=new['boot'] or old['iface']!=new['iface'] or old['idx']!=new['idx']: return None,None
    elapsed=new['mono']-old['mono']
    if not 1<=elapsed<=120 or new['rx']<old['rx'] or new['tx']<old['tx']: return None,None
    return round((new['tx']-old['tx'])/elapsed),round((new['rx']-old['rx'])/elapsed)
def history(prev,rows,new):
    # Use the existing monthly accumulator. New observations are assigned to
    # the day of the sample; never fabricate missing earlier days.
    rows=dict(rows)
    day=dt.datetime.fromtimestamp(new['at'],TZ).date().isoformat()
    if prev and new['at']>prev['at']:
        if prev['start']==new['start']:
            up=new['up']-prev['up']; down=new['down']-prev['down']
        else:
            up=new['up']; down=new['down']
        if min(up,down)>=0:
            row=rows.get(day,{'up':0,'down':0,'partial':False})
            row['up']+=up; row['down']+=down
            row['partial']=bool(row['partial'] or new['at']-prev['at']>120 or new.get('gaps',0)>prev.get('gaps',0) or dt.datetime.fromtimestamp(prev['at'],TZ).date().isoformat()!=day)
            rows[day]=row
    if day not in rows: rows[day]={'up':0,'down':0,'partial':True}
    cutoff=(dt.date.fromisoformat(day)-dt.timedelta(days=62)).isoformat()
    return {k:v for k,v in rows.items() if k>=cutoff}
def listeners():
    # Only report local TCP listening status, not end-to-end availability.
    p=cmd(['ss','-H','-ltnp'])
    ports=set()
    if p and p.returncode==0:
        for line in p.stdout.splitlines():
            parts=line.split()
            if len(parts)>=5 and '"sing-box"' in line:
                port=parts[3].rsplit(':',1)[-1]
                if port.isdigit(): ports.add(int(port))
    known=p is not None and p.returncode==0
    cfg=load('/opt/sing-box/config.json',{})
    out=[]
    for item in cfg.get('inbounds',[]):
        tag=item.get('tag',''); port=item.get('listen_port')
        if re.fullmatch(r'(?:vless-(?:reality|grpcr)|trojan-reality|vmess-ws)(?:-warp)?',tag) and isinstance(port,int):
            out.append({'tag':tag,'listening':(port in ports) if known else None})
    return out
def backup(day):
    root=D/'backups'; root.mkdir(mode=0o700,exist_ok=True)
    final=root/day
    if final.exists(): return True
    tmp=pathlib.Path(tempfile.mkdtemp(prefix='.backup-',dir=root))
    try:
        source=sqlite3.connect('file:/var/lib/gpt-link/accounts.sqlite3?mode=ro',uri=True,timeout=5)
        target=sqlite3.connect(tmp/'accounts.sqlite3')
        try:
            source.backup(target)
            if target.execute('PRAGMA quick_check').fetchone()[0]!='ok': raise RuntimeError('database check failed')
        finally: target.close(); source.close()
        files=[(ROOT/'panel.py','panel.py'),(ROOT/'node.py','node.py'),(ROOT/'tunnel.py','tunnel.py'),(ROOT/'region.json','region.json'),(ROOT/'node-ip','node-ip'),(ROOT/'ngrok-domain','ngrok-domain'),(ROOT/'ngrok-agent.yml','ngrok-agent.yml'),(pathlib.Path('/opt/sing-box/config.json'),'sing-box.json'),(T/'snapshot.json','traffic-snapshot.json'),(T/'interface','traffic-interface'),(D/'state.json','monitor-state.json')]
        for source,name in files:
            if source.is_file() and not source.is_symlink(): shutil.copyfile(source,tmp/name)
        for f in tmp.iterdir(): f.chmod(0o600)
        os.replace(tmp,final)
        backups=sorted(p for p in root.iterdir() if p.is_dir() and not p.is_symlink() and re.fullmatch(r'\d{4}-\d{2}-\d{2}',p.name))
        for p in backups[:-7]: shutil.rmtree(p)
        return True
    finally:
        if tmp.exists(): shutil.rmtree(tmp)
def recover(status,attempts,now):
    # Do not override a manually stopped panel or inactive service.
    # Native systemd restart is preferred. Retry failed units at most once/15 min.
    if status['gpt-link.service'] not in ('active','failed'): return attempts
    for unit in ('gpt-link.service','gpt-link-tunnel.service','sing-box.service'):
        if status[unit]!='failed' or now-attempts.get(unit,0)<900: continue
        if unit!='gpt-link.service' and status['gpt-link.service']!='active': continue
        attempts[unit]=now
        # Persist cooldown before trying the action.
        atomic(D/'recovery.json',attempts,0o600)
        cmd(['systemctl','reset-failed',unit])
        r=cmd(['systemctl','start','--no-block',unit])
        print('Recovery attempt: '+unit+' '+('queued' if r and r.returncode==0 else 'not queued'),flush=True)
    return attempts
def tests():
    a=dict(boot='a',iface='eth0',idx=2,mono=10,rx=100,tx=200)
    b=dict(a,mono=40,rx=400,tx=800)
    assert speed(a,b)==(20,10)
    assert speed(a,dict(b,boot='b'))==(None,None)
    assert cpu_pct([100,50],[200,75])==75
    x=dict(start='2026-12-16',at=1797440000,up=10,down=20,gaps=0)
    y=dict(x,at=x['at']+30,up=40,down=60)
    rows=history(x,{},y)
    assert sum(r['up'] for r in rows.values())==30
    assert sum(r['down'] for r in rows.values())==40
    assert history(y,rows,y)==rows
    print('CPU、网速、每日流量增量及去重自检通过。')
def main():
    if sys.argv[1:]==['selftest']: tests(); return
    if sys.argv[1:]==['show']: print(read(D/'snapshot.json')); return
    if sys.argv[1:]: raise ValueError('invalid arguments')
    with (D/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        now=int(time.time()); mono=time.monotonic()
        old=load(D/'state.json',{})
        iface=read(T/'interface').strip()
        if not re.fullmatch(r'[A-Za-z0-9_.-]+',iface) or iface=='lo': raise ValueError('invalid interface')
        p=pathlib.Path('/sys/class/net')/iface
        net=dict(iface=iface,boot=read('/proc/sys/kernel/random/boot_id').strip(),idx=int(read(p/'ifindex')),mono=mono,rx=int(read(p/'statistics/rx_bytes')),tx=int(read(p/'statistics/tx_bytes')))
        up,down=speed(old.get('net'),net)
        current=cpu(); usage=cpu_pct(old['cpu'],current) if old.get('cpu') and old.get('net',{}).get('boot')==net['boot'] else None
        mem={line.split(':')[0]:int(line.split()[1]) for line in read('/proc/meminfo').splitlines() if line.startswith(('MemTotal:','MemAvailable:'))}
        memory=round(100*(1-mem['MemAvailable']/mem['MemTotal']),1)
        disk=shutil.disk_usage('/')
        status={unit:state(unit) for unit in UNITS}
        rows=old.get('days',{}); traffic=load(T/'snapshot.json')
        last=old.get('traffic')
        if traffic and 0<=now-traffic['at']<=120 and (not last or traffic['at']>=last['at']):
            rows=history(last,rows,traffic); last=traffic
        saved=dict(net=net,cpu=current,days=rows,traffic=last)
        atomic(D/'state.json',saved,0o600)
        day=dt.datetime.fromtimestamp(now,TZ).date().isoformat()
        attempts=load(D/'recovery.json',{})
        recover(status,attempts,now)
        try: ok=backup(day)
        except Exception as e: print('Backup error: '+type(e).__name__,file=sys.stderr); ok=False
        nodes=listeners()
        atomic(D/'snapshot.json',dict(at=now,cpu=usage,memory=memory,disk=round(100*disk.used/disk.total,1),uptime=int(float(read('/proc/uptime').split()[0])),up=up,down=down,services=status,nodes=nodes,days=rows,backup=ok))
if __name__=='__main__': main()
PY
python3 -I "$stage/monitor.py" selftest
cat > "$stage/patch.py" <<'PY'
import ast,pathlib,sys
src,dst=sys.argv[1:]
s=pathlib.Path(src).read_text()
def replace(old,new):
    global s
    if s.count(old)!=1: raise SystemExit('面板版本不匹配：'+old[:90])
    s=s.replace(old,new,1)
if 'def shared_traffic_panel():' not in s or 'def region_payload(payload,region=None):' not in s or 'def monitor_panel():' in s: raise SystemExit('需要原共享流量与地区模块')
helpers=r'''
def monitor_panel():
    import datetime as dt
    try:
        x=json.loads(pathlib.Path('/var/lib/gpt-link-monitor/snapshot.json').read_text())
        if not 0<=time.time()-x['at']<=150: raise ValueError('stale')
    except (OSError,ValueError,KeyError,TypeError):
        return '<section><h2>服务器监控</h2><p>监控数据暂不可用，稍后刷新。</p></section>'
    def metric(name,value):
        return '<div class="metric"><small>'+esc(name)+'</small><strong>'+esc(value)+'</strong></div>'
    def pct(v): return '采集中' if v is None else f'{v:.1f}%'
    def rate(v): return '采集中' if v is None else f'{v/1000000:.2f} MB/s'
    try:
        region=json.loads(pathlib.Path('/opt/gpt-link/region.json').read_text())
        location=region['flag']+' '+region['name']
    except (OSError,ValueError,KeyError,TypeError): location='地区未知'
    b='<section class="monitor"><h2>'+esc(location)+'</h2><p>服务器监控 · 30秒采样</p><div class="metric-grid">'
    for name,value in [('实时上传',rate(x['up'])),('实时下载',rate(x['down'])),('CPU',pct(x['cpu'])),('内存',pct(x['memory'])),('硬盘',pct(x['disk'])),('运行时间',str(x['uptime']//86400)+'天 '+str(x['uptime']//3600%24)+'小时')]:
        b+=metric(name,value)
    b+='</div><h3>近7天流量</h3>'
    today=dt.datetime.now(dt.timezone(dt.timedelta(hours=8))).date()
    days=[(today-dt.timedelta(days=i)).isoformat() for i in range(6,-1,-1)]
    rows=x['days']; peak=max([1]+[rows[d]['up']+rows[d]['down'] for d in days if d in rows])
    for d in days:
        r=rows.get(d)
        if r is None: b+='<div class="daily"><span>'+esc(d[5:])+'</span><small>无记录</small></div>'; continue
        n=r['up']+r['down']
        b+='<div class="daily"><span>'+esc(d[5:])+'</span><progress max="100" value="'+str(100*n/peak)+'"></progress><small>'+esc(f'{n/1e9:.3f} GB')+(' *' if r['partial'] else '')+'</small></div>'
    b+='<small>自V3启用后记录；* 表示不完整或跨日采样。</small><h3>服务与节点</h3>'
    labels={'gpt-link.service':'管理面板','gpt-link-tunnel.service':'公网隧道','sing-box.service':'Sing-Box','gpt-link-traffic.timer':'流量采集'}
    for key,label in labels.items():
        status=x['services'].get(key,'unknown')
        b+='<div class="statusline"><span>'+esc(label)+'</span><span class="'+('healthy' if status=='active' else 'warning')+'">'+('运行中' if status=='active' else esc(status))+'</span></div>'
    for n in x['nodes']:
        v=n['listening']; b+='<div class="statusline"><span>'+esc(n['tag'])+'</span><span class="'+('healthy' if v is True else 'warning')+'">'+('本地监听' if v is True else '未监听' if v is False else '未知')+'</span></div>'
    b+='<small>监听状态不代表客户端连接或 WARP 出口一定可用。</small>'
    b+='<p>今日自动备份：'+('完成' if x['backup'] else '待完成 / 失败')+'</p>'
    traffic=shared_traffic()
    if traffic:
        left=max(0,traffic['quota']-traffic['up']-traffic['down'])/traffic['quota']*100
        if left<=20: b+='<p class="error">共享流量预警：剩余 '+esc(f'{left:.1f}%')+'，仅提醒，不停用。</p>'
    b+='<small>更新 '+esc(dt.datetime.fromtimestamp(x['at'],dt.timezone(dt.timedelta(hours=8))).strftime('%H:%M:%S'))+' (UTC+8)</small></section>'
    return b
'''
replace('def dashboard(s,a,csrf,msg):',helpers+'\ndef dashboard(s,a,csrf,msg):')
replace("b=shared_traffic_panel()+'<section><p>'","b='<div id=\"live-monitor\">'+shared_traffic_panel()+monitor_panel()+'</div>'+'<section><p>'")
# Existing authenticated routes and origin protection stay unchanged.
replace("        if path=='/app.js': return self.send(200,JS.encode(),'application/javascript; charset=utf-8')","        if path=='/app.js': return self.send(200,JS.encode(),'application/javascript; charset=utf-8')\n        if path=='/monitor':\n            a,_=s.auth(self.token())\n            if not a: return self.send(403,b'Invalid session','text/plain')\n            return self.send(200,(shared_traffic_panel()+monitor_panel()).encode())")
replace("        if userinfo: self.send_header('Subscription-Userinfo',userinfo)","        if userinfo: self.send_header('Subscription-Userinfo',userinfo)\n        if code==200 and re.fullmatch(r'/sub/[0-9a-f]{64}/sub\\.txt',urlsplit(self.path).path):\n            self.send_header('profile-title','GPT-link')\n            self.send_header('Content-Disposition','inline; filename=\"GPT-link.txt\"')")
replace('<h1>GPT-link</h1><p>独立授权 · 限时订阅管理</p>','<h1>GPT-LINK PRO</h1><p>私人共享网络 · V3.0</p>')
# Append CSS and JS instead of replacing previous policy, UI logic or countdown.
marker='\ndef esc(v):'
if s.count(marker)!=1: raise SystemExit('style insertion point not found')
css=r'''
body{background:#0b1019;color:#e7edf6;padding:16px}main{max-width:840px;margin:2vh auto}h1{letter-spacing:1px;color:#f1f5f9}section{background:#151e2e;border-color:#29364a;box-shadow:0 8px 24px #0002}h2{font-size:19px}h3{font-size:15px;margin:20px 0 10px;color:#cbd5e1}button{border-radius:10px;background:#2563eb}button.danger{background:#963c48}.time{color:#60a5fa;font-size:clamp(26px,6vw,40px)}progress{height:9px;accent-color:#60a5fa}.metric-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}.metric{background:#0e1725;border:1px solid #29364a;border-radius:12px;padding:13px;overflow-wrap:anywhere}.metric strong{display:block;font-size:20px;margin-top:5px;color:#e2e8f0}.daily,.statusline{display:flex;gap:10px;align-items:center;justify-content:space-between;padding:7px 0;border-bottom:1px solid #263244}.daily progress{flex:1;min-width:40px}.daily small{min-width:80px;text-align:right}.healthy{color:#34d399}.warning{color:#fbbf24}.statusline span:first-child{overflow-wrap:anywhere}.monitor{overflow:hidden}@media(max-width:380px){body{padding:10px}section{padding:13px}.metric{padding:10px}.metric strong{font-size:17px}}
'''
js=r'''
(()=>{const target=document.getElementById("live-monitor");if(!target)return;let running=false;async function refresh(){if(running||document.hidden)return;running=true;try{const response=await fetch("/monitor",{credentials:"same-origin",cache:"no-store"});if(response.ok)target.innerHTML=await response.text();}catch(e){}finally{running=false;}}setInterval(refresh,30000);document.addEventListener("visibilitychange",refresh);})();
'''
# Existing CSP default-src 'none' requires an explicit same-origin connect-src.
replace("script-src 'self'; style-src 'unsafe-inline'; form-action 'self'","script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; form-action 'self'")
s=s.replace(marker,'\nSTYLE+='+repr(css)+'\nJS+='+repr(js)+marker,1)
compile(s,src,'exec')
tree=ast.parse(s)
fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='monitor_panel')
assert fn and "hmac.compare_digest(csrf,f.get('csrf',''))" in s and "self.headers.get('Origin')!=origin()" in s
pathlib.Path(dst).write_text(s)
print('面板语法、原安全校验、监控插入点及订阅响应头自检通过。')
PY
python3 -I "$stage/patch.py" "$P" "$stage/panel.py"
cat > "$stage/monitor.service" <<'UNIT'
[Unit]
Description=GPT-link monitoring, backup and bounded recovery
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I /opt/gpt-link/monitor.py
UMask=0077
TimeoutStartSec=120
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/gpt-link-monitor
UNIT
cat > "$stage/monitor.timer" <<'UNIT'
[Unit]
Description=Sample GPT-link server every 30 seconds
[Timer]
OnBootSec=15s
OnUnitActiveSec=30s
AccuracySec=1s
Unit=gpt-link-monitor.service
[Install]
WantedBy=timers.target
UNIT
cat > "$stage/gpt-monitor" <<'CMD'
#!/bin/bash
set -eu
exec /usr/bin/python3 -I /opt/gpt-link/monitor.py show
CMD
bash -n "$stage/gpt-monitor"
backup=$(mktemp -d "$D/backups/v3.XXXXXX")
cp -p "$P" "$backup/panel.py"
changed=1
install -d -m 0755 "$M"
install -m 0755 "$stage/monitor.py" "$D/monitor.py"
install -m 0755 "$stage/gpt-monitor" /usr/local/bin/gpt-monitor
install -m 0644 "$stage/monitor.service" /etc/systemd/system/gpt-link-monitor.service
install -m 0644 "$stage/monitor.timer" /etc/systemd/system/gpt-link-monitor.timer
systemctl daemon-reload
systemctl start gpt-link-monitor.service
runuser -u gpt-link -- /usr/bin/python3 -I "$D/monitor.py" show >/dev/null
python3 -I - "$M/snapshot.json" <<'PY'
import json,sys,time
x=json.load(open(sys.argv[1]))
assert 0<=time.time()-x['at']<120 and 'nodes' in x and 'days' in x and 'services' in x
assert x['backup'], 'initial backup failed'
PY
install -m 0755 "$stage/panel.py" "$P"
systemctl restart gpt-link.service
systemctl start gpt-link-tunnel.service
for ((i=0;i<20;i++)); do
    [[ $(curl --noproxy '*' -fsS --max-time 2 http://127.0.0.1:8443/health 2>/dev/null || true) == ok ]] && break
    sleep 1
done
[[ $(curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:8443/health) == ok ]] || fail '升级后健康检查失败。'
url=$(cat /run/gpt-link-tunnel/url)
[[ $url =~ ^https://[a-z0-9-]+\.ngrok-free\.(dev|app)$ ]] || fail '固定域名未就绪。'
host=$(printf '%s' "$url" | cut -c9-)
body=$(curl --noproxy '*' -fsS --max-time 5 -H "Host: $host" http://127.0.0.1:8443/admin/)
[[ $body == *'GPT-LINK PRO'* ]] || fail '新版登录页未生效。'
code=$(curl --noproxy '*' -sS --max-time 5 -o /dev/null -w '%{http_code}' -H "Host: $host" http://127.0.0.1:8443/monitor)
[[ $code == 403 ]] || fail '监控认证校验失败。'
systemctl enable --now gpt-link-monitor.timer
systemctl is-active --quiet gpt-link-monitor.timer || fail '监控定时器未运行。'
changed=0
printf '\nGPT-link V3.0 升级成功；原面板备份：%s\n' "$backup"
printf '原账号、共享流量、城市标签、域名及60秒机制保留。面板重启后需重新登录。\n'
printf '每日备份目录：%s/backups（含敏感配置，仅root可访问）。\n' "$M"
/usr/local/bin/gpt-url || printf '公网暂未验证，请检查 gpt-status。\n'
