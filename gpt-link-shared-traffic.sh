#!/usr/bin/env bash
# GPT-link: shared, informational monthly VPS traffic pool. No quota enforcement.
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
D=/opt/gpt-link
S=/var/lib/gpt-link-traffic
P=$D/panel.py
fail(){ printf '错误：%s\n' "$*" >&2; exit 1; }
[[ $EUID == 0 ]] || fail '请使用 root。'
[[ -f $P && ! -L $P && $(stat -c %u "$P") == 0 && -d $D/backups && -f $D/node-ip ]] || fail '未找到原 GPT-link 安装。'
[[ -f /var/lib/gpt-link/accounts.sqlite3 ]] || fail '账号数据库不存在。'
systemctl is-active --quiet gpt-link.service || fail '面板未运行。'
[[ $(curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:8443/health) == ok ]] || fail '面板健康检查失败。'
for f in "$S" "$D/traffic.py" /usr/local/bin/gpt-traffic /etc/systemd/system/gpt-link-traffic.service /etc/systemd/system/gpt-link-traffic.timer; do
  [[ ! -e $f && ! -L $f ]] || fail "已有流量模块：$f；停止以保护历史数据。"
done
addr=$(cat "$D/node-ip")
iface=$(ip -o -4 addr show | awk -v wanted="$addr" '{split($4,a,"/"); if(a[1]==wanted)print $2}' | sort -u)
[[ $iface =~ ^[A-Za-z0-9_.-]+$ && $iface != lo && -r /sys/class/net/$iface/statistics/rx_bytes && -r /sys/class/net/$iface/statistics/tx_bytes ]] || fail '无法唯一确定公网网卡。'
printf '公网网卡：%s；共享1500GB；每月16日 UTC+8 重置；仅展示，不封禁。\n' "$iface"
stage=$(mktemp -d "$D/.shared-traffic.XXXXXX")
backup=
changed=0
cleanup(){
  rc=$?
  trap - EXIT
  if (( changed )); then
    printf '安装验证失败，恢复原面板及移除本次新增模块。\n' >&2
    systemctl disable --now gpt-link-traffic.timer >/dev/null 2>&1 || true
    systemctl stop gpt-link-traffic.service || true
    install -m 0755 "$backup/panel.py" "$P" || rc=1
    rm -f "$D/traffic.py" /usr/local/bin/gpt-traffic /etc/systemd/system/gpt-link-traffic.service /etc/systemd/system/gpt-link-traffic.timer
    rm -rf -- "$S"
    systemctl daemon-reload || rc=1
    systemctl restart gpt-link.service || rc=1
    systemctl start gpt-link-tunnel.service || rc=1
  fi
  rm -rf -- "$stage"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cat > "$stage/traffic.py" <<'PY'
#!/usr/bin/python3
import datetime as dt, fcntl, json, os, pathlib, sys, tempfile, time
D=pathlib.Path('/var/lib/gpt-link-traffic')
TZ=dt.timezone(dt.timedelta(hours=8))
QUOTA=1500000000000
FIRST=dt.date(2026,12,16)
def next16(d):
    return dt.date(d.year+(d.month==12),d.month%12+1,16)
def period(ts):
    today=dt.datetime.fromtimestamp(ts,TZ).date()
    if today<FIRST: raise ValueError('服务器时间早于首次统计周期')
    start=today.replace(day=16)
    if today.day<16:
        start=(start-dt.timedelta(days=16)).replace(day=16)
    end=next16(start)
    expire=int(dt.datetime.combine(end,dt.time(),TZ).timestamp())
    return start.isoformat(),end.isoformat(),expire
def advance(prev,now,boot,idx,rx,tx):
    start,end,expire=period(now)
    if prev is None:
        up=down=0
        observed=now
        gaps=0
        partial=dt.datetime.fromtimestamp(now,TZ).date().isoformat()!=start or dt.datetime.fromtimestamp(now,TZ).time()!=dt.time()
    else:
        if now<prev['at']: raise ValueError('服务器时间回退；保留上次统计')
        same=prev['boot']==boot and prev['idx']==idx
        continuous=same and rx>=prev['last_rx'] and tx>=prev['last_tx']
        d_rx=rx-prev['last_rx'] if same and rx>=prev['last_rx'] else rx
        d_tx=tx-prev['last_tx'] if same and tx>=prev['last_tx'] else tx
        gap=int(not continuous or now-prev['at']>120)
        if prev['start']!=start:
            # Across the reset boundary, assign the last sample interval to the new cycle.
            # If sampling was unavailable for a long interval, show that uncertainty.
            if period(prev['at'])[1]!=start: gap=1
            up,down=d_tx,d_rx
            observed=now
            gaps=gap
            partial=bool(gap)
        else:
            up=prev['up']+d_tx; down=prev['down']+d_rx
            observed=prev['observed']; gaps=prev['gaps']+gap
            partial=prev['partial']
    return dict(start=start,end=end,expire=expire,quota=QUOTA,up=up,down=down,
                last_rx=rx,last_tx=tx,at=now,boot=boot,idx=idx,observed=observed,gaps=gaps,partial=partial)
def write(path,data):
    fd,tmp=tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd,'w') as f:
            json.dump(data,f,separators=(',',':')); f.write('\n'); f.flush(); os.fsync(f.fileno())
        os.chmod(tmp,0o644); os.replace(tmp,path)
        fd=os.open(path.parent,os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
def selftest():
    def ts(y,m,d,h=0,mi=0,sec=0): return int(dt.datetime(y,m,d,h,mi,sec,tzinfo=TZ).timestamp())
    a=advance(None,ts(2026,12,16,9),'a',2,100,200)
    assert a['up']==a['down']==0 and a['partial'] and a['end']=='2027-01-16'
    a=advance(a,ts(2026,12,16,9,0,30),'a',2,140,250)
    assert (a['up'],a['down'])==(50,40)
    a=advance(a,ts(2026,12,16,9,1),'b',2,5,7)
    assert (a['up'],a['down'],a['gaps'])==(57,45,1)
    a=advance(None,ts(2027,1,15,23,59,30),'b',2,100,100)
    a=advance(a,ts(2027,1,16),'b',2,110,120)
    assert (a['up'],a['down'],a['start'],a['end'])==(20,10,'2027-01-16','2027-02-16')
    assert period(ts(2028,2,29))[:2]==('2028-02-16','2028-03-16')
    print('月度重置、跨年、闰年、重启及增量统计自检通过。')
def main():
    if sys.argv[1:]==['selftest']: selftest(); return
    if sys.argv[1:]==['show']:
        print((D/'snapshot.json').read_text().strip()); return
    iface=(D/'interface').read_text().strip()
    if not iface or iface=='lo' or '/' in iface: raise ValueError('invalid interface')
    p=pathlib.Path('/sys/class/net')/iface
    with (D/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        path=D/'snapshot.json'
        prev=json.loads(path.read_text()) if path.exists() else None
        boot=pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        idx=int((p/'ifindex').read_text())
        rx=int((p/'statistics/rx_bytes').read_text()); tx=int((p/'statistics/tx_bytes').read_text())
        if min(rx,tx)<0: raise ValueError('invalid counters')
        write(path,advance(prev,int(time.time()),boot,idx,rx,tx))
if __name__=='__main__': main()
PY
python3 -I "$stage/traffic.py" selftest
cat > "$stage/panel-patch.py" <<'PY'
import pathlib,sys
src,dst=sys.argv[1:]
s=pathlib.Path(src).read_text()
def replace(old,new):
    global s
    if s.count(old)!=1: raise SystemExit('面板版本不匹配：'+old[:80])
    s=s.replace(old,new,1)
helpers=r'''
# Global informational pool; independent of account and authorization.
def shared_traffic():
    import datetime as dt
    try:
        x=json.loads(pathlib.Path('/var/lib/gpt-link-traffic/snapshot.json').read_text())
        if x['quota']!=1500000000000 or min(x['up'],x['down'])<0 or not x['start'] or not x['end']:
            return None
        now=time.time()
        if not (0<=now-x['at']<=120 and now<x['expire']): return None
        return x
    except (OSError,ValueError,KeyError,TypeError):
        return None
def shared_traffic_header():
    x=shared_traffic()
    if x is None: return None
    return 'upload={up}; download={down}; total={quota}; expire={expire}'.format(**x)
def shared_traffic_panel():
    import datetime as dt
    x=shared_traffic()
    if x is None:
        return '<section><h2>服务器共享流量</h2><p>统计暂不可用，请刷新页面。所有用户共享1.5 TB，每月16日刷新。</p></section>'
    tz=dt.timezone(dt.timedelta(hours=8))
    today=dt.datetime.now(tz).date()
    left=max(0,(dt.date.fromisoformat(x['end'])-today).days-1)
    used=x['up']+x['down']; remain=max(0,x['quota']-used)
    def gb(n): return f'{n/1000000000:,.3f} GB'
    pct=min(100,100*used/x['quota'])
    b='<section><h2>服务器共享流量</h2><p>所有账号共享 · 每月16日刷新 · 仅供参考</p>'
    b+='<div class="time">'+esc(gb(remain))+'</div><p>剩余流量 / 1,500 GB（1.5 TB）</p>'
    b+='<progress max="100" value="'+str(pct)+'" style="width:100%"></progress>'
    b+='<p>已用 '+esc(gb(used))+' · 服务器出站 '+esc(gb(x['up']))+' · 入站 '+esc(gb(x['down']))+'</p>'
    b+='<h2>剩余 '+str(left)+' 天</h2><p>本期开始 '+esc(x['start'])+' · 下次刷新 '+esc(x['end'])+' 00:00 (UTC+8)</p>'
    b+='<small>统计更新 '+esc(dt.datetime.fromtimestamp(x['at'],tz).strftime('%Y-%m-%d %H:%M:%S'))+' · 入站及出站合计，与云厂商计费可能不同。今日计为已使用一天。</small>'
    if x['partial']: b+='<p><small>首期从采集启用时开始，之前的用量未计入。</small></p>'
    if x['gaps']: b+='<p><small>本期有采集间断或网卡计数器重置，统计可能存在偏差。</small></p>'
    if remain==0: b+='<p class="error">共享额度已用完（仅提示，不限制节点）。</p>'
    return b+'</section>'
'''
replace('def dashboard(s,a,csrf,msg):',helpers+'\ndef dashboard(s,a,csrf,msg):')
replace("    b='<section><p>'+esc(n)+' · '+ROLES[a['role']]", "    b=shared_traffic_panel()+'<section><p>'+esc(n)+' · '+ROLES[a['role']]")
replace("def send(self,code,body=b'',ctype='text/html; charset=utf-8',cookie=None,location=None):","def send(self,code,body=b'',ctype='text/html; charset=utf-8',cookie=None,location=None,userinfo=None):")
replace("        if cookie: self.send_header('Set-Cookie',cookie)","        if userinfo: self.send_header('Subscription-Userinfo',userinfo)\n        if cookie: self.send_header('Set-Cookie',cookie)")
replace("return self.send(200,payload.encode(),'text/plain; charset=utf-8') if payload else self.send(404,b'Expired or invalid','text/plain')","return self.send(200,payload.encode(),'text/plain; charset=utf-8',userinfo=shared_traffic_header()) if payload else self.send(404,b'Expired or invalid','text/plain')")
compile(s,src,'exec')
pathlib.Path(dst).write_text(s)
PY
python3 -I "$stage/panel-patch.py" "$P" "$stage/panel.py"
cat > "$stage/traffic.service" <<'UNIT'
[Unit]
Description=GPT-link shared VPS traffic sampler
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I /opt/gpt-link/traffic.py
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/gpt-link-traffic
UNIT
cat > "$stage/traffic.timer" <<'UNIT'
[Unit]
Description=Sample GPT-link shared traffic every 30 seconds
[Timer]
OnBootSec=5s
OnUnitActiveSec=30s
AccuracySec=1s
Unit=gpt-link-traffic.service
[Install]
WantedBy=timers.target
UNIT
cat > "$stage/gpt-traffic" <<'CMD'
#!/bin/bash
set -eu
exec /usr/bin/python3 -I /opt/gpt-link/traffic.py show
CMD
bash -n "$stage/gpt-traffic"
backup=$(mktemp -d "$D/backups/shared-traffic.XXXXXX")
cp -p "$P" "$backup/panel.py"
changed=1
install -d -m 0755 "$S"
printf '%s\n' "$iface" > "$S/interface"
chmod 0644 "$S/interface"
install -m 0755 "$stage/traffic.py" "$D/traffic.py"
install -m 0755 "$stage/gpt-traffic" /usr/local/bin/gpt-traffic
install -m 0644 "$stage/traffic.service" /etc/systemd/system/gpt-link-traffic.service
install -m 0644 "$stage/traffic.timer" /etc/systemd/system/gpt-link-traffic.timer
systemctl daemon-reload
systemctl start gpt-link-traffic.service
runuser -u gpt-link -- /usr/bin/python3 -I "$D/traffic.py" show >/dev/null
systemctl enable --now gpt-link-traffic.timer
install -m 0755 "$stage/panel.py" "$P"
systemctl restart gpt-link.service
systemctl start gpt-link-tunnel.service
for ((i=0;i<20;i++)); do
  if [[ $(curl --noproxy '*' -fsS --max-time 2 http://127.0.0.1:8443/health 2>/dev/null || true) == ok ]]; then break; fi
  sleep 1
done
[[ $(curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:8443/health) == ok ]] || fail '面板健康检查失败。'
systemctl is-active --quiet gpt-link-traffic.timer || fail '采集定时器未运行。'
changed=0
printf '\n共享流量模块已安装。原面板备份：%s\n' "$backup"
printf '不收费、不自动停用、不更改账号额度。首次采集前的历史流量无法补算。网页重新登录即可查看。\n'
/usr/local/bin/gpt-traffic
/usr/local/bin/gpt-url || printf '公网暂未验证，请检查 gpt-status。\n'
