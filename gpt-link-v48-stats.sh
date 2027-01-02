#!/usr/bin/env bash
# GPT-link 4.8. For a paired V4.7 installation, run on VPS-02 then VPS-01.
# To start from V4.6 and a separate working secondary: main, peer, connect.
# status | sync | --check | --rollback | quota GB | prior GB | install [interface]
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
unset CDPATH PYTHONPATH PYTHONHOME
fail(){ echo "已停止 · $*" >&2; exit 1; }
[[ $EUID == 0 ]] || fail '请在服务器 root 终端执行'
[[ $# -le 2 ]] || fail '命令参数过多'
action=${1:-install}
ROOT=/opt/gpt-link
D=$ROOT/dual47
A=/var/lib/gpt-link-audit46
C=/var/lib/gpt-link-dual47
P=/opt/gpt-link-peer47
U=/etc/systemd/system
PY=/usr/bin/python3
[[ -x $PY && -d /run/systemd/system ]] || fail '需要带 Python 3.8+ 和 systemd 的 Linux'
"$PY" -I -c 'import sys;sys.exit(sys.version_info<(3,8))' || fail '请检查 Python 版本'
trusted(){
 [[ -e $1 && ! -L $1 && $(stat -c %u "$1") == 0 ]] && (( (8#$(stat -c %a "$1") & 022) == 0 ))
}
absent(){ [[ ! -e $1 && ! -L $1 ]] || fail "已存在，保留原状 $1"; }
place(){
 local tmp
 tmp=$(mktemp "$(dirname "$2")/.swap48.XXXXXXXX") || return 1
 install -m "$3" -- "$1" "$tmp" && mv -fT -- "$tmp" "$2"
}
panel_ok(){
 local n
 for n in {1..20}; do
    if [[ $(curl -q --noproxy '*' --proxy '' -fsS --max-time 2 http://127.0.0.1:8443/health 2>/dev/null || true) == ok ]]; then return 0; fi
    sleep 1
 done
 return 1
}
panel_start(){
 systemctl restart gpt-link.service && systemctl start gpt-link-tunnel.service &&
 panel_ok && systemctl is-active --quiet gpt-link-tunnel.service
}
install_timer(){
 local calendar path condition
 if [[ $role == peer ]]; then
    calendar='10,40';path="$P/report48.py sample"; condition="$P/state/prepared"
 else
    calendar=23;path="$D/pull48.py";condition="$D/active"
 fi
 cat >"$stage/$T.service" <<EOF
[Unit]
Description=GPT-link V4.8 $T
ConditionPathExists=$condition
After=network-online.target sing-box.service
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I $path
UMask=0077
PrivateTmp=true
Nice=10
TimeoutStartSec=50
LimitCORE=0
EOF
 cat >"$stage/$T.timer" <<EOF
[Unit]
Description=GPT-link V4.8 $T schedule
[Timer]
OnCalendar=*-*-* *:*:$calendar
AccuracySec=1s
Unit=$T.service
[Install]
WantedBy=timers.target
EOF
 for f in service timer; do place "$stage/$T.$f" "$U/$T.$f" 0644; done
 systemctl daemon-reload
 systemctl enable --now "$T.timer"
 systemctl is-active --quiet "$T.timer"
}
undo(){
 local problem=0
 if [[ -e $U/$T.timer ]]; then
   systemctl disable --now "$T.timer" >/dev/null 2>&1 || return 1
 fi
 if [[ -e $U/$T.service ]]; then
   systemctl stop "$T.service" >/dev/null 2>&1 || return 1
 fi
 if [[ $role == peer ]]; then
   place "$B/peer47.py" "$P/peer47.py" 0755 || return 1
   rm -f "$P/report48.py" || return 1
 else
   # Remove only the peer scope. Preserve VPS-01's settings and records.
   if [[ -f $D/pull48.py ]]; then
     "$PY" -I -c 'import runpy,sys;runpy.run_path(sys.argv[1])["unpair48"]()' "$B/guard48.py" || return 1
   fi
   place "$B/main47.py" "$D/main47.py" 0600 || return 1
   place "$B/guard46.py" "$ROOT/guard46.py" 0755 || return 1
   place "$B/candidate.py" "$D/candidate.py" 0600 || return 1
   place "$B/verified.sha256" "$D/verified.sha256" 0600 || return 1
   if [[ -e $D/active ]] || ! cmp -s "$ROOT/panel.py" "$D/original.py"; then
     place "$B/candidate.py" "$ROOT/panel.py" 0755 || return 1
   fi
   panel_start || problem=1
   rm -f "$D/pull48.py" "$D/merge48.py" || return 1
 fi
 rm -f -- "$U/$T.service" "$U/$T.timer" || return 1
 systemctl daemon-reload || return 1
 ((problem==0)) || return 1
 mv -T -- "$B" "$B.restored.$(date +%s%N)" || return 1
}
stage=$(mktemp -d /run/gpt-link48.XXXXXXXX)
changed=0
finish(){
 local rc=$?
 trap - EXIT INT TERM
 set +e
 if ((changed)); then
    if undo; then echo '已退回 V4.7。' >&2
    else
       if [[ $role == main ]]; then systemctl start gpt-link.service; fi
       echo "恢复未完成，请检查原文件备份 $B" >&2
    fi
    rc=1
 fi
 rm -rf -- "$stage"
 exit "$rc"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
# Only explicit pairing commands invoke the previously published installer.
case "$action" in
 main|peer|connect)
   [[ $# == 1 ]] || fail '配对步骤不接受其他参数'
   if [[ $action == main && -e $D/active ]]; then fail '已配对，请先在新机、再在旧机直接运行本脚本，无需 main'; fi
   url=https://raw.githubusercontent.com/Shiwu005/gpt_Link/42560de035666a9b70c7bcf1536e89b4007f6fb4/gpt-link-v47-dual.sh
   hash=375001b8953d39bc17b679962458d82d39dc9d0c4256ec6af98f63b43aa790f2
   curl -q -fsSL --retry 3 --max-time 90 -o "$stage/pair.sh" "$url"
   echo "$hash  $stage/pair.sh" | sha256sum -c --status - || fail '配对脚本未通过校验'
   if [[ $action == peer ]]; then
     bash "$stage/pair.sh" peer >"$stage/peer.out" || { cat "$stage/peer.out"; fail 'V4.7 配对准备失败'; }
   else
     bash "$stage/pair.sh" "$action"
     [[ $action != main ]] || exit 0
   fi
   initial=$action
   action=install
   ;;
 install|--check|--rollback|status|sync|prior|quota) ;;
 *) fail '可用命令为 install / status / sync / --check / --rollback / quota GB / prior GB';;
esac
exec 9>/run/gpt-link-dual47.lock
flock -n 9 || fail '另一项安装或配对尚未结束'
if trusted "$D" && trusted "$D/prepared"; then
 role=main
 B=$D/v48.base
 T=gpt-link-reports48
 for f in "$ROOT" "$D/main47.py" "$ROOT/panel.py" "$ROOT/guard46.py" "$D/verified.sha256" "$D/candidate.py" "$A" "$C"; do
    trusted "$f" || fail "主机目录或版本异常 $f"
 done
 [[ $# -le 1 ]] || fail '主机不可指定副机参数'
elif trusted "$P" && trusted "$P/state/prepared"; then
 role=peer
 B=$P/state/v48.base
 T=gpt-link-counters48
 for f in "$P/state" "$P/peer47.py"; do trusted "$f" || fail "副机权限异常 $f"; done
else
 fail '未发现 V4.7。尚未配对时，请依次在旧机运行本脚本 main、新机运行本脚本 peer、旧机运行本脚本 connect。'
fi
verify(){
 trusted "$B/before.sha256" && trusted "$B/after.sha256" &&
 sha256sum -c --status "$B/before.sha256" && sha256sum -c --status "$B/after.sha256" || fail '升级文件有变化，未覆盖'
 if [[ $role == main ]]; then
    cmp -s "$ROOT/panel.py" "$D/candidate.py" || { [[ ! -e $D/active ]] && cmp -s "$ROOT/panel.py" "$D/original.py"; } || fail '面板曾被修改'
 fi
}
show(){
 systemctl is-active --quiet "$T.timer" || fail 'V4.8 定时器未运行'
 if [[ $role == main ]]; then
   "$PY" -I "$D/pull48.py" status
 else
   "$PY" -I - "$P/state/traffic48.json" <<'PY'
import json,sys,pathlib,time
x=json.loads(pathlib.Path(sys.argv[1]).read_text())
print('VPS-02 · 网卡 %s · 额度 %.3f GB · 本期已计 %.3f GB · 已补录 %.3f GB'%(
 x['iface'],x['quota']/1e9,(x['prior']+x['up']+x['down'])/1e9,x['prior']/1e9))
if not 0<=time.time()-x['at']<=150: sys.exit('副机采样已过期，请检查定时器。')
if x['partial']: print('本期从首次采样开始，安装前的用量暂未计入。')
PY
   if [[ -e $stage/peer.out ]]; then echo 'B 公钥 · 请完整复制下一行到旧机 connect'; tail -1 "$stage/peer.out"; fi
 fi
}
if trusted "$B"; then
 verify
 case "$action" in
   --rollback)
     if [[ $role == main ]]; then
        echo '将恢复 V4.7 面板，清除面板中的 VPS-02 域名记录及副机流量缓存。'
        systemctl stop gpt-link.service
     fi
     if ! undo; then
        if [[ $role == main ]]; then systemctl start gpt-link.service || true; fi
        fail "未能完整回滚，请检查 $B"
     fi
     echo '已恢复 V4.7，原账号与订阅配对保留。';exit;;
   quota|prior)
     [[ $role == peer && $# == 2 ]] || fail '请在副机执行 quota GB 或 prior GB'
     "$PY" -I "$P/report48.py" "$action" "$2";;
   sync)
     if [[ $role == peer ]]; then "$PY" -I "$P/report48.py" sample
     else "$PY" -I "$D/pull48.py"; fi;;
   *) echo '已安装 GPT-link V4.8。';;
 esac
 show;exit
fi
[[ $action == install || $action == --check ]] || fail '本机尚未安装 V4.8'
for f in "$B" "$U/$T."{service,timer}; do absent "$f"; done

cat > "$stage/report48.py" <<'PAYLOAD48'
#!/usr/bin/python3 -I
"""Peer-only. Local network counters and scoped domain summaries over SSH."""
import datetime as dt, fcntl, hashlib, ipaddress, json, os, pathlib, re, stat, subprocess, sys, tempfile, time

D=pathlib.Path('/opt/gpt-link-peer47/state')
NET=pathlib.Path('/sys/class/net')
BOOT=pathlib.Path('/proc/sys/kernel/random/boot_id')
TZ=dt.timezone(dt.timedelta(hours=8))
PUBLIC='start end expire quota up down at observed partial gaps prior'.split()
GB=10**9

def check(ok):
    if not ok: raise ValueError('invalid peer state or arguments')

def period(now):
    start=dt.datetime.fromtimestamp(now,TZ).date()
    if start.day<16: start-=dt.timedelta(days=16)
    start=start.replace(day=16)
    end=(start+dt.timedelta(days=31)).replace(day=16)
    return start.isoformat(),end.isoformat(),int(dt.datetime.combine(end,dt.time(),TZ).timestamp())

def advance(old,now,iface,boot,idx,rx,tx):
    start,end,expire=period(now)
    quota=1500*GB
    prior=up=down=gaps=0
    observed=now
    partial=dt.datetime.fromtimestamp(now,TZ).isoformat()[:19]!=start+'T00:00:00'
    if old is not None:
        check(now>=old['at'] and old['iface']==iface)
        quota=old['quota']
        same=old['boot']==boot and old['idx']==idx
        gap=int(not same or rx<old['last_rx'] or tx<old['last_tx'] or now-old['at']>120)
        dx=rx-old['last_rx'] if same and rx>=old['last_rx'] else rx
        dy=tx-old['last_tx'] if same and tx>=old['last_tx'] else tx
        if old['start']==start:
            up=old['up']+dy
            down=old['down']+dx
            prior=old['prior']
            observed=old['observed']
            partial=old['partial']
            gaps=old['gaps']+gap
        else:
            # As on the primary, assign a short boundary interval to the new
            # cycle. A long outage cannot reliably be split between periods.
            if not gap: up,down=dy,dx
            partial=bool(gap)
            gaps=gap
    return dict(start=start,end=end,expire=expire,quota=quota,up=up,down=down,
                at=now,observed=observed,gaps=gaps,partial=partial,prior=prior,
                iface=iface,idx=idx,boot=boot,last_rx=rx,last_tx=tx)

def gb(s):
    check(re.fullmatch(r'[0-9]{1,10}(?:\.[0-9]{1,9})?',s))
    whole,_,frac=s.partition('.')
    amount=int(whole)*GB+int(frac.ljust(9,'0'))
    check(amount<=10**18)
    return amount

def detect():
    # Inspect the kernel's default route. No packet or external query.
    p=subprocess.run(['ip','-4','route','show','default'],check=True,capture_output=True,
        timeout=3,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
    names=set(re.findall(r'\bdev\s+(\S+)',p.stdout.decode('ascii')))
    if len(names)!=1 or re.match(r'^(?:wg|warp|tun|tap|veth|docker|tailscale|br-)',next(iter(names))):
        raise ValueError('ambiguous route')
    return next(iter(names))

def write(path,data):
    fd,tmp=tempfile.mkstemp(dir=path.parent,prefix='.traffic48-')
    try:
        with os.fdopen(fd,'w') as f:
            json.dump(data,f,separators=(',',':'))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp,path)
        fd=os.open(path.parent,os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def sample(args):
    check(len(args) in (1,2) and (args[0]=='sample' or (len(args)==2 and args[0] in ('quota','prior'))))
    path=D/'traffic48.json'
    with (D/'traffic48.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        old=json.loads(path.read_text()) if path.exists() else None
        iface=args[1] if args[0]=='sample' and len(args)==2 else old['iface'] if old else detect()
        check(re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}',iface) and iface!='lo')
        p=NET/iface
        boot=BOOT.read_text().strip()
        idx=int((p/'ifindex').read_text())
        rx=int((p/'statistics/rx_bytes').read_text())
        tx=int((p/'statistics/tx_bytes').read_text())
        check(idx>0 and min(rx,tx)>=0)
        state=advance(old,int(time.time()),iface,boot,idx,rx,tx)
        if args[0]=='quota':
            state['quota']=gb(args[1])
            check(state['quota']>0)
        if args[0]=='prior':
            # Replace, do not add cumulatively. Applies only to this cycle.
            state['prior']=gb(args[1])
            state['partial']=False
        write(path,state)

def snapshot():
    try:
        state=json.loads((D/'traffic48.json').read_text())
        return {k:state[k] for k in PUBLIC}
    except (OSError,ValueError,KeyError,TypeError):
        return None

MAX_ROWS=750
MAX_LINES=5000
LOOKBACK=900
UNIT='sing-box.service'

# SagerNet/sing-box v1.12.0 and v1.13.0: log/{log,format}.go and
# protocol/{vless,vmess,trojan}/inbound.go. Bind identity and destination
# ONLY within the same named inbound message, never by time, IP or log ID.
ANSI = re.compile(r'\x1b\[[0-9;]{0,24}m')
INFO = re.compile(r'(?:[+-]\d{4} \d{4}-\d\d-\d\d \d\d:\d\d:\d\d )?INFO(?:\[\d{4,15}\])? ', re.ASCII)
TRACE_ID = re.compile(r'(?:\[\d{1,10} (?:\d{1,9}ms|\d{1,2}\.\d{1,2}s|\d{1,10}m\d{1,2}s)\] )?', re.ASCII)
UID = r'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}'
DEST = re.compile(r'(?:vless\[vless-(?:reality|grpcr)|vmess\[vmess-ws|trojan\[trojan-reality)'
                  r'(?:-warp)?\]: \[gptpeer47-(' + UID + r')\] inbound (?:packet )?connection to '
                  r'([^ ]{1,254}):([0-9]{1,5})')
DOMAIN = re.compile(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?')
SENSITIVE = re.compile(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}|[a-f0-9]{32}|(?:^|\.)(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?:\.|$)')


def hostname(value):
    if not isinstance(value, str) or not value.isascii():
        return None
    host = value.lower()
    if host.endswith('.'):
        host = host[:-1]
    if not 3 <= len(host) <= 253 or not DOMAIN.fullmatch(host):
        return None
    if host.endswith(('.local', '.internal', '.localhost', '.invalid', '.test',
                      '.example', '.onion', '.home.arpa', '.in-addr.arpa', '.ip6.arpa')):
        return None
    return None if SENSITIVE.search(host) else host


def parse(msg, flags, allowed):
    # journalctl -o json represents ANSI-bearing binary fields as byte arrays.
    if isinstance(msg, list) and len(msg) <= 1024 and all(type(x) is int and 0 <= x <= 127 for x in msg):
        msg = bytes(msg).decode('ascii')
    if not isinstance(msg, str) or not msg.isascii() or len(msg) > 1024:
        return None
    prefix, sep, body = msg.partition('inbound/')
    # Only remove color codes in the logger prefix, never from an address.
    prefix = ANSI.sub('', prefix)
    info = INFO.match(prefix)
    if not info:
        return None
    flags.add('info')
    if not sep or not TRACE_ID.fullmatch(prefix[info.end():]):
        return None
    result = DEST.fullmatch(body)
    if not result or not 1 <= int(result[3]) <= 65535:
        if 'connection to ' in body:
            flags.add('unattributed')
        return None
    key = hashlib.sha256(result[1].encode('ascii')).hexdigest()
    tag = body.partition('[')[2].partition(']')[0]
    if key not in allowed.get(tag, set()):
        return None
    host = hostname(result[2])
    if not host:
        try:
            ipaddress.ip_address(result[2].strip('[]'))
            flags.add('ip-only')
        except ValueError:
            flags.add('unattributed')
        return None
    return key, host


def journal(start, end):
    # --output=json always includes __REALTIME_TIMESTAMP. stdout transport
    # includes the service's stderr. No raw messages in error logs.
    command = ['/usr/bin/journalctl', '--boot=0', '--quiet', '--no-pager', '--output=json',
               '--output-fields=MESSAGE,_SYSTEMD_UNIT,_TRANSPORT,_LINE_BREAK',
               '--since=@' + str(start), '--until=@' + str(end), '-n', str(MAX_LINES + 1),
               '_SYSTEMD_UNIT=' + UNIT, '_TRANSPORT=stdout']
    return subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          check=True, timeout=6, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}).stdout.splitlines()


def allowed_users():
    try:
        state=json.loads((D/'owned.json').read_text())
        now=time.clock_gettime(time.CLOCK_BOOTTIME)
        if (state.get('pending') or state['boot']!=BOOT.read_text().strip()
                or not 0<state['until']-now<=300):
            return {}
        allowed={}
        for tag,users in state['active']['users'].items():
            for entry in users:
                m=re.fullmatch(r'gptpeer47-('+UID+r')',entry['name'])
                if m and entry.get('uuid',entry.get('password'))==m[1]:
                    allowed.setdefault(tag,set()).add(hashlib.sha256(m[1].encode('ascii')).hexdigest())
        return allowed
    except (OSError,ValueError,KeyError,TypeError,AttributeError):
        return {}

def visits(since,now):
    def result(status,reason='',rows=None):
        return dict(at=now,status=status,reason=reason,rows=rows or [])
    if not since: return result('off')
    if since>=now: return result('unavailable','clock')
    allowed=allowed_users()
    if not allowed: return result('unavailable','no-lease')
    start=max(since,now-LOOKBACK)
    try:
        lines=journal(start,now)
    except (OSError,subprocess.SubprocessError):
        return result('unavailable','journal-error')
    limited=start>since or len(lines)>MAX_LINES
    records={}
    flags=set()
    for line in lines[-MAX_LINES:]:
        try:
            event=json.loads(line)
            if (event.get('_SYSTEMD_UNIT')!=UNIT or event.get('_TRANSPORT')!='stdout'
                    or '_LINE_BREAK' in event):
                continue
            at=int(event['__REALTIME_TIMESTAMP'])//1000000
            if not start<=at<now: continue
            flags.add('journal')
            if event.get('MESSAGE') is None:
                limited=True
                continue
            key=parse(event['MESSAGE'],flags,allowed)
            if key:
                first,last=records.get(key,(at,at))
                records[key]=min(first,at),max(last,at)
        except (ValueError,TypeError,KeyError,AttributeError,OverflowError,RecursionError):
            limited=True
    # Read the atomic ownership manifest again in case the lease was
    # withdrawn or changed while the journal was being queried.
    if allowed_users()!=allowed: return result('unavailable','no-lease')
    rows=[[key,host,first,last] for (key,host),(first,last) in records.items()]
    rows.sort(key=lambda r:r[3],reverse=True)
    if limited or len(rows)>MAX_ROWS: return result('partial','limited',rows[:MAX_ROWS])
    if rows: return result('ok','',rows)
    reason=('no-journal' if 'journal' not in flags else 'no-info' if 'info' not in flags
            else 'ip-only' if 'ip-only' in flags else 'unattributed' if 'unattributed' in flags else 'no-match')
    return result('empty',reason)

def report(req):
    check(type(req)==dict and set(req)=={'op','v','since'} and type(req['v'])==int
          and req['v']==1 and req['op']=='report48' and type(req['since'])==int
          and 0<=req['since']<10**10)
    now=int(time.time())
    out=dict(v=1,ok=True,traffic=snapshot(),visits=visits(req['since'],now))
    check(len(json.dumps(out,separators=(',',':')))<350000)
    return out

if __name__=='__main__':
    os.umask(0o077)
    try:
        st=D.lstat()
        check(os.geteuid()==0 and stat.S_ISDIR(st.st_mode) and st.st_uid==0 and not st.st_mode&0o077)
        sample(sys.argv[1:])
    except Exception as e:
        raise SystemExit('副机流量采样失败，请检查默认网卡、时间、数据目录和命令参数。'+type(e).__name__) from None
PAYLOAD48
cat > "$stage/pull48.py" <<'PAYLOAD48'
#!/usr/bin/python3 -I
"""Root-only one-shot pull. No traffic or account data in service logs."""
import contextlib,fcntl,hashlib,json,os,pathlib,runpy,sys,time
D=pathlib.Path('/opt/gpt-link/dual47')
C=pathlib.Path('/var/lib/gpt-link-dual47')
A=pathlib.Path('/var/lib/gpt-link-audit46')
TRAFFIC=C/'traffic48.json'
VISITS=A/'visits48.json'
SETTINGS=A/'settings.json'

@contextlib.contextmanager
def lock(path,mode=fcntl.LOCK_EX):
    with path.open('a') as f:
        fcntl.flock(f,mode)
        yield

def read(path):
    try:
        obj=json.loads(path.read_text())
        if type(obj)==dict: return obj
    except (FileNotFoundError,ValueError): pass
    return {}

def sha(uid):
    return hashlib.sha256(uid.encode('ascii')).hexdigest()

def users(api):
    ids,_=api['source']()
    key=(D/'seed').read_bytes()
    if len(key)!=32: raise ValueError()
    return {sha(api['peer_id'](key,uid)):sha(uid) for uid in ids}

def identity():
    active=D/'active'
    if not active.exists(): return None
    return hashlib.sha256((D/'known_hosts').read_bytes()+b'\0'+(D/'server.json').read_bytes()
                   +str(active.stat().st_ctime_ns).encode()).hexdigest()

def consent():
    obj=read(SETTINGS)
    a,b=obj.get('since'),obj.get('peer_since')
    epoch=obj.get('epoch48')
    if (type(a)==int and type(b)==int and 0<a<=b and type(epoch)==str and len(epoch)==32):
        return b,epoch
    return 0,None

def collect(api,merge):
    # Never block account sync or a user's disable/clear request on SSH.
    with lock(D/'lock',fcntl.LOCK_SH):
        paired=identity()
        if not paired: return False
        server=read(D/'server.json')
        label=server['label']
        with lock(A/'lock',fcntl.LOCK_SH):
            since,epoch=consent()
            previous=read(VISITS) if since else {}
    if previous.get('peer')!=paired or previous.get('since')!=since: previous={}
    cursor=previous.get('read_to',0)
    now=int(time.time())
    start=max(since,cursor-2) if type(cursor)==int and 0<cursor<=now else since
    lookup={}
    if since and since<now:
        try: lookup=users(api)
        except Exception: pass
    if not lookup or consent()!=(since,epoch): start=0
    try:
        result=api['remote'](server,dict(op='report48',v=1,since=start))
    except Exception:
        result=None
    now=int(time.time())
    try:
        value=merge['traffic'](result.get('traffic') if result else None,now,label)
        fresh=now-value['at']<=150 and now<value['expire']
    except (ValueError,TypeError,OverflowError,OSError):
        value=read(TRAFFIC)
        if value.get('peer')!=paired: value={'label':label}
        value['error']='sample' if result else 'offline'
        fresh=False
    if since:
        visit=result.get('visits') if result and start else None
        snap=merge['merge'](visit,previous,since,now,lookup,label)
    with lock(D/'lock',fcntl.LOCK_SH):
        if identity()!=paired: return False
        api['save'](TRAFFIC,dict(value,peer=paired),True)
        with lock(A/'lock'):
            if since and consent()==(since,epoch):
                api['save'](VISITS,dict(snap,peer=paired),True)
    return fresh

def status():
    now=int(time.time())
    d=read(TRAFFIC)
    if (not d.get('error') and -30<=now-d.get('at',0)<=150
            and now<d.get('expire',0) and -30<=now-d.get('received',0)<=150):
        print('VPS-02 流量同步正常 · 最近采样距今 %d 秒'%max(0,now-d['at']))
    else: print('副机流量暂未同步或已过期，请检查两台的定时器与配对。')
    if not consent()[0]: print('VPS-02 域名记录未开启。');return
    v=read(VISITS)
    info={'ok':'有已保存的记录','partial':'部分时间段可能缺失','empty':'当前无可归属的域名','unavailable':'暂不可用'}
    print('VPS-02 域名记录已开启 · '+info.get(v.get('status'),'等待首轮同步')+'。请在总管理员页面查看。')

def main():
    os.umask(0o077)
    if os.geteuid()!=0: raise ValueError()
    if sys.argv[1:]==['status']: return status()
    if sys.argv[1:] not in ([],['check']): raise ValueError()
    check=bool(sys.argv[1:])
    base=pathlib.Path(sys.argv[0]).resolve().parent
    api=runpy.run_path(str(base/'main47.py'))
    merge=runpy.run_path(str(base/'merge48.py'))
    if check:
        # Preflight protocol, trust, and freshness, never request a journal.
        if not identity(): raise ValueError()
        server=read(D/'server.json')
        reply=api['remote'](server,dict(op='report48',v=1,since=0))
        now=int(time.time())
        value=merge['traffic'](reply['traffic'],now,server['label'])
        if (reply['visits'].get('status')!='off' or reply['visits'].get('rows')!=[]
                or now-value['at']>150 or now>=value['expire']): raise ValueError()
        print('VPS-02 配对及流量样本检查通过。')
        return
    with lock(D/'report48.lock'):
        if not collect(api,merge) and (D/'active').exists():
            raise SystemExit('副机流量暂不可用。保留最后样本并标记过期，下次自动重试。')

if __name__=='__main__':
    try: main()
    except Exception: raise SystemExit('无法确认副机统计，请先在新机安装 V4.8，检查时间、网卡与 V4.7 配对。') from None
PAYLOAD48
cat > "$stage/merge48.py" <<'PAYLOAD48'
"""VPS-02 only. Accept public counters and aggregate named destinations."""
import datetime as dt
import re

TZ = dt.timezone(dt.timedelta(hours=8))
TTL = 7 * 86400
MAX_ROWS = 10000
DIGEST = re.compile(r'[0-9a-f]{64}')
DOMAIN = re.compile(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?')
PRIVATE = re.compile(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}|[a-f0-9]{32}|(?:^|\.)(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?:\.|$)')
EXCLUDE = ('.local', '.internal', '.localhost', '.invalid', '.test', '.example',
           '.onion', '.home.arpa', '.in-addr.arpa', '.ip6.arpa')
REASONS = ('', 'limited', 'no-journal', 'no-info', 'no-match', 'ip-only',
           'unattributed', 'journal-error', 'no-lease', 'clock')


def name(label):
    if (type(label) is not str or not 1 <= len(label) <= 48 or not label.isprintable()
            or label.strip() != label or set(label).intersection('#@/?%&=:\\|<>')):
        raise ValueError('invalid local label')
    return label


def traffic(raw, now, label):
    """Validate against the *sample's* cycle; a stale sample is never redated."""
    if type(raw) is not dict or type(raw.get('partial')) is not bool:
        raise ValueError('invalid traffic snapshot')
    x = {}
    for k in ('quota', 'up', 'down', 'at', 'observed', 'gaps', 'expire', 'prior'):
        v = raw.get(k)
        if type(v) is not int or not 0 <= v < 2**64:
            raise ValueError('invalid traffic counter')
        x[k] = v
    if not (0 < x['quota'] <= 10**18 and x['prior'] <= 10**18
            and 0 < x['observed'] <= x['at'] <= now + 30):
        raise ValueError('invalid quota or time')
    start = dt.datetime.fromtimestamp(x['at'], TZ).date().replace(day=16)
    if dt.datetime.fromtimestamp(x['at'], TZ).day < 16:
        start = (start - dt.timedelta(days=16)).replace(day=16)
    end = (start + dt.timedelta(days=31)).replace(day=16)
    if (raw.get('start') != start.isoformat() or raw.get('end') != end.isoformat()
            or x['expire'] != int(dt.datetime.combine(end, dt.time(), TZ).timestamp())
            or dt.datetime.fromtimestamp(x['observed'], TZ).date() < start):
        raise ValueError('invalid cycle')
    return dict(x, start=start.isoformat(), end=end.isoformat(), partial=raw['partial'],
                label=name(label), received=now)


def merge(report, previous, since, now, lookup, label):
    """Merge one pinned peer's rolling report. Never ingest a remote username."""
    result = dict(since=0, at=0, read_to=0, gap_at=0, label=name(label),
                  rows=[], status='off', reason='')
    if type(since) is not int or since <= 0:
        return result
    result['since'] = since
    if type(previous) is not dict or previous.get('since') != since:
        previous = {}
    cutoff = max(since, now - TTL)
    data = {}

    def add(row, end, remote):
        if type(row) is not list or len(row) != 4:
            return False
        key, host, first, last = row
        if not (type(key) is str and DIGEST.fullmatch(key)
                and type(host) is str and 3 <= len(host) <= 253 and DOMAIN.fullmatch(host)
                and not host.endswith(EXCLUDE) and not PRIVATE.search(host)
                and type(first) is int and type(last) is int and since <= first <= last <= end):
            return False
        if last < cutoff or last > now:
            return True
        if remote:
            key = lookup.get(key)
            if type(key) is not str or not DIGEST.fullmatch(key):
                return True
        if first < cutoff:
            first = last
        old_first, old_last = data.get((key, host), (first, last))
        data[key, host] = min(old_first, first), max(old_last, last)
        return True

    at = previous.get('at', 0)
    if type(at) is not int or not since <= at <= now:
        at = 0
    gap = previous.get('gap_at', 0)
    if type(gap) is not int or not cutoff <= gap <= now:
        gap = 0
    old = previous.get('rows')
    if type(old) is list:
        for row in old[:MAX_ROWS]:
            add(row, at, False)
    status, reason = 'unavailable', 'offline' if report is None else 'invalid'
    if type(report) is dict:
        ts, rows = report.get('at'), report.get('rows')
        state, code = report.get('status'), report.get('reason')
        if state == 'unavailable' and code in REASONS and code:
            reason = code
        elif type(ts) is not int or not max(at, since, now - 150) <= ts <= now + 30:
            reason = 'clock'
        elif (state in ('ok', 'empty', 'partial') and code in REASONS
              and type(rows) is list and len(rows) <= 750 and (state != 'empty' or not rows)):
            if state == 'partial' or ts - (at or since) > 900:
                gap = now
            for row in rows:
                if not add(row, ts, True):
                    gap = now
            # Limit the cursor to local time even if the peer clock is ahead.
            at = min(ts, now)
            if len(data) > MAX_ROWS:
                gap = now
            status, reason = ('partial', 'limited') if gap else ('ok' if data else 'empty', code)
    rows = [[k, h, f, t] for (k, h), (f, t) in data.items()]
    rows.sort(key=lambda row: (-row[3], row[0], row[1]))
    return dict(result, rows=rows[:MAX_ROWS], at=at, read_to=at,
                gap_at=gap, status=status, reason=reason)
PAYLOAD48
cat > "$stage/rewrite48.py" <<'PAYLOAD48'
"""Apply small checked edits to the pinned V4.6/V4.7 backend. Never rewrite node credentials."""
import sys,hashlib,pathlib
Path=pathlib.Path
PINS={
 'guard46.py':'a4440142b74894411c01925b198d140150f9fdb02aa10e538482ef9e6e8ff42a',
 'main47.py':'99d7fc73570a0756b033482efd2dca57b2206befbca5552289b40ca5d258a867',
 'peer47.py':'921aa49ff315fb1df4f68829c2c62857034af8342f443985bd81d1b4b4197b8b'}
SWITCH="""SWITCHES=('start','start-both','peer-start','peer-stop','stop','clear')

def audit_switch(op):
    settings=D/'settings.json'
    primary=D/'visits.json'
    peer=D/'visits48.json'
    current=load(settings,{})
    def reset(p):
        p.unlink(missing_ok=True)
    if op=='stop':
        reset(settings)
        reset(primary)
        reset(peer)
        return
    if op=='peer-stop':
        if current:
            save(settings,{'since':current['since']})
        reset(peer)
        return
    if op in ('start-both','peer-start') and not (ROOT/'dual47'/'active').is_file():
        raise ValueError('副机未连接')
    now=int(time.time())+1
    if op in ('peer-start','start-both') and current:
        if not current.get('peer_since'):
            reset(peer)
            save(settings,dict(current,peer_since=now,epoch48=os.urandom(16).hex()))
        return
    if op=='peer-start': raise ValueError('记录未启用')
    if op=='start' and current: return
    if op=='clear' and not current: raise ValueError('记录未启用')
    both=op=='start-both' or (op=='clear' and current.get('peer_since'))
    reset(settings)
    reset(primary)
    reset(peer)
    values={'since':now}
    if both: values.update(peer_since=now,epoch48=os.urandom(16).hex())
    save(settings,values)

def unpair48():
    # Always acquire the pairing lock before this lock if both are needed.
    with (D/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        audit_switch('peer-stop')
        (pathlib.Path('/var/lib/gpt-link-dual47')/'traffic48.json').unlink(missing_ok=True)

"""
def once(s,a,b):
    if s.count(a)!=1: raise ValueError('源码与已发布版本不兼容')
    return s.replace(a,b,1)

def guard(s):
    s=once(s,s[s.index('def audit_switch('):s.index('def operate(')],SWITCH)
    s=once(s,"if op not in ('check','start','stop','clear','ban','undo')","if op not in SWITCHES+('check','ban','undo')")
    return once(s,"if op in ('start','stop','clear'):","if op in SWITCHES:")

def main(s):
    # Only the reporting operation has a larger stdout cap and short timeout.
    s=once(s,'    def limit():',"""    report=req.get('op')=='report48'
    bound=393216 if report else 65536
    def limit():""")
    s=once(s,'(65536,65536)','(bound,bound)')
    s=once(s,'timeout=65,preexec_fn=limit','timeout=20 if report else 65,preexec_fn=limit')
    s=once(s,'out.read(65536)','out.read(bound)')
    s=once(s,'    if isinstance(x,dict) and x.get(','''    if report:
        require(p.returncode==0 and type(x)==dict and set(x)=={'v','ok','traffic','visits'}
                and type(x['v'])==int and x['v']==1 and x['ok'] is True)
        return x
    if isinstance(x,dict) and x.get(''')
    s=once(s,"            fail_closed('同步已关闭')", """            fail_closed('同步已关闭')
            runpy.run_path(str(ROOT/'guard46.py'))['unpair48']()""")
    return once(s,"            conf=ask()", """            runpy.run_path(str(ROOT/'guard46.py'))['unpair48']()
            conf=ask()""")

def peer(s):
    return once(s,'        return run(req)\n',"""        if type(req)==dict and req.get('op')=='report48':
            require(set(req)=={'op','v','since'} and type(req['v'])==int and req['v']==1
                    and type(req['since'])==int and 0<=req['since']<2**40)
            trusted()
            module=ROOT/'report48.py'
            st=module.lstat()
            require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode & 0o022)
            return runpy.run_path(str(module))['report'](req)
        return run(req)
""")

if __name__=='__main__':
    stage=Path(sys.argv[1])
    functions={'guard46.py':guard,'main47.py':main,'peer47.py':peer}
    for arg in sys.argv[2:]:
        p=Path(arg)
        if hashlib.sha256(p.read_bytes()).hexdigest()!=PINS[p.name]:
            sys.exit('版本不符或有自定义修改，已停止覆盖 '+p.name)
        code=functions[p.name](p.read_text())
        compile(code,p.name,'exec')
        (stage/p.name).write_text(code)
PAYLOAD48
cat > "$stage/patch_panel48.py" <<'PAYLOAD48'
"""Upgrade a staged V4.7 panel. Leave subscription handlers and primary header intact."""

TRAFFIC = r'''
STYLE+="""
.pool48{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}
.pool48 section{margin:0;min-width:0}
.pool48 h2,.pool48 p{margin:0 0 8px}
.pool48 .time{font-size:clamp(24px,4.3vw,34px);font-weight:600;letter-spacing:-.02em}
.pool48 progress{display:block;margin:10px 0;width:100%}
.pool48 .peer48 .time,.tag48.peer48{color:#5eead4}
.pool48 .peer48 progress{accent-color:#5eead4}
.pool48 small,#live-traffic>small{display:block;margin-top:6px}
.pool48 .past48 .time{color:#b5c2d4}
.tag48{display:inline-block;border:1px solid #354b66;border-radius:6px;padding:1px 6px;color:#93c5fd;margin-right:6px}
@media(max-width:680px){.pool48{grid-template-columns:1fr;gap:10px}}
"""
def read48(p):
    try:
        value=json.loads(p.read_text())
        return value if isinstance(value,dict) else {}
    except (ValueError,OSError,RecursionError): return {}

def names48(x):
    label=x.get('label') or read48(DUAL47/'status.json').get('label')
    return {'01':'VPS-01 · 主机','02':'VPS-02 · '+(label if isinstance(label,str) and label else '副机')}

def shared_traffic_panel():
    import datetime as dt
    remote=read48(DUAL47/'traffic48.json')
    titles=names48(remote)
    tz=dt.timezone(dt.timedelta(hours=8))
    now=int(time.time())
    def stamp(t): return dt.datetime.fromtimestamp(t,tz).strftime('%m-%d %H:%M:%S')
    def gb(n): return f'{n/1000000000:,.3f} GB'
    def card(src,x):
        peer=src=='02'
        b='<section class="'+('peer48' if peer else 'main48')+'"><h2>'+esc(titles[src])+'</h2>'
        def missing(reason):
            return b+'<p class="warning">剩余流量暂不可用</p><small>'+esc(reason)+'</small></section>'
        try:
            if not x or not x.get('at'):
                if not peer: return missing('主机统计缺失或已过期，请检查流量采集。')
                if x.get('error')=='offline': return missing('副机同步中断。')
                if x.get('error')=='sample': return missing('副机未返回有效的流量数据。')
                return missing('等待首次同步，通常需要 1 至 2 分钟。')
            start=dt.date.fromisoformat(x['start'])
            end=dt.date.fromisoformat(x['end'])
            today=dt.datetime.fromtimestamp(now,tz).date()
            if not start<=today<end or now>=x['expire']:
                return missing('尚无本期数据，上个周期的余额已过期。')
            q,up,down,prior=x['quota'],x['up'],x['down'],x.get('prior',0)
            if any(type(k) is not int or k<0 for k in (q,up,down,prior)) or not q:
                return missing('计数异常，请检查采集服务。')
            used=up+down+prior
            remain=max(0,q-used)
            stale=peer and (x.get('error') or not -30<=now-x['at']<=150 or not 0<=now-x['received']<=150)
            approx=x.get('partial') or x.get('gaps')
            if stale:
                why='副机同步中断' if x.get('error')=='offline' else '副机采样未更新'
                b+='<p class="warning">'+why+'，以下为上次数据。</p><div class="past48">'
            b+='<div class="time">'+gb(remain)+'</div><p>'+('上次' if stale else '')+('估算' if approx else '')+'剩余流量 / '+gb(q)+'</p>'
            b+='<progress aria-label="已用流量占比" max="100" value="'+str(min(100,100*used/q))+'"></progress>'
            b+='<p>已用 '+gb(used)+('（含补录 '+gb(prior)+'）' if prior else '')+'</p>'
            b+='<small>出站 '+gb(up)+' · 入站 '+gb(down)+'</small>'
            b+='<p><strong>剩余 '+str(max(0,(end-today).days-1))+' 天</strong></p>'
            b+='<small>本期 '+start.isoformat()+' 至 '+end.isoformat()+' 00:00<br>采样 '+stamp(x['at'])+'</small>'
            if x.get('partial') and not prior:
                b+='<small class="warning">从 '+stamp(x['observed'])+' 起统计，之前的用量未计入。</small>'
            if x.get('gaps'): b+='<small class="warning">采集有间断或网卡计数已重置，统计可能有偏差。</small>'
            if not stale and remain<=q/5:
                b+='<small class="error">'+('额度已用完' if not remain else '剩余额度不超过 20%')+'，仅提醒，不停用。</small>'
            return b+('</div>' if stale else '')+'</section>'
        except (KeyError,ValueError,TypeError,AttributeError,OverflowError,OSError):
            return missing('无法核对本期数据。')
    return ('<div class="pool48">'+card('01',shared_traffic())+card('02',remote)+'</div>'
            +'<small>按服务器分别统计所有账号共享的流量，包含网卡出站和入站，与云厂商账单可能不同。每月 16 日 00:00 刷新（UTC+8），今天计为已用一天。</small>')

'''

NOTICE = r'''
def notice46():
    try:
        flags=load46(AUD46/'settings.json',{})
        if not flags.get('since'): return ''
        scope='VPS-01 和 VPS-02' if flags.get('peer_since') else '仅 VPS-01'
        return '<p class="warning">'+scope+' 已开启域名记录。总管理员可在主机查看本账号近 7 天的服务器、目标域名和最近连接时间，不采集网页路径、聊天或搜索内容。</p>'
    except (OSError,ValueError,AttributeError): return '<p>账号域名记录状态暂不可用。</p>'

'''

DATA = r'''
def data46(s,since,now,peer_since=0):
    who={hashlib.sha256(u['uid'].encode('ascii')).hexdigest():u['name']
         for u in s.c.execute('SELECT uid, name FROM accounts ORDER BY name')}
    seen={}; snapshots={}
    for server,file,epoch in [('01','visits.json',since),('02','visits48.json',peer_since)]:
        if not since or type(epoch) is not int or not 0<epoch<=now: continue
        src=read48(AUD46/file)
        if src.get('since')!=epoch or not isinstance(src.get('rows'),list): continue
        snapshots[server]=src
        for entry in src['rows'][:10000]:
            if not isinstance(entry,list) or len(entry)!=4: continue
            key,domain,first,last=entry
            if not isinstance(key,str) or key not in who or type(last) is not int or not max(epoch,now-604800)<=last<=now: continue
            if not isinstance(domain,str) or len(domain)>253 or not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?',domain): continue
            k=server,who[key],domain
            seen[k]=max(last,seen.get(k,0))
    rows=[(who_name,host,t,server) for (server,who_name,host),t in seen.items()]
    return list(who.values()),rows,snapshots

def health48(src,title,now,when):
    reasons={'limited':'数据量过大或采集有间断，部分记录可能缺失。','no-journal':'本轮没有节点服务日志。','no-info':'本轮未发现 INFO 连接日志。','unattributed':'连接记录无法对应账号。','ip-only':'本轮只识别到 IP 目标。','no-match':'本轮没有可归属的域名。','journal-error':'读取系统日志失败。','no-lease':'副机授权未生效或已过期。','clock':'请核对两台服务器的时间。','offline':'副机同步中断。','invalid':'本轮未收到有效数据。'}
    at=src.get('at')
    good=type(at) is int and 0<at<=now+30
    status=src.get('status')
    reason=reasons.get(str(src.get('reason')),'')
    if good and now-at>150: reason='上次数据已过期，请检查同步或采集定时器。'
    if not reason and status in ('partial','unavailable'): reason='采集异常，部分记录可能缺失。'
    desc=('上次采集 '+when(at)) if good else ('' if reason else '等待首次采集。')
    warn=status in ('partial','unavailable') or not good or now-at>150
    return '<p class="'+('warning' if warn else '')+'">'+esc(title)+' · '+esc(desc+' '+reason)+'</p>'

'''

CONSENT=r'''    b+='<div class="auditNotice48" hidden>'+notice46()+'</div>'
    b+='<small>仅统计本面板账号可归属的目标域名。VPS-02 的独立账号不计入，副机汇总后同步到主机。每台最多 10,000 条，保留近 7 天。不会回查启用前的记录。</small>'
    if not since:
        b+='<h3>账号域名记录已关闭</h3>'
        b+=opening('start-both')+tick('已告知团队并取得同意，开启两台 VPS 的域名记录')+button('开启两台记录')
    else:
        b+='<h3>域名记录 · '+str(len(records))+' 条</h3>'
        b+=health48(snapshots.get('01',{}),titles['01'],now,when)
        if peer_since:
            b+=health48(snapshots.get('02',{}),titles['02'],now,when)
        else:
            b+='<p>VPS-02 域名记录已关闭。开启后约每分钟同步一次。</p>'
            b+=opening('peer-start')+tick('已告知团队并取得同意，新增 VPS-02 的域名记录')+button('开启 VPS-02 记录')
        b+='<details><summary>清空或关闭记录</summary><p>只清除本页的访问记录，不改禁用列表、旧版聚合统计或系统日志。</p>'
        if peer_since:
            b+=opening('peer-stop')+tick('确认仅关闭并清空副机记录')+button('关闭并清空 VPS-02 记录',True)
        for op,title in [('clear','清空全部并继续记录'),('stop','关闭并清空全部记录')]:
            b+=opening(op)+tick('确认'+title)+button(title,True)
        b+='</details>'
'''

def patch(src):
    def once(a,b):
        nonlocal src
        if src.count(a)!=1: raise ValueError('V4.7 面板结构不匹配')
        src=src.replace(a,b,1)
    def block(a,b,new):
        nonlocal src
        if src.count(a)!=1 or src.count(b)!=1 or src.index(a)>=src.index(b):
            raise ValueError('未识别的面板结构')
        src=src[:src.index(a)]+new+src[src.index(b):]
    for part in ('def dual47(', 'def serve46(', 'def shared_traffic_header(', 'max_num_fields=12', 'def _traffic46('):
        if part not in src: raise ValueError('需要原版 V4.7 面板')
    once('私人共享网络 · V4.7 双机订阅','私人共享网络 · V4.8 双机统计')
    once('共享流量预警：剩余 ','VPS-01 流量预警，剩余 ')
    once('下方未标明副机的数据仅来自原机。','客户端的订阅流量提示仅含 VPS-01，两台余额请看上方。其余未标明副机的数据来自主机。')
    block('def shared_traffic_panel():','def monitor_panel():',TRAFFIC)
    block('def notice46():','def extra46(',NOTICE)
    block('def data46(', 'def catalog46(',DATA)
    once("    since=load46(AUD46/'settings.json',{}).get('since')\n    users,records,snapshot=data46(s,since,now)",
        """    config=load46(AUD46/'settings.json',{})
    since=config.get('since',0)
    peer_since=config.get('peer_since',0) if since else 0
    users,records,snapshots=data46(s,since,now,peer_since)
    titles=names48(snapshots.get('02',{}))
    server=f.get('server','all')
    if server not in ('all','01','02'): raise ValueError('服务器筛选无效')""")
    once('state=dict(account=user,query=key,days=days,mode=mode,view=view,index=idx)',
         'state=dict(account=user,query=key,days=days,mode=mode,view=view,index=idx,server=server)')
    once('这里只收集原机的记录，禁用规则还会同步到副机的受管账号。一个账号访问同一个完整域名只显示一条',
         '每台 VPS 上，同一账号访问同一完整域名只显示一条')
    block("    if not since:\n        b+='<h3>账号域名记录已关闭", "    if ready and not connection.get('log_info'):",CONSENT)
    once('当前节点配置未将 INFO','VPS-01 未将 INFO')
    once("        b+='<label>账号'+pick(", """        b+='<label>服务器'+pick('server',[('all','所有服务器')]+list(titles.items()),server)+'</label>'
        b+='<label>账号'+pick(""")
    once('名单内外参照 V4.2 的域名库，仅供筛选。','服务器筛选只影响记录显示。名单内外参照 V4.2 的域名库。')
    once("result=[('',d,0,'banned')","result=[('',d,0,'banned','')")
    once("        for name,host,t in records:", """        for name,host,t,source in records:
            if server!='all' and source!=server: continue""")
    once("result.append((name,host,t,typ))","result.append((name,host,t,typ,source))")
    once("    for name,host,t,typ in result[", "    for name,host,t,typ,source in result[")
    once("        if name: b+=esc(name)+' · '+when(t)+' · '", """        if name:
            b+='<span class="tag48'+(' peer48' if source=='02' else '')+'">'+esc(titles[source])+'</span>'
            b+=esc(name)+' · '+when(t)+' · '""")
    once("'start':'已开启账号域名记录'", "'start-both':'已开启两台 VPS 的域名记录','peer-start':'已开启 VPS-02 的域名记录','peer-stop':'已关闭并清空 VPS-02 的域名记录'")
    block('    if(notice&&["stop","start"]','   }\n   if(section.getBoundingClientRect()', '''    const updated=box.querySelector(".auditNotice48");
    if(notice&&updated)notice.innerHTML=updated.innerHTML;
''')
    compile(src,'panel.py','exec')
    return src

def verify(code,stage):
    import datetime as dt,hashlib,json,sqlite3,tempfile,time,types
    from pathlib import Path
    m=types.ModuleType('panel_test')
    exec(compile(code,'panel.py','exec'),m.__dict__)
    with tempfile.TemporaryDirectory(dir=stage) as d:
        m.AUD46=m.DUAL47=m.OLD46=Path(d)
        now=int(time.time())
        tz=dt.timezone(dt.timedelta(hours=8))
        today=dt.datetime.fromtimestamp(now,tz).date()
        test=dict(at=now,observed=now,received=now,start=today.isoformat(),end=(today+dt.timedelta(days=2)).isoformat(),
                  expire=now+86400,quota=1500*10**9,up=2*10**9,down=3*10**9,partial=False,gaps=0)
        m.shared_traffic=lambda:test
        def save(file,obj): (Path(d)/file).write_text(json.dumps(obj))
        save('traffic48.json',dict(test,label='Sample',prior=10**9))
        body=m._traffic46()
        assert '1,495.000 GB' in body and '1,494.000 GB' in body and 'VPS-02' in body and 'VPS-01' in body
        c=sqlite3.connect(':memory:'); c.row_factory=sqlite3.Row; m.schema(c)
        try:
            c.execute("INSERT INTO accounts VALUES('test','-','user',NULL,'a',1)")
            s=types.SimpleNamespace(c=c)
            key=hashlib.sha256(b'a').hexdigest()
            val=dict(since=now-100,at=now,rows=[[key,'test.invalid',now-5,now-5]]*2)
            save('settings.json',dict(since=now-100,peer_since=now-100))
            for p in ('visits.json','visits48.json'): save(p,val)
            for source in ('all','01','02'):
                body=m.report46(s,dict(role='super'),'csrf',dict(server=source),connection={})
                assert body.count('<strong>test.invalid</strong>')==(2 if source=='all' else 1)
            for role in ('user','manager'):
                try: m.report46(s,dict(role=role),'csrf',{},connection={})
                except PermissionError: pass
                else: raise ValueError('记录权限自检失败')
        finally: c.close()

if __name__=='__main__':
    import sys
    from pathlib import Path
    stage=Path(sys.argv[1])
    code=patch(Path(sys.argv[2]).read_text())
    verify(code,stage)
    (stage/'candidate.py').write_text(code)
PAYLOAD48
"$PY" -I - "$stage" <<'PY'
import pathlib,sys
for p in pathlib.Path(sys.argv[1]).glob('*.py'):
    compile(p.read_bytes(),p.name,'exec')
PY
if [[ $role == peer ]]; then
 absent "$P/report48.py"
 systemctl is-active --quiet gpt-link-expire47.timer || fail '副机授权守护未启动'
 "$PY" -I "$stage/rewrite48.py" "$stage" "$P/peer47.py"
 [[ $action != --check ]] || { echo '副机 V4.7 版本及权限检查通过，未更改。';exit; }
 # Read and persist the first sample before enabling the SSH report operation.
 args=(sample)
 if [[ $# == 2 ]]; then args+=("$2"); fi
 "$PY" -I "$stage/report48.py" "${args[@]}" || fail '请用 ip -4 route show default 核对公网网卡。首次也可执行本脚本 install 网卡名'
 mkdir -m 0700 "$B"
 cp -p "$P/peer47.py" "$B/peer47.py"
 sha256sum "$B/peer47.py" >"$B/before.sha256"
 changed=1
 place "$stage/report48.py" "$P/report48.py" 0700
 place "$stage/peer47.py" "$P/peer47.py" 0755
 printf '{"v":1,"op":"report48","since":0}\n' | runuser -u gptlink47 -- /usr/bin/sudo -n -- "$P/peer47.py" |
    "$PY" -I -c 'import sys,json;x=json.load(sys.stdin);assert x["ok"] and x["traffic"]["quota"]>0 and x["visits"]["status"]=="off" and not x["visits"]["rows"]' || fail '受限账号上报检查未通过'
 install_timer
 sha256sum "$P/report48.py" "$P/peer47.py" "$U/$T."{service,timer} >"$B/after.sha256"
 verify
 changed=0
 echo 'GPT-link V4.8 副机统计已启用。下一步请在旧机升级。'
 show
else
 [[ -f $D/active ]] || fail '请先完成 V4.7 配对，已准备好副机时在旧机执行本脚本 connect'
 for f in "$D/active" "$D/known_hosts" "$D/server.json" "$D/seed" "$D/pairkey"; do trusted "$f" || fail "配对文件异常 $f"; done
 absent "$D/merge48.py"; absent "$D/pull48.py"
 (cd "$D" && sha256sum -c --status verified.sha256) || fail 'V4.7 校验失败'
 cmp -s "$D/candidate.py" "$ROOT/panel.py" || fail '面板已被修改'
 systemctl is-active --quiet gpt-link-dual47.timer || fail '双机订阅定时器未启动'
 panel_ok || fail '面板健康检查失败'
 "$PY" -I "$stage/rewrite48.py" "$stage" "$D/main47.py" "$ROOT/guard46.py"
 "$PY" -I "$stage/patch_panel48.py" "$stage" "$D/candidate.py"
 "$PY" -I "$stage/pull48.py" check
 [[ $action != --check ]] || { echo '主机预检通过，未切换面板。';exit; }
 mkdir -m 0700 "$B"
 cp -p "$D/main47.py" "$D/candidate.py" "$D/verified.sha256" "$ROOT/guard46.py" "$B/"
 cp -p "$stage/guard46.py" "$B/guard48.py"
 sha256sum "$B/"{main47.py,candidate.py,verified.sha256,guard46.py,guard48.py} >"$B/before.sha256"
 changed=1
 place "$stage/guard46.py" "$ROOT/guard46.py" 0755
 place "$stage/merge48.py" "$D/merge48.py" 0600
 place "$stage/main47.py" "$D/main47.py" 0600
 place "$stage/pull48.py" "$D/pull48.py" 0600
 "$PY" -I "$D/pull48.py"
 cmp -s "$B/candidate.py" "$ROOT/panel.py" || fail '主机文件发生变化'
 place "$stage/candidate.py" "$D/candidate.py" 0600
 (cd "$D" && sha256sum original.py candidate.py main47.py links47.py) >"$stage/verified.sha256"
 place "$stage/verified.sha256" "$D/verified.sha256" 0600
 place "$stage/candidate.py" "$ROOT/panel.py" 0755
 install_timer
 panel_start || fail '更新后的面板未通过健康检查'
 sha256sum "$D/"{main47.py,candidate.py,verified.sha256,merge48.py,pull48.py} "$ROOT/guard46.py" "$U/$T."{service,timer} >"$B/after.sha256"
 verify
 changed=0
 echo 'GPT-link V4.8 主机升级完成。重新登录面板查看两台余额。副机域名记录需总管理员在「网站访问与禁用」中单独确认开启。'
 show
fi
