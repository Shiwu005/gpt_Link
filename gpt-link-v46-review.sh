#!/usr/bin/env bash
# GPT-link V4.6. In-place, additive panel upgrade. No external install dependencies.
# bash SCRIPT [--check | --rollback]       (root on the existing VPS)
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
D=/opt/gpt-link
B="$D/backups/v46.base"
A=/var/lib/gpt-link-audit46
U=/etc/systemd/system
T=gpt-link-audit46
mode=${1:---install}
stage=
changed=0
fail(){ printf '升级停止 · %s\n' "$*" >&2; exit 1; }
[[ $EUID == 0 ]] || fail '请使用 root 账号运行'
[[ $# -le 1 && ( $mode == --check || $mode == --install || $mode == --rollback ) ]] || fail '用法为 --check 检查、无参数升级、--rollback 回滚'
trusted(){
 [[ -e $1 && ! -L $1 && $(stat -c %u "$1") == 0 ]] && (( (8#$(stat -c %a "$1") & 022) == 0 ))
}
for file in "$D" "$D/backups" "$D/node.py" "$D/panel.py" "$D/policy42.py"; do
 trusted "$file" || fail "找不到可信的 V4.2 或更新版文件 $file"
done
exec 9>"$D/backups/v46.lock"
flock -n 9 || fail '另一次升级尚未结束'
healthy(){
 local i
 for i in {1..25}; do
   if [[ $(curl -q --noproxy '*' --proxy '' -fsS --max-time 3 http://127.0.0.1:8443/health 2>/dev/null || true) == ok ]]; then return 0; fi
   sleep 1
 done
 return 1
}
panel_start(){
 systemctl restart gpt-link.service && systemctl start gpt-link-tunnel.service && healthy &&
 systemctl is-active --quiet gpt-link-tunnel.service && systemctl is-active --quiet sing-box.service
}
restore_old(){
 local f
 for f in panel.py node.py shield44.py monitor.py; do
   if [[ -f $B/$f ]]; then cp -p -- "$B/$f" "$D/.$f.v46old" && mv -fT -- "$D/.$f.v46old" "$D/$f" || return 1; fi
 done
}
remove_additions(){
 rm -f -- "$U/$T.service" "$U/$T.timer" "$D/guard46.py" "$D/collect46.py" || return 1
 systemctl daemon-reload || return 1
 rm -f -- "$A/lock" "$A/settings.json" "$A/visits.json" "$A/deny.json" || return 1
 if [[ -d $A ]]; then rmdir -- "$A" || return 1; fi
}
if [[ $mode == --rollback ]]; then
 trusted "$B" && trusted "$B/installed.sha256" || fail '没有可回滚的 V4.6 备份'
 sha256sum --check --status "$B/installed.sha256" || fail '升级后文件已被外部修改，保留当前版本'
 sha256sum --check --status "$B/backup.sha256" || fail '原始备份校验失败'
 trusted "$A" || fail '数据目录权限异常'
 echo '正在撤销 V4.6，若已启用独立禁用规则，将短暂重启节点。'
 systemctl stop gpt-link.service
 if ! /usr/bin/python3 -I "$D/guard46.py" detach; then
   panel_start || true
   fail '无法确认节点配置，未覆盖现有代码'
 fi
 systemctl disable --now "$T.timer"
 systemctl stop "$T.service" || true
 restore_old || fail "恢复未完成，原文件在 $B"
 remove_additions || fail '原版已恢复，请检查扩展文件'
 panel_start || fail "已恢复原版文件，面板未启动，请检查 $B"
 mv -T "$B" "$D/backups/v46.previous.$(date +%s%N)"
 echo '已回到升级前的面板。新增域名记录与本页禁用规则已移除。'
 exit 0
fi
if [[ -f "$B/installed.sha256" ]] && sha256sum --check --status "$B/installed.sha256"; then
 healthy && systemctl is-active --quiet "$T.timer" || fail '面板或定时器不健康，请检查状态'
 echo '已安装 V4.6，本次没有改动。'; exit 0
fi
for f in "$B" "$A" "$D/guard46.py" "$D/collect46.py" "$U/$T.service" "$U/$T.timer"; do
 [[ ! -e $f && ! -L $f ]] || fail "发现已有文件，未覆盖 $f"
done
for f in "$D"/{shield44,monitor}.py; do
 if [[ -e $f || -L $f ]]; then trusted "$f" || fail "文件权限不符合要求 $f"; fi
done
systemctl is-active --quiet sing-box.service || fail '原节点服务未运行'
systemctl is-active --quiet gpt-link.service || fail '原面板未运行'
systemctl is-active --quiet gpt-link-tunnel.service || fail '面板隧道未运行'
healthy || fail '原面板健康检查未通过'
getent group gpt-link >/dev/null || fail '缺少面板服务组'
printf '{"op":"check"}\n' | "$D/node.py" >/dev/null || fail '原节点配置未通过原版检查'
stage=$(mktemp -d "$D/.v46.XXXXXXXX")
cleanup(){
 local rc=$?
 trap - EXIT
 if (( changed )); then
   systemctl disable --now "$T.timer" >/dev/null 2>&1 || true
   systemctl stop "$T.service" >/dev/null 2>&1 || true
   if restore_old && remove_additions && panel_start; then
     mv -T "$B" "$D/backups/v46.failed.$(date +%s%N)" || true
     echo '升级没有完成，原版面板已恢复。' >&2
   else
     echo "自动恢复未完成，请检查 $B 和服务状态。" >&2
   fi
   rc=1
 fi
 rm -rf -- "$stage"
 exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cat > "$stage/patch46.py" <<'V46_PAYLOAD'
"""Patch on disk only in private staging, before stopping any service."""
from pathlib import Path
import re,runpy,sys

def once(s,a,b):
    if s.count(a)!=1:
        raise ValueError('原程序结构无法匹配，未写入正式目录。定位 '+a[:42])
    return s.replace(a,b,1)

def build_panel(stage,src):
    if 'def policy_panel(a):' not in src or 'def extra46(' in src: raise ValueError('需安装 V4.2 至 V4.4，且未安装本补丁')
    src=once(src,'def dashboard(s,a,csrf,msg):',(stage/'review46.py').read_text()+'\ndef dashboard(s,a,csrf,msg):')
    src=once(src,'    return page(b)','    b+=extra46(s,a,csrf)\n    return page(b)')
    src=once(src,"        if path!='/action':","        if path=='/review46': return serve46(self,s,t,f)\n        if path!='/action':")
    src=once(src,"<p class=\"error\">'+esc(msg)+'</p></section>'\n    if a['role']",
        """<div id="notice46">'+notice46()+'</div><p class="error">'+esc(msg)+'</p></section>'
    if a['role']""")
    # Show the recording notice before login as well as in the always visible panel.
    src=once(src,'<h2>账号登录</h2>',"""<h2>账号登录</h2>'+notice46()+'""")
    src=once(src,'观察模式（不拦截）','白名单观察模式（独立禁用规则仍可生效）')
    src=re.sub(r'私人共享网络 · V4\.[2345][^<]*</p>', '私人共享网络 · V4.6</p>',src)
    for name in ('latency_patch.py','layout_patch.py'):
        src=runpy.run_path(str(stage/name))['patch'](src)
    for part in ("self.headers.get('Origin')!=origin()", "s.auth(t)", "hmac.compare_digest(", "profile-title", "Subscription-Userinfo", "def serve46(", "def region_payload(", "def _fold46(", "def latency46("):
        if part not in src: raise ValueError('缺少必要的原有安全或订阅功能')
    return src

def build_node(src):
    marker="    if op not in ('check','sync','links')"
    return once(src,marker,"""    if op=='review46':
        import runpy
        control=runpy.run_path(str(ROOT/'guard46.py'))
        print(json.dumps(control['handle'](req,globals()))); return
"""+marker)

def build_shield(src):
    src=once(src,"ROOT_FILES='panel.py node.py ","ROOT_FILES='panel.py node.py guard46.py collect46.py ")
    src=once(src,"STATE_FILES={","STATE_FILES={\n 'gpt-link-audit46':['deny.json'],")
    src=once(src,"for u in UNITS+('gpt-link-shield.service',",
             "for u in UNITS+('gpt-link-audit46.service','gpt-link-audit46.timer','gpt-link-shield.service',")
    return src

def build_monitor(src):
    return once(src,'        for source,name in files:',"""        files.extend([(ROOT/'guard46.py','guard46.py'),(ROOT/'collect46.py','collect46.py'),
                      (pathlib.Path('/var/lib/gpt-link-audit46/deny.json'),'deny46.json'),
                      (pathlib.Path('/etc/systemd/system/gpt-link-audit46.service'),'gpt-link-audit46.service'),
                      (pathlib.Path('/etc/systemd/system/gpt-link-audit46.timer'),'gpt-link-audit46.timer')])
        for source,name in files:""")

def stage_files(stage,base):
    out={'panel.py':build_panel(stage,(base/'panel.py').read_text()),
         'node.py':build_node((base/'node.py').read_text())}
    if (base/'shield44.py').exists(): out['shield44.py']=build_shield((base/'shield44.py').read_text())
    if (base/'monitor.py').exists(): out['monitor.py']=build_monitor((base/'monitor.py').read_text())
    for name,src in out.items(): (stage/name).write_text(src)
    for name in list(out)+['guard46.py','collect46.py']:
        compile((stage/name).read_text(),name,'exec')
    return out

if __name__=='__main__':
    if sys.version_info<(3,8): raise SystemExit('需要 Python 3.8+')
    stage_files(Path(sys.argv[1]),Path(sys.argv[2]))
V46_PAYLOAD
cat > "$stage/guard46.py" <<'V46_PAYLOAD'
"""Domain controls reached only from the existing root helper or local rollback."""
import copy, fcntl, grp, json, os, pathlib, re, runpy, stat, subprocess, tempfile, time

D=pathlib.Path('/var/lib/gpt-link-audit46')
ROOT=pathlib.Path('/opt/gpt-link')
P42=pathlib.Path('/var/lib/gpt-link-policy/state.json')
TAG='gptlink-v46-deny'
LIMIT=2000

def load(path,default=None):
    try: return json.loads(path.read_text())
    except FileNotFoundError: return default

def save(path,data):
    fd,tmp=tempfile.mkstemp(dir=D)
    try:
        with os.fdopen(fd,'w') as fp:
            json.dump(data,fp,separators=(',',':'))
            fp.flush(); os.fsync(fp.fileno())
        os.chown(tmp,0,grp.getgrnam('gpt-link').gr_gid)
        os.chmod(tmp,0o640)
        os.replace(tmp,path)
        dfd=os.open(str(D),os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(dfd)
        finally: os.close(dfd)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def safe_domain(v):
    if not isinstance(v,str) or len(v)>253 or not v.isascii(): return False
    return bool(re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?',v))

def ruleset(domains):
    return {'version':3,'rules':[{'domain':sorted(domains)}] if domains else []}

def read_domains():
    v=load(D/'deny.json')
    if v is None:
        if (D/'deny.json').exists(): raise ValueError('规则库异常')
        return set()
    names=set(v['rules'][0]['domain']) if v['rules'] else set()
    if not all(map(safe_domain,names)) or v!=ruleset(names): raise ValueError('规则库异常')
    return names

def fragments(tags):
    spec={'type':'local','tag':TAG,'format':'source','path':str(D/'deny.json')}
    # A logical AND avoids OR-merging destination and other routing predicates.
    rule={'type':'logical','mode':'and','rules':[{'inbound':sorted(tags)},{'rule_set':[TAG]}],'action':'reject'}
    return spec,rule

def plan(old,tags,installed,detach=False):
    if not tags or len(set(tags))!=len(tags): raise ValueError('节点不兼容')
    c=copy.deepcopy(old)
    route=c.setdefault('route',{})
    sets=route.setdefault('rule_set',[]); rr=route.setdefault('rules',[])
    if not isinstance(sets,list) or not isinstance(rr,list): raise ValueError('路由不兼容')
    spec,rule=fragments(tags)
    present=TAG in json.dumps(route)
    if present and (sets.count(spec)!=1 or rr.count(rule)!=1 or json.dumps(route).count(TAG)!=2):
        raise ValueError('域名规则已被外部修改')
    if detach:
        if not present: return old,False
        sets.remove(spec); rr.remove(rule)
        return c,False
    if installed and rr[:len(installed)]!=installed:
        raise ValueError('请先检查旧版白名单状态')
    # Keep the V4.2 prefix intact. Let existing initial sniff actions run before matching.
    index=len(installed)
    while index<len(rr) and rr[index].get('action') in ('sniff','resolve','route-options','reject'):
        if rr[index]==rule: break
        index+=1
    if present:
        if rr.index(rule)!=index: raise ValueError('域名规则顺序异常')
        return old,True
    sets.insert(0,spec); rr.insert(index,rule)
    return c,False

def validate(helper,value):
    with tempfile.TemporaryDirectory(dir=D) as td:
        p=pathlib.Path(td)/'rules.json'
        p.write_text(json.dumps(value))
        helper['run']([helper['BIN'],'rule-set','compile','--output',str(p.with_suffix('.srs')),str(p)])

def change(helper,old,tags,op,host,restart_ok,installed):
    path=D/'deny.json'
    new,present=plan(old,tags,installed,op=='detach')
    if op=='detach':
        if new!=old: helper['apply'](old,new)
        return {'ok':True}
    names=read_domains()
    if present and not path.is_file(): raise ValueError('规则库文件缺失')
    if op=='check':
        cfg=old.get('log') or {}
        return {'ok':True,'connected':present and path.is_file(),
                'configured':bool(names),'log_info':not cfg.get('disabled') and
                cfg.get('output') in ('',None,'stdout','stderr') and cfg.get('level','info') in ('','trace','debug','info')}
    if op not in ('ban','undo') or not safe_domain(host): raise ValueError('仅接受完整域名')
    if op=='undo':
        if host not in names: raise ValueError('该项不在手动禁用列表中')
        if not present: raise ValueError('节点配置已变更，请先核对规则')
        names.remove(host)
    else:
        if not present and not restart_ok: raise ValueError('首次启用需确认短暂重连')
        names.add(host)
        if len(names)>LIMIT: raise ValueError('禁用列表已满')
    value=ruleset(names)
    validate(helper,value)
    before=load(path)
    if value!=before: save(path,value)
    if not present:
        try: helper['apply'](old,new)
        except Exception:
            # If a concurrent external writer retained the rule, never remove its referenced file.
            if TAG not in json.dumps(load(helper['CFG'],{}).get('route',{})):
                if before is None: path.unlink(missing_ok=True)
                else: save(path,before)
            raise
    return {'ok':True,'initial':not present}

def audit_switch(op):
    settings=D/'settings.json'
    logs=D/'visits.json'
    if op=='start' and settings.exists(): return
    settings.unlink(missing_ok=True)
    logs.unlink(missing_ok=True)
    if op in ('start','clear'): save(settings,{'since':int(time.time())+1})

def operate(req,helper,local=False):
    op=req.get('command')
    if op not in ('check','start','stop','clear','ban','undo') and not (local and op=='detach'):
        raise ValueError('操作不支持')
    if op not in ('check','detach') and req.get('confirmed') is not True: raise ValueError('请确认操作范围')
    if D.is_symlink() or D.stat().st_uid or D.stat().st_mode & 0o022:
        raise ValueError('目录权限异常')
    with (D/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if op in ('start','stop','clear'):
            if op=='clear' and not (D/'settings.json').exists(): raise ValueError('记录未启用')
            audit_switch(op)
            return {'ok':True}
        with (ROOT/'node.lock').open('a') as node_lock:
            fcntl.flock(node_lock,fcntl.LOCK_EX)
            cfg=helper['CFG']
            if cfg.is_symlink(): raise ValueError('不支持链接配置')
            old=load(cfg)
            tags=[i['tag'] for i,_ in helper['eligible'](old)]
            if op!='detach':
                helper['run'](['/usr/bin/systemctl','is-active','--quiet',helper['UNIT']])
                cmd=helper['run'](['/usr/bin/systemctl','show','-p','ExecStart','--value',helper['UNIT']]).stdout.decode()
                if not all(k in cmd for k in (helper['BIN'],'-c '+str(cfg),'-D '+helper['DATA'])):
                    raise ValueError('服务配置不兼容')
            previous=load(P42,{}) if op!='detach' else {}
            installed=previous.get('installed_rules',[])
            saved=previous.get('installed_sets',[])
            current=old.get('route',{}).get('rule_set',[])
            if op!='detach':
                expected={'gptlink-v42-allow','gptlink-v42-deny'}
                found=[x.get('tag') for x in current if x.get('tag') in expected]
                if installed or saved or found:
                    if (not installed or len(saved)!=2 or len(found)!=2 or set(found)!=expected
                            or {x.get('tag') for x in saved}!=expected
                            or not all(current.count(x)==1 for x in saved)):
                        raise ValueError('请先检查旧版白名单状态')
            return change(helper,old,tags,op,req.get('domain'),req.get('restart_ok') is True,installed)

def handle(req,helper):
    try: return operate(req,helper)
    except ValueError as e:
        # Allow only predefined operational messages, never log raw journal or credentials.
        if str(e) in ('仅接受完整域名','请先检查旧版白名单状态','域名规则已被外部修改',
                      '节点配置已变更，请先核对规则','域名规则顺序异常','域名规则已被外部修改',
                      '首次启用需确认短暂重连','禁用列表已满','该项不在手动禁用列表中','规则库文件缺失'):
            return {'ok':False,'error':str(e)}
        return {'ok':False,'error':'设置或现有服务不兼容，请核对配置。'}
    except Exception:
        return {'ok':False,'error':'服务检查或规则写入失败，请核对节点状态。'}

if __name__=='__main__':
    import sys
    if os.geteuid()!=0 or sys.argv[1:]!=['detach']: raise SystemExit(2)
    os.umask(0o077)
    operate({'command':'detach'},runpy.run_path(str(ROOT/'node.py')),local=True)
V46_PAYLOAD
cat > "$stage/collect46.py" <<'V46_PAYLOAD'
#!/usr/bin/python3 -I
"""Read only named sing-box destinations. A request does not prove delivery."""
import fcntl
import grp
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import stat
import subprocess
import tempfile
import time

D = pathlib.Path('/var/lib/gpt-link-audit46')
TTL = 7 * 86400
MAX_ROWS = 10000
MAX_LINES = 5000
LOOKBACK = 900
UNIT = 'sing-box.service'

# SagerNet/sing-box v1.12.0 and v1.13.0: log/{log,format}.go and
# protocol/{vless,vmess,trojan}/inbound.go. Bind identity and destination
# ONLY within the same named inbound message, never by time, IP or log ID.
ANSI = re.compile(r'\x1b\[[0-9;]{0,24}m')
INFO = re.compile(r'(?:[+-]\d{4} \d{4}-\d\d-\d\d \d\d:\d\d:\d\d )?INFO(?:\[\d{4,15}\])? ', re.ASCII)
TRACE_ID = re.compile(r'(?:\[\d{1,10} (?:\d{1,9}ms|\d{1,2}\.\d{1,2}s|\d{1,10}m\d{1,2}s)\] )?', re.ASCII)
UID = r'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}'
DEST = re.compile(r'(?:vless\[vless-(?:reality|grpcr)|vmess\[vmess-ws|trojan\[trojan-reality)'
                  r'(?:-warp)?\]: \[gptlink-(' + UID + r')\] inbound (?:packet )?connection to '
                  r'([^ ]{1,254}):([0-9]{1,5})')
DOMAIN = re.compile(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?')
SENSITIVE = re.compile(UID + r'|[a-f0-9]{12}4[a-f0-9]{3}[89ab][a-f0-9]{15}|(?:^|\.)(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?:\.|$)')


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


def parse(msg, flags):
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
    host = hostname(result[2])
    if not host:
        try:
            ipaddress.ip_address(result[2].strip('[]'))
            flags.add('ip-only')
        except ValueError:
            flags.add('unattributed')
        return None
    return hashlib.sha256(result[1].encode('ascii')).hexdigest(), host


def journal(start, end):
    # --output=json always includes __REALTIME_TIMESTAMP. stdout transport
    # includes the service's stderr. No raw messages in error logs.
    command = ['/usr/bin/journalctl', '--quiet', '--no-pager', '--output=json',
               '--output-fields=MESSAGE,_SYSTEMD_UNIT,_TRANSPORT,_LINE_BREAK',
               '--since=@' + str(start), '--until=@' + str(end), '-n', str(MAX_LINES + 1),
               '_SYSTEMD_UNIT=' + UNIT, '_TRANSPORT=stdout']
    return subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          check=True, timeout=12, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}).stdout.splitlines()


def aggregate(since, now, old):
    if not isinstance(old, dict) or old.get('since') != since:
        old = {}
    cutoff = max(since, now - TTL)
    records = {}
    for row in old.get('rows', []):
        if not isinstance(row, list) or len(row) != 4:
            continue
        account, host, first, last = row
        if not isinstance(account, str) or not re.fullmatch('[a-f0-9]{64}', account):
            continue
        if not host or hostname(host) != host or type(first) is not int or type(last) is not int:
            continue
        if cutoff <= last < now and since <= first <= last:
            records[account, host] = [first if first >= cutoff else last, last]
    previous = old.get('read_to', old.get('at', since))
    if type(previous) is not int or not since <= previous <= now:
        previous = since
    # Overlap two seconds to catch journal write delays. Merge is idempotent.
    start = max(since, previous - 2, now - LOOKBACK)
    flags = set()
    limited = start > previous
    failed = False
    try:
        lines = journal(start, now) if start < now else []
    except (OSError, subprocess.SubprocessError):
        lines = []
        failed = True
    if len(lines) > MAX_LINES:
        limited = True
    for line in lines[-MAX_LINES:]:
        try:
            event = json.loads(line)
            if (event.get('_SYSTEMD_UNIT') != UNIT or event.get('_TRANSPORT') != 'stdout'
                    or '_LINE_BREAK' in event):
                continue
            at = int(event['__REALTIME_TIMESTAMP']) // 1_000_000
            if not start <= at < now:
                continue
            flags.add('journal')
            if event.get('MESSAGE') is None:
                limited = True
                continue
            key = parse(event['MESSAGE'], flags)
            if key:
                flags.add('match')
                first, last = records.get(key, [at, at])
                records[key] = [min(first, at), max(last, at)]
        except (ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError):
            limited = True
    rows = [[key, host, first, last] for (key, host), (first, last) in records.items()]
    rows.sort(key=lambda row: row[3], reverse=True)
    gap = old.get('gap_at', 0)
    if type(gap) is not int or not cutoff <= gap <= now:
        gap = 0
    if limited or len(rows) > MAX_ROWS:
        gap = now
    if failed:
        status, reason = 'unavailable', 'journal-error'
    elif gap:
        status, reason = 'partial', 'limited'
    elif 'match' in flags:
        status, reason = 'ok', ''
    else:
        status = 'ok' if rows else 'empty'
        reason = ('no-journal' if 'journal' not in flags else 'no-info' if 'info' not in flags
                  else 'ip-only' if 'ip-only' in flags else 'unattributed' if 'unattributed' in flags else 'no-match')
    return dict(since=since, at=now, status=status, reason=reason, rows=rows[:MAX_ROWS],
                read_to=previous if failed else now, gap_at=gap)


def save(snapshot, gid):
    fd, tmp = tempfile.mkstemp(dir=D, prefix='.v46-')
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(snapshot, stream, separators=(',', ':'))
            stream.flush()
            os.fchown(stream.fileno(), 0, gid)
            os.fchmod(stream.fileno(), 0o640)
            os.fsync(stream.fileno())
        os.replace(tmp, D / 'visits.json')
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def main():
    os.umask(0o077)
    gid = grp.getgrnam('gpt-link').gr_gid
    st = D.lstat()
    if os.geteuid() or not stat.S_ISDIR(st.st_mode) or st.st_uid or st.st_gid != gid or st.st_mode & 0o027:
        raise ValueError('unsafe audit directory')
    with (D / 'lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            settings = json.loads((D / 'settings.json').read_text())
        except FileNotFoundError:
            return
        since = settings['since']
        now = int(time.time())
        if type(since) is not int or since <= 0 or since >= now:
            return
        try:
            old = json.loads((D / 'visits.json').read_text())
        except (FileNotFoundError, ValueError):
            old = {}
        save(aggregate(since, now, old), gid)


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        raise SystemExit('collect46: ' + type(error).__name__) from None
V46_PAYLOAD
cat > "$stage/layout_patch.py" <<'V46_PAYLOAD'
def patch(source: str) -> str:
    """Update a GPT-link V4 dashboard without requiring JavaScript to open cards."""
    import re
    if 'def _fold46(' in source:
        return source
    def once(old, new):
        nonlocal source
        if source.count(old) != 1:
            raise ValueError('无法识别面板布局，已停止升级')
        source = source.replace(old, new, 1)

    # Split the live cards around the subscription. The latter must never be in
    # a periodically replaced subtree (the timer, one-time URL and forms live there).
    prefix = """b='<div id="live-monitor">'+shared_traffic_panel()+"""
    suffix = """+'</div>'+'<section>"""
    match = re.search(re.escape(prefix)+r'([^\n]+?)'+re.escape(suffix),source)
    if not match or '<h2>个人订阅</h2>' not in source:
        raise ValueError('没有找到原面板的流量与个人订阅区')
    live = match.group(1)
    once(match.group(), "b='<section>")
    notice = '''+'<div id="notice46">'+notice46()+'</div>' ''' if 'def notice46():' in source else ''
    once('(shared_traffic_panel()+'+live+').encode()', '(_traffic46()+_live46(a)'+notice+').encode()')
    if '    b+=extra46(s,a,csrf)\n' in source:
        once('    b+=extra46(s,a,csrf)\n','    priority46=extra46(s,a,csrf)\n')
        priority='_fold46(priority46)+'
    else:
        priority=''
    once('    return page(b)', '''    primary46, end46, rest46 = b.partition('</section>')
    return page(_traffic46()+primary46+end46+'''+priority+'''_live46(a)+_fold46(rest46))''')

    # Only flat section cards produced by the local templates are transformed.
    # Preserve all card IDs, nested details, form fields and already escaped HTML.
    helper = r'''
def _fold46(cards):
    def wrap(m):
        attrs, body = m.groups()
        heading = re.search(r'<h2\b[^>]*>.*?</h2>',body,re.S)
        title = '<h2>详细信息</h2>'
        if heading:
            title = heading.group()
            body = body[:heading.start()]+body[heading.end():]
        if 'class="monitor"' in attrs:
            title = title.replace('<h2>', '<h2>服务器监控 · ',1)
        opened = ' open' if 'data-expanded="1"' in attrs else ''
        return ('<section data-fold46'+attrs+'><details class="fold46"'+opened
                +'><summary>'+title+'</summary><div class="fold-body46">'+body+'</div></details></section>')
    return re.sub(r'<section\b([^>]*)>(.*?)</section>',wrap,cards,flags=re.S)
def _traffic46():
    return '<div id="live-traffic">'+shared_traffic_panel()+'</div>'
def _live46(a):
    return '<div id="live-monitor">'+_fold46('''+live+''')+'</div>'
'''
    css = """
section{overflow-wrap:anywhere}
section[data-fold46]{margin:10px 0;padding:0}
.fold46>summary{display:flex;align-items:center;justify-content:space-between;gap:12px;list-style:none;cursor:pointer;min-height:54px;padding:14px 20px;border-radius:14px}
.fold46>summary::-webkit-details-marker{display:none}
.fold46>summary h2{margin:0;font-size:17px;line-height:1.45;min-width:0}
.fold46>summary::after{content:"";flex:none;width:8px;height:8px;border-right:2px solid #92bbee;border-bottom:2px solid #92bbee;margin:-4px 4px 0 0;transform:rotate(45deg)}
.fold46[open]>summary::after{transform:rotate(225deg);margin-top:5px}
.fold46[open]>summary{border-radius:14px 14px 0 0;border-bottom:1px solid #29364a}
.fold46>summary:hover{background:#1a263a}
.fold46>summary:focus-visible{outline:2px solid #79b5ff;outline-offset:-3px}
.fold-body46{padding:14px 20px 20px;overflow-x:auto}
.fold-body46>:first-child{margin-top:0}
.fold-body46>:last-child{margin-bottom:0}
.fold-body46 form.inline{max-width:100%;vertical-align:top}
@supports selector(section:has(details[open])){
 @media(min-width:760px){
 main:has(>#live-traffic){display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}
 main:has(>#live-traffic)>*{grid-column:1/-1;margin:0}
 main:has(>#live-traffic) #live-traffic>section,main:has(>#live-traffic) section[data-fold46]{margin:0;grid-column:1/-1}
 main:has(>#live-traffic) #live-monitor{display:contents}
 main:has(>#live-traffic) section[data-fold46]:has(>.fold46:not([open])){grid-column:auto}
 }
}
@media(max-width:480px){.fold46>summary{padding:12px 14px}.fold46>summary h2{font-size:16px}.fold-body46{padding:14px}.fold-body46 .metric-grid{grid-template-columns:1fr}.fold-body46 .statusline{flex-wrap:wrap}}
"""
    once('def dashboard(s,a,csrf,msg):', helper+'STYLE+='+repr(css)+'\ndef dashboard(s,a,csrf,msg):')

    # The existing self-hosted app.js owns polling. Keep the same disclosure
    # nodes and keyboard focus while replacing the read-only metrics.
    update = """
if(response.ok){
    const incoming=document.createElement("template");
    incoming.innerHTML=await response.text();
    const fresh=incoming.content.querySelector("#live-monitor");
    const usage=incoming.content.querySelector("#live-traffic");
    if(!fresh||!usage)return;
    document.getElementById("live-traffic").innerHTML=usage.innerHTML;
    const notice=document.getElementById("notice46");
    const updated=incoming.content.querySelector("#notice46");
    if(notice&&updated&&notice.innerHTML!==updated.innerHTML)notice.innerHTML=updated.innerHTML;
    const cards=target.querySelectorAll(".fold46");
    const updates=fresh.querySelectorAll(".fold46");
    if(updates.length!==cards.length){target.innerHTML=fresh.innerHTML;return;}
    cards.forEach((card,i)=>{
        const next=updates[i];
        card.parentNode.className=next.parentNode.className;
        for(const part of ["summary",".fold-body46"]){
            const old=card.querySelector(part),newer=next.querySelector(part);
            if(old.innerHTML!==newer.innerHTML)old.innerHTML=newer.innerHTML;
        }
    });
}
"""
    once('if(response.ok)target.innerHTML=await response.text();',' '.join(update.split()))
    compile(source, 'panel.py', 'exec')
    return source
V46_PAYLOAD
cat > "$stage/latency_patch.py" <<'V46_PAYLOAD'
def patch(source: str) -> str:
    """Patch the panel only. Leave service endpoints, timers and routing unchanged."""
    def replace(old, new):
        nonlocal source
        if source.count(old) != 1:
            raise ValueError('测速模块版本不匹配，停止升级 '+old[:60])
        source=source.replace(old,new,1)
    if 'def latency46():' in source:
        raise ValueError('测速模块已安装')
    # Never interpret a failed curl operation's time_total as a latency value.
    replace("    def ms(v): return '—' if v is None else str(v)+' ms'",
            """    def ms(v):
        if type(v) not in (int,float) or not math.isfinite(v) or v<0: return '—'
        return str(v)+' ms'
    age=int(time.time()-x['at'])
    stamp=time.strftime('%m-%d %H:%M:%S',time.gmtime(x['at']+8*3600))""")
    replace('AI 与网络监控 · V4.1</h2><p>每5分钟检测；HTTP可达不代表账号可用。仅测试固定公共网址，不记录用户浏览。</p>\'',
            """VPS 出口 · 服务响应</h2><p>从服务器发起 HTTPS HEAD 请求，记录到收到响应头的总耗时。未包含你的设备到 VPS 的时间。</p>'
    b+='<small>每 5 分钟采样一次 · '+stamp+' UTC+8 · '+str(age)+' 秒前</small>'
    if age>360: b+='<p class="warning">采集延迟，显示上一轮结果。</p>'""")
    replace('<h2>AI 与网络监控</h2><p>等待首次采集或数据已过期。</p>',
            '<h2>VPS 出口 · 服务响应</h2><p>暂无有效数据，请检查采集服务及服务器时间。</p>')
    replace('24小时Google HTTPS响应率：','24 小时 Google 响应率（含 HTTP 错误） ')
    replace("""            cls='healthy' if v['status']=='HTTPS可达' else 'warning'
            b+='<div class="statusline"><span>'+esc(name)+'</span><span class="'+cls+'">'+esc(v['status'])+' · '+esc(ms(v['ms']))+(' · '+str(v['code']) if v['code'] else '')+'</span></div>'
            if not v['reachable']: b+='<small>DNS '+esc(ms(v['dns_ms']))+' · TCP '+esc(ms(v['tcp_ms']))+' · TLS '+esc(ms(v['tls_ms']))+'</small>'""",
            """            code=v.get('code',0)
            ok=(v.get('reachable') is True and v.get('rc')==0 and type(code) is int
                and 200<=code<300 and v.get('status')=='HTTPS可达' and ms(v.get('ms'))!='—')
            label='HTTP '+str(code) if code else ''
            if ok:
                label+=' · '+ms(v['ms'])
            elif v.get('status')!='HTTPS可达':
                label=(label+' · ' if label else '')+str(v.get('status') or '检测失败')
            elif type(code) is int and 300<=code<400:
                label+=' · 未跟随重定向'
            else:
                label='无有效样本'
            cls='healthy' if ok else 'warning'
            b+='<div class="statusline"><span>'+esc(name)+'</span><span class="'+cls+'">'+esc(label)+'</span></div>'""")
    replace("""esc(v['status'])+' · '+esc(ms(v['ms']))+'</span></div>'""",
            """esc(v['status'])+(' · '+esc(ms(v.get('ms'))) if v.get('ok') is True else '')+'</span></div>'""")
    replace('加密DNS测试（VPS系统出口）','VPS 加密 DNS · 完整 HTTPS 请求耗时')
    replace('探针不经过手机到VPS的入口链路；HTTPS耗时波动不是ICMP抖动。线路与DNS变更由管理员通过SSH显式启用，不自动更换出口。',
            'HTTP 成功仅说明测试网址有响应。ICMP 为独立的往返测试。')
    if 'def turbo_panel(a):' in source:
        replace('单节点运行 · 复用V4.1测速 · 不主动更改线路或内核',
                'VPS 出口 · 最近三轮 HTTPS 耗时中位数')
        replace("""    for n,k in [('AI出站','ai'),('视频出站','video')]:""",
                """    src=x.get('source_at')
    if type(src) not in (int,float) or not 0<=time.time()-src<=750:
        b+='<p class="warning">出口测试样本缺失或过期，暂停显示线路和 DNS 建议。</p>'
        x=dict(x,ai={'reason':'等待采样'},video={'reason':'等待采样'},dns=[])
    for n,k in [('AI出站','ai'),('视频出站','video')]:""")
    # The browser initiates a fixed, opt-in, cross-origin probe. It never reads
    # or sends subscription credentials, and cannot enumerate local proxies.
    replace("connect-src 'self';", "connect-src 'self' https://speed.cloudflare.com/__down;")
    html = """<section><h2>本机延迟 · 当前浏览器</h2>
<p>测试当前浏览器到 Cloudflare 的 HTTPS 响应时间。分流可能走直连，网页无法确认所选节点。逐个节点比较请用 v2rayN 的 Ctrl+R。</p>
<button type="button" id="run46">开始测试</button>
<p><strong id="result46" role="status" aria-live="polite">尚未测试</strong></p>
<p id="samples46" hidden></p>
<small>首测单列，随后 5 次取中位数。浏览器可能复用连接。点击后测速端可见出口 IP 和面板来源域名，请求不带登录凭据，结果仅在本页显示。</small>
<details class="local46"><summary>Windows · 通过本机 v2rayN 复测</summary>
<p>选好节点，确认测试网址走该节点。填入本机 SOCKS 端口，复制命令到 PowerShell 运行。网页不会连接本机端口。</p>
<label>本机 SOCKS 端口 <input type="text" inputmode="numeric" autocomplete="off" maxlength="5" size="6" id="port46" placeholder="端口"></label>
<label>测试网址 <select id="url46"><option>www.google.com</option><option>www.gstatic.com</option><option>www.youtube.com</option><option>www.googlevideo.com</option></select></label>
<small id="portmsg46">使用无需认证的本机 SOCKS5 入口。</small>
<textarea readonly hidden aria-label="PowerShell 测试命令" rows="6" id="cmd46"></textarea>
<p>使用同一 curl 进程连续请求两次 /generate_204，两次均返回 HTTP 204 时展示耗时和较小值。请选择与客户端相同的测试网址。实际分流、连接复用和测试间隔可能与 Ctrl+R 不同。</p>
</details></section>"""
    css = """
.local46{margin-top:16px}.local46 summary{cursor:pointer;color:#93c5fd}
#cmd46{margin-top:10px;width:100%;background:#0e1725;color:#dbeafe;border:1px solid #354152;border-radius:10px;padding:12px;resize:vertical}
#samples46{font-variant-numeric:tabular-nums;overflow-wrap:anywhere}#run46:disabled{opacity:.65;cursor:wait}
"""
    js = r"""
;(()=>{
 const el=id=>document.getElementById(id);
 const run=el("run46"),result=el("result46"),samples=el("samples46");
 if(!run)return;
 const port=el("port46"),cmd=el("cmd46"),hint=el("portmsg46"),target=el("url46");
 function update(){
   const p=port.value.trim();
   cmd.hidden=true;cmd.value="";
   if(!/^[1-9]\d{0,4}$/.test(p)||Number(p)>65535){
     hint.textContent=p?"端口范围为 1 至 65535。":"使用无需认证的本机 SOCKS5 入口。";
     return;
   }
   const host=["www.google.com","www.gstatic.com","www.youtube.com","www.googlevideo.com"][target.selectedIndex];
   if(!host)return;
   cmd.value="& { $u = 'https://"+host+"/generate_204'; "+
    "$raw = @(curl.exe -q --noproxy disabled.invalid --socks5-hostname 127.0.0.1:"+p+
    " --max-time 6 -sS -o NUL -o NUL -w '%{http_code} %{time_total}\\n' $u $u); $rc = $LASTEXITCODE; "+
    "$ms = @($raw | ForEach-Object { if ($_ -match '^204 ([0-9.]+)$') { 1000 * [double]::Parse($Matches[1],[Globalization.CultureInfo]::InvariantCulture) } } | Where-Object { $_ -gt 0 }); "+
    "if ($rc -eq 0 -and $ms.Count -eq 2) { 'HTTPS {0:F1} ms / {1:F1} ms, min {2:F1} ms' -f $ms[0],$ms[1],[Math]::Min($ms[0],$ms[1]) } else { 'Failed (expected two HTTP 204 responses)' } }";
   cmd.hidden=false;hint.textContent="点击下方命令可全选。";
 }
 port.addEventListener("input",update);target.addEventListener("change",update);cmd.addEventListener("click",()=>cmd.select());update();
 let active=null,interrupted=false,finished=0,expiry;
 function clear(text){
   finished=0;samples.hidden=true;samples.textContent="";
   result.textContent=text;result.className="";
 }
 function interrupt(){
   if(run.disabled){interrupted=true;if(active)active.abort();}
   if(finished)clear("网络已变化，请重新测试。");
 }
 function stale(){
   if(finished&&(Date.now()-finished>=300000||Date.now()<finished))clear("结果已过期，请重新测试。");
 }
 window.addEventListener("offline",interrupt);
 window.addEventListener("online",interrupt);
 document.addEventListener("visibilitychange",()=>{
   if(document.hidden&&run.disabled)interrupt();
   stale();
 });
 async function measure(i){
   const ctrl=new AbortController();active=ctrl;
   const url="https://speed.cloudflare.com/__down?bytes=1&t="+Date.now()+"-"+i;
   const timer=setTimeout(()=>ctrl.abort(),5000);
   const start=performance.now();
   try{
     const response=await fetch(url,{method:"GET",credentials:"omit",mode:"cors",referrerPolicy:"no-referrer",
       redirect:"error",cache:"no-store",signal:ctrl.signal});
     const elapsed=performance.now()-start;
     if(response.status!==200||response.redirected||response.type==="opaque"){
       ctrl.abort();return response.status?"HTTP "+response.status:"无有效响应";
     }
     if((await response.arrayBuffer()).byteLength!==1)return "响应异常";
     if(ctrl.signal.aborted||elapsed>=5000)return "超时";
     return Number.isFinite(elapsed)&&elapsed>0?elapsed:"计时失败";
   }catch(e){return ctrl.signal.aborted?"超时":"连接或跨域失败";}
   finally{clearTimeout(timer);active=null;}
 }
 const fmt=x=>typeof x==="number"?(x<0.1?"<0.1":x.toFixed(1))+" ms":x;
 run.addEventListener("click",async()=>{
   if(run.disabled)return;
   if(!window.AbortController||!window.fetch){clear("浏览器版本不支持测试。");return;}
   clearTimeout(expiry);clear("正在测试…");run.disabled=true;interrupted=false;
   try{
     const values=[];
     for(let i=0;i<6;i++){
       result.textContent=i===0?"首测中…":"正在复测 "+i+" / 5";
       values.push(await measure(i));
       if(interrupted||document.hidden){clear("测试已中断，请保持前台并重新测试。");return;}
     }
     const tests=values.slice(1),ok=tests.filter(Number.isFinite).sort((a,b)=>a-b);
     const n=ok.length;
     result.className=n===5?"healthy":"warning";
     result.textContent=(n>=3?"复测中位数 "+fmt((ok[(n-1)>>1]+ok[n>>1])/2):"有效样本不足")+" · 成功 "+n+" / 5";
     finished=Date.now();expiry=setTimeout(stale,300050);
     samples.textContent="首测 "+fmt(values[0])+"　复测 "+tests.map(fmt).join(" / ")+"　"+new Date(finished).toLocaleTimeString();
     samples.hidden=false;
   }catch(e){clear("测试未完成，请重试。");}finally{run.disabled=false;}
 });
})();
"""
    # A malformed or partial sampler snapshot must not take the dashboard down.
    wrapper="""
def network_panel():
    try:
        return _network46()
    except (OSError,KeyError,ValueError,TypeError,AttributeError,OverflowError):
        return '<section><h2>VPS 出口 · 服务响应</h2><p>采样格式异常，暂不显示。</p></section>'

def _network46():"""
    replace('def network_panel():',
            'STYLE+='+repr(css)+'\nJS+='+repr(js)+'\ndef latency46():\n    return '+repr(html)+'\n'+wrapper)
    compile(source,'panel.py','exec')
    return source
V46_PAYLOAD
cat > "$stage/review46.py" <<'V46_PAYLOAD'
# Included in panel.py. Never put per-account activity in /monitor or static JS.
AUD46=pathlib.Path('/var/lib/gpt-link-audit46')
OLD46=pathlib.Path('/var/lib/gpt-link-policy')

def load46(p,default):
    try: return json.loads(p.read_text())
    except FileNotFoundError: return default

def notice46():
    try:
        if (AUD46/'settings.json').is_file():
            return '<p class="warning">已开启域名记录。总管理员可查看本账号近 7 天连接的目标域名，不采集页内路径、聊天或搜索内容。</p>'
        return ''
    except OSError: return '<p>账号域名记录状态暂不可用。</p>'

def extra46(s,a,csrf):
    b=latency46()
    if a['role']=='super':
        b+='<section id="review46"><h2>网站访问与禁用</h2><div class="report46"><form method="post" action="/review46">'+hidden('csrf',csrf)+hidden('command','list')+'<button>读取域名记录</button></form></div></section>'
    return b

def data46(s,since,now):
    src=load46(AUD46/'visits.json',{}) if since else {}
    if src.get('since')!=since: src={}
    who={hashlib.sha256(u['uid'].encode('ascii')).hexdigest():u['name']
         for u in s.c.execute('SELECT uid, name FROM accounts ORDER BY name')}
    data=[]; seen=set()
    for key,domain,first,last in src.get('rows',[]):
        if key not in who or not max(since,now-604800)<=last<=now or (key,domain) in seen: continue
        seen.add((key,domain)); data.append((who[key],domain,last))
    return list(who.values()),data,src

def catalog46():
    # V4.2 publishes exact hosts and suffixes. These labels are advisory only.
    def info(name):
        value=load46(OLD46/(name+'.json'),{})
        rules=value.get('rules',[])
        if len(rules)!=1: return None
        return set(rules[0].get('domain',[])),set(rules[0].get('domain_suffix',[]))
    try: allow,deny=info('allow'),info('deny')
    except (OSError,ValueError,AttributeError,TypeError): return lambda d:'unknown'
    def match(d,group):
        exact,suffix=group
        return d in exact or any('.'.join(d.split('.')[i:]) in suffix for i in range(d.count('.')))
    def category(d):
        if deny and match(d,deny): return 'old'
        if not allow or not deny: return 'unknown'
        return 'included' if match(d,allow) else 'unlisted'
    return category

def report46(s,a,csrf,f,feedback='',connection=None):
    if a['role']!='super': raise PermissionError('权限不足')
    now=int(time.time())
    since=load46(AUD46/'settings.json',{}).get('since')
    users,records,snapshot=data46(s,since,now)
    rules=load46(AUD46/'deny.json',{}).get('rules',[])
    blocked=set(rules[0]['domain']) if rules else set()
    if connection is None:
        try: connection=helper('review46',command='check')
        except Exception: connection={}
    ready=bool(connection.get('ok'))
    attached=ready and connection['connected']
    user=f.get('account','')
    view=f.get('view','visits')
    days=f.get('days','7')
    key=f.get('query','').strip().lower()[:253]
    mode=f.get('mode','all')
    labels={'all':'全部状态','unlisted':'名单外','included':'名单内','old':'旧版拒绝名单','unknown':'策略未知','banned':'本页已禁用','free':'本页未禁用'}
    if view not in ('visits','blocks') or mode not in labels or days not in ('1','3','7'): raise ValueError('筛选条件无效')
    if user and user not in users: raise ValueError('该账号已删除，请重新展开')
    try: idx=min(1000,max(0,int(f.get('index','0')[:5])))
    except ValueError: idx=0
    state=dict(account=user,query=key,days=days,mode=mode,view=view,index=idx)
    def opening(op,context=None):
        return ('<form method="post" action="/review46">'+hidden('csrf',csrf)+hidden('command',op)
                +''.join(hidden(k,v) for k,v in (context or {}).items()))
    def button(title,danger=False):
        return '<button'+(' class="danger"' if danger else '')+'>'+esc(title)+'</button></form>'
    def tick(text):
        return '<label class="confirm46"><input type="checkbox" name="ok" value="yes" required> '+esc(text)+'</label>'
    def pick(name,options,current):
        return '<select name="'+name+'">'+''.join('<option value="'+esc(k)+'"'+(' selected' if current==k else '')+'>'+esc(v)+'</option>' for k,v in options)+'</select>'
    def when(t): return time.strftime('%m-%d %H:%M',time.gmtime(t+28800))
    b='<p role="status" class="feedback46">'+esc(feedback)+'</p>' if feedback else ''
    b+='<p>仅总管理员可查看。一个账号访问同一个完整域名只显示一条，最近连接时间按 UTC+8 显示。不同子域名分开处理。</p>'
    b+='<small>目标可能来自后台请求、插件或被拦截的尝试，不能证明本人打开了网页。仅统计经节点且日志同时标明账号与域名的请求。忽略纯 IP、未归属请求和已删除账号。</small>'
    if not ready:
        b+='<p class="warning">节点配置无法核实。'+esc(connection.get('error','请检查节点服务。'))+' 暂停更改禁用列表。</p>'
    elif blocked and not attached:
        b+='<p class="warning">本页禁用规则未挂载，列表可能未生效。请检查节点配置。</p>'
    if not since:
        b+='<h3>账号域名记录已关闭</h3><p>开启后约每分钟汇总一次，只在本机保留最近 7 天，最多 10,000 条。不会回查开启前的访问，也不会向外部审核服务提交这些记录。</p>'
        b+=opening('start')+tick('已告知团队并取得同意')+button('开启记录')
    else:
        b+='<h3>记录中 · '+str(len(records))+' 条账号和域名组合</h3>'
        if not snapshot:
            b+='<p>等待首次采集。若两分钟后仍无结果，请检查 gpt-link-audit46.timer。</p>'
        else:
            status=snapshot.get('status')
            reason={'limited':'数据量过大或采集中断，部分记录可能缺失。','no-journal':'本轮没有收到节点服务日志。','no-info':'本轮未发现 INFO 连接日志。','unattributed':'连接记录无法对应账号。','ip-only':'本轮只识别到 IP 目标。','no-match':'本轮没有可归属的域名。','journal-error':'读取系统日志失败。'}.get(snapshot.get('reason'),'')
            if not 0<=now-snapshot.get('at',0)<180: reason='采集结果已过期，请检查定时器。'
            b+='<p class="'+('warning' if status in ('partial','unavailable') else '')+'">上次采集 '+when(snapshot['at'])+'　'+esc(reason)+'</p>'
        b+='<details><summary>清空或关闭记录</summary><p>这只清除本页的访问记录，不改禁用列表、旧版聚合统计或系统日志。</p>'
        for op,title in [('clear','清空并继续记录'),('stop','关闭并清空记录')]:
            b+=opening(op)+tick('确认'+title)+button(title,True)
        b+='</details>'
    if ready and not connection.get('log_info'):
        b+='<p class="warning">当前节点配置未将 INFO 连接记录送往标准输出，可能无法按账号统计。本升级不会擅自扩大系统日志范围。</p>'
    b+='<div class="tabs46">'
    for v,title in [('visits','访问记录'),('blocks','禁用列表 ('+str(len(blocked))+')')]:
        b+=opening('list',dict(view=v))+'<button class="'+('selected46' if view==v else 'secondary')+'">'+title+'</button></form>'
    b+='</div>'
    b+=opening('list',dict(view=view))+'<div class="filters46">'
    if view=='visits':
        b+='<label>账号'+pick('account',[('','所有账号')]+[(n,n) for n in users],user)+'</label>'
        b+='<label>最近连接'+pick('days',[('1','24 小时'),('3','3 天'),('7','7 天')],days)+'</label>'
        b+='<label>筛选状态'+pick('mode',labels.items(),mode)+'</label>'
    b+='<label>域名包含<input name="query" value="'+esc(key)+'" maxlength="253" placeholder="例如 chatgpt.com" autocomplete="off"></label></div>'+button('筛选 / 刷新')
    b+='<small>名单内外参照 V4.2 的域名库，仅供筛选。禁用仅匹配该完整域名，作用于全部兼容入口上的所有账号。域名不可见的连接不保证拦截。撤销后仍服从原有访问规则。</small>'
    if not attached:
        b+='<p class="warning">首次禁用会加载本地规则并短暂重启节点，请避开团队会议或下载。</p>'
    classify=catalog46()
    if view=='blocks':
        result=[('',d,0,'banned') for d in sorted(blocked) if key in d]
    else:
        result=[]
        for name,host,t in records:
            if (user and name!=user) or key not in host or t<now-int(days)*86400: continue
            typ='banned' if host in blocked else classify(host)
            if mode not in ('all',typ) and not (mode=='free' and typ!='banned'): continue
            result.append((name,host,t,typ))
        result.sort(key=lambda r:-r[2])
    pages=max(1,math.ceil(len(result)/25))
    state['index']=idx=min(idx,pages-1)
    b+='<p>共 '+str(len(result))+' 条 · 第 '+str(idx+1)+' / '+str(pages)+' 页</p>'
    for name,host,t,typ in result[idx*25:(idx+1)*25]:
        off=typ=='banned'
        b+='<div class="visit46"><div><strong>'+esc(host)+'</strong><small>'
        if name: b+=esc(name)+' · '+when(t)+' · '
        b+=esc(labels[typ])+'</small></div>'
        if ready and (not off or attached):
            title='撤销禁用' if off else '禁用'
            prompt='确认撤销该域名的手动禁用' if off else ('确认全员禁用' if attached else '确认全员禁用并短暂重启节点')
            b+='<details><summary>'+title+'</summary>'+opening('undo' if off else 'ban',state)+hidden('domain',host)
            if not attached: b+=hidden('restart','yes')
            b+=tick(prompt)+button(title,not off)+'</details>'
        b+='</div>'
    b+='<div class="tabs46">'
    if idx>0: b+=opening('list',dict(state,index=idx-1))+button('上一页')
    if idx+1<pages: b+=opening('list',dict(state,index=idx+1))+button('下一页')
    b+='</div>'
    if ready:
        b+='<details><summary>手动禁用完整域名</summary>'+opening('ban',state)
        b+='<label>域名<input name="domain" required maxlength="253" placeholder="www.example.com" autocomplete="off"></label>'
        if not attached: b+=hidden('restart','yes')
        b+=tick('确认对所有账号禁用'+('' if attached else '并短暂重启节点'))+button('加入禁用列表',True)+'</details>'
    return b

def action46(s,a,csrf,f):
    if not a or a['role']!='super' or not hmac.compare_digest(csrf.encode(),f.get('csrf','').encode()):
        raise PermissionError('权限不足')
    op=f.get('command')
    if op=='list': return report46(s,a,csrf,f)
    actions={'start':'已开启账号域名记录','stop':'已关闭并清空账号域名记录','clear':'已清空记录','ban':'已写入禁用规则','undo':'已撤销手动禁用'}
    if op not in actions or f.get('ok')!='yes': raise ValueError('请确认操作范围')
    domain=''
    if op in ('ban','undo'):
        domain=re.sub(r'\.$','',f.get('domain','').strip().lower())
        if len(domain)>253 or not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?',domain):
            raise ValueError('请填写完整的英文域名或 Punycode，不带协议、端口、路径或通配符。')
    result=helper('review46',command=op,confirmed=True,restart_ok=f.get('restart')=='yes',domain=domain)
    if not result.get('ok'): raise ValueError(result.get('error','操作失败'))
    text=actions[op]
    # No browsing history or host strings in the shared operation log or in user messages.
    try:
        with s.c: log(s.c,a['name'],text)
    except sqlite3.Error: text+='（操作日志写入失败）'
    if domain: text+=' · '+domain+'。规则用于可识别域名的新连接。'
    try: return report46(s,a,csrf,f,text)
    except ValueError: return report46(s,a,csrf,{},text+'。原筛选条件已重置。')

def serve46(h,s,t,f):
    a,csrf=s.auth(t)
    if not a or a['role']!='super': return h.send(403,b'Forbidden','text/plain')
    try: body=action46(s,a,csrf,f)
    except PermissionError: return h.send(403,b'Forbidden','text/plain')
    except ValueError as e: return h.send(400,str(e).encode(),'text/plain; charset=utf-8')
    except Exception: return h.send(503,'无法确认操作结果，请刷新后核对。'.encode(),'text/plain; charset=utf-8')
    if h.headers.get('X-GPT-Fragment')=='review46': return h.send(200,body.encode())
    return h.send(200,page('<section><h2>网站访问与禁用</h2><a href="/">回到首页</a>'+body+'</section>'))

STYLE+="""
.report46 summary{cursor:pointer;color:#9cc7ff;padding:9px 0}
.report46 small{display:block;overflow-wrap:anywhere}
.report46 .tabs46{display:flex;gap:8px;flex-wrap:wrap;margin-top:16px}
.report46 .filters46{display:grid;grid-template-columns:repeat(auto-fit,minmax(148px,1fr));gap:10px;margin:10px 0}
.filters46 select,.filters46 input{width:100%;display:block}
.visit46{padding:12px 0;display:flex;align-items:start;gap:12px;justify-content:space-between;border-top:1px solid #30415c;overflow-wrap:anywhere}
.visit46 details{flex-shrink:0;max-width:40%}
.visit46 details[open]{border-left:1px solid #354152;padding-left:12px}
.feedback46{color:#7de3bd;background:#142f32;padding:12px;border-radius:10px}
.confirm46{font-size:14px;margin-top:6px}
.report46[aria-busy=true]{opacity:.66;pointer-events:none}
@media(max-width:500px){.visit46{flex-wrap:wrap}.visit46 details[open]{width:100%;max-width:100%}}
"""
JS+=r"""
;(()=>{
 const section=document.getElementById("review46");
 if(!section||!window.fetch||!window.FormData||!window.URLSearchParams)return;
 const box=section.querySelector(".report46"),fold=section.querySelector(".fold46");
 const status=document.createElement("p");
 status.setAttribute("role","status");status.className="warning";status.hidden=true;
 box.before(status);
 let busy=false,first=true;
 async function submit(form){
  if(busy)return;
  busy=true;box.setAttribute("aria-busy","true");
  status.hidden=false;status.textContent="正在核对…";
  try{
   const response=await fetch("/review46",{method:"POST",credentials:"same-origin",
     headers:{"X-GPT-Fragment":"review46"},cache:"no-store",redirect:"error",
     body:new URLSearchParams(new FormData(form))});
   if(!response.ok){
    status.textContent=response.status===403?"登录已过期或权限不足。":response.status===400?await response.text():"暂时无法核对结果，请刷新。";
    if(response.status===403)box.replaceChildren();
    status.scrollIntoView({block:"nearest"});return;
   }
   const html=await response.text();
   box.innerHTML=html;status.hidden=true;
   if(form.elements.command.value!=="list"){
    const notice=document.getElementById("notice46");
    if(notice&&["stop","start"].includes(form.elements.command.value))
     notice.textContent=form.elements.command.value==="start"?"域名记录已开启，仅总管理员可查看近 7 天的目标域名。":"";
   }
   if(section.getBoundingClientRect().top<0)section.scrollIntoView({block:"start"});
  }catch(e){status.textContent="连接中断，请刷新核对操作结果。";}
  finally{busy=false;box.removeAttribute("aria-busy");}
 }
 box.addEventListener("submit",e=>{e.preventDefault();first=false;submit(e.target);});
 if(fold)fold.addEventListener("toggle",()=>{
   if(fold.open&&first){first=false;submit(box.querySelector("form"));}
 });
})();
"""
V46_PAYLOAD
cat > "$stage/gpt-link-audit46.service" <<'V46_PAYLOAD'
[Unit]
Description=GPT-link 4.6 local domain summary
ConditionPathExists=/var/lib/gpt-link-audit46/settings.json

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I /opt/gpt-link/collect46.py
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectHome=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/gpt-link-audit46
RestrictAddressFamilies=AF_UNIX
RestrictSUIDSGID=yes
LimitCORE=0
MemoryMax=160M
Nice=12
TimeoutStartSec=35s
V46_PAYLOAD
cat > "$stage/gpt-link-audit46.timer" <<'V46_PAYLOAD'
[Unit]
Description=Opt-in local per-account domain summary

[Timer]
OnCalendar=*-*-* *:*:00
AccuracySec=3s
Unit=gpt-link-audit46.service

[Install]
WantedBy=timers.target
V46_PAYLOAD
/usr/bin/python3 -I "$stage/patch46.py" "$stage" "$D"
# Validate the existing sing-box configuration and run synthetic checks without
# logging or changing user data. Never execute third-party package managers.
/usr/bin/python3 -I - "$stage" <<'V46_CHECKS'
import pathlib,runpy,sys,time,hashlib,tempfile,sqlite3,types,collections
p=pathlib.Path(sys.argv[1])
c=runpy.run_path(str(p/'collect46.py'))
key='00000000-0000-4000-8000-000000000000'
assert c['parse']('INFO[0010] [42 0ms] inbound/vless[vless-reality]: [gptlink-'+key+'] inbound connection to chatgpt.com:443',set())==(hashlib.sha256(key.encode('ascii')).hexdigest(),'chatgpt.com')
assert not c['parse']('INFO[0010] [42 0ms] inbound/vless[vless-reality]: [gptlink-'+key+'] inbound connection to chatgpt.com/data:443',set())
g=runpy.run_path(str(p/'guard46.py'))
old={'route':{'rules':[{'outbound':'other'}],'rule_set':[]}}
patched,status=g['plan'](old,['vless-reality'],[])
assert not status and g['plan'](patched,['vless-reality'],[],True)[0]==old
assert g['safe_domain']('docs.example.org') and not g['safe_domain']('bad/path')
m=types.ModuleType('fixture')
exec(compile((p/'panel.py').read_text(),'panel.py','exec'),m.__dict__)
m.AUD46=p/'fake'; m.OLD46=p/'fake'
s=m.State.__new__(m.State); s.c=sqlite3.connect(':memory:'); s.c.row_factory=sqlite3.Row; m.schema(s.c)
s.subs={}
for i,role in enumerate(('super','manager','user')):
    s.c.execute('INSERT INTO accounts VALUES(?,?,?,?,?,1)',(role,'-',role,None,key[:-1]+str(i)))
    a=s.account(role)
    body=m.dashboard(s,a,'sample','').decode()
    assert body.index('服务器共享流量')<body.index('个人订阅')<body.index('<details')
    assert ('id="review46"' in body)==(role=='super')
    assert 'class="fold46" open' not in body
    if role!='super':
        try: m.action46(s,a,'x',{'command':'list','csrf':'x'})
        except PermissionError: pass
        else: raise RuntimeError('role check')
s.c.close()
print('通过布局、角色隔离、域名解析和规则往返检查。')
V46_CHECKS
if [[ $mode == --check ]]; then echo '预检完成，未替换面板或节点配置。'; exit 0; fi
mkdir -m 0700 "$stage/base"
for f in panel.py node.py shield44.py monitor.py; do
 if [[ -f $stage/$f ]]; then cp -p -- "$D/$f" "$stage/base/$f"; fi
done
mv -T -- "$stage/base" "$B"
sha256sum "$B"/*.py > "$B/backup.sha256"
changed=1
install -d -m 0750 -o root -g gpt-link "$A"
install -m 0644 "$stage/$T.service" "$U/$T.service"
install -m 0644 "$stage/$T.timer" "$U/$T.timer"
systemctl daemon-reload
systemctl enable --now "$T.timer"
systemctl is-active --quiet "$T.timer" || fail '审计定时器未运行'
items=("$U/$T.service" "$U/$T.timer")
for f in guard46.py collect46.py node.py shield44.py monitor.py panel.py; do
 if [[ -f $stage/$f ]]; then
   chmod 0755 "$stage/$f"
   mv -fT -- "$stage/$f" "$D/$f"
   items+=("$D/$f")
 fi
done
printf '{"op":"review46","command":"check"}\n' | runuser -u gpt-link -- /usr/bin/sudo -n -- "$D/node.py" | /usr/bin/python3 -I -c '
import json,sys
v=json.load(sys.stdin)
if not v.get("ok"): print("提示 · "+v.get("error","原有规则需要检查，暂时无法禁用域名。"))
elif not v.get("log_info"): print("提示 · 当前日志配置可能没有账号域名信息，面板不会自动开启系统详细日志。")'
panel_start || fail '新版面板健康检查未通过'
sha256sum "${items[@]}" > "$B/installed.sha256"
changed=0
echo 'GPT-link V4.6 已安装。请重新登录，打开「网站访问与禁用」管理记录。'
echo "原程序已备份至 $B，新增记录默认关闭。"
echo '升级未自动启用域名禁用。首次手动禁用将提示节点短暂重连。'

