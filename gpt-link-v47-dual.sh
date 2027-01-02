#!/usr/bin/env bash
# GPT-link V4.7 dual subscription. Install only on two already working hosts.
# VPS-01: main   VPS-02: peer   VPS-01: connect
# status / sync / off (old) / remove-peer (new) / check
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
unset CDPATH PYTHONPATH PYTHONHOME
fail(){ echo "已停止 · $*" >&2; exit 1; }
[[ $EUID == 0 ]] || fail '请使用 root 终端'
[[ $# == 1 ]] || fail '旧机 main / 新机 peer / 旧机 connect / status / check / off / remove-peer'
action=$1
ROOT=/opt/gpt-link
D=$ROOT/dual47
A=/var/lib/gpt-link-dual47
P=/opt/gpt-link-peer47
S=/etc/sudoers.d/gptlink47
U=/etc/systemd/system
MAIN=gpt-link-dual47
WATCH=gpt-link-expire47
ACCOUNT=gptlink47
PY=/usr/bin/python3
PUB=/etc/ssh/ssh_host_ed25519_key.pub
[[ -x $PY && -d /run/systemd/system ]] || fail '仅支持带 Python 3.8+ 和 systemd 的 Linux'
"$PY" -I -c 'import sys;sys.exit(sys.version_info<(3,8))' || fail '请先检查 Python 版本'
trusted(){
 [[ -e $1 && ! -L $1 && $(stat -c %u "$1") == 0 ]] && (( (8#$(stat -c %a "$1") & 022) == 0 ))
}
absent(){ [[ ! -e $1 && ! -L $1 ]] || fail "已有同名内容，保留原状 $1"; }
check_main(){
 local f
 for f in "$ROOT" "$ROOT"/{panel,node,policy42,guard46}.py "$ROOT/backups"; do
   trusted "$f" || fail "请确认旧机已安装 GPT-link V4.6 并且文件权限正常 $f"
 done
 systemctl is-active --quiet sing-box.service || fail '旧机节点未运行'
}
panel_ok(){
 local n
 for n in {1..20}; do
  if [[ $(curl -q --noproxy '*' --proxy '' -fsS --max-time 2 http://127.0.0.1:8443/health 2>/dev/null || true) == ok ]]; then return 0; fi
  sleep 1
 done
 return 1
}
panel_restart(){
 systemctl restart gpt-link.service && systemctl start gpt-link-tunnel.service &&
 panel_ok && systemctl is-active --quiet gpt-link-tunnel.service
}
publish(){
 local tmp
 tmp=$(mktemp "$ROOT/.swap47.XXXXXXXX") || return 1
 install -m 0755 -- "$1" "$tmp" && mv -fT -- "$tmp" "$ROOT/panel.py"
}
write_timer(){
 local unit=$1 path=$2
 cat >"$U/$unit.service" <<EOF
[Unit]
Description=GPT-link V4.7 $unit
After=network-online.target sing-box.service
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I $path
UMask=0077
PrivateTmp=true
TimeoutStartSec=160
LimitCORE=0
EOF
 cat >"$U/$unit.timer" <<EOF
[Unit]
Description=GPT-link V4.7 $unit every minute
[Timer]
OnBootSec=45s
OnCalendar=*-*-* *:*:00
AccuracySec=2s
Unit=$unit.service
[Install]
WantedBy=timers.target
EOF
 chmod 0644 "$U/$unit."{service,timer}
 systemctl daemon-reload
}
remove_timer(){
 systemctl disable --now "$1.timer" >/dev/null 2>&1 || true
 systemctl stop "$1.service" >/dev/null 2>&1 || true
 rm -f -- "$U/$1."{service,timer}
 systemctl daemon-reload
}
pub_a(){ echo 'A 公钥 · 请把下一行完整复制到新 VPS，切勿复制任何私钥'; awk 'NR==1{print $1,$2}' "$D/pairkey.pub"; }
pub_b(){ echo 'B 公钥 · 请把下一行完整复制回旧 VPS，切勿复制任何私钥'; awk 'NR==1{print $1,$2}' "$PUB"; }
prepared=0
newuser=0
trial=0
replaced=0
stage=$(mktemp -d /run/gpt-link47.XXXXXXXX)
cleanup(){
 local rc=$?
 trap - EXIT INT TERM
 if ((trial)); then
   set +e
   if ((replaced)); then
      if publish "$D/original.py" && panel_restart; then
        echo '已恢复 V4.6 面板。' >&2
      else echo "恢复未完成，原文件保存在 $D/original.py" >&2; fi
   fi
   "$PY" -I "$D/main47.py" disconnect
   systemctl disable --now "$MAIN.timer" >/dev/null 2>&1
   rc=1
 fi
 if ((prepared==1)); then
   set +e
   remove_timer "$MAIN"
   rm -rf -- "$D"
   rmdir -- "$A" 2>/dev/null
   rc=1
 elif ((prepared==2)); then
   set +e
   remove_timer "$WATCH"
   rm -f -- "$S"
   if ((newuser)); then userdel "$ACCOUNT"; fi
   rm -rf -- "$P"
   rc=1
 fi
 rm -rf -- "$stage";exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cat > "$stage/check47.py" <<'EMBED47'
#!/usr/bin/python3 -I
"""Read-only local preflight. No connection attempts, no per-host details in output."""
import json
import os
import re
import stat
import subprocess
import sys
import uuid
from pathlib import Path

# Use the same inbound selection as GPT-link v4.6, never import code from a checked host.
PREFIX='gptlink-'
def marked(u):
    n=u.get('name',''); return isinstance(n,str) and n.startswith(PREFIX) and valid_id(n[len(PREFIX):])
def valid_id(s):
    try: return isinstance(s,str) and str(uuid.UUID(s))==s and uuid.UUID(s).version==4
    except (ValueError,TypeError,AttributeError): return False
def eligible(cfg):
    out=[]
    for i in cfg.get('inbounds',[]):
        typ=i.get('type'); tag=i.get('tag',''); tls=i.get('tls') or {}; r=tls.get('reality') or {}; t=i.get('transport') or {}
        if not isinstance(i.get('users'),list) or not i['users'] or not isinstance(i.get('listen_port'),int): continue
        orig=[u for u in i['users'] if not marked(u)]
        if not orig: continue
        if typ in ('vless','trojan'):
            if not tls.get('enabled') or not r.get('enabled') or not tls.get('server_name') or not r.get('private_key') or not r.get('short_id'): continue
            if typ=='vless':
                if not re.fullmatch(r'vless-(?:reality|grpcr)(?:-warp)?',tag) or t.get('type') not in (None,'grpc'): continue
                if any(u.get('flow','') not in ('','xtls-rprx-vision') for u in orig): continue
                flow=orig[0].get('flow','')
                if t.get('type')=='grpc' and (not t.get('service_name') or flow): continue
            else:
                if not re.fullmatch(r'trojan-reality(?:-warp)?',tag) or t: continue
                flow=''
        elif typ=='vmess':
            if not re.fullmatch(r'vmess-ws(?:-warp)?',tag) or t.get('type')!='ws' or tls.get('enabled') or not t.get('path'): continue
            flow=''
        else: continue
        out.append((i,flow))
    if not out: raise ValueError('No compatible inbounds')
    return out


def read_local(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as source:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError()
        data = source.read(4 * 1024 * 1024 + 1)
        if len(data) > 4 * 1024 * 1024:
            raise ValueError()
        return data.decode('utf-8')


def service(unit):
    """Keep local systemd output private. Read only three fixed unit properties."""
    try:
        out = subprocess.run(
            ['/usr/bin/systemctl', '--no-pager', '--no-ask-password', 'show',
             '-p', 'LoadState', '-p', 'ActiveState', '-p', 'ExecStart', unit],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=4, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
        props = dict(line.split('=', 1) for line in out.stdout.decode('utf-8', 'replace').splitlines()
                     if '=' in line)
        if props.get('LoadState') == 'not-found':
            return 'absent', False
        if out.returncode or 'ActiveState' not in props:
            return 'unknown', False
        cmd = props.get('ExecStart', '')
        standard = all(re.search(expr, cmd) for expr in (
            r'(?:path=|argv\[\]=|^)/usr/local/bin/sing-box(?=\s|;|$)',
            r'(?:^|\s)-c\s+/opt/sing-box/config\.json(?=\s|;|$)',
            r'(?:^|\s)-D\s+/opt/sing-box/data(?=\s|;|$)'))
        return ('active' if props['ActiveState'] == 'active' else 'inactive'), standard
    except (OSError, subprocess.SubprocessError, ValueError):
        return 'unknown', False


def inspect_host(root=Path('/'), query=service):
    """Return only booleans, counts and enumerated status codes."""
    root = Path(root)
    def markers(*paths):
        return any(os.path.lexists(root / p) for p in paths)
    sb, standard = query('sing-box.service')
    web, _ = query('gpt-link.service')
    legacy, _ = query('sing-box-plus-sub.service')
    old_sub = legacy == 'active' or markers('opt/sing-box/sub.env')
    peer = markers('opt/gpt-link-peer47')
    other = markers('usr/local/x-ui', 'etc/x-ui', 'etc/systemd/system/x-ui.service',
                    'usr/local/v2-ui', 'opt/marzban', 'opt/hiddify-manager', 'opt/3x-ui')
    panel = markers('opt/gpt-link', 'var/lib/gpt-link', 'etc/systemd/system/gpt-link.service',
                    'etc/sudoers.d/gpt-link') or web in ('active', 'inactive')
    v46 = False
    if panel:
        try:
            src = read_local(root / 'opt/gpt-link/panel.py')
            v46 = all(x in src for x in ('def extra46(', 'def _fold46(', 'def serve46(')) and ('V4.6' in src or 'def dual47(' in src) and all(
                (root / p).is_file() for p in ('opt/gpt-link/node.py', 'opt/gpt-link/guard46.py',
                                                'opt/gpt-link/policy42.py', 'var/lib/gpt-link/accounts.sqlite3'))
        except (ValueError, OSError):
            pass
    install = markers('opt/sing-box', 'usr/local/bin/sing-box', 'etc/sing-box', 'etc/xray',
                      'usr/local/etc/xray', 'etc/systemd/system/sing-box.service',
                      'etc/systemd/system/xray.service') or sb in ('active','inactive')
    cfg = root / 'opt/sing-box/config.json'
    exe = root / 'usr/local/bin/sing-box'
    files = exe.is_file() and os.access(exe,os.X_OK) and (root / 'opt/sing-box/data').is_dir()
    count = 0
    layout = 'absent'
    managed = False
    if os.path.lexists(cfg):
        layout = 'invalid'
        try:
            conf = json.loads(read_local(cfg))
            inbounds = conf.get('inbounds', [])
            if not isinstance(inbounds, list):
                raise ValueError()
            for item in inbounds:
                if not isinstance(item, dict):
                    raise ValueError()
                entries = item.get('users')
                if isinstance(entries, list):
                    managed = managed or any(isinstance(u,dict) and marked(u) for u in entries)
                    peer = peer or any(isinstance(u,dict) and isinstance(u.get('name'),str) and
                                       u['name'].startswith('gptpeer47-') for u in entries)
            try:
                members = eligible(conf)
            except ValueError:
                members = []
            count = len(members)
            layout = 'matched' if count else 'no-match'
        except (ValueError, OSError, KeyError, TypeError, AttributeError, RecursionError):
            pass
    ready = sb == 'active' and standard and files and layout == 'matched'
    if panel:
        role = 'primary' if v46 else 'existing'
    elif other or managed or peer:
        role = 'other'
    elif ready:
        role = 'node'
    elif install or old_sub:
        role = 'custom'
    elif 'unknown' in (sb,web,legacy):
        role = 'unknown'
    else:
        role = 'empty'
    usable = (ready and not other and not peer and not old_sub and legacy != 'unknown' and
              ((role == 'primary' and web == 'active') or (role == 'node' and web == 'absent')))
    return dict(role=role, compatible=usable, count=count, files=files, config=layout,
                singbox=sb, panel=web, standard=standard, legacy=old_sub,
                other=other, peer=peer, unknown='unknown' in (sb,web,legacy))


def render(r):
    status = {'active':'运行中','inactive':'未运行','unknown':'未能核实','absent':'未发现'}
    names = {'primary':'已有 GPT-link 兼容主面板', 'existing':'已有面板或残留，版本待核对',
             'other':'其他面板或已托管节点','node':'独立 Sing-Box-Plus 兼容节点',
             'empty':'未发现已知面板或节点','custom':'自定义或未完整运行的节点',
             'unknown':'系统服务状态待核实'}
    cfg = {'matched':'结构匹配','no-match':'无匹配入口','absent':'未找到','invalid':'读取失败或格式不匹配'}
    yesno = lambda v: '是' if v else '否'
    lines = ['本机接入预检 · '+names[r['role']],
             '面板服务 '+status[r['panel']]+' · 节点服务 '+status[r['singbox']],
             '默认安装目录和程序齐全 '+yesno(r['files'])+' · 服务启动路径匹配 '+yesno(r['standard']),
             '节点配置 '+cfg[r['config']]+' · 兼容入口 '+str(r['count'])+' 个']
    if r['legacy']:
        lines.append('发现旧订阅服务或其配置，请先在原管理工具核对并关闭旧订阅。')
    if r['other']:
        lines.append('检测到其他面板痕迹，请确认现有节点归属。')
    if r['peer']:
        lines.append('检测到第二台节点的接入记录，请先检查现有配对，避免重复安装。')
    if r['unknown']:
        lines.append('部分服务状态无法核实，请确认系统使用 systemd。')
    if r['compatible']:
        lines.append('可作为原面板继续接入，请保留已有账号。' if r['role']=='primary'
                     else '可作为第二台节点继续接入，无需再装面板。')
    elif r['role']=='empty':
        lines.append('请先在新机准备兼容节点并验证独立可用，再接入原面板。')
    else:
        lines.append('暂缓接入，请核对现有面板、节点配置和服务状态，避免覆盖。')
    lines.append('仅检查本机文件和服务，未更改设置，未测试外网连接。')
    return '\n'.join(lines)


def main():
    if os.geteuid():
        print('请使用服务器管理员权限运行只读检查。')
        return 2
    try:
        output = render(inspect_host())
    except Exception:
        print('本机预检未完成，请核对系统和文件权限。')
        return 2
    print(output)
    return 0


if __name__=='__main__':
    sys.exit(main())
EMBED47
cat > "$stage/links47.py" <<'EMBED47'
"""Only the secondary's public connection settings cross the manifest boundary."""
import base64
import ipaddress
import json
import re
import uuid
from urllib.parse import quote, urlencode

# Keep the protocol inventory as narrow as the V4.6 helper. Addresses, account
# credentials and titles are always supplied locally by the primary.
_TAGS = {'vmess-ws': ('vmess', 'ws'), 'vless-reality': ('vless', 'tcp'),
         'vless-grpcr': ('vless', 'grpc'), 'trojan-reality': ('trojan', 'tcp')}
_BASE = {'tag', 'type', 'port', 'net'}
_REALITY = {'sni', 'pbk', 'sid'}
_DNS = re.compile(r'(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?')


def _require(ok):
    if not ok:
        raise ValueError('Invalid secondary node or subscription field')


def _path(value, ws):
    _require(type(value) is str and 1 <= len(value) <= 512)
    pat = r'/[A-Za-z0-9._~/-]*(?:\?ed=[0-9]{1,5})?' if ws else r'/?[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*'
    _require(re.fullmatch(pat, value) and '//' not in value)
    _require(not set(value.partition('?')[0].split('/')).intersection({'.', '..'}))


def validate(nodes):
    """Fail closed for unknown keys, protocols, ambiguous ports and nested URLs."""
    _require(type(nodes) is list and 1 <= len(nodes) <= 2 * len(_TAGS))
    seen = set()
    ports = set()
    for node in nodes:
        _require(type(node) is dict and _BASE <= node.keys())
        tag, proto, port, net = (node[k] for k in ('tag', 'type', 'port', 'net'))
        _require(type(tag) is str and tag not in seen)
        name = tag[:-5] if tag.endswith('-warp') else tag
        _require(_TAGS.get(name) == (proto, net))
        _require(type(port) is int and 1 <= port <= 65535 and port not in ports)
        seen.add(tag)
        ports.add(port)
        if proto == 'vmess':
            _require(node.keys() == _BASE | {'path'})
            _path(node['path'], True)
            continue
        extra = {'service'} if net == 'grpc' else {'flow'} if proto == 'vless' else set()
        _require(node.keys() == _BASE | _REALITY | extra)
        sni, pbk, sid = (node[k] for k in ('sni', 'pbk', 'sid'))
        _require(type(sni) is str and len(sni) <= 253 and _DNS.fullmatch(sni))
        _require(type(pbk) is str and re.fullmatch('[A-Za-z0-9_-]{43}', pbk))
        _require(base64.urlsafe_b64encode(base64.urlsafe_b64decode(pbk + '=')).decode() == pbk + '=')
        _require(type(sid) is str and re.fullmatch('(?:[a-fA-F0-9]{2}){0,8}', sid))
        if net == 'grpc':
            _path(node['service'], False)
        if 'flow' in node:
            _require(node['flow'] in ('', 'xtls-rprx-vision'))
    return nodes


class SensitiveTemplate(ValueError):
    code = 'public-credential'


def safe_inbounds(core, cfg):
    """Skip a template if a public field would disclose an existing credential."""
    entries = core['eligible'](cfg)
    secrets = set()
    for inbound, _ in entries:
        for user in inbound['users']:
            for field in ('password', 'uuid'):
                value = user.get(field)
                if type(value) is str and value:
                    secrets.add(value)
        tls = inbound.get('tls') or {}
        key = (tls.get('reality') or {}).get('private_key')
        if type(key) is str and key:
            secrets.add(key)
    def sensitive(value):
        if type(value) is not str:
            return False
        parts = value.partition('?')[0].split('/')
        return bool(secrets.intersection(parts) or any(
            len(key) >= 12 and key in value for key in secrets))
    allowed = []
    for inbound, flow in entries:
        t = inbound.get('transport') or {}
        tls = inbound.get('tls') or {}
        sid = (tls.get('reality') or {}).get('short_id') or [None]
        public = (t.get('path'), t.get('service_name'), tls.get('server_name'), sid[0])
        if not any(map(sensitive, public)):
            allowed.append((inbound, flow))
    if not allowed:
        raise SensitiveTemplate('No independent secondary transport credentials')
    return allowed


def manifest(core, cfg):
    """Run on VPS-02. Construct from an allowlist, never copy an inbound."""
    nodes = []
    for inbound, flow in safe_inbounds(core, cfg):
        transport = inbound.get('transport') or {}
        item = dict(tag=inbound['tag'], type=inbound['type'], port=inbound['listen_port'],
                    net=transport.get('type', 'tcp'))
        if item['type'] == 'vmess':
            item['path'] = transport['path']
        else:
            tls = inbound['tls']
            reality = tls['reality']
            ids = reality['short_id']
            _require(type(ids) is list and ids)
            item.update(sni=tls['server_name'], sid=ids[0], pbk=core['public_key'](reality['private_key']))
            if item['net'] == 'grpc':
                item['service'] = transport['service_name']
            elif item['type'] == 'vless':
                item['flow'] = flow
        nodes.append(item)
    return validate(nodes)


def payload(nodes, uid, ip, label):
    """Build one user's VPS-02 lines in the original panel's base64 format."""
    validate(nodes)
    _require(type(uid) is str and len(uid) == 36)
    token = uuid.UUID(uid)
    _require(str(token) == uid and token.version == 4)
    _require(type(ip) is str and 7 <= len(ip) <= 15)
    addr = ipaddress.IPv4Address(ip)
    _require(str(addr) == ip and addr.is_global and not addr.is_multicast and not addr.is_reserved)
    _require(type(label) is str and 1 <= len(label) <= 48 and label.isprintable()
             and label.strip() == label and not set(label).intersection('#@/?%&=:\\|<>'))
    lines = []
    for item in nodes:
        tag, proto = item['tag'], item['type']
        title = 'VPS-02 ' + label + ' | ' + tag
        if proto == 'vmess':
            data = dict(v='2', ps=title, add=ip, port=str(item['port']), id=uid, aid='0',
                        net='ws', type='none', host='', path=item['path'], tls='')
            raw = json.dumps(data, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
            lines.append('vmess://' + base64.b64encode(raw).decode('ascii'))
        else:
            query = dict(security='reality', sni=item['sni'], fp='chrome',
                         pbk=item['pbk'], sid=item['sid'], type=item['net'])
            if proto == 'vless':
                query['encryption'] = 'none'
            if item.get('flow'):
                query['flow'] = item['flow']
            if item['net'] == 'grpc':
                query['serviceName'] = item['service']
            lines.append(proto + '://' + uid + '@' + ip + ':' + str(item['port']) +
                         '?' + urlencode(query) + '#' + quote(title, safe=''))
    return base64.b64encode(('\n'.join(lines) + '\n').encode('ascii')).decode('ascii')
EMBED47
cat > "$stage/core.py" <<'EMBED47'
#!/usr/bin/python3 -I
"""Privileged helper. Only manages credentials marked gptpeer47-<UUID>."""
import base64, copy, fcntl, ipaddress, json, os, pathlib, re, stat, subprocess, sys, tempfile, time, uuid
from urllib.parse import urlencode, quote
ROOT=pathlib.Path('/opt/gpt-link-peer47'); CFG=pathlib.Path('/opt/sing-box/config.json'); BIN='/usr/local/bin/sing-box'; DATA='/opt/sing-box/data'; UNIT='sing-box.service'
ENV=dict(PATH='/usr/local/bin:/usr/bin:/bin',ENABLE_DEPRECATED_LEGACY_DNS_SERVERS='true',ENABLE_DEPRECATED_WIREGUARD_OUTBOUND='true')
PREFIX='gptpeer47-'
def run(args, **kw): return subprocess.run(args,check=True,timeout=35,env=ENV,stdout=subprocess.PIPE,stderr=subprocess.PIPE,**kw)
def public_key(private):
    raw=base64.urlsafe_b64decode(private+'='*((-len(private))%4))
    if len(raw)!=32: raise ValueError('Reality private key length')
    der=bytes.fromhex('302e020100300506032b656e04220420')+raw
    pub=run(['/usr/bin/openssl','pkey','-inform','DER','-pubout','-outform','DER'],input=der).stdout
    if len(pub)!=44 or pub[:12]!=bytes.fromhex('302a300506032b656e032100'): raise ValueError('Reality public key format')
    return base64.urlsafe_b64encode(pub[-32:]).decode().rstrip('=')
def marked(u):
    n=u.get('name',''); return isinstance(n,str) and n.startswith(PREFIX) and valid_id(n[len(PREFIX):])
def valid_id(s):
    try: return isinstance(s,str) and str(uuid.UUID(s))==s and uuid.UUID(s).version==4
    except (ValueError,TypeError,AttributeError): return False
def eligible(cfg):
    out=[]
    for i in cfg.get('inbounds',[]):
        typ=i.get('type'); tag=i.get('tag',''); tls=i.get('tls') or {}; r=tls.get('reality') or {}; t=i.get('transport') or {}
        if not isinstance(i.get('users'),list) or not i['users'] or not isinstance(i.get('listen_port'),int): continue
        orig=[u for u in i['users'] if not marked(u)]
        if not orig: continue
        if typ in ('vless','trojan'):
            if not tls.get('enabled') or not r.get('enabled') or not tls.get('server_name') or not r.get('private_key') or not r.get('short_id'): continue
            if typ=='vless':
                if not re.fullmatch(r'vless-(?:reality|grpcr)(?:-warp)?',tag) or t.get('type') not in (None,'grpc'): continue
                if any(u.get('flow','') not in ('','xtls-rprx-vision') for u in orig): continue
                flow=orig[0].get('flow','')
                if t.get('type')=='grpc' and (not t.get('service_name') or flow): continue
            else:
                if not re.fullmatch(r'trojan-reality(?:-warp)?',tag) or t: continue
                flow=''
        elif typ=='vmess':
            if not re.fullmatch(r'vmess-ws(?:-warp)?',tag) or t.get('type')!='ws' or tls.get('enabled') or not t.get('path'): continue
            flow=''
        else: continue
        out.append((i,flow))
    if not out: raise ValueError('No compatible inbounds')
    return out
def credential(uid,typ,flow):
    u={'name':PREFIX+uid}
    if typ=='trojan': u['password']=uid
    else: u['uuid']=uid
    if flow: u['flow']=flow
    return u
def mutate(cfg,ids):
    c=copy.deepcopy(cfg)
    for i in c.get('inbounds',[]):
        if isinstance(i.get('users'),list): i['users']=[u for u in i['users'] if not marked(u)]
    for i,flow in eligible(c):
        key='password' if i['type']=='trojan' else 'uuid'
        if any(u.get(key) in ids for u in i['users']): raise ValueError('Credential collision')
        i['users'].extend(credential(uid,i['type'],flow) for uid in sorted(ids))
    return c
def check(path): run([BIN,'check','-c',str(path),'-D',DATA])
def atomic(path, data, mode, owner):
    fd,p=tempfile.mkstemp(prefix='.gptlink-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),mode); os.fchown(f.fileno(),*owner); f.write(data); f.flush(); os.fsync(f.fileno())
        os.replace(p,path)
        d=os.open(path.parent,os.O_DIRECTORY); os.fsync(d); os.close(d)
    finally:
        if os.path.exists(p): os.unlink(p)
def apply(old,new):
    if old==new: return
    st=CFG.stat(); raw=CFG.read_bytes(); mode=stat.S_IMODE(st.st_mode); owner=(st.st_uid,st.st_gid)
    if json.loads(raw)!=old: raise ValueError('Config changed externally; retry')
    backup=ROOT/'backups'/('config-'+str(time.time_ns())+'.json'); backup.write_bytes(raw); backup.chmod(0o600)
    fd,p=tempfile.mkstemp(prefix='.gptcheck-',suffix='.json',dir=CFG.parent)
    try:
        with os.fdopen(fd,'w') as f: json.dump(new,f,ensure_ascii=False,indent=2)
        check(p)
        if CFG.read_bytes()!=raw: raise ValueError('Config changed externally; retry')
        atomic(CFG,pathlib.Path(p).read_bytes(),mode,owner)
        try:
            run(['/usr/bin/systemctl','restart',UNIT]); time.sleep(2); run(['/usr/bin/systemctl','is-active','--quiet',UNIT])
        except Exception:
            atomic(CFG,raw,mode,owner)
            run(['/usr/bin/systemctl','restart',UNIT]); raise RuntimeError('Restart failed; original config restored')
    finally: os.unlink(p)
EMBED47
cat > "$stage/peer47.py" <<'EMBED47'
#!/usr/bin/python3 -I
"""Secondary host only. A forced SSH command with a bounded declarative API."""
import copy, fcntl, json, os, pathlib, re, runpy, signal, stat, sys, time

ROOT=pathlib.Path('/opt/gpt-link-peer47')
LIMIT=1024*1024
LEASE=300
PREFIX='gptpeer47-'
HOST=re.compile(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?')
SPECIAL=['169.254.0.0/16','100.64.0.0/10','0.0.0.0/8','127.0.0.0/8',
         '224.0.0.0/4','::1/128','fe80::/10','fc00::/7','ff00::/8']

def require(ok):
    if not ok: raise ValueError('peer check failed')

def unique(pairs):
    obj=dict(pairs)
    require(len(obj)==len(pairs))
    return obj

def decode(data):
    require(0<len(data)<=LIMIT)
    return json.loads(data.decode('utf-8'),object_pairs_hook=unique)

def normalize(block):
    require(type(block)==dict and set(block)=={'domain','domain_suffix'})
    out={}
    for key,items in block.items():
        require(type(items)==list and len(items)<=20000)
        for host in items:
            require(type(host)==str and len(host)<=253 and HOST.fullmatch(host))
        if items: out[key]=sorted(set(items))
    return out

def unpack(req,core):
    require(type(req)==dict and type(req.get('v'))==int and req['v']==1)
    if req.get('op') in ('probe','detach'):
        require(set(req)=={'v','op'})
        return req['op'],[],None
    require(req.get('op')=='sync' and set(req)=={'op','v','ids','policy'})
    ids=req['ids']; pol=req['policy']
    require(type(ids)==list and len(ids)<=200 and all(map(core['valid_id'],ids)) and len(set(ids))==len(ids))
    require(type(pol)==dict and set(pol)=={'strict','allow','deny'} and type(pol['strict'])==bool)
    allow,deny=normalize(pol['allow']),normalize(pol['deny'])
    require(not pol['strict'] or allow)
    return 'sync',sorted(ids),(pol['strict'],allow,deny)

def prefix_rules(ids,tags,policy):
    if not ids: return []
    strict,allow,deny=policy
    clauses=[]
    if strict:
        clauses=[{'ip_is_private':True},{'ip_cidr':SPECIAL},{'network':'udp'},{'port':[80,443],'invert':True}]
    if deny: clauses.append(deny)
    if strict: clauses.append(dict(allow,invert=True))
    names=[PREFIX+i for i in ids]
    # Preserve existing policies. Each additional rule can only reject a
    # connection authenticated as a managed user on a compatible inbound.
    return [dict(type='logical',mode='and',action='reject',
                 rules=[{'inbound':tags},{'auth_user':names},clause]) for clause in clauses]

def managed(cfg):
    users={}
    for i in cfg['inbounds']:
        entries=[u for u in i.get('users',[]) if isinstance(u,dict) and str(u.get('name','')).startswith(PREFIX)]
        if entries:
            require(i.get('tag') and i['tag'] not in users)
            users[i['tag']]=entries
    return users

def empty():
    return {'users':{},'rules':[],'route_exists':True,'rules_exist':True}

def owned(cfg,recipe):
    rr=cfg.get('route',{}).get('rules',[])
    expected=recipe['rules']
    return (isinstance(rr,list) and rr[:len(expected)]==expected
            and all(rr.count(r)==1 for r in expected) and managed(cfg)==recipe['users'])

def remove(cfg,recipes):
    """Delete only exact generated credentials and rules, even after an external edit."""
    result=copy.deepcopy(cfg)
    rr=result.get('route',{}).get('rules',[])
    require(isinstance(rr,list))
    records={}
    for recipe in recipes:
        for users in recipe['users'].values():
            for u in users:
                records.setdefault(u['name'],[]).append(u)
        for rule in recipe['rules']:
            if rule in rr: rr.remove(rule)
    # A third-party edit can rename or move an inbound. Remove only the exact
    # account objects we created, regardless of the current inbound's tag.
    for i in result['inbounds']:
        if records and isinstance(i.get('users'),list):
            i['users']=[u for u in i['users'] if not isinstance(u,dict)
                        or u not in records.get(u.get('name'),[])]
    if not rr and any(not r['rules_exist'] for r in recipes):
        result.get('route',{}).pop('rules',None)
    if not result.get('route') and any(not r['route_exists'] for r in recipes):
        result.pop('route',None)
    return result

def candidate(core,base,ids,policy,manifest):
    require(not managed(base))
    new=core['mutate'](base,ids)
    nodes=manifest(core,new)
    tags=sorted(n['tag'] for n in nodes)
    alltags=[i.get('tag') for i in base['inbounds']]
    require(tags and all(alltags.count(t)==1 for t in tags))
    # Never grant access on an inbound excluded from the public manifest.
    for old_item,new_item in zip(base['inbounds'],new['inbounds']):
        if old_item.get('tag') not in tags and 'users' in old_item:
            new_item['users']=old_item['users']
    rules=prefix_rules(ids,tags,policy)
    if rules:
        route=new.setdefault('route',{})
        route['rules']=rules+route.setdefault('rules',[])
    recipe=dict(users=managed(new),rules=rules,route_exists='route' in base,
                rules_exist='rules' in base.get('route',{}))
    require(owned(new,recipe) and remove(new,[recipe])==base)
    return new,recipe,nodes

def lease():
    # Never reuse the previous boot's monotonic deadline.
    boot=pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    return boot,time.clock_gettime(time.CLOCK_BOOTTIME)

def service(core):
    require(not core['CFG'].is_symlink() and core['CFG'].is_file())
    cmd=core['run'](['/usr/bin/systemctl','show','-p','ExecStart','--value',core['UNIT']]).stdout.decode()
    require(all(x in cmd for x in (core['BIN'],'-c '+str(core['CFG']),'-D '+core['DATA'])))
    core['run'](['/usr/bin/systemctl','is-active','--quiet',core['UNIT']])

def readcfg(core):
    path=core['CFG']
    require(not path.is_symlink() and path.stat().st_size<=16*LIMIT)
    return json.loads(path.read_text(),object_pairs_hook=unique)

def save(core,state):
    core['atomic'](ROOT/'state'/'owned.json',json.dumps(state,separators=(',',':')).encode(),0o600,(0,0))

def prune():
    files=[p for p in (ROOT/'backups').glob('config-*.json') if re.fullmatch(r'config-[0-9]+\.json',p.name)]
    for p in sorted(files,reverse=True)[8:]:
        if not p.is_symlink(): p.unlink(missing_ok=True)

def transition(core,op,ids,policy):
    path=ROOT/'state'/'owned.json'
    require(not path.is_symlink())
    state=json.loads(path.read_text()) if path.exists() else dict(active=empty(),until=0,boot='')
    active=state['active']
    pending=state.get('pending')
    boot,now=lease()
    live=state['boot']==boot and now<state['until']
    ok={'ok':True,'nodes':[]}
    if op=='expire':
        if not pending and (live or not active['users']): return ok
        op='detach'
    service(core)
    old=readcfg(core)
    if op=='detach':
        recipes=[active]+([pending] if pending else [])
        new=remove(old,recipes)
        target=empty()
    else:
        require(not pathlib.Path('/opt/gpt-link/panel.py').exists())
        # Transactions interrupted before or after the atomic replacement
        # must never turn pre-existing users into newly managed users.
        recipe=pending if pending and owned(old,pending) else active
        require(owned(old,recipe))
        manifest=runpy.run_path(str(ROOT/'links47.py'))['manifest']
        if op=='probe':
            core['check'](core['CFG'])
            ok['nodes']=manifest(core,old)
        else:
            base=remove(old,[recipe])
            new,target,ok['nodes']=candidate(core,base,ids,policy,manifest)
        require(ok['nodes'])
        if op=='probe': return ok
    if old!=new or pending:
        if not pending:
            save(core,dict(state,pending=target))
        # Resolve a previous interrupted application before writing a new
        # transaction. When the config was replaced, a restart is needed to
        # know that the file and running service match.
        elif old==new:
            core['check'](core['CFG'])
            core['run'](['/usr/bin/systemctl','restart',core['UNIT']])
            time.sleep(2)
            core['run'](['/usr/bin/systemctl','is-active','--quiet',core['UNIT']])
        elif op!='detach':
            save(core,dict(state,active=recipe,pending=target))
        try:
            core['apply'](old,new)
        except Exception:
            if not pending and readcfg(core)==old: save(core,state)
            raise
        finally:
            prune()
    # Administrative tools on the second host do not share our lock.
    # Never acknowledge a grant if an external writer changed the result.
    require(readcfg(core)==new)
    if op=='detach':
        # On drift, release any remaining exactly matched users and rules,
        # but keep the evidence if a foreign prefix collides with ours.
        require(not managed(new))
    boot,now=lease()
    save(core,dict(active=target,boot=boot,until=now+LEASE if target['users'] else 0))
    return ok

def trusted():
    require(os.geteuid()==0)
    for p in [ROOT,ROOT/'state',ROOT/'backups',ROOT/'core.py',ROOT/'links47.py']:
        st=p.lstat()
        require(not stat.S_ISLNK(st.st_mode) and st.st_uid==0 and not st.st_mode & 0o022)
    require(not (ROOT/'state').stat().st_mode & 0o077 and not (ROOT/'backups').stat().st_mode & 0o077)

def run(req=None,*,expire=False):
    trusted()
    core=runpy.run_path(str(ROOT/'core.py'))
    require(core['PREFIX']==PREFIX and core['ROOT']==ROOT)
    args=('expire',[],None) if expire else unpack(req,core)
    with (ROOT/'state'/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        return transition(core,*args)

def main():
    os.umask(0o077)
    if len(sys.argv)==1:
        signal.alarm(15)
        try: req=decode(sys.stdin.buffer.read(LIMIT+1))
        finally: signal.alarm(0)
        return run(req)
    if sys.argv[1:]==['expire']: return run(expire=True)
    if sys.argv[1:] in (['detach'],['probe']): return run({'v':1,'op':sys.argv[1]})
    raise ValueError('unsupported operation')

if __name__=='__main__':
    try:
        print(json.dumps(main(),separators=(',',':')))
    except Exception as exc:
        if getattr(type(exc),'code','')=='public-credential':
            print('{"ok":false,"error":"public-credential"}')
        else:
            print('{"ok":false,"error":"peer-failed"}')
        sys.exit(1)
EMBED47
cat > "$stage/main47.py" <<'EMBED47'
#!/usr/bin/python3 -I
"""Primary. Run locally as root. SSH is limited to the pinned, pre-paired peer."""
import base64, fcntl, grp, hashlib, hmac, ipaddress, json, os, pathlib, re, runpy, secrets, signal, stat, subprocess, sys, tempfile, time, uuid

Path=pathlib.Path
ROOT=Path('/opt/gpt-link')
D=ROOT/'dual47'
C=Path('/var/lib/gpt-link-dual47')
OLD=Path('/var/lib/gpt-link-policy')
DEN=Path('/var/lib/gpt-link-audit46')
CFG=Path('/opt/sing-box/config.json')
SSH='/usr/bin/ssh'
class Failure(Exception): pass

def require(v,msg='本地设置或节点状态异常'):
    if not v: raise Failure(msg)

def load(p):
    return json.loads(p.read_text())

def save(p,value,public=False):
    fd,tmp=tempfile.mkstemp(dir=p.parent)
    try:
        with os.fdopen(fd,'w') as fp:
            json.dump(value,fp,ensure_ascii=False,separators=(',',':'))
            fp.flush()
            if public:
                os.fchown(fp.fileno(),0,grp.getgrnam('gpt-link').gr_gid)
                os.fchmod(fp.fileno(),0o640)
            os.fsync(fp.fileno())
        os.replace(tmp,p)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def domains(p):
    data=load(p)
    require(data.get('version')==3 and len(data.get('rules',[]))<=1)
    r=data['rules'][0] if data['rules'] else {}
    require(set(r)<=set(('domain','domain_suffix')))
    return {k:sorted(set(r.get(k,[]))) for k in ('domain','domain_suffix')}

def policy(cfg,tags):
    state=load(OLD/'state.json')
    rules=state.get('installed_rules',[])
    rs=state.get('installed_sets',[])
    route=cfg.get('route',{})
    entries=route.get('rule_set',[])
    p42=runpy.run_path(str(ROOT/'policy42.py'))
    why='旧版域名规则状态不一致，已暂停同步'
    relevant=[a for a in entries if a.get('tag') in (p42['ATAG'],p42['DTAG'])]
    require(len(relevant)==len(rs) and all(relevant.count(x)==1 for x in rs),why)
    strict=bool(rules)
    require(len(rs)==(2 if strict else 0),why)
    deny=dict(domain=[],domain_suffix=[])
    allow=dict(domain=[],domain_suffix=[])
    if strict:
        require(rules==p42['route_rules'](tags) and route.get('rules',[])[:len(rules)]==rules,why)
        expected={(p42['ATAG'],str(OLD/'allow.json')),(p42['DTAG'],str(OLD/'deny.json'))}
        require({(x['tag'],x['path']) for x in rs}==expected,why)
        allow=domains(OLD/'allow.json'); deny=domains(OLD/'deny.json')
        require(allow['domain'] or allow['domain_suffix'],why)
    g=runpy.run_path(str(ROOT/'guard46.py'))
    _,present=g['plan'](cfg,tags,rules)
    require(present==(DEN/'deny.json').is_file(),'V4.6 禁用列表与节点配置不一致')
    if present:
        deny['domain']=sorted(set(deny['domain'])|g['read_domains']())
    return dict(strict=strict,allow=allow,deny=deny)

def source():
    # Only read users checked into the existing local config by node.py.
    core=runpy.run_path(str(ROOT/'node.py'))
    with (ROOT/'node.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_SH)
        require(not CFG.is_symlink())
        cfg=load(CFG)
        ins=core['eligible'](cfg)
        users=[];tags=[]
        for item,flow in ins:
            keys=[]
            for u in item['users']:
                if not core['marked'](u): continue
                uid=u['name'][len(core['PREFIX']):]
                require(u==core['credential'](uid,item['type'],flow))
                keys.append(uid)
            users.append(sorted(keys));tags.append(item['tag'])
        require(users and all(row==users[0] for row in users) and
                len(set(users[0]))==len(users[0]) and 1<=len(users[0])<=200,
                '主机各入口账号不一致，停止同步')
        result=policy(cfg,sorted(tags))
    # Cross-check committed account state as the panel user, never open a
    # panel-writable database in the privileged process.
    query="""import sqlite3,json
c=sqlite3.connect('file:/var/lib/gpt-link/accounts.sqlite3?mode=ro',uri=True,timeout=3)
print(json.dumps([uid for (uid,) in c.execute('select uid from accounts where enabled=1 order by uid limit 201')]))
"""
    proc=subprocess.run(['/usr/sbin/runuser','-u','gpt-link','--','/usr/bin/python3','-I','-c',query],
                        capture_output=True,timeout=7,check=True)
    require(json.loads(proc.stdout)==users[0],'主机数据库与节点状态不一致，下一轮再试')
    return users[0],result

def remote(conf,req):
    ip=conf['ip'];port=conf['port']
    require(str(ipaddress.IPv4Address(ip))==ip and type(port)==int and 1<=port<=65535)
    args=[SSH,'-F','/dev/null','-T','-i',str(D/'pairkey'),'-p',str(port)]
    for opt in ('BatchMode=yes','IdentitiesOnly=yes','IdentityAgent=none','StrictHostKeyChecking=yes',
                'HostKeyAlgorithms=ssh-ed25519','UserKnownHostsFile='+str(D/'known_hosts'),
                'GlobalKnownHostsFile=/dev/null','UpdateHostKeys=no','ClearAllForwardings=yes',
                'PasswordAuthentication=no','KbdInteractiveAuthentication=no','PreferredAuthentications=publickey',
                'ConnectTimeout=7','ServerAliveInterval=8','ServerAliveCountMax=2','LogLevel=ERROR'):
        args+=['-o',opt]
    args+=['gptlink47@'+ip,'sync47']
    raw=json.dumps(req,separators=(',',':')).encode()
    require(len(raw)<1024*1024,'同步数据过大')
    def limit():
        import resource
        resource.setrlimit(resource.RLIMIT_FSIZE,(65536,65536))
    with tempfile.TemporaryFile() as out:
        try:
            p=subprocess.run(args,input=raw+b'\n',stdout=out,stderr=subprocess.DEVNULL,
                env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},timeout=65,preexec_fn=limit)
        except subprocess.TimeoutExpired:
            raise Failure('新机响应超时，检查 SSH 及节点服务') from None
        require(p.returncode!=255,'SSH 连接或公钥校验失败，请核对新机 IP、SSH 端口、两段公钥和访问规则')
        out.seek(0)
        try: x=json.loads(out.read(65536))
        except (ValueError,UnicodeError):
            raise Failure('新机未返回有效结果，请在新机执行 status，检查专用用户权限') from None
    if isinstance(x,dict) and x.get('error')=='public-credential':
        raise Failure('新机没有可安全使用的入口，公开参数复用了原账号凭据')
    require(p.returncode==0 and isinstance(x,dict) and x.get('ok') is True and set(x)=={'ok','nodes'},
            '新机执行失败，检查入口兼容性、服务状态或规则是否被外部修改')
    return x['nodes']

def peer_id(key,uid):
    return str(uuid.UUID(bytes=hmac.digest(key,b'gpt-link-peer47/v1/'+uid.encode('ascii'),'sha256')[:16],version=4))

def link(conf,probe=False):
    links=runpy.run_path(str(D/'links47.py'))
    if probe:
        nodes=remote(conf,dict(v=1,op='probe'))
        links['payload'](nodes,str(uuid.uuid4()),conf['ip'],conf['label'])
    ids,pol=source()
    key=(D/'seed').read_bytes()
    require(len(key)==32)
    mapped={hashlib.sha256(uid.encode('ascii')).hexdigest():peer_id(key,uid) for uid in ids}
    start=int(time.time())
    nodes=remote(conf,dict(v=1,op='sync',ids=sorted(mapped.values()),policy=pol))
    links['validate'](nodes)
    payloads={k:links['payload'](nodes,u,conf['ip'],conf['label']) for k,u in mapped.items()}
    require(int(time.time())-start<100)
    result=dict(at=start,ok=True,count=len(nodes),accounts=len(ids),label=conf['label'],strict=pol['strict'])
    save(C/'cache.json',dict(result,payloads=payloads),True)
    save(C/'status.json',result,True)
    return result

def show():
    try: s=load(C/'status.json')
    except FileNotFoundError: s={}
    if (D/'active').exists() and s.get('ok') and 0<=time.time()-s.get('at',0)<=150:
        print('双机同步正常 · VPS-02 兼容入口 %d 个 · 已授权 %d 个账号 · 上次同步 %d 秒前'%
              (s['count'],s['accounts'],int(time.time()-s['at'])))
    else:
        print('双机尚未启用或同步已中断。'+s.get('reason',''))

def fail_closed(reason):
    (C/'cache.json').unlink(missing_ok=True)
    save(C/'status.json',dict(ok=False,at=int(time.time()),reason=reason),True)

def ask():
    try:
        ip=str(ipaddress.IPv4Address(input('新 VPS 的公网 IPv4（只填数字和点） ').strip()))
        port=int(input('新机 SSH 端口（默认 22） ').strip() or 22)
        label=input('新机名称（例如 日本东京，回车使用副机） ').strip() or '副机'
    except ValueError: raise Failure('IP 或端口格式不正确') from None
    require(ip!=(ROOT/'node-ip').read_text().strip(),'请填写第二台机器的 IP')
    require(1<=port<=65535,'SSH 端口无效')
    links=runpy.run_path(str(D/'links47.py'))
    try: links['payload']([dict(tag='vmess-ws',type='vmess',net='ws',port=443,path='/check')],
                           str(uuid.uuid4()),ip,label)
    except Exception: raise Failure('请填写公网 IPv4 和简短名称（不含特殊符号）') from None
    host=input('粘贴新机输出的 B 公钥整行（ssh-ed25519 开头） ').strip()
    verify_key(host)
    dest=ip if port==22 else '[%s]:%d'%(ip,port)
    (D/'known_hosts').write_text(dest+' '+host+'\n')
    return dict(ip=ip,port=port,label=label)

def verify_key(s):
    require(re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/]{68}',s),'请只复制 ssh-ed25519 开头的整行公钥')
    raw=base64.b64decode(s.split()[1],validate=True)
    require(len(raw)==51 and raw[:19]==b'\0\0\0\x0bssh-ed25519\0\0\0\x20','公钥格式不符')

def main(action):
    os.umask(0o077)
    require(os.geteuid()==0)
    with (D/'lock').open('a') as lk:
        fcntl.flock(lk,fcntl.LOCK_EX)
        active=D/'active'
        if action=='status': show();return
        if action=='disconnect':
            active.unlink(missing_ok=True)
            fail_closed('同步已关闭')
            try:
                remote(load(D/'server.json'),dict(v=1,op='detach'))
                print('新机受管账号已撤销，原有独立用户保留。')
            except Exception:
                print('未收到新机撤销确认。请在新机运行 remove-peer，核对受管授权。')
            return
        if action=='connect':
            require(not active.exists(),'双机已启用，请用 status 检查')
            conf=ask()
            print('正在校验新机并同步账号。若有配置变化，新机将短暂重启节点。',flush=True)
            save(D/'server.json',conf)
            # The remote watchdog removes an interrupted activation.
            try:
                link(conf,True)
                active.touch(mode=0o600)
            except BaseException:
                fail_closed('接入未完成')
                raise
            show();return
        if action=='sync':
            if not active.exists(): return
            try: link(load(D/'server.json'))
            except Exception as e:
                fail_closed(str(e) if isinstance(e,Failure) else '未能同步，请检查两台机器状态')
                raise
            show();return
        raise Failure('不支持的操作')

if __name__=='__main__':
    try: main(sys.argv[1])
    except Failure as e: raise SystemExit(str(e)) from None
    except Exception as e: raise SystemExit('双机操作失败 · '+type(e).__name__+'。未打印连接资料。') from None
EMBED47
cat > "$stage/patch47.py" <<'EMBED47'
from pathlib import Path
import sqlite3,types,sys,base64,hashlib,json,time

def patch(s,addon):
    def once(a,b):
        nonlocal s
        if s.count(a)!=1: raise ValueError('面板结构不匹配。原程序未变更')
        s=s.replace(a,b,1)
    if 'def dual47(' in s or not all(x in s for x in ('def extra46(', 'def _fold46(', 'def serve46(', 'TTL=60;', "if a and a['enabled'] and time.monotonic()<end: return payload")):
        raise ValueError('需要原版 V4.6 面板')
    once('class State:',addon+'\nclass State:')
    once("payload=region_payload(helper('links',uid=a['uid'])['payload']); decoded=base64.b64decode(payload,validate=True)",
         """local=region_payload(helper('links',uid=a['uid'])['payload'])
                payload=dual47(a['uid'],local)
                decoded=base64.b64decode(payload,validate=True)""")
    once("            return '订阅已开启，60秒内有效。'",
         """                if payload==local:
                    return '订阅已开启，仅含原机。副机未同步，请稍后关闭再重新获取。'
                return '双机订阅已开启，60秒内有效。带 VPS-02 的线路来自新机。'
            return '当前链接仍在有效期内。'""")
    once("    if sub and remaining:","    b+=status47(a)\n    if sub and remaining:")
    once('私人共享网络 · V4.6</p>', '私人共享网络 · V4.7 双机订阅</p>')
    s=s.replace('服务器共享流量</h2>','服务器共享流量 · 仅 VPS-01</h2>')
    s=s.replace('仅总管理员可查看。一个账号访问同一个完整域名只显示一条',
                '仅总管理员可查看。这里只收集原机的记录，禁用规则还会同步到副机的受管账号。一个账号访问同一个完整域名只显示一条')
    s=s.replace('已开启域名记录。','原机已开启域名记录。')
    s=s.replace('作用于全部兼容入口上的所有账号。','作用于原机兼容入口及副机的面板账号。副机约每分钟同步，规则变更可能短暂重连。')
    s=s.replace('禁用账号会撤销节点权限。','禁用账号后原机立即撤销，副机约每分钟同步，失联时由副机定时检查授权到期。')
    s=s.replace('操作成功，节点授权已同步。','原机操作成功。副机约每分钟同步，更新后请核对。')
    s=s.replace('创建成功。','创建成功。请等待副机同步后获取双机订阅。')
    compile(s,'panel.py','exec')
    return s

def verify(code,stage):
    m=types.ModuleType('v47_test')
    exec(compile(code,'panel.py','exec'),m.__dict__)
    other=stage/'test'
    other.mkdir(exist_ok=True);m.DUAL47=other
    c=sqlite3.connect(':memory:');c.row_factory=sqlite3.Row;m.schema(c)
    c.execute("INSERT INTO accounts VALUES('test','-','user',NULL,'abc',1)")
    s=m.State.__new__(m.State);s.c=c;s.subs={};s.sessions={};s.messages={};s.names={};s.attempts=m.collections.deque()
    m.helper=lambda *args,**kw:dict(payload=base64.b64encode(b'vmess://local\n').decode())
    m.region_payload=lambda v:v
    k=hashlib.sha256(b'abc').hexdigest()
    extra=base64.b64encode(b'vmess://peer\n').decode()
    (other/'cache.json').write_text(json.dumps(dict(ok=True,count=1,at=int(time.time()),payloads={k:extra})))
    assert m.dual47('other','local')=='local'
    s.action(s.account('test'),'open',{})
    token=s.subs['test'][0]
    assert base64.b64decode(s.subscription(token))==b'vmess://local\nvmess://peer\n'
    s.action(s.account('test'),'close',{})
    assert s.subscription(token) is None
    c.close()
    (other/'cache.json').unlink()
    other.rmdir()
if __name__=='__main__':
    st=Path(sys.argv[1])
    code=patch(Path(sys.argv[2]).read_text(),(st/'panel47.py').read_text())
    verify(code,st)
    (st/'candidate.py').write_text(code)
EMBED47
cat > "$stage/panel47.py" <<'EMBED47'
# Dual publication cache. The panel is never allowed to run SSH.
DUAL47=pathlib.Path('/var/lib/gpt-link-dual47')

def dual47(uid,local):
    try:
        raw=(DUAL47/'cache.json').read_bytes()
        if len(raw)>8000000: return local
        x=json.loads(raw)
        if x.get('ok') is not True or not 0<=time.time()-x['at']<=150: return local
        key=hashlib.sha256(uid.encode('ascii')).hexdigest()
        extra=x['payloads'].get(key)
        if not extra: return local
        remote=base64.b64decode(extra,validate=True).decode('ascii').splitlines()
        first=base64.b64decode(local,validate=True).decode('utf-8').splitlines()
        if not first or not 1<=len(remote)==x['count']<=8: return local
        if any(not r.startswith(('vless://','trojan://','vmess://')) for r in remote): return local
        result=('\n'.join(first+remote)+'\n').encode('utf-8')
        if len(result)>200000: return local
        return base64.b64encode(result).decode('ascii')
    except (KeyError,ValueError,TypeError,OSError,AttributeError): return local

def status47(a):
    try:
        x=json.loads((DUAL47/'status.json').read_text())
        if x.get('ok') is True and 0<=time.time()-x['at']<=150:
            return ('<small>合并订阅 · 原机 + VPS-02 '+esc(x['label'])+'（'+esc(x['count'])+
                    ' 个入口）。新账号请等待约 1 分钟再获取。下方未标明副机的数据仅来自原机。</small>')
    except (OSError,ValueError,KeyError,TypeError,AttributeError): pass
    return '<small class="warning">副机同步未确认。当前只提供原机节点，请稍后重新获取。</small>'
EMBED47
preflight(){
 "$PY" -I - "$stage/check47.py" "$1" <<'PY'
import runpy,sys
c=runpy.run_path(sys.argv[1])
r=c['inspect_host']()
print(c['render'](r))
if r['role']!=sys.argv[2] or not r['compatible']:
    sys.exit('当前服务器与所选角色不匹配。请核对运行命令的机器，未更改节点。')
PY
}
[[ $action != check ]] || { "$PY" -I "$stage/check47.py"; exit; }
exec 9>/run/gpt-link-dual47.lock
flock -n 9 || fail '另一项接入操作尚未结束'
case "$action" in
 main)
  check_main
  if trusted "$D" && trusted "$D/pairkey.pub" && trusted "$D/prepared"; then pub_a;exit; fi
  preflight primary
  for f in "$D" "$A" "$U/$MAIN."{service,timer}; do absent "$f"; done
  for f in /usr/bin/{ssh,ssh-keygen} /usr/sbin/runuser; do [[ -x $f ]] || fail "缺少 $f"; done
  panel_ok || fail '旧面板暂不可用'
  systemctl is-active --quiet gpt-link-tunnel.service || fail '原面板隧道未启动'
  printf '{"op":"check"}\n' | "$ROOT/node.py" >/dev/null || fail '旧机未通过原节点检查'
  "$PY" -I "$stage/patch47.py" "$stage" "$ROOT/panel.py"
  mkdir -m 0700 "$D"
  prepared=1
  install -d -m 0750 -o root -g gpt-link "$A"
  install -m 0600 "$stage/"{main47,links47,candidate}.py "$D/"
  cp -p -- "$ROOT/panel.py" "$D/original.py"
  ( cd "$D" && sha256sum original.py candidate.py main47.py links47.py > verified.sha256 )
  ssh-keygen -q -t ed25519 -N '' -C gpt-link-pair -f "$D/pairkey"
  "$PY" -I -c 'from pathlib import Path;import os,sys;Path(sys.argv[1]).write_bytes(os.urandom(32))' "$D/seed"
  write_timer "$MAIN" "$D/main47.py sync"
  touch "$D/prepared"
  prepared=0
  echo '主机准备完成。旧面板仍在运行，尚未切换。'
  pub_a
  ;;
 peer)
  if trusted "$P" && trusted "$P/state/prepared"; then
    systemctl is-active --quiet "$WATCH.timer" || fail '副机守护未启动，请检查状态'
    pub_b;exit
  fi
  preflight node
  for f in "$P" "$S" "$U/$WATCH."{service,timer}; do absent "$f"; done
  trusted "$PUB" && grep -q '^ssh-ed25519 ' "$PUB" || fail '缺少副机 Ed25519 主机公钥'
  for tool in /usr/bin/ssh-keygen /usr/sbin/useradd /usr/sbin/userdel /usr/sbin/runuser; do [[ -x $tool ]] || fail "缺少 $tool"; done
  ! getent passwd "$ACCOUNT" >/dev/null && ! getent group "$ACCOUNT" >/dev/null || fail '同名系统用户已存在，未修改'
  echo '将创建独立的受限同步账号，不改现有 root 密钥或 SSH 配置。'
  read -r -p '粘贴旧机 A 公钥整行（以 ssh-ed25519 开头） ' key
  [[ $key =~ ^ssh-ed25519\ [A-Za-z0-9+/]{68}$ ]] || fail '公钥格式不符。不要输入密码或私钥。'
  [[ $key != "$(awk 'NR==1{print $1,$2}' "$PUB")" ]] || fail '请使用旧机 A 公钥'
  printf '%s\n' "$key" > "$stage/key.pub"
  ssh-keygen -lf "$stage/key.pub" >/dev/null || fail 'A 公钥校验失败'
  if [[ ! -x /usr/bin/sudo || ! -x /usr/sbin/visudo ]]; then
   echo '新机缺少 sudo，将通过系统软件源安装该依赖。'
   command -v apt-get >/dev/null || fail '请使用已安装 sudo 的标准系统'
   apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends sudo || fail '无法安装 sudo，节点未变更'
  fi
  trusted /etc/sudoers.d || fail '缺少可信的 sudoers.d'
  mkdir -m 0755 "$P"
  prepared=2
  mkdir -m 0700 "$P/state" "$P/backups"
  install -m 0700 "$stage/"{core,links47}.py "$P/"
  install -m 0755 "$stage/peer47.py" "$P/"
  if ! "$PY" -I "$P/peer47.py" probe >"$stage/result"; then
    if grep -q 'public-credential' "$stage/result"; then fail '未找到公开参数独立的安全入口'; fi
    fail '新机入口、服务或配置检查未通过，未启动接管'
  fi
  home="$P/sshhome"
  mkdir -m 0755 "$home" "$home/.ssh"
  useradd --system --no-create-home --user-group --home-dir "$home" --shell /bin/sh --password '*' "$ACCOUNT"
  newuser=1
  id -u "$ACCOUNT" >"$P/state/account"
  printf '%s ALL=(root) NOPASSWD: %s/peer47.py ""\n' "$ACCOUNT" "$P" >"$stage/sudo"
  visudo -cf "$stage/sudo" >/dev/null
  install -m 0440 "$stage/sudo" "$S"
  printf '{"v":1,"op":"probe"}\n' | runuser -u "$ACCOUNT" -- /usr/bin/sudo -n -- "$P/peer47.py" >"$stage/probe" || fail '受限账号校验失败，未接入'
  write_timer "$WATCH" "$P/peer47.py expire"
  systemctl enable --now "$WATCH.timer"
  systemctl is-active --quiet "$WATCH.timer"
  printf 'restrict,command="/usr/bin/sudo -n -- %s/peer47.py" %s\n' "$P" "$key" >"$home/.ssh/authorized_keys"
  chmod 0644 "$home/.ssh/authorized_keys"
  touch "$P/state/prepared"
  prepared=0
  echo '副机准备完成。请回旧机运行 connect。'
  pub_b
  ;;
 connect)
  check_main
  trusted "$D" && trusted "$D/prepared" || fail '请先在旧机运行 main'
  (cd "$D" && sha256sum -c --status verified.sha256) || fail '升级文件校验失败'
  [[ ! -e $D/active ]] || fail '已经绑定，请使用 status 或 sync'
  cmp -s "$D/original.py" "$ROOT/panel.py" || fail '准备后原面板有变化，停止覆盖'
  panel_ok || fail '面板健康检查失败'
  "$PY" -I "$D/main47.py" connect
  trial=1
  systemctl enable --now "$MAIN.timer"
  systemctl is-active --quiet "$MAIN.timer"
  cmp -s "$D/original.py" "$ROOT/panel.py" || fail '面板已发生变化，停止切换'
  replaced=1
  publish "$D/candidate.py"
  panel_restart || fail '面板切换后未通过健康检查'
  trial=0
  echo 'GPT-link V4.7 双机订阅已启用。请重新登录原面板，获取新链接并在 60 秒内导入。'
  echo '原机的流量和访问统计仅覆盖原机。副机独立账号不受面板管控。'
  ;;
 status)
  if trusted "$D" && trusted "$D/main47.py"; then
   "$PY" -I "$D/main47.py" status
   systemctl is-active "$MAIN.timer" || true
   if cmp -s "$D/candidate.py" "$ROOT/panel.py"; then echo '双机面板已启用';else echo '当前未启用本脚本的双机面板';fi
  elif trusted "$P" && trusted "$P/peer47.py"; then
   systemctl is-active --quiet "$WATCH.timer" || fail '副机到期检查定时器未运行'
   "$PY" -I "$P/peer47.py" probe >/dev/null || fail '副机配置检查异常'
   "$PY" -I - "$P" <<'PY'
import json,pathlib,time,sys
d=pathlib.Path(sys.argv[1]);p=d/'state'/'owned.json'
s=json.loads(p.read_text()) if p.is_file() else {}
live=(s.get('boot')==pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()
      and s.get('until',0)>time.clock_gettime(time.CLOCK_BOOTTIME))
print('副机已准备 · '+('授权有效' if live else '未取得有效租约')+' · 受管入口数 '+str(len(s.get('active',{}).get('users',{}))))
PY
  else fail '此机器尚未安装接入脚本'; fi
  ;;
 sync)
  trusted "$D" && trusted "$D/main47.py" && [[ -e $D/active ]] || fail '请在已接入的旧机执行'
  "$PY" -I "$D/main47.py" sync
  ;;
 off)
  check_main
  trusted "$D" && trusted "$D/prepared" || fail '请在原面板服务器操作'
  (cd "$D" && sha256sum -c --status verified.sha256) || fail '主机备份校验失败'
  cmp -s "$D/candidate.py" "$ROOT/panel.py" || cmp -s "$D/original.py" "$ROOT/panel.py" || fail '面板已被更新，保留现有内容'
  systemctl disable --now "$MAIN.timer"
  "$PY" -I "$D/main47.py" disconnect
  publish "$D/original.py"
  panel_restart || fail '已恢复原文件，服务未启动'
  echo '已恢复原面板，配对文件保留以便重新连接。完全解除配对请再在新机运行 remove-peer。'
  ;;
 remove-peer)
  trusted "$P" && trusted "$P/state/prepared" || fail '请在配对过的新机执行'
  [[ $(id -u "$ACCOUNT") == "$(cat "$P/state/account")" && $(getent passwd "$ACCOUNT" | cut -d: -f6) == "$P/sshhome" ]] || fail '专用账号发生外部变更'
  rm -f -- "$P/sshhome/.ssh/authorized_keys" "$S"
  "$PY" -I "$P/peer47.py" detach >/dev/null || fail '请检查副机配置。已停止接受同步，保留守护与备份'
  remove_timer "$WATCH"
  userdel "$ACCOUNT"
  chmod 0700 "$P"
  mv -T "$P" "$P.detached.$(date +%s%N)"
  echo '副机已解除配对。独立用户及配置备份保留。'
  ;;
 *) fail '未知命令';;
esac
