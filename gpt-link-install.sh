#!/usr/bin/env bash
# GPT-link: one-time installer for existing Sing-Box-Plus v4.8.2 Debian AMD64.
# Does not reinstall Sing-Box or change existing credentials. Quick Tunnel is for testing.
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
D=/opt/gpt-link
U=gpt-link
fail(){ printf '\n错误：%s\n' "$*" >&2; exit 1; }
trap 'printf "\n安装中断（行 %s）。若已生成服务文件，请用 systemctl status gpt-link gpt-link-tunnel 查看，不要直接覆盖重装。\n" "$LINENO" >&2' ERR
[[ $EUID == 0 && -t 0 ]] || fail '请使用 root 在交互式 SSH 中执行。'
[[ -d /run/systemd/system && $(uname -m) == x86_64 ]] || fail '本版本仅验证 Debian AMD64 + systemd 环境。'
[[ -x /usr/local/bin/sing-box && -f /opt/sing-box/config.json && ! -L /opt/sing-box/config.json ]] || fail '未发现默认 Sing-Box-Plus 安装。未修改节点。'
systemctl is-active --quiet sing-box.service || fail 'Sing-Box 服务未运行。'
START=$(systemctl show -p ExecStart --value sing-box.service)
[[ $START == *'/usr/local/bin/sing-box'* && $START == *'-c /opt/sing-box/config.json'* && $START == *'-D /opt/sing-box/data'* ]] || fail '实际 Sing-Box 服务路径与默认安装不符。'
[[ ! -e /opt/sing-box/sub.env ]] && ! systemctl is-active --quiet sing-box-plus-sub.service || fail '请先使用原脚本选项7关闭旧的明文HTTP订阅。'
[[ ! -e $D && ! -e /var/lib/gpt-link && ! -e /etc/systemd/system/gpt-link.service && ! -e /etc/systemd/system/gpt-link-tunnel.service && ! -e /etc/sudoers.d/gpt-link ]] || fail '已有GPT-link文件。停止覆盖安装，请先检查现有服务。'
! getent passwd "$U" >/dev/null || fail '系统服务账号已存在，停止安装。'
! getent group "$U" >/dev/null || fail '系统服务组已存在，停止安装。'
for n in url status start stop restart renew backup; do [[ ! -e /usr/local/bin/gpt-$n ]] || fail "gpt-$n 已存在。"; done
for f in /etc/cloudflared/config.yml /etc/cloudflared/config.yaml; do [[ ! -e $f ]] || fail '已有 Cloudflared 配置，避免冲突，停止安装。'; done
command -v apt-get >/dev/null || fail '需要 Debian apt。'
printf '\n=== GPT-link · 安装程序 ===\n独立授权仅提供兼容的 VLESS / Trojan Reality / VMess 节点，不发放原有共享凭证。\n首次安装及增删用户会重启 Sing-Box，可能导致所有节点短暂断开。\n免费 Quick Tunnel 仅供测试，无在线率保证，重启域名会变化。\n网页源站通过隧道隐藏，节点本身仍显示公网 IP。\n'
read -r -p '确认继续安装（输入 YES）: ' CONFIRM
[[ $CONFIRM == YES ]] || fail '已取消。'
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3 sudo curl ca-certificates openssl
python3 -c 'import sys; assert sys.version_info >= (3,8)' || fail '需要 Python 3.8 或以上。'
python3 - <<'CHECK' || fail '本地 8443 端口占用或与现有节点冲突。'
import json,socket
assert all(i.get('listen_port')!=8443 for i in json.load(open('/opt/sing-box/config.json'))['inbounds'])
with socket.socket() as s:s.bind(('127.0.0.1',8443))
CHECK
# Use the primary IPv4 from the original operator's configuration, otherwise ask locally.
read -r -p '服务器公网 IPv4（用于生成节点链接，不是网页域名）: ' NODEIP
python3 - "$NODEIP" <<'CHECK' || fail '请输入有效公网 IPv4。'
import ipaddress,sys
assert ipaddress.IPv4Address(sys.argv[1]).is_global
CHECK
if [[ ! -x /usr/bin/cloudflared ]]; then
  printf '\n安装 Cloudflared 官方 Debian 软件包...\n'
  TMP=$(mktemp -d)
  curl -fL --retry 3 --connect-timeout 15 --max-time 180 -o "$TMP/cloudflared.deb" https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64.deb
  dpkg -i "$TMP/cloudflared.deb"
  rm -rf "$TMP"
fi
/usr/bin/cloudflared --version
install -d -m 0755 "$D"
install -d -m 0700 "$D/backups"
printf '%s\n' "$NODEIP" > "$D/node-ip"
chmod 600 "$D/node-ip"

cat > "$D/node.py" <<'LINKGPT_NODE_PY'
#!/usr/bin/python3 -I
"""Privileged helper. Only manages credentials marked gptlink-<UUID>."""
import base64, copy, fcntl, ipaddress, json, os, pathlib, re, stat, subprocess, sys, tempfile, time, uuid
from urllib.parse import urlencode, quote
ROOT=pathlib.Path('/opt/gpt-link'); CFG=pathlib.Path('/opt/sing-box/config.json'); BIN='/usr/local/bin/sing-box'; DATA='/opt/sing-box/data'; UNIT='sing-box.service'
ENV=dict(PATH='/usr/local/bin:/usr/bin:/bin',ENABLE_DEPRECATED_LEGACY_DNS_SERVERS='true',ENABLE_DEPRECATED_WIREGUARD_OUTBOUND='true')
PREFIX='gptlink-'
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
def links(cfg, uid, ip):
    out=[]
    for i,flow in eligible(cfg):
        typ=i['type']; u=credential(uid,typ,flow)
        if u not in i['users']: raise ValueError('User not present in node config')
        tag=i['tag']; port=i['listen_port']; t=i.get('transport') or {}
        if typ=='vmess':
            x={'v':'2','ps':tag,'add':ip,'port':str(port),'id':uid,'aid':'0','net':'ws','type':'none','host':'','path':t['path'],'tls':''}
            out.append('vmess://'+base64.b64encode(json.dumps(x,separators=(',',':')).encode()).decode()); continue
        tls=i['tls']; r=tls['reality']; q={'security':'reality','sni':tls['server_name'],'fp':'chrome','pbk':public_key(r['private_key']),'sid':r['short_id'][0],'type':t.get('type','tcp')}
        if typ=='vless': q['encryption']='none'
        if flow: q['flow']=flow
        if t.get('type')=='grpc': q['serviceName']=t['service_name']
        out.append(typ+'://'+uid+'@'+ip+':'+str(port)+'?'+urlencode(q)+'#'+quote(tag))
    return base64.b64encode(('\n'.join(out)+'\n').encode()).decode()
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
def main():
    os.umask(0o077)
    if os.geteuid()!=0 or len(sys.argv)!=1: raise ValueError('root helper only')
    req=json.loads(sys.stdin.buffer.read(20001)); op=req['op']; uid=req.get('uid',''); ids=req.get('ids',[])
    if op not in ('check','sync','links') or (op=='links' and not valid_id(uid)): raise ValueError('Invalid request')
    if op=='sync' and (not isinstance(ids,list) or len(ids)>200 or not all(valid_id(x) for x in ids) or len(set(ids))!=len(ids)): raise ValueError('Invalid credentials')
    ip=str(ipaddress.IPv4Address((ROOT/'node-ip').read_text().strip()))
    with open(ROOT/'node.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if CFG.is_symlink(): raise ValueError('Symlink config unsupported')
        cfg=json.loads(CFG.read_text())
        run(['/usr/bin/systemctl','is-active','--quiet',UNIT])
        start=run(['/usr/bin/systemctl','show','-p','ExecStart','--value',UNIT]).stdout.decode()
        if BIN not in start or '-c '+str(CFG) not in start or '-D '+DATA not in start: raise ValueError('Unexpected sing-box service configuration')
        if op=='check':
            check(CFG); targets=eligible(cfg)
            for i,_ in targets:
                if i['type']!='vmess': public_key(i['tls']['reality']['private_key'])
            print(json.dumps({'tags':[i['tag'] for i,_ in targets]})); return
        if op=='links': print(json.dumps({'payload':links(cfg,uid,ip)})); return
        new=mutate(cfg,ids)
        apply(cfg,new); print('{}')
if __name__=='__main__':
    try: main()
    except Exception as e:
        print('Node operation failed: '+type(e).__name__,file=sys.stderr); sys.exit(1)

LINKGPT_NODE_PY

cat > "$D/panel.py" <<'LINKGPT_PANEL_PY'
#!/usr/bin/python3
import base64, collections, getpass, hashlib, hmac, html, http.cookies, ipaddress, json, math, os, pathlib, re, secrets, sqlite3, subprocess, sys, time, uuid
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlsplit
ROOT=pathlib.Path('/opt/gpt-link'); DB=pathlib.Path('/var/lib/gpt-link/accounts.sqlite3'); URLFILE=pathlib.Path('/run/gpt-link-tunnel/url'); TTL=60; SESSION_TTL=8*3600
USERNAME=re.compile(r'[A-Za-z0-9_.-]{1,64}\Z'); URL_RE=re.compile(r'https://[a-z0-9-]+\.trycloudflare\.com\Z'); ROLES={'super':'总管理员','manager':'子管理员','user':'普通用户'}
STYLE='''*{box-sizing:border-box}body{margin:0;padding:24px;background:#10151e;color:#e7edf6;font:16px system-ui,sans-serif}main{max-width:800px;margin:4vh auto}section{background:#1c2533;border:1px solid #354152;border-radius:15px;padding:20px;margin:16px 0}h1{font-size:27px}h2{font-size:19px}p,small{color:#b5c2d4;line-height:1.6}input,select,button{font:inherit;padding:10px;border-radius:8px;border:1px solid #53627a;margin:5px 0;max-width:100%}input,select{background:#10151e;color:white}button{background:#2768cc;color:white;cursor:pointer}button.danger{background:#973b47}button.secondary{background:#344257}label{display:block}form.inline{display:inline-block;margin-right:8px}input.wide{width:100%}a{color:#8cc4ff}.time{font-size:38px;font-variant-numeric:tabular-nums}.account{border-top:1px solid #354152;padding:12px 0;overflow-wrap:anywhere}.error{color:#ffc58a}.ok{color:#7be5a9}'''
JS='''const t=document.querySelector("[data-remaining]");if(t){let end=performance.now()+Number(t.dataset.remaining)*1000;let tick=()=>{let n=Math.max(0,Math.ceil((end-performance.now())/1000));t.textContent=String(Math.floor(n/60)).padStart(2,"0")+":"+String(n%60).padStart(2,"0");if(!n){document.querySelector("#linkbox")?.remove();}};tick();setInterval(tick,250);}document.querySelector("#copy")?.addEventListener("click",async()=>{let x=document.querySelector("#link");try{await navigator.clipboard.writeText(x.value);document.querySelector("#copy").textContent="已复制";}catch(e){x.focus();x.select();}});'''
def esc(v): return html.escape(str(v),quote=True)
def origin():
    try: s=URLFILE.read_text().strip(); return s if URL_RE.fullmatch(s) else ''
    except OSError: return ''
def hash_password(p,salt=None):
    salt=salt or secrets.token_hex(16); return salt+':'+hashlib.pbkdf2_hmac('sha256',p.encode(),bytes.fromhex(salt),600000).hex()
def verify(p,stored):
    try: return hmac.compare_digest(hash_password(p,stored.split(':')[0]),stored)
    except Exception: return False
def valid_password(p): return 12<=len(p)<=256
def helper(op,**kw):
    r=subprocess.run(['/usr/bin/sudo','-n','--',str(ROOT/'node.py')],input=json.dumps(dict(op=op,**kw)).encode(),stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120,check=True); return json.loads(r.stdout)
def connect():
    c=sqlite3.connect(DB); c.row_factory=sqlite3.Row; c.execute('PRAGMA foreign_keys=ON'); return c
def schema(c):
    c.executescript('''CREATE TABLE IF NOT EXISTS accounts(name TEXT PRIMARY KEY, passhash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('super','manager','user')), owner TEXT REFERENCES accounts(name), uid TEXT NOT NULL UNIQUE, enabled INTEGER NOT NULL DEFAULT 1); CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL);'''); c.commit()
def sync(c): helper('sync',ids=[r[0] for r in c.execute('SELECT uid FROM accounts WHERE enabled=1 ORDER BY uid')])
def log(c,a,action,target=''): c.execute('INSERT INTO audit(actor,action,target) VALUES(?,?,?)',(a,action,target))
def initialize():
    c=connect(); schema(c)
    if c.execute('SELECT count(*) FROM accounts').fetchone()[0]: raise RuntimeError('数据库已有用户，不覆盖')
    name=sys.stdin.readline().rstrip('\n'); p=sys.stdin.readline().rstrip('\n')
    if not USERNAME.fullmatch(name) or not valid_password(p): raise ValueError('账号或密码不符合要求')
    with c:
        c.execute('INSERT INTO accounts VALUES(?,?,?,?,?,1)',(name,hash_password(p),'super',None,str(uuid.uuid4()))); log(c,name,'初始化'); sync(c)
    c.close()
class State:
    def __init__(self):
        self.c=connect(); schema(self.c); self.sessions={}; self.subs={}; self.attempts=collections.deque(); self.names={}; self.dummy=hash_password(secrets.token_hex(16)); self.messages={}
    def purge(self):
        n=time.monotonic(); self.sessions={k:v for k,v in self.sessions.items() if v[2]>n}; expired=[k for k,v in self.subs.items() if v[1]<=n]; self.subs={k:v for k,v in self.subs.items() if v[1]>n}; self.messages={k:v for k,v in self.messages.items() if k in self.sessions}
        if expired:
            with self.c:
                for k in expired: log(self.c,k,'订阅自动关闭')
        while self.attempts and self.attempts[0]<=n-60: self.attempts.popleft()
        self.names={k:[t for t in v if t>n-300] for k,v in self.names.items() if any(t>n-300 for t in v)}
    def account(self,n): return self.c.execute('SELECT * FROM accounts WHERE name=?',(n,)).fetchone()
    def login(self,n,p):
        self.purge(); now=time.monotonic(); a=self.account(n) if USERNAME.fullmatch(n) else None; key=n if a else '@unknown'
        if len(self.attempts)>=30 or len(self.names.get(key,[]))>=5: return None,'尝试次数过多，请稍后再试。'
        self.attempts.append(now); self.names.setdefault(key,[]).append(now)
        ok=verify(p,a['passhash'] if a else self.dummy)
        if not a or not ok or not a['enabled']: return None,'账号或密码错误，或账号已禁用。'
        self.names.pop(key,None); token=secrets.token_hex(32); self.sessions[token]=(n,secrets.token_hex(32),now+SESSION_TTL)
        with self.c: log(self.c,n,'登录')
        return token,''
    def auth(self,t):
        self.purge(); s=self.sessions.get(t)
        if not s: return None,None
        a=self.account(s[0]); return (a,s[1]) if a and a['enabled'] else (None,None)
    def clear_user(self,n):
        self.subs.pop(n,None); self.sessions={k:v for k,v in self.sessions.items() if v[0]!=n}
    def can_manage(self,a,b): return bool(b and b['name']!=a['name'] and b['role']!='super' and (a['role']=='super' or (a['role']=='manager' and b['role']=='user' and b['owner']==a['name'])))
    def manageable(self,a): return [b for b in self.c.execute('SELECT * FROM accounts ORDER BY role,name') if self.can_manage(a,b)]
    def action(self,a,op,f):
        n=a['name']; target=f.get('target','')
        if op=='open':
            if n not in self.subs:
                payload=helper('links',uid=a['uid'])['payload']; decoded=base64.b64decode(payload,validate=True)
                if not decoded or len(decoded)>200000: raise ValueError('节点配置不可用')
                self.subs[n]=(secrets.token_hex(32),time.monotonic()+TTL,payload)
                with self.c: log(self.c,n,'开启订阅')
            return '订阅已开启，60秒内有效。'
        if op=='close':
            self.subs.pop(n,None)
            with self.c: log(self.c,n,'关闭订阅')
            return '订阅已关闭。'
        if op=='create':
            role=f.get('role'); pw=f.get('password',''); bname=f.get('target','')
            if a['role']=='user' or role not in (('user','manager') if a['role']=='super' else ('user',)): raise PermissionError('权限不足')
            if not USERNAME.fullmatch(bname) or not valid_password(pw) or self.account(bname): raise ValueError('用户名重复或格式、密码不符合要求')
            if self.c.execute('SELECT count(*) FROM accounts').fetchone()[0]>=200: raise ValueError('账号上限200')
            with self.c:
                self.c.execute('INSERT INTO accounts VALUES(?,?,?,?,?,1)',(bname,hash_password(pw),role,n,str(uuid.uuid4()))); log(self.c,n,'新增账号',bname); sync(self.c)
            return '创建成功。'
        b=self.account(target)
        if not self.can_manage(a,b): raise PermissionError('权限不足')
        if op=='forceclose':
            self.subs.pop(target,None)
            with self.c: log(self.c,n,'关闭他人订阅',target)
            return '已关闭订阅。'
        if op=='reset':
            pw=f.get('password','')
            if not valid_password(pw): raise ValueError('密码至少12字符')
            with self.c:
                self.c.execute('UPDATE accounts SET passhash=? WHERE name=?',(hash_password(pw),target)); log(self.c,n,'重置密码',target)
            self.clear_user(target); return '密码已重置，旧登录会话失效。'
        if op not in ('enable','disable','delete'): raise ValueError('未知操作')
        if op=='delete' and b['role']=='manager':
            # Transfer existing subordinate accounts to super administrator.
            if a['role']!='super': raise PermissionError('权限不足')
        with self.c:
            if op=='delete':
                self.c.execute('UPDATE accounts SET owner=? WHERE owner=?',(n,target)); self.c.execute('DELETE FROM accounts WHERE name=?',(target,))
            else: self.c.execute('UPDATE accounts SET enabled=? WHERE name=?',(int(op=='enable'),target))
            log(self.c,n,{'enable':'恢复账号','disable':'禁用账号','delete':'删除账号'}[op],target); sync(self.c)
        self.clear_user(target); return '操作成功，节点授权已同步。'
    def subscription(self,t):
        self.purge()
        for n,(token,end,payload) in self.subs.items():
            if hmac.compare_digest(t,token):
                a=self.account(n)
                if a and a['enabled'] and time.monotonic()<end: return payload
        return None

def page(body): return ('<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>GPT-link</title><style>'+STYLE+'</style></head><body><main><h1>GPT-link</h1><p>独立授权 · 限时订阅管理</p>'+body+'</main><script src="/app.js" defer></script></body></html>').encode()
def hidden(k,v): return '<input type="hidden" name="'+esc(k)+'" value="'+esc(v)+'">'
def form(op,csrf,content='',target='',label='',danger=False):
    return '<form method="post" action="/action" class="inline">'+hidden('csrf',csrf)+hidden('op',op)+(hidden('target',target) if target else '')+content+'<button'+(' class="danger"' if danger else '')+'>'+esc(label or op)+'</button></form>'
def login_page(msg=''):
    return page('<section><h2>账号登录</h2><form method="post" action="/login"><label>用户名</label><input class="wide" name="user" autocomplete="username" required maxlength="64"><label>密码</label><input class="wide" name="password" type="password" autocomplete="current-password" required maxlength="256"><button>登录</button></form><p class="error">'+esc(msg)+'</p></section>')
def dashboard(s,a,csrf,msg):
    n=a['name']; sub=s.subs.get(n); remaining=max(0,math.ceil(sub[1]-time.monotonic())) if sub else 0
    b='<section><p>'+esc(n)+' · '+ROLES[a['role']]+'</p><h2>个人订阅</h2><div class="time" data-remaining="'+str(remaining)+'">'+str(remaining//60).zfill(2)+':'+str(remaining%60).zfill(2)+'</div>'
    if sub and remaining:
        u=origin()+'/sub/'+sub[0]+'/sub.txt'; b+='<div id="linkbox"><input id="link" class="wide" readonly value="'+esc(u)+'"><button id="copy" type="button">复制地址</button></div>'
    b+=form('open',csrf,label='获取订阅链接')+form('close',csrf,label='立即关闭订阅',danger=True)+form('logout',csrf,label='退出登录')+'<p>60秒后订阅失效，已导入节点仍可使用；禁用账号会撤销节点权限。</p><p class="error">'+esc(msg)+'</p></section>'
    if a['role']!='user':
        opts='<option value="user">普通用户</option>'+('<option value="manager">子管理员</option>' if a['role']=='super' else '')
        b+='<section><h2>用户管理</h2>'+form('create',csrf,'<label>用户名</label><input name="target" required maxlength="64"><label>密码</label><input name="password" type="password" required minlength="12" maxlength="256" autocomplete="new-password"><label>角色</label><select name="role">'+opts+'</select>',label='新增账号')
        for u in s.manageable(a):
            t=u['name']; b+='<div class="account"><strong>'+esc(t)+'</strong> · '+ROLES[u['role']]+' · '+('启用' if u['enabled'] else '禁用')+' · '+('订阅开启' if t in s.subs else '订阅关闭')+'<br>'
            b+=form('disable' if u['enabled'] else 'enable',csrf,target=t,label='禁用' if u['enabled'] else '恢复')+form('forceclose',csrf,target=t,label='关闭订阅')+form('delete',csrf,'<label><input type="checkbox" name="confirm" value="yes" required>确认删除</label>',target=t,label='删除',danger=True)+form('reset',csrf,'<input name="password" placeholder="新密码（至少12位）" type="password" required minlength="12" maxlength="256" autocomplete="new-password">',target=t,label='重置密码')+'</div>'
        b+='</section><section><h2>操作日志（最近50条）</h2>'
        rows=s.c.execute('SELECT * FROM audit ORDER BY id DESC LIMIT 50') if a['role']=='super' else s.c.execute('SELECT * FROM audit WHERE actor=? OR actor IN (SELECT name FROM accounts WHERE owner=?) ORDER BY id DESC LIMIT 50',(n,n))
        for r in rows: b+='<p><small>'+esc(r['at'])+' UTC · '+esc(r['actor'])+' · '+esc(r['action'])+' '+esc(r['target'])+'</small></p>'
        b+='</section>'
    return page(b)
class Handler(BaseHTTPRequestHandler):
    server_version='GPT-link'; sys_version=''; protocol_version='HTTP/1.0'
    def log_message(self,*a): pass
    def setup(self): self.request.settimeout(8); super().setup()
    def send(self,code,body=b'',ctype='text/html; charset=utf-8',cookie=None,location=None):
        self.send_response(code); self.send_header('Content-Type',ctype); self.send_header('Content-Length',str(len(body))); self.send_header('Cache-Control','no-store, private'); self.send_header('Referrer-Policy','no-referrer'); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('X-Frame-Options','DENY'); self.send_header('Content-Security-Policy',"default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        if cookie: self.send_header('Set-Cookie',cookie)
        if location: self.send_header('Location',location)
        self.end_headers(); self.wfile.write(body)
    def host_ok(self): return bool(origin() and self.headers.get('Host','').lower()==urlsplit(origin()).netloc)
    def token(self):
        try: c=http.cookies.SimpleCookie(self.headers.get('Cookie','')); return c['linkgpt'].value if 'linkgpt' in c else ''
        except http.cookies.CookieError: return ''
    def cookie(self,t): return 'linkgpt='+t+'; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age='+str(SESSION_TTL if t else 0)
    def do_GET(self):
        path=urlsplit(self.path).path; s=self.server.state
        if path=='/health' and self.headers.get('Host')=='127.0.0.1:8443': return self.send(200,b'ok','text/plain')
        if not self.host_ok(): return self.send(421,b'Unknown hostname','text/plain')
        if path=='/app.js': return self.send(200,JS.encode(),'application/javascript; charset=utf-8')
        m=re.fullmatch(r'/sub/([0-9a-f]{64})/sub\.txt',path)
        if m:
            payload=s.subscription(m.group(1)); return self.send(200,payload.encode(),'text/plain; charset=utf-8') if payload else self.send(404,b'Expired or invalid','text/plain')
        if path not in ('/','/admin/','/user/'): return self.send(404,b'Not found','text/plain')
        t=self.token(); a,csrf=s.auth(t)
        return self.send(200,dashboard(s,a,csrf,s.messages.pop(t,'')) if a else login_page())
    def do_POST(self):
        if not self.host_ok() or self.headers.get('Origin')!=origin(): return self.send(403,b'Invalid origin','text/plain')
        if self.headers.get_content_type()!='application/x-www-form-urlencoded': return self.send(415,b'Unsupported content type','text/plain')
        try:
            length=int(self.headers.get('Content-Length','0')); assert 0<length<=8192
            f={k:v[-1] for k,v in parse_qs(self.rfile.read(length).decode(),keep_blank_values=True,max_num_fields=12).items()}
        except Exception: return self.send(400,b'Invalid form','text/plain')
        s=self.server.state; t=self.token(); path=urlsplit(self.path).path
        if path=='/login':
            if len(f.get('password',''))>256 or len(f.get('user',''))>64: return self.send(400,login_page('输入过长'))
            token,msg=s.login(f.get('user',''),f.get('password',''))
            if not token: return self.send(401,login_page(msg))
            s.sessions.pop(t,None); return self.send(303,cookie=self.cookie(token),location='/')
        if path!='/action': return self.send(404,b'Not found','text/plain')
        a,csrf=s.auth(t)
        if not a or not hmac.compare_digest(csrf,f.get('csrf','')): return self.send(403,b'Invalid session','text/plain')
        op=f.get('op','')
        if op=='logout':
            s.sessions.pop(t,None); s.subs.pop(a['name'],None); return self.send(303,cookie=self.cookie(''),location='/')
        try:
            if op=='delete' and f.get('confirm')!='yes': raise ValueError('请确认删除')
            msg=s.action(a,op,f)
        except (ValueError,PermissionError) as e: msg=str(e)
        except Exception as e: print('Operation error: '+type(e).__name__,file=sys.stderr,flush=True); msg='操作失败，请管理员查看 SSH 服务日志。'
        s.messages[t]=msg; return self.send(303,location='/')
class Server(HTTPServer):
    allow_reuse_address=True
    def service_actions(self): self.state.purge()
    def handle_error(self,*a): print('HTTP handler error',file=sys.stderr,flush=True)
def main():
    os.umask(0o077)
    if len(sys.argv)==2 and sys.argv[1]=='init': initialize(); return
    s=State()
    if not s.c.execute("SELECT 1 FROM accounts WHERE role='super' AND enabled=1").fetchone(): raise RuntimeError('No administrator')
    sync(s.c)
    srv=Server(('127.0.0.1',8443),Handler); srv.state=s; srv.serve_forever()
if __name__=='__main__': main()

LINKGPT_PANEL_PY

cat > "$D/tunnel.py" <<'LINKGPT_TUNNEL_PY'
#!/usr/bin/python3
import os,pathlib,re,subprocess,sys,signal
p=pathlib.Path('/run/gpt-link-tunnel/url'); p.unlink(missing_ok=True)
proc=subprocess.Popen(['/usr/bin/cloudflared','tunnel','--no-autoupdate','--url','http://127.0.0.1:8443'],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,bufsize=1)
def stop(*a): proc.terminate()
signal.signal(signal.SIGTERM,stop); signal.signal(signal.SIGINT,stop)
url=''; connected=False
try:
    for line in proc.stdout:
        m=re.search(r'https://[a-z0-9-]+\.trycloudflare\.com\b',line)
        if m: url=m.group(0)
        if 'Registered tunnel connection' in line: connected=True
        if url and connected:
            tmp=p.with_suffix('.tmp'); tmp.write_text(url+'\n'); tmp.chmod(0o644); os.replace(tmp,p)
        print(line.rstrip(),flush=True)
    sys.exit(proc.wait() or 1)
finally: p.unlink(missing_ok=True)

LINKGPT_TUNNEL_PY

chmod 0755 "$D/node.py" "$D/panel.py" "$D/tunnel.py"
printf '{"op":"check"}\n' | "$D/node.py" || fail '现有协议配置不兼容，未修改节点配置。'
useradd --system --user-group --home-dir /var/lib/gpt-link --shell /usr/sbin/nologin "$U"
install -d -o "$U" -g "$U" -m 0700 /var/lib/gpt-link
printf '%s ALL=(root) NOPASSWD: %s/node.py ""\n' "$U" "$D" > /etc/sudoers.d/gpt-link
chmod 0440 /etc/sudoers.d/gpt-link
visudo -cf /etc/sudoers.d/gpt-link || { rm -f /etc/sudoers.d/gpt-link; fail 'sudo 规则校验失败。'; }
read -r -p '总管理员账号 [admin]: ' ADMIN
ADMIN=${ADMIN:-admin}
read -r -s -p '总管理员密码（至少12字符）: ' PASS; echo
read -r -s -p '再次输入密码: ' PASS2; echo
[[ $ADMIN =~ ^[A-Za-z0-9_.-]{1,64}$ && ${#PASS} -ge 12 && ${#PASS} -le 256 && $PASS == "$PASS2" ]] || fail '账号格式或密码不符合要求。'
printf '%s\n%s\n' "$ADMIN" "$PASS" | runuser -u "$U" -- /usr/bin/python3 -I "$D/panel.py" init
unset PASS PASS2
cat >/etc/systemd/system/gpt-link.service <<'UNIT'
[Unit]
Description=GPT-link account and temporary subscription manager
After=network-online.target sing-box.service
Wants=network-online.target
Wants=sing-box.service
StartLimitIntervalSec=120
StartLimitBurst=4
[Service]
Type=simple
User=gpt-link
Group=gpt-link
UMask=0077
WorkingDirectory=/opt/gpt-link
ExecStart=/usr/bin/python3 -I /opt/gpt-link/panel.py
Restart=on-failure
RestartSec=5
TimeoutStopSec=150
PrivateTmp=true
[Install]
WantedBy=multi-user.target
UNIT
cat >/etc/systemd/system/gpt-link-tunnel.service <<'UNIT'
[Unit]
Description=GPT-link temporary HTTPS Quick Tunnel
After=network-online.target gpt-link.service
Wants=network-online.target
Requires=gpt-link.service
StartLimitIntervalSec=0
[Service]
Type=simple
DynamicUser=yes
RuntimeDirectory=gpt-link-tunnel
RuntimeDirectoryMode=0755
StateDirectory=gpt-link-tunnel
Environment=HOME=/var/lib/gpt-link-tunnel
ExecStart=/usr/bin/python3 -I /opt/gpt-link/tunnel.py
Restart=always
RestartSec=10
NoNewPrivileges=yes
PrivateTmp=true
ProtectSystem=strict
ProtectHome=yes
[Install]
WantedBy=multi-user.target
UNIT
chmod 0644 /etc/systemd/system/gpt-link.service /etc/systemd/system/gpt-link-tunnel.service
cat >/usr/local/bin/gpt-url <<'CMD'
#!/bin/bash
set -eu
if ! systemctl is-active --quiet gpt-link || ! systemctl is-active --quiet gpt-link-tunnel; then echo '管理系统或隧道未运行，请运行 gpt-status。' >&2; exit 1; fi
curl -fsS --max-time 3 http://127.0.0.1:8443/health >/dev/null || { echo '面板尚未就绪。' >&2; exit 1; }
p=/run/gpt-link-tunnel/url
[[ -r $p ]] || { echo '隧道尚未取得域名，请运行 gpt-status。' >&2; exit 1; }
u=$(cat "$p")
[[ $u =~ ^https://[a-z0-9-]+\.trycloudflare\.com$ ]] || { echo '无有效域名。' >&2; exit 1; }
printf 'GPT-link 当前访问地址：\n%s/admin/\n' "$u"
CMD
cat >/usr/local/bin/gpt-status <<'CMD'
#!/bin/bash
systemctl --no-pager status gpt-link gpt-link-tunnel
CMD
cat >/usr/local/bin/gpt-start <<'CMD'
#!/bin/bash
set -e
systemctl start gpt-link gpt-link-tunnel
CMD
cat >/usr/local/bin/gpt-stop <<'CMD'
#!/bin/bash
set -e
systemctl stop gpt-link-tunnel gpt-link
CMD
cat >/usr/local/bin/gpt-restart <<'CMD'
#!/bin/bash
set -e
systemctl stop gpt-link-tunnel
systemctl restart gpt-link
systemctl start gpt-link-tunnel
CMD
cat >/usr/local/bin/gpt-renew <<'CMD'
#!/bin/bash
set -e
systemctl restart gpt-link-tunnel
CMD
cat >/usr/local/bin/gpt-backup <<'CMD'
#!/bin/bash
set -eu
umask 077
[[ $EUID == 0 ]] || { echo '请使用 root。'; exit 1; }
/usr/bin/python3 -I - <<'PY'
import sqlite3,pathlib,time,os
p=pathlib.Path('/opt/gpt-link/backups')/('accounts-'+str(time.time_ns())+'.sqlite3')
a=sqlite3.connect('file:/var/lib/gpt-link/accounts.sqlite3?mode=ro',uri=True); b=sqlite3.connect(p); a.backup(b); b.close(); a.close(); os.chmod(p,0o600); print(p)
PY
CMD
chmod 0755 /usr/local/bin/gpt-{url,status,start,stop,restart,renew,backup}
systemctl daemon-reload
systemctl enable --now gpt-link.service gpt-link-tunnel.service
printf '\n正在检测面板和免费隧道状态...\n'
for ((i=0;i<45;i++)); do
  if /usr/local/bin/gpt-url 2>/dev/null; then
    printf '\n安装完成。本地面板与隧道已启动。请在浏览器测试登录及节点连接。\n查询新域名：gpt-url；查看状态：gpt-status\n'
    exit 0
  fi
  sleep 1
done
printf '\n面板及隧道服务已安装，但尚未确认域名就绪。请执行 gpt-status 和 journalctl -u gpt-link-tunnel -n 30 --no-pager。不要重复安装。\n' >&2
exit 1
