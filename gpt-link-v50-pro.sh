#!/usr/bin/env bash
# GPT-link V5.0 Pro | V4.9 Pro paired hosts only. Peer first, then main.
# bash /root/v50.sh peer | main | --check | status | sync | --rollback
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
unset CDPATH PYTHONPATH PYTHONHOME
[[ $EUID == 0 ]] || { echo '请使用 root 终端'; exit 1; }
[[ $# -le 1 && -d /run/systemd/system ]] || { echo '需 systemd，每次只接受一个操作';exit 1; }
/usr/bin/python3 -I -c 'import sys;sys.exit(sys.version_info<(3,8))' || { echo '需要 Python 3.8+';exit 1; }
action=${1:-install}
case "$action" in
  peer|main|install|--check|--rollback|status|sync) ;;
  *) echo '可用命令 peer main status sync --check --rollback';exit 1;;
esac
stage=$(mktemp -d /run/gpt-link50.XXXXXXXX)
trap 'rm -rf -- "$stage"' EXIT
cat > "$stage/limits50.py" <<'PYTHON50'
"""V5.0 opt-in controls for validated TCP listener ports. No global firewall edits."""
import datetime as dt, fcntl, hashlib, ipaddress, json, os, pathlib, re, runpy, secrets, selectors, stat, subprocess, tempfile, time

Path=pathlib.Path
MAIN=Path('/opt/gpt-link')
PEER=Path('/opt/gpt-link-peer47')
CFG=Path('/opt/sing-box/config.json')
IFACE=Path('/var/lib/gpt-link-traffic/interface')
NET=Path('/sys/class/net')
BOOT=Path('/proc/sys/kernel/random/boot_id')
TZ=dt.timezone(dt.timedelta(hours=8))
TABLE='gptlink50'
OFF=dict(days=[1,2,3,4,5],start='10:00',end='21:00',enabled=False,rate=0)
ENV={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'}

def validate(policy):
    if type(policy)!=dict or set(policy)!=set(OFF): raise ValueError()
    days=policy['days']; gate=policy['enabled']; rate=policy['rate']
    if (type(gate)!=bool or type(days)!=list or len(days)>7 or
        not all(type(d)==int and 1<=d<=7 for d in days) or len(set(days))!=len(days) or
        type(rate)!=int or not 0<=rate<=10000 or
        not all(type(policy[k])==str and re.fullmatch(r'(?:[01]\d|2[0-3]):[0-5]\d',policy[k],re.ASCII)
                for k in ('start','end')) or gate and (not days or policy['start']==policy['end'])):
        raise ValueError()
    return dict(policy,days=sorted(days or OFF['days']))

def allowed(p,now):
    if not p['enabled']: return True
    local=dt.datetime.fromtimestamp(now,TZ)
    day=local.isoweekday()
    at=local.strftime('%H:%M')
    a,b=p['start'],p['end']
    if a<b: return day in p['days'] and a<=at<b
    return (day in p['days'] and at>=a) or ((day-2)%7+1 in p['days'] and at<b)

def read(p):
    st=p.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_size>16*1024**2: raise ValueError()
    return json.loads(p.read_bytes())

def save(path,value):
    fd,tmp=tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd,'w') as f:
            json.dump(value,f,separators=(',',':')); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,path)
        d=os.open(path.parent,os.O_DIRECTORY)
        try: os.fsync(d)
        finally: os.close(d)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def output(*cmd):
    # IP-bearing socket metadata stays in memory and never reaches a log.
    raw=bytearray()
    until=time.monotonic()+2.5
    with subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                          stdin=subprocess.DEVNULL,env=ENV) as p:
        try:
            with selectors.DefaultSelector() as poll:
                poll.register(p.stdout,selectors.EVENT_READ)
                while True:
                    left=until-time.monotonic()
                    if left<=0 or not poll.select(left): raise TimeoutError()
                    data=os.read(p.stdout.fileno(),65536)
                    if not data: break
                    raw.extend(data)
                    if len(raw)>2*1024*1024: raise ValueError()
            if p.wait(timeout=max(.01,until-time.monotonic())): raise ValueError()
        finally:
            if p.poll() is None: p.kill()
    return raw.decode()

def ports(role):
    if role not in ('main','peer'): raise ValueError()
    cfg=read(CFG)
    core=runpy.run_path(str(MAIN/'node.py' if role=='main' else PEER/'core.py'))
    entries=(core['eligible'](cfg) if role=='main' else
             runpy.run_path(str(PEER/'links47.py'))['safe_inbounds'](core,cfg))
    values=[]
    for item,flow in entries:
        port=item.get('listen_port')
        if (type(port)!=int or not 1<=port<=65535 or port in (22,8443) or
            sum(i.get('listen_port')==port for i in cfg['inbounds'])!=1 or
            not any(core['marked'](u) for u in item['users'])): raise ValueError()
        values.append(port)
    if not 1<=len(values)<=8 or len(values)!=len(set(values)): raise ValueError()
    return sorted(values)

def check_listeners(values):
    # Require an actual Sing-box listener for each requested TCP port, and
    # refuse any unidentified or shared socket including nonstandard SSH.
    found=set()
    for line in output('ss','-H','-ltnp').splitlines():
        cols=line.split()
        if not cols or cols[0]!='LISTEN': continue
        port=int(cols[3].rsplit(':',1)[1])
        if port not in values: continue
        names=set(re.findall(r'\("([^"]+)"',line))
        if names!={'sing-box'}: raise ValueError()
        found.add(port)
    if found!=set(values): raise ValueError()

def online(values):
    clients=set(); count=0
    for line in output('ss','-H','-ntp','state','established').splitlines():
        cols=line.split()
        if cols and cols[0]=='ESTAB': cols=cols[1:]
        if len(cols)<4: continue
        if int(cols[2].rsplit(':',1)[1]) not in values: continue
        if '"sing-box"' not in line: raise ValueError()
        addr=ipaddress.ip_address(cols[3].rsplit(':',1)[0].strip('[]').split('%')[0])
        addr=getattr(addr,'ipv4_mapped',None) or addr
        if not addr.is_loopback:
            clients.add(addr);count+=1
    return len(clients),count

def bandwidth(role,folder,now):
    iface=IFACE.read_text().strip() if role=='main' else read(PEER/'state/traffic48.json')['iface']
    if not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.-]{0,14}',iface) or iface=='lo': raise ValueError()
    net=NET/iface
    st=folder/'nic50.json'
    try: old=read(st)
    except Exception: old={}
    link=[BOOT.read_text().strip(),iface,int((net/'ifindex').read_text())]
    data=[int((net/'statistics'/x).read_text()) for x in ('tx_bytes','rx_bytes')]
    delta=now-old.get('at',0) if type(old)==dict and type(old.get('at')) in (float,int) else now
    if type(old)!=dict: old={}
    if old.get('link')==link and 0<=delta<1: return None,None
    save(st,dict(at=now,link=link,data=data))
    if old.get('link')!=link or not 1<=delta<=180: return None,None
    diff=[data[i]-old['data'][i] for i in range(2)]
    if min(diff)<0: return None,None
    return tuple(round(n/delta) for n in diff)

def observe(role,folder,now):
    out=dict(online=None,connections=None,up=None,down=None)
    if role not in ('main','peer'): return out
    try: out['online'],out['connections']=online(ports(role))
    except Exception: pass
    try: out['up'],out['down']=bandwidth(role,Path(folder),now)
    except Exception: pass
    return out


class Fault(Exception): pass

def nft(*args):
    try: return json.loads(output('nft','-j','-n','-a','-t',*args))['nftables']
    except Exception: raise Fault('nft') from None

def token(own):
    nonce=own.get('id')
    if type(nonce)!=str or not re.fullmatch('[a-f0-9]{24}',nonce): raise Fault('conflict')
    return nonce

def current(own):
    tables=[x['table'] for x in nft('list','tables') if 'table' in x]
    if not any(t.get('family')=='inet' and t.get('name')==TABLE for t in tables): return None
    tag=token(own)
    # Terse JSON excludes lease elements and changing expiry times. Fingerprint
    # the full table structure, including rule expressions and kernel handles.
    body=[x for x in nft('list','table','inet',TABLE) if 'metainfo' not in x]
    tables=[x['table'] for x in body if 'table' in x]
    chains={'in_'+tag,'out_'+tag}
    if (len(body)!=6 or len(tables)!=1 or tables[0].get('name')!=TABLE or
        tables[0].get('family')!='inet' or type(tables[0].get('handle'))!=int or
        {x['chain']['name'] for x in body if 'chain' in x}!=chains or
        [x['set']['name'] for x in body if 'set' in x]!=['lease_'+tag] or
        {x['rule']['chain'] for x in body if 'rule' in x}!=chains): raise Fault('conflict')
    for item in body:
        # Older JSON renderers may include per-element expiry despite -t.
        if 'set' in item: item['set'].pop('elem',None)
    canonical=sorted(json.dumps(row,sort_keys=True) for row in body)
    digest=hashlib.sha256(json.dumps(canonical).encode()).hexdigest()
    if own.get('digest') not in (None,digest): raise Fault('conflict')
    return tables[0]['handle'],digest

def batch(text):
    for opts in (['-c'],[]):
        try:
            subprocess.run(['nft']+opts+['-f','-'],input=text.encode('ascii'),stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL,check=True,env=ENV,timeout=3)
        except Exception: raise Fault('apply') from None

def rules(tag,values,rate,active,create,replace):
    # Each direction shares one byte bucket across the entire port set.
    # Rules contain only trusted constants, decimal integers and a random tag.
    table='inet '+TABLE
    lease='lease_'+tag
    lines=[]
    if create:
        lines+=['create table '+table,
                'add set '+table+' '+lease+' { type inet_service; flags timeout; timeout 180s; }']
    else: lines.append('flush set '+table+' '+lease)
    if create or replace:
        for side,hook,match in [('in_','input','iifname != "lo" ct direction original tcp dport'),
                                ('out_','output','oifname != "lo" ct direction reply tcp sport')]:
            chain=table+' '+side+tag
            if create:
                lines.append('add chain '+chain+' { type filter hook '+hook+' priority 10; policy accept; }')
            else: lines.append('flush chain '+chain)
            limit=' limit rate over '+str(rate*125000)+' bytes/second' if rate else ''
            lines.append('add rule '+chain+' '+match+' @'+lease+limit+' drop')
    if active:
        lines.append('add element '+table+' '+lease+' { '+', '.join(map(str,values))+' }')
    return '\n'.join(lines)+'\n'

def result(status,reason='',count=0):
    return dict(ok=not reason,status=status,reason=reason,ports=count)

def change(role,folder,p,now):
    owner=folder/'nft50.json'
    exists=os.path.lexists(owner)
    own=read(owner) if exists else {}
    if not p['enabled'] and not p['rate']:
        if exists:
            live=current(own)
            if live: batch('delete table inet handle '+str(live[0])+'\n')
            owner.unlink()
        return result('off')
    try:
        values=ports(role)
        check_listeners(values)
    except Exception: raise Fault('ports') from None
    opened=allowed(p,now)
    rate=p['rate'] if opened else 0
    status=('limited' if rate else 'open') if opened else 'blocked'
    live=current(own)
    tag=token(own) if live else secrets.token_hex(12)
    replace=live and (own.get('rate')!=rate or not own.get('digest'))
    if not live or replace:
        # Write ownership before the atomic netlink transaction. Interrupted
        # transactions are recoverable only if every random name is present.
        save(owner,dict(id=tag))
    batch(rules(tag,values,rate,status!='open',not live,replace))
    if not live or replace:
        after=current(dict(id=tag))
        if not after: raise Fault('apply')
        save(owner,dict(id=tag,rate=rate,digest=after[1]))
    return result(status,count=len(values))

def apply(role,folder,policy,now):
    if role not in ('main','peer'): return result('error','invalid')
    try: p=validate(policy)
    except ValueError: return result('error','invalid')
    try:
        folder=Path(folder)
        with (folder/'nft50.lock').open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            return change(role,folder,p,now)
    except Fault as e: return result('error',str(e))
    except BlockingIOError: return result('error','busy')
    except Exception: return result('error','storage')

def cleanup(role,folder):
    return apply(role,folder,OFF,int(time.time()))
PYTHON50
cat > "$stage/route50.py" <<'PYTHON50'
"""Advisory-only dual-host history and an optional on-device timing comparison."""
import hashlib
import statistics

SITES=('ChatGPT','Gemini','Claude','YouTube','Google','Runway','可灵 AI')
def _obj(x): return x if type(x)==dict else {}
def _stamp(t,now,ttl): return type(t)==int and t>0 and -30<=now-t<ttl
def _key(x):
    return hashlib.sha256(x.encode()).hexdigest()[:16] if type(x)==str and 0<len(x)<256 else ''

def _sample(x):
    r=_obj(x)
    code,ms,rc=r.get('code'),r.get('ms'),r.get('rc')
    if type(rc)!=int: return None
    if 0<rc<=255: return -28 if rc==28 else -1
    if rc or type(code)!=int or not 100<=code<=599: return None
    if not 200<=code<400: return -code
    return ms if type(ms)==int and 0<=ms<=30000 else None

def history(old,board,now):
    """Keep a maximum of 288 unique V4.9 probe batches. No probe or traffic generation."""
    old,board=map(_obj,(old,board))
    pair=_key(board.get('peer'))
    state={'key':pair}
    public={'at':now,'key':pair}
    servers=board.get('servers')
    hosts={s['id']:s for s in servers[:8] if _obj(s).get('id') in ('01','02')} if type(servers)==list else {}
    for key in ('01','02'):
        rows=[]
        raw=old.get(key) if key=='01' or old.get('key')==pair else []
        for r in raw[-288:] if type(raw)==list else []:
            if (type(r)==list and len(r)==1+len(SITES) and _stamp(r[0],now,86400)
                    and (not rows or r[0]-rows[-1][0]>=240)
                    and all(v is None or type(v)==int and -599<=v<=30000 for v in r[1:])):
                rows.append(r)
        host=hosts.get(key,{})
        ts=host.get('probes_at')
        current=(_stamp(board.get('at'),now,180) and _stamp(host.get('at'),now,180)
              and host.get('offline') is False and host.get('service')=='active'
              and host.get('listening')!=0 and host.get('expected')!=0 and _stamp(ts,now,900))
        if current and (not rows or ts-rows[-1][0]>=240):
            # The v4.9 batch timestamp is the oldest of its cached probes. If
            # part of the batch refreshes early, don't count two rounds in one.
            rows.append([ts]+[_sample(_obj(host.get('probes')).get(name)) for name in SITES])
        rows=state[key]=rows[-288:]
        summary=[]
        for i,name in enumerate(SITES,1):
            obs=[r[i] for r in rows if r[i] is not None]
            good=[n for n in obs if n>=0]
            fails=0
            newer=now
            for r in reversed(rows):
                if newer-r[0]>720 or r[i] is None or r[i]>=0: break
                fails+=1
                newer=r[0]
            value=_sample(_obj(host.get('probes')).get(name)) if current else None
            summary.append([len(obs),len(good),round(statistics.median(good)) if good else None,
                            fails if value is not None and value<0 else 0,value])
        public[key]=summary
    return state,public

BODY=r'''
def route50(a):
    try:
        return _route50(a)
    except Exception:
        return '<section class="pro49"><h2>智能线路推荐</h2><p>等待有效采样。原有订阅不受影响。</p></section>'

def _route50(a):
    def obj(x): return x if type(x)==dict else {}
    now=int(time.time())
    def fresh(t,age=180): return type(t)==int and t>0 and -30<=now-t<age
    center=read48(DUAL47/'center50.json')
    routes=obj(center.get('routes'))
    board=read48(DUAL47/'board49.json')
    traffic=read48(DUAL47/'traffic48.json')
    names=names48(traffic)
    pair=board.get('peer')
    key=hashlib.sha256(pair.encode()).hexdigest()[:16] if type(pair)==str and pair else ''
    servers=board.get('servers')
    hosts={x['id']:x for x in servers[:8] if obj(x).get('id') in ('01','02')} if type(servers)==list else {}
    cells=[]
    for slot in ('01','02'):
        x=hosts.get(slot,{})
        info=obj(obj(center.get('servers')).get(slot))
        label=info.get('label')
        title=('VPS-'+slot+' · '+label[:48]) if type(label)==str and label else names[slot]
        stop=''
        if (not fresh(routes.get('at')) or not fresh(board.get('at')) or not fresh(x.get('at'))
             or x.get('offline') is not False or not fresh(x.get('probes_at'),900)
             or not fresh(info.get('at')) or info.get('offline') is not False
             or slot=='02' and (key!=routes.get('key') or pair!=traffic.get('peer'))):
            stop='待同步'
        elif info.get('paused'): stop='已暂停'
        elif obj(info.get('limits')).get('status')=='blocked': stop='时段关闭'
        elif x.get('service')!='active' or x.get('expected')==0 or x.get('listening')==0: stop='节点待查'
        cpu=x.get('cpu')
        load=x.get('load1')
        cores=x.get('cores')
        saturated=(type(cpu) in (float,int) and cpu>=85 or
                   type(load) in (float,int) and type(cores)==int and cores>0 and load/cores>1)
        measurements=[]
        for r in routes.get(slot,[])[:7]:
            if (type(r)==list and len(r)==5 and
                 all(type(v)==int and 0<=v<=288 for v in (r[0],r[1],r[3])) and r[1]<=r[0]
                 and all(v is None or type(v)==int and -599<=v<=30000 for v in (r[2],r[4]))):
                measurements.append(r)
            else: measurements.append(None)
        cells.append({'name':title,'stop':stop,'busy':bool(saturated),'rows':measurements})
    attrs=esc(json.dumps(cells,ensure_ascii=False,separators=(',',':')))
    # Isolate the session-only timing cache across logins and replaced peers.
    scope=hashlib.sha256((str(a['name'] if 'name' in a.keys() else '')+'|'+key).encode()).hexdigest()[:16]
    return '<section class="pro49 pick50"><h2>智能线路推荐 <small>近 24 小时</small></h2><div id="pick50" data-scope="'+scope+'" data-stats="'+attrs+'">'+TEST50+'</div></section>'

'''
MARKUP='''<p>选择常用服务，查看两台服务器的推荐顺序。不会自动切换节点。</p>
<label>目标服务 <select id="service50"><option>ChatGPT</option><option>Gemini</option><option>Claude</option><option>YouTube</option><option>Google</option><option>Runway</option><option>可灵 AI</option></select></label>
<div class="grid49"><div class="box49"><h3></h3><p></p><small></small><small></small></div><div class="box49"><h3></h3><p></p><small></small><small></small></div></div>
<p id="winner50" class="healthy" role="status">等待有效采样</p>
<small>综合本轮出口耗时、近 24 小时的响应中位数、成功比例和负载。双方均有本机实测时，耗时按本机 75%、出口 25% 计。HTTP 2xx 或 3xx 记为有响应，连续 3 轮异常才标记持续异常。结果不代表登录可用。</small>
<details><summary>Windows · 测量当前节点到所选网站的延迟</summary>
<p>在 v2rayN 选中一个节点，核对该网站确实经此节点连接。选择对应服务器，填入本机 SOCKS5 或混合端口。</p>
<div class="pickrow50"><label>节点所属服务器<select id="target50"><option>VPS-01</option><option>VPS-02</option></select></label>
<label>本机端口<input id="socks50" maxlength="5" inputmode="numeric" autocomplete="off" placeholder="按客户端设置填写"></label></div>
<textarea id="script50" rows="4" readonly aria-label="PowerShell 测量命令" placeholder="填写端口后可复制"></textarea>
<button type="button" id="copy50">复制命令</button>
<p>粘贴到 Windows PowerShell 运行。将最后一行 GL50 开头的结果粘贴到下方。切换到另一台的节点后，重新选择服务器、复制并测试。</p>
<input id="answer50" aria-label="GL50 测量结果" maxlength="140" autocomplete="off" spellcheck="false" placeholder="GL50|…  不要填写订阅或密钥">
<button type="button" id="import50">使用结果</button> <button type="button" id="erase50" class="secondary">清除本机结果</button>
<p id="message50" role="status"></p>
<small>每次发起 3 次 HTTPS HEAD 请求，至少 2 次成功才取中位数。测试包含本机至所选网站整段连接，受客户端分流影响，面板无法核实实际出口。网站可见请求出口 IP。结果只保存在本标签页，有效 30 分钟。</small></details>'''
CSS='''
#pick50 select,#pick50 input,#script50{box-sizing:border-box;font-size:14px;width:100%;margin:6px 0 10px;padding:9px}
#script50{background:#0e1725;color:#c5d8ee;border:1px solid #354862;border-radius:9px;resize:vertical}
#pick50 summary{color:#93c5fd;cursor:pointer;padding:12px 0}
#pick50 label{display:block;font-size:14px}
#pick50 .pickrow50{display:grid;grid-template-columns:1fr 1fr;gap:10px}
#pick50 .box49 small{margin:4px 0}
#pick50 #winner50{font-size:16px;font-weight:600}
@media(max-width:520px){#pick50 .pickrow50{grid-template-columns:1fr}}
'''
JS=r'''
;(()=>{
 const root=()=>document.getElementById("pick50"),id=n=>document.getElementById(n+"50");
 if(!root())return;
 const hosts=["chatgpt.com/","gemini.google.com/","claude.ai/","www.youtube.com/","www.google.com/generate_204","runwayml.com/","klingai.com/"];
 const now=()=>Math.floor(Date.now()/1000);
 const scope=()=>"gpt-link-route50-"+root().dataset.scope;
 const tag=n=>"0"+(n+1);
 const input=()=>id("service").selectedIndex;
 function command(port,slot,i){
  if(!/^[1-9][0-9]{0,4}$/.test(port)||Number(port)>65535||!["01","02"].includes(slot)||!Number.isInteger(i)||!hosts[i])return "";
  return "& { $rows = @(foreach ($n in 1..3) { $line = curl.exe -q --silent --proto '=https' --noproxy disabled.invalid --socks5-hostname 127.0.0.1:"+port+
   " --head --connect-timeout 3 --max-time 7 --output NUL --write-out '%{http_code} %{time_total}' 'https://"+hosts[i]+
   "'; $rc = $LASTEXITCODE; if ($rc -ne 0) { 'E'+$rc } elseif ($line -match '^([0-9]{3}) ([0-9.]+)$') { $Matches[1]+'/'+[Math]::Round(1000*[double]::Parse($Matches[2],[Globalization.CultureInfo]::InvariantCulture)) } else { 'E1' } }); 'GL50|"+
   slot+"|"+i+"|'+[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()+'|'+($rows -join ',') }";
 }
 function parse(raw,t){
   if(typeof raw!=="string"||raw.length>140)return;
   const m=raw.trim().match(/^GL50\|(0[12])\|([0-6])\|([0-9]{10})\|([0-9E,/]+)$/);
   if(!m||t-Number(m[3])>1800||Number(m[3])>t+60)return;
   const rows=m[4].split(","),ok=[],err=[];
   if(rows.length!==3)return;
   for(const item of rows){
    if(/^E[1-9][0-9]{0,2}$/.test(item)){err.push(item==="E28"?"超时":"请求失败");continue;}
    if(!/^[1-5][0-9]{2}\/[0-9]{1,5}$/.test(item))return;
    const [code,ms]=item.split("/").map(Number);
    if(ms>9000)return;
    if(code>=200&&code<400)ok.push(ms);else err.push("HTTP "+code);
   }
   ok.sort((a,b)=>a-b);
   const ms=ok.length<2?null:Math.round((ok[(ok.length-1)>>1]+ok[ok.length>>1])/2);
   return {slot:m[1],site:Number(m[2]),at:Number(m[3]),ms,ok:ok.length,err:err[0]||""};
 }
 let saved={},lastScope="",updated=now();
 function readings(raw){
   if(lastScope!==scope()){
     lastScope=scope();saved={};
     try{saved=JSON.parse(sessionStorage.getItem(lastScope)||"{}");}catch(e){}
     if(!saved||typeof saved!=="object"||Array.isArray(saved))saved={};
   }
   const items={},keep={};
   for(const text of [...Object.values(saved).slice(0,14),raw]){
     const m=parse(text,now());
     if(m){
       const key=m.slot+"-"+m.site;
       if(!items[key]||m.at>=items[key].at){items[key]=m;keep[key]=text.trim();}
     }
   }
   saved=keep;
   try{sessionStorage.setItem(lastScope,JSON.stringify(saved));}catch(e){}
   return items;
 }
 function rate(host,r,p,paired){
   if(host.stop)return {desc:host.stop};
   if(!r||r[4]===null)return {desc:"等待出口检测"};
   const [total,good,median,streak,ms]=r;
   if(ms<0){
     const why=ms===-28?"超时":ms<=-100?"HTTP "+(-ms):"请求失败";
     return {desc:why+(streak>=3?" · 持续异常":" · 等待复测")};
   }
   if(p&&p.ms===null)return {desc:"本机有效样本不足，请复测"};
   const base=(ms+(median??ms))/2;
   let cost=paired?p.ms*.75+base*.25:base;
   cost+=Math.min(1,(total-good)/(total+2))*1100+(host.busy?200:0);
   if(paired&&p.ok===2)cost+=100;
   return {cost,desc:"出口 "+ms+" ms"+(host.busy?" · 高负载":"")};
 }
 function render(){
   const el=root();if(!el)return;
   const data=JSON.parse(el.dataset.stats);
   if(now()-updated>180||now()<updated)for(const h of data)h.stop="页面未同步";
   const list=readings(),site=input(),personal=data.map((h,n)=>list[tag(n)+"-"+site]);
   const paired=personal.every(x=>x&&x.ms!==null);
   const panels=el.querySelectorAll(".box49");
   const results=data.map((h,n)=>{
     const p=personal[n],r=h.rows[site],box=panels[n],out=rate(h,r,p,paired);
     box.querySelector("h3").textContent=h.name;
     id("target").options[n].textContent=h.name;
     box.querySelector("p").textContent=out.desc;
     const small=box.querySelectorAll("small");
     small[0].textContent=r&&r[0]?"出口成功 "+r[1]+"/"+r[0]+" · "+(100*r[1]/r[0]).toFixed(1)+"%"+(r[2]===null?"":" · 中位 "+r[2]+" ms"):"等待历史样本";
     small[1].textContent=!p?"本机未测":("本机 "+(p.ms===null?p.err:p.ms+" ms")+" · "+p.ok+"/3 成功");
     return out;
   });
   const valid=results.map(x=>Number.isFinite(x.cost));
   const [a,b]=results.map(x=>x.cost);
   const winner=id("winner");
   const close=valid.every(Boolean)&&Math.abs(a-b)<Math.max(15,Math.min(a,b)*.08);
   const group=paired?"含本机实测":"出口参考";
   winner.textContent=!valid.some(Boolean)?"暂无可推荐线路":close?"两台表现接近，建议保持当前线路 · "+group:
    "建议 "+data[!valid[1]||a<=b?0:1].name+" · "+group;
   if(!paired&&personal.some(Boolean)&&valid.some(Boolean))winner.textContent+="，补齐两台实测后比较本机耗时";
   winner.className=valid.some(Boolean)?"healthy":"warning";
   updateCommand();
 }
 function updateCommand(){
   const cmd=command(id("socks").value.trim(),tag(id("target").selectedIndex),input());
   if(cmd!==id("script").value)id("script").value=cmd;
   id("copy").disabled=!cmd;
 }
 function say(text){id("message").textContent=text;}
 document.addEventListener("input",e=>{
   if(e.target===id("socks"))updateCommand();
 });
 document.addEventListener("change",e=>{
   if(e.target===id("service")||e.target===id("target")){say("");render();}
 });
 document.addEventListener("click",async e=>{
   if(!root()||!root().contains(e.target))return;
   if(e.target===id("script"))id("script").select();
   if(e.target===id("copy")){
     updateCommand();
     if(!id("script").value)return;
     try{await navigator.clipboard.writeText(id("script").value);say("已复制，请在 PowerShell 中执行。");}
     catch(e){id("script").select();say("请按 Ctrl+C 复制选中的命令。");}
   }
   if(e.target===id("erase")){
     saved={};id("answer").value="";say("已清除本机测量。");render();
   }
   if(e.target===id("import")){
     const raw=id("answer").value.trim(),m=parse(raw,now());
     if(!m){id("answer").value="";say("请粘贴完整的 GL50 结果，时间不得超过 30 分钟。");return;}
     if(m.site!==input()||m.slot!==tag(id("target").selectedIndex)){
       say("此结果属于 VPS-"+m.slot+" · "+id("service").options[m.site].textContent+"，请先选择相同的服务器和网站。");return;
     }
     id("answer").value="";readings(raw);render();say("已读取 VPS-"+m.slot+" 的 3 次测量。");
   }
 });
 // Keep the user's current service, edits, expanded details and keyboard focus
 // across V4.9's periodic updates. Never post the user's testing data.
 const swap=window.swapPlot49;
 window.swapPlot49=(old,next)=>{
    const a=old.querySelector("#pick50"),b=next.querySelector("#pick50");
    if(b)updated=now();
    if(a&&b&&a.dataset.scope===b.dataset.scope){a.dataset.stats=b.dataset.stats;render();return;}
    swap(old,next);
    if(b&&root())render();
 };
 setInterval(render,60000);
 render();
})();
'''

def patch(src):
    anchor='safe49(a)+monitor_panel()+'
    before='def _live46(a):'
    if src.count(anchor)!=1 or src.count(before)!=1 or 'def route50(' in src or 'window.swapPlot49' not in src:
        raise ValueError('V4.9 线路模块不兼容')
    addon='TEST50='+repr(MARKUP)+'\nSTYLE+='+repr(CSS)+'\nJS+='+repr(JS)+'\n'+BODY
    code=src.replace(anchor,'route50(a)+'+anchor).replace(before,addon+before)
    compile(code,'panel.py','exec')
    return code

if __name__=='__main__':
    import pathlib,sys
    stage=pathlib.Path(sys.argv[1])
    (stage/'candidate.py').write_text(patch(pathlib.Path(sys.argv[2]).read_text()))
PYTHON50
cat > "$stage/panel50.py" <<'PYTHON50'
"""V5.0 panel extensions. Root actions accept a closed schema, never a URL or shell line."""
CSS='''
.hub50{font-variant-numeric:tabular-nums;color-scheme:dark}
.hub50 summary{cursor:pointer}
.hub50 small{line-height:1.65}
.hub50 h2 small{margin-left:10px;font-size:13px;font-weight:500}
.hub50 details.unit50{margin:10px 0;padding:12px;background:#0e1725;border-radius:12px;border:1px solid #2b3c51}
.unit50 summary{color:#93c5fd;font-size:15px}
.unit50:nth-of-type(2) summary{color:#5eead4}
.hub50 .fields50{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;margin:12px 0}
.hub50 input:not([type=checkbox]){display:block;width:100%;min-width:0;font-size:16px;color:white}
.hub50 input[type=checkbox]{width:17px;height:17px;margin-right:6px;vertical-align:middle}
.hub50 label{font-size:14px;color:#cbd5e1;margin:7px 0;min-width:0}
.hub50 p{margin:9px 0;font-size:14px}
.hub50 button{font-size:15px}
.hub50 button:disabled{opacity:.55;cursor:wait}
.hub50 .days50{display:flex;gap:5px;margin:6px 0}
.days50 button{background:#172635;flex:1;min-width:0;padding:7px 0}
.days50 button[aria-pressed=true]{color:#dbeafe;background:#1c4182;border-color:#4d83cc}
.hub50 form{margin-top:10px;border-top:1px solid #2b3c51;padding-top:8px}
.hub50 form.tiny50{border:0;padding:0;margin:0}
.hub50 .reply50:not(:empty){display:block;background:#11293c;border-radius:10px;padding:10px 14px;font-size:15px}
.hub50 .info50{white-space:pre-wrap}
.hub50 .hubrow50{display:flex;align-items:center;gap:10px;justify-content:space-between;flex-wrap:wrap}
.hub50 .entry50{padding:7px 0;border-bottom:1px solid #2b3c51}
.hub50 .entry50 time{color:#93a8c1;margin-right:12px;font-size:13px}
@media(max-width:570px){.hub50 .fields50{grid-template-columns:1fr;gap:0}}
'''

BODY=r'''
def obj50(o): return o if type(o)==dict else {}
def center50(): return read48(DUAL47/'center50.json')
def version50(v):
    return v if type(v)==str and re.fullmatch(r'(?:0|[1-9]\d{0,4})(?:\.(?:0|[1-9]\d{0,4})){2}',v) else ''
def current50(): return version50(obj50(center50().get('update')).get('current')) or '5.0.0'
def title50():
    v=current50()
    return 'V5.0 Pro' if v=='5.0.0' else 'V'+v+' Pro'
def fresh50(t): return type(t)==int and -30<=time.time()-t<=180
def stamp50(t):
    return time.strftime('%m-%d %H:%M',time.gmtime(t+28800)) if type(t)==int and 0<t<10**10 else '暂无'
def nick50(slot,default):
    v=obj50(obj50(center50().get('servers')).get(slot)).get('label')
    return v if type(v)==str and v.strip() and len(v)<=48 else default

def live50(a):
    c=center50(); m=obj50(c.get('servers'))
    names=names48(read48(DUAL47/'traffic48.json'))
    def count(x): return str(x) if type(x)==int and 0<=x<10**9 else '—'
    def rate(x):
        if type(x) not in (int,float) or not 0<=x<10**18: return '—'
        return f'{x/1e6:.2f} MB/s' if x>=10**6 else f'{x/1e3:.1f} KB/s'
    b='<section class="hub50 pro49"><h2>在线设备与带宽</h2><div class="grid49">'
    for slot in ('01','02'):
        x=obj50(m.get(slot))
        b+='<div class="box49"><h3>'+esc(names[slot])+'</h3>'
        if not fresh50(c.get('at')) or not fresh50(x.get('at')) or x.get('offline') is not False:
            b+='<p class="warning">等待最新采样</p>'
        else:
            b+='<p>在线 IP <b>'+count(x.get('online'))+'</b> · TCP 连接 <b>'+count(x.get('connections'))+'</b></p>'
            b+='<div class="statusline"><span>出站 ↑</span><b>'+rate(x.get('up'))+'</b></div><div class="statusline"><span>入站 ↓</span><b>'+rate(x.get('down'))+'</b></div>'
            b+='<small>采样 '+stamp50(x.get('at'))+' · UTC+8</small>'
        b+='</div>'
    return b+'</div><small>在线数按节点 TCP 连接的来源 IP 去重估算，多个成员可能共用同一 IP。带宽取网卡两次采样间的平均速度，含其他服务。</small></section>'

def start50(csrf,op,fields='',tiny=False):
    return '<form method="post" action="/control50"'+(' class="tiny50"' if tiny else '')+'>'+hidden('csrf',csrf)+hidden('op',op)+fields
def end50(label,danger=False):
    return ('<label>再次输入总管理员密码<input type="password" name="password" required autocomplete="current-password" maxlength="256"></label>'
            +'<button'+(' class="danger"' if danger else '')+'>'+esc(label)+'</button></form>')
def versions50(u):
    cur=version50(u.get('current'))
    latest=version50(u.get('latest'))
    prev=version50(u.get('previous'))
    digest=u.get('sha256')
    newer=bool(cur and latest and tuple(map(int,latest.split('.')))>tuple(map(int,cur.split('.')))
               and type(digest)==str and re.fullmatch('[0-9a-f]{64}',digest))
    return cur,latest,prev,newer

def badges50(c):
    msgs=c.get('messages')
    n=len(msgs) if type(msgs)==list else 0
    u=obj50(c.get('update'))
    return {'alerts50':str(n)+' 条' if n else '',
            'updates50':'处理中' if u.get('busy') else '有更新' if versions50(u)[3] else ''}

def update50(c,csrf):
    u=obj50(c.get('update'))
    cur,latest,prev,newer=versions50(u)
    locked=u.get('busy') is True or u.get('stage') in ('checking','running')
    state={'checking':'正在检查','running':'操作中','error':'操作未完成','success':'操作已完成'}.get(str(u.get('stage')),'待检查' if not u.get('checked') else '已检查')
    b='<div class="hubrow50"><b>当前版本 '+esc(cur or '暂无')+'</b><span class="'+('warning' if u.get('stage')=='error' else 'blue49')+'">'+state+'</span></div>'
    b+='<p class="info50">'+esc(str(u.get('message') or '')[:500])+'</p><small>最近检查 '+stamp50(u.get('checked'))+' · UTC+8</small>'
    if locked: return b+'<p>请等待本次操作结束。面板重启时请稍后重新登录。</p>'
    b+=start50(csrf,'check',tiny=True)+'<button>检查更新</button></form>'
    if newer:
        notes=re.sub('[0-9a-fA-F]{64}','（请从独立渠道核对校验值）',str(u.get('notes') or '')[:1400])
        b+='<h3>可更新至 '+latest+'</h3><p class="info50">'+esc(notes)+'</p>'
        b+=start50(csrf,'upgrade',hidden('version',latest))
        b+='<p>先更新副机，再更新主机。请从独立、可信的发布通知取得校验值，勿使用上方更新说明中提供的代码。</p>'
        b+='<label>升级包 SHA-256<input name="release" required pattern="[a-fA-F0-9]{64}" minlength="64" maxlength="64" autocomplete="off" spellcheck="false" placeholder="粘贴 64 位校验值"></label>'
        b+=end50('确认升级至 '+latest)
    if prev and cur:
        b+='<details class="unit50"><summary>回滚到 '+prev+'</summary>'+start50(csrf,'rollback',hidden('release',cur)+hidden('previous',prev))
        b+='<p class="warning">两台机器都将回到 '+prev+'。'+('此版本没有网页更新功能，以后需通过 SSH 重新安装 V5.0。' if prev=='4.9.0' else '操作期间管理面板会短暂中断。')+'</p>'+end50('确认回滚',True)+'</details>'
    return b

def alerts50(c,csrf):
    msgs=c.get('messages')
    msgs=[r for r in msgs if type(r)==dict and type(r.get('text'))==str and r['text']][:50] if type(msgs)==list else []
    b=''
    if not fresh50(c.get('at')): b+='<p class="warning">监控状态过期或尚未同步。</p>'
    for slot in ('01','02'):
        x=obj50(obj50(c.get('servers')).get(slot))
        try:
            import datetime as dt
            date=dt.date.fromisoformat(x.get('renew'))
            today=dt.datetime.fromtimestamp(time.time(),dt.timezone(dt.timedelta(hours=8))).date()
            left=(date-today).days
            if left<=7:
                state=('已过续费日 '+str(-left)+' 天') if left<0 else '今天续费' if not left else '还有 '+str(left)+' 天续费'
                b+='<p class="warning">VPS-'+slot+' · '+date.isoformat()+' · '+state+'</p>'
        except (ValueError,TypeError,OverflowError): pass
    for m in msgs:
        cls={'warning':'warning','error':'bad49'}.get(str(m.get('kind')),'')
        b+='<p class="entry50 '+cls+'"><time>'+stamp50(m.get('at'))+'</time>'+esc(m['text'][:320])+'</p>'
    if msgs: b+=start50(csrf,'ack',tiny=True)+'<button class="secondary">标记已读</button></form>'
    return b or '<p>暂无新消息</p>'

def day50(v):
    return type(v)==list and len(v)<=7 and all(type(n)==int and 1<=n<=7 for n in v) and len(set(v))==len(v)
def hour50(v): return type(v)==str and re.fullmatch(r'(?:[01]\d|2[0-3]):[0-5]\d',v,re.ASCII)
def valid50(x):
    p=obj50(x.get('policy'))
    return (type(x.get('quota'))==int and 1<=x['quota']<=10**6 and type(x.get('paused'))==bool
            and type(x.get('label'))==str and bool(x['label'].strip()) and type(x.get('renew'))==str
            and type(p.get('enabled'))==bool and type(p.get('rate'))==int and 0<=p['rate']<=10000
            and day50(p.get('days')) and hour50(p.get('start')) and hour50(p.get('end')))

def slot50(slot,x,csrf):
    if not valid50(x): return '<p>VPS-'+slot+' · 等待配置同步</p>'
    p=x['policy']
    def inp(title,k,v,attrs='required'):
        return '<label>'+title+'<input name="'+k+'" value="'+esc(v)+'" '+attrs+'></label>'
    def tick(k,on,title):
        return '<label><input type="checkbox" name="'+k+'" value="yes"'+(' checked' if on else '')+'>'+title+'</label>'
    summary='VPS-'+slot+' · '+esc(x['label'])+' · '+('暂停分发' if x['paused'] else '正常分发')
    b='<details class="unit50"><summary>'+summary+'</summary>'
    b+='<p>已设续费提醒 '+esc(x['renew'] or '无')+' · 版本 '+esc(x.get('version') or '待确认')+'</p>'
    b+=start50(csrf,'save',hidden('id',slot))+'<div class="fields50">'
    b+=inp('面板显示名称','label',x['label'],'maxlength="48" required')
    b+=inp('续费日期（提前 7 天提醒）','renew',x['renew'],'type="date" min="2000-01-01"')
    b+=inp('月度共享额度（GB）','quota',x['quota'],'type="number" min="1" max="1000000" required')
    b+=inp('限速（Mbps，0 不限）','rate',p['rate'],'type="number" min="0" max="10000" required')+'</div>'
    b+='<small>面板额度仅供统计，每月 16 日 00:00（UTC+8）刷新。限速按此服务器节点端口分别限制每个方向的总速率，超速丢包可能引起 TCP 重传。</small>'
    b+=tick('enabled',p['enabled'],'仅在以下时段允许连接')
    b+=inp('星期（1 至 7，周一至周日）','days',','.join(map(str,p['days'])),'maxlength="13" placeholder="1,2,3,4,5"')
    b+=inp('使用时间（UTC+8）','hours',p['start']+'-'+p['end'],'maxlength="11" placeholder="10:00-21:00" required')
    b+='<small>结束时间不含在内，可跨午夜，按开始日计。时段限制与限速独立生效。若本机定时采集停止，限制会在约 3 分钟后自动解除。</small>'
    b+=tick('paused',x['paused'],'暂停在新订阅中分发这台服务器')
    b+='<small>暂停分发不会使已导入的节点失效。至少保留一台可分发的服务器。</small>'
    b+='<p class="warning">开启限速或时段限制需要 nftables，影响所选服务器这些 TCP 节点端口上的全部账号，包括独立账号。</p>'
    b+=end50('保存 VPS-'+slot+' 设置')+'</details>'
    return b

def admin50(a,csrf):
    if a['role']!='super': return ''
    try:
        c=center50()
        badges=badges50(c)
        def part(key,title,body):
            return ('<section class="hub50" id="'+key+'"><h2>'+title+'<small>'+esc(badges.get(key,''))+'</small></h2><p class="reply50" role="status"></p>'+body+'</section>')
        cfg='<div id="policy50">'+health50(c)+'</div>'
        for slot in ('01','02'):
            cfg+=slot50(slot,obj50(obj50(c.get('servers')).get(slot)),csrf)
        return (part('settings50','服务器管理中心',cfg)
                +part('alerts50','消息中心与续费提醒',
                      '<div id="inbox50">'+alerts50(c,csrf)+'</div>')
                +part('updates50','版本更新与回滚','<div id="update50">'+update50(c,csrf)+'</div>'))
    except (KeyError,TypeError,ValueError,OverflowError,AttributeError):
        return '<section><h2>服务器管理中心</h2><p>配置暂不可用，其他功能不受影响。</p></section>'

def health50(c):
    b='<small>执行状态每分钟同步。保存后请核对结果，修改前可刷新页面获取最新设置。</small>'
    for slot in ('01','02'):
        s=obj50(obj50(c.get('servers')).get(slot))
        limits=obj50(s.get('limits'))
        state={'off':'未开启限制','open':'处于开放时段','blocked':'时段外禁止连接','limited':'限速已开启','error':'限制未生效'}.get(str(limits.get('status')),'等待上报')
        if not fresh50(s.get('at')) or s.get('offline') or not fresh50(c.get('at')): state='等待服务器同步'
        elif limits.get('ok') is False:
            why=str(limits.get('reason') or '请检查节点配置')
            state='未确认 · '+{'nft':'请检查 nftables','invalid':'规则有误','ports':'无法确认节点端口','conflict':'现有规则冲突','apply':'规则写入失败','busy':'稍后重试','storage':'无法保存'}.get(why,why[:60])
        b+='<div class="statusline"><span>VPS-'+slot+'</span><b>'+esc(state)+'</b></div>'
    return b

def save50(f,c):
    import datetime as dt
    slot=f.get('id')
    if slot not in ('01','02'): raise ValueError('请选择服务器。')
    configs=obj50(c.get('servers'))
    if not valid50(obj50(configs.get(slot))): raise ValueError('请等待设置同步。')
    label=f.get('label','').strip()
    if not 1<=len(label)<=48 or not label.isprintable() or set(label).intersection('#@/?%&=:\\|<>'):
        raise ValueError('请使用 1 到 48 个字符的名称，去掉特殊符号。')
    renew=f.get('renew','')
    if renew:
        try:
            date=dt.date.fromisoformat(renew)
            if date.isoformat()!=renew or date.year<2000: raise ValueError()
        except ValueError: raise ValueError('续费日期无效。') from None
    def num(k,lo,hi):
        value=f.get(k,'')
        if not re.fullmatch('[0-9]{1,7}',value) or not lo<=int(value)<=hi:
            raise ValueError('请核对流量额度与限速范围。')
        return int(value)
    if any(f.get(k) not in (None,'yes') for k in ('paused','enabled')): raise ValueError('设置选项无效。')
    enabled=f.get('enabled')=='yes'
    paused=f.get('paused')=='yes'
    if paused and obj50(configs.get('02' if slot=='01' else '01')).get('paused'):
        raise ValueError('至少保留一台可分发的服务器。')
    raw=f.get('days','').strip()
    if not raw and not enabled: raw='1,2,3,4,5'
    if not re.fullmatch(r'[1-7](?:,[1-7]){0,6}',raw): raise ValueError('请选择星期。')
    days=sorted(map(int,raw.split(',')))
    if not day50(days): raise ValueError('星期不可重复。')
    start,_,end=f.get('hours','').partition('-')
    if not hour50(start) or not hour50(end) or enabled and start==end: raise ValueError('请使用 10:00-21:00 格式，开始和结束时间不能相同。')
    return dict(op='save',id=slot,label=label,renew=renew,paused=paused,quota=num('quota',1,10**6),
                policy=dict(enabled=enabled,days=days,start=start,end=end,rate=num('rate',0,10000)))

def task50(f):
    op=f.get('op')
    if op in ('check','ack'): return dict(op=op)
    c=center50()
    if op=='save': return save50(f,c)
    u=obj50(c.get('update'))
    cur,latest,prev,newer=versions50(u)
    if u.get('busy') or u.get('stage') in ('checking','running'): raise ValueError('正在执行另一项任务。')
    if op=='upgrade':
        if not newer or f.get('version')!=latest: raise ValueError('请重新检查更新。')
        release=f.get('release','').strip().lower()
        if not re.fullmatch('[a-f0-9]{64}',release) or not hmac.compare_digest(release,u['sha256']): raise ValueError('升级包校验值不一致，已停止。')
        return dict(op=op,release=release)
    if op=='rollback' and cur and prev and f.get('release')==cur and f.get('previous')==prev:
        return dict(op=op,release=cur)
    raise ValueError('操作或版本已失效，请刷新页面。')

def call50(req):
    p=subprocess.run(['/usr/bin/sudo','-n','--',str(ROOT/'control50.py')],input=json.dumps(req).encode(),
                     stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=8)
    return json.loads(p.stdout)

def control50(h,s,t,f):
    a,csrf=s.auth(t)
    if not a or a['role']!='super' or not hmac.compare_digest(csrf.encode(),f.get('csrf','').encode()):
        return h.send(403,b'Forbidden','text/plain')
    def answer(code,text):
        if code==200 and h.headers.get('X-GPT-Fragment')!='control50':
            s.messages[t]=text
            return h.send(303,location='/')
        return h.send(code,text.encode(),'text/plain; charset=utf-8')
    try: req=task50(f)
    except ValueError as e: return answer(400,str(e))
    op=req['op']
    if op in ('save','upgrade','rollback'):
        now=time.monotonic()
        if len(s.attempts)>=30 or len(s.names.get(a['name'],[]))>=5:
            return answer(429,'验证次数过多，请稍后再试。')
        s.attempts.append(now); s.names.setdefault(a['name'],[]).append(now)
        pwd=f.get('password','')
        if not pwd or len(pwd)>256 or not verify(pwd,a['passhash']): return answer(400,'请核对总管理员密码。')
        s.names.pop(a['name'],None)
    try:
        x=call50(req)
        ok=x.get('ok') is True
        msg=str(x.get('message') or ('已提交，请等待状态更新。' if ok else '请求被拒绝，请检查系统状态。'))[:320]
    except Exception:
        return answer(503,'未收到处理结果，请先核对状态，避免重复操作。')
    if ok:
        try:
            with s.c:
                log(s.c,a['name'],{'check':'检查版本','upgrade':'提交更新','rollback':'提交回滚','save':'提交服务器设置','ack':'标记消息已读'}[op],req.get('id',''))
        except sqlite3.Error: pass
    return answer(200 if ok else 400,msg)

def status50(h,s):
    a,csrf=s.auth(h.token())
    if not a or a['role']!='super': return h.send(403,b'Forbidden','text/plain')
    c=center50()
    page=dict(policy50=health50(c),inbox50=alerts50(c,csrf),update50=update50(c,csrf),badges=badges50(c))
    return h.send(200,json.dumps(page).encode(),'application/json; charset=utf-8')

'''

JS=r'''
;(()=>{
 const find=id=>document.getElementById(id);
 if(!find("settings50"))return;
 for(const input of document.querySelectorAll('#settings50 input[name="days"]')){
   const group=document.createElement("div");
   group.className="days50";
   const header=input.parentElement;
   header.after(group);
   const set=new Set(input.value.split(",").filter(Boolean));
   const days=Array.from("一二三四五六日");
   days.forEach((title,i)=>{
     const key=String(i+1),btn=document.createElement("button");
     btn.type="button";btn.textContent=title;btn.setAttribute("aria-label","周"+title);
     btn.setAttribute("aria-pressed",String(set.has(key)));
     btn.onclick=()=>{
       if(set.has(key))set.delete(key);else set.add(key);
       input.value=Array.from(set).sort().join(",");
       btn.setAttribute("aria-pressed",String(set.has(key)));
     };group.append(btn);
   });
   input.type="hidden";
   const hours=header.closest("form").elements.hours;
   const pair=document.createElement("div");
   pair.className="fields50";
   const parts=hours.value.split("-"),clock=[];
   for(const title of ["开始时间（UTC+8）","结束时间（UTC+8）"]){
     const lab=document.createElement("label"),t=document.createElement("input");
     t.type="time";t.required=true;t.value=parts[clock.length];clock.push(t);
     t.oninput=()=>{hours.value=clock.map(c=>c.value).join("-")};
     lab.textContent=title;lab.append(t);pair.append(lab);
   }
   hours.parentElement.after(pair);
   hours.parentElement.hidden=true;
   hours.parentElement.style.display="none";
   hours.type="hidden";
 }
 if(!window.fetch||!window.FormData||!window.URLSearchParams)return;
 let until=0,reading=false,sending=false;
 const report=(section,text,failed)=>{
    const box=section.querySelector(".reply50");box.textContent=text;
    box.classList.toggle("bad49",failed);box.classList.toggle("healthy",!failed);
 };
 const read=async()=>{
   if(reading||sending||document.hidden)return;
   reading=true;
   try{
     const r=await fetch("/status50",{cache:"no-store",redirect:"error",credentials:"same-origin"});
     if(!r.ok)throw Error();
     const data=await r.json();
     if(sending)return;
     for(const k of ["alerts50","updates50"]){
       const badge=find(k).querySelector("h2 small");if(badge)badge.textContent=data.badges[k];
     }
     for(const key of ["policy50","update50","inbox50"]){
        const box=find(key);
        if(!box||typeof data[key]!=="string"||box.last50===data[key])continue;
        if(box.contains(document.activeElement)&&document.activeElement.tagName==="INPUT")continue;
        if(box.querySelector('input[name="password"]:not([type="hidden"])')&&
           [...box.querySelectorAll('input:not([type="hidden"])')].some(input=>input.value))continue;
        const open=box.querySelector("details[open]");
        box.innerHTML=data[key];
        box.last50=data[key];
        if(open&&box.querySelector("details"))box.querySelector("details").open=true;
     }
   }catch(e){
     report(find("updates50"),"面板暂未响应或已重启，请稍后刷新并重新登录。",true);
   }finally{reading=false;}
 };
 document.addEventListener("submit",async e=>{
    const form=e.target;if(!form.matches('form[action="/control50"]'))return;
    e.preventDefault();if(sending)return;
    const section=form.closest("section"),op=form.elements.op.value;
    if(["upgrade","rollback"].includes(op)&&!confirm("确认"+(op==="upgrade"?"升级":"回滚")+"两台服务器？面板可能短暂离线。"))return;
    if(op==="save"&&!confirm("确认更改该服务器的设置？时段和限速规则会影响对应端口上的所有账号。"))return;
    sending=true;
    const body=new URLSearchParams(new FormData(form));
    if(form.elements.password)form.elements.password.value="";
    if(op==="upgrade")form.elements.release.value="";
    const btn=form.querySelector('button:not([type="button"])');btn.disabled=true;
    report(section,"正在提交…",false);
    try{
      const r=await fetch("/control50",{method:"POST",credentials:"same-origin",cache:"no-store",redirect:"error",
        headers:{"X-GPT-Fragment":"control50"},body});
      const msg=r.status===403?"会话已过期，请重新登录。":await r.text();
      report(section,msg,!r.ok);
      if(r.ok)until=Date.now()+90000;
    }catch(e){
      report(section,"未收到响应，请刷新页面确认操作结果。",true);
    }finally{
      sending=false;btn.disabled=false;
      section.querySelector(".reply50").scrollIntoView({block:"nearest"});
      read();
    }
 });
 setInterval(()=>{if(Date.now()<until)read()},3500);
 setInterval(()=>{if(Date.now()>=until)read()},30000);
})();
'''

def patch(src):
    def once(a,b):
        nonlocal src
        if src.count(a)!=1: raise ValueError('面板版本不兼容，无法定位 V4.9 控件 '+a[:20])
        src=src.replace(a,b,1)
    once('私人共享网络 · V4.9 Pro</p>',"私人共享网络 · '+title50()+'</p>")
    once('def dashboard(s,a,csrf,msg):',BODY+'\nSTYLE+='+repr(CSS)+'\nJS+='+repr(JS)+'\ndef dashboard(s,a,csrf,msg):')
    once("priority46=extra46(s,a,csrf)", "priority46=admin50(a,csrf)+extra46(s,a,csrf)")
    once("safe49(a)+monitor_panel()+","live50(a)+safe49(a)+monitor_panel()+")
    once("('speed','出口限速'),('schedule','使用时段')","('speed','原有 tc 出口限速'),('schedule','原有防火墙使用时段')")
    once('配置相符不能保证所有连接都受控。','配置相符不能保证所有连接都受控。V5.0 新设的时段和限速请在服务器管理中心核对。')
    once("        if path=='/monitor':","        if path=='/status50': return status50(self,s)\n        if path=='/monitor':")
    once("        if path=='/review46':", "        if path=='/control50': return control50(self,s,t,f)\n        if path=='/review46':")
    once("return {'01':'VPS-01 · 主机','02':'VPS-02 · '+(label if isinstance(label,str) and label else '副机')}",
         "return {'01':'VPS-01 · '+nick50('01','主机'),'02':'VPS-02 · '+nick50('02',label if isinstance(label,str) and label else '副机')}")
    once("names[key]='VPS-'+key+' · '+label[:48]","names[key]='VPS-'+key+' · '+nick50(key,label[:48])")
    once("f={k:v[-1] for k,v in parse_qs(self.rfile.read(length).decode(),keep_blank_values=True,max_num_fields=12).items()}",
        """parsed=parse_qs(self.rfile.read(length).decode(),keep_blank_values=True,max_num_fields=12)
            if urlsplit(self.path).path=='/control50' and any(len(v)!=1 for v in parsed.values()): raise ValueError()
            f={k:v[-1] for k,v in parsed.items()}""")
    compile(src,'panel.py','exec')
    return src

def verify(code,stage):
    import json,pathlib,time,tempfile,types
    m=types.ModuleType('check50')
    exec(compile(code,'panel.py','exec'),m.__dict__)
    with tempfile.TemporaryDirectory(dir=stage) as tmp:
        m.DUAL47=pathlib.Path(tmp);now=int(time.time())
        x=dict(label='测试',renew='',paused=False,quota=1500,policy=dict(days=[1,5],enabled=False,start='10:00',end='21:00',rate=0),at=now,offline=False,online=2)
        c=dict(at=now,servers={'01':x},messages=[dict(text='安全<测试>')],update=dict(current='5.0.0',latest='5.0.1',previous='4.9.0',sha256='a'*64))
        (m.DUAL47/'center50.json').write_text(json.dumps(c))
        for role in ('super','manager','user'):
            b=m._fold46(m.admin50({'role':role},'test'))
            assert bool('服务器管理中心' in b)==(role=='super')
            assert 'class="fold46" open' not in b
            assert '安全<测试>' not in b
            assert '安全' not in m.live50({'role':role})
        assert m.task50(dict(op='upgrade',version='5.0.1',release='a'*64))['release']=='a'*64
        try: m.task50(dict(op='upgrade',version='5.0.1',release='b'*64))
        except ValueError: pass
        else: raise ValueError('校验检查失败')

if __name__=='__main__':
    import sys,pathlib
    stage=pathlib.Path(sys.argv[1])
    code=patch(pathlib.Path(sys.argv[2]).read_text())
    verify(code,stage)
    (stage/'candidate.py').write_text(code)
PYTHON50
cat > "$stage/features50.py" <<'PYTHON50'
"""V5 panel adapters. Preserve default V4.9 behavior until settings actually exist."""
BODY=r'''
def settings_overlay50():
    try:
        raw=json.loads((DUAL47/'center50.json').read_text())
        servers=raw.get('servers')
        if type(servers)!=dict: return {}
        return {k:v for k,v in servers.items() if k in ('01','02') and type(v)==dict}
    except (ValueError,OSError,AttributeError,RecursionError): return {}

def with_quota50(record,setting):
    q=setting.get('quota')
    if type(q)==int and 1<=q<=1000000 and record:
        return dict(record,quota=q*10**9)
    return record

def read48(p):
    obj=read_original50(p)
    if not obj: return obj
    if p==DUAL47/'traffic48.json':
        return with_quota50(obj,settings_overlay50().get('02',{}))
    if p==DUAL47/'board49.json':
        try:
            import datetime as dt
            cfg=settings_overlay50()
            tz=dt.timezone(dt.timedelta(hours=8))
            for host in obj.get('servers',[]):
                t=host.get('trend')
                if type(t)!=dict or not t or 'quota' not in t: continue
                new=with_quota50(t,cfg.get(host['id'],{}))['quota']
                if t['quota']==new: continue
                base=shared_traffic() if host['id']=='01' else read_original50(DUAL47/'traffic48.json')
                if not base or base.get('expire')!=t['expire']:
                    host['trend']=None
                    continue
                remain=max(0,new-base['up']-base['down']-base.get('prior',0))
                spent=t.get('daily')
                end=t['expire']
                cur=t['at']
                days=(dt.datetime.fromtimestamp(end,tz).date()-dt.datetime.fromtimestamp(cur,tz).date()).days
                when=cur+(remain*86400+spent-1)//spent if spent else end
                t.update(quota=new,remaining=remain,budget=remain//max(1,days),
                         exhaust=cur if not remain else when if when<end else None)
        except (TypeError,KeyError,ValueError,AttributeError,OverflowError,OSError): return {}
    return obj

def shared_traffic():
    return with_quota50(original_traffic50(),settings_overlay50().get('01',{}))

def paused50():
    group=settings_overlay50()
    return tuple(group.get(k,{}).get('paused') is True for k in ('01','02'))

def distribute50(uid,local):
    primary,secondary=paused50()
    if primary and secondary: raise ValueError('所有节点暂停分发，请联系管理员。')
    if secondary: return local,'已开启 60 秒，仅含 VPS-01。副机暂停分发。'
    joined=dual47(uid,local)
    if not primary:
        if joined==local: return local,'已开启 60 秒，仅含 VPS-01。副机暂未同步。'
        return joined,'双机订阅已开启，60 秒内有效。'
    if joined==local: raise ValueError('主机暂停分发，副机暂不可用，请稍后再试。')
    count=len(base64.b64decode(local,validate=True).splitlines())
    rows=base64.b64decode(joined,validate=True).splitlines()[count:]
    if not rows: raise ValueError('当前没有可分发的入口。')
    return base64.b64encode(b'\n'.join(rows)+b'\n').decode(),'已开启 60 秒，仅含 VPS-02。主机暂停分发。'

def status47(a):
    main,peer=paused50()
    if not main and not peer: return original_status50(a)
    return '<small class="warning">'+('VPS-01' if main else 'VPS-02')+' 已暂停分发新订阅。已导入的节点不变。</small>'
'''
def patch(src):
    def once(a,b):
        nonlocal src
        if src.count(a)!=1: raise ValueError('不兼容的面板结构')
        src=src.replace(a,b,1)
    once('def shared_traffic():','def original_traffic50():')
    once('def read48(p):','def read_original50(p):')
    once('def status47(a):','def original_status50(a):')
    once('def shared_traffic_header():\n    x=shared_traffic()',BODY+"""
def shared_traffic_header():
    if paused50()[0]: return None
    x=shared_traffic()""")
    once("                payload=dual47(a['uid'],local)","                payload,publication=distribute50(a['uid'],local)")
    p=src.index('                if payload==local:')
    end=src.index("            return '当前链接仍在有效期内。'",p)
    src=src[:p]+'                return publication\n'+src[end:]
    compile(src,'panel.py','exec')
    return src
PYTHON50
cat > "$stage/fleet50.py" <<'PYTHON50'
"""V5 management state. Store addresses and account information only in existing V4.9 components."""
import datetime as dt,json,os,re,time
TZ=dt.timezone(dt.timedelta(hours=8))
BASE=dict(days=[1,2,3,4,5],start='10:00',end='21:00',enabled=False,rate=0)
ERRORS={'nft':'缺少 nft 或不支持当前规则','conflict':'同名防火墙表冲突','ports':'未能确认节点专用端口',
        'invalid':'策略无效','apply':'规则预检或写入失败','busy':'等待上次采样','storage':'读取本地状态失败'}
def valid_label(v):
    return (type(v)==str and 1<=len(v)<=48 and v.isprintable() and v.strip()==v
            and not set(v).intersection('#@/?%&=:\\|<>'))

def validate(e,d):
    if type(d)!=dict or set(d)!={'label','renew','policy','paused','quota','id'} or d['id'] not in ('01','02'):
        raise ValueError()
    if not valid_label(d['label']) or type(d['quota'])!=int or not 1<=d['quota']<=1000000 or type(d['paused'])!=bool: raise ValueError()
    if type(d['renew'])!=str or (d['renew'] and (
            not re.fullmatch('[0-9]{4}-[0-9]{2}-[0-9]{2}',d['renew']) or dt.date.fromisoformat(d['renew']).year<2000)):
        raise ValueError()
    return dict(d,policy=e.mod('limits50')['validate'](d['policy']))

def configured(e):
    old=e.read(e.S/'settings.json')
    name=e.read(e.D/'server.json').get('label')
    hosts={}
    for k,x in [('01',e.read(e.PRIMARY)),('02',e.read(e.C/'traffic48.json'))]:
        quota=x.get('quota',1500*10**9)
        if type(quota)!=int or not 10**9<=quota<=10**15: quota=1500*10**9
        ident=e.identity() if k=='02' else ''
        value=old.get(k)
        if type(value)==dict and value.get('pair')==ident:
            try:
                hosts[k]=validate(e,{a:b for a,b in value.items() if a!='pair'})
                continue
            except Exception: pass
        hosts[k]=dict(id=k,quota=round(quota/10**9),policy=BASE,paused=False,renew='',
            label='主机' if k=='01' else name if valid_label(name) else '副机')
    return hosts

def apply(e,role,p):
    m=e.mod('limits50')
    return m['apply'](role,e.S,p,int(time.time()))

def policy(e,role,new):
    m=e.mod('limits50')
    new=m['validate'](new)
    file=e.S/'policy.json'
    with e.lock('limits'):
        old=e.read(file) or BASE
        result=apply(e,role,new)
        if not result.get('ok'):
            apply(e,role,old)
            return dict(ok=False,reason=result.get('reason','invalid'))
        try: e.save(file,new)
        except Exception:
            apply(e,role,old)
            raise
        return dict(ok=True)

def change(e,d):
    value=validate(e,d)
    k=value['id']
    pair=e.identity()
    group=configured(e)
    other=group['01' if k=='02' else '02']
    if value['paused'] and other['paused']: raise e.Error('不能同时暂停两台服务器的订阅分发。')
    old=group[k]
    if value['paused'] and not old['paused']:
        other_id=other['id']
        s=e.read(e.S/('sample-'+other_id+'.json'))
        if not valid(s,int(time.time())): raise e.Error('另一台服务器未同步，暂不允许暂停分发。')
    # A retry can repair a lost response or a divergent peer setting.
    saved=e.read(e.S/('sample-'+k+'.json')).get('policy')
    changed=value['policy']!=old['policy'] or (saved and saved!=value['policy'])
    def push(p):
        return policy(e,'main',p) if k=='01' else e.rpc('policy',policy=p)
    if changed:
        r=push(value['policy'])
        if not r.get('ok'): raise e.Error('策略未保存。'+ERRORS.get(r.get('reason'),'未收到生效确认'))
    try:
        if e.identity()!=pair: raise e.Error('配对发生变化，请刷新。')
        settings=e.read(e.S/'settings.json')
        settings[k]=dict(value,pair=pair if k=='02' else '')
        e.save(e.S/'settings.json',settings)
    except Exception:
        if changed:
            try: push(old['policy'])
            except Exception: pass
        raise
    return 'VPS-'+k+' 设置已保存。'

def sample(e,role):
    m=e.mod('limits50')
    with e.lock('limits'):
        p=m['validate'](e.read(e.S/'policy.json') or BASE)
        state=apply(e,role,p)
    now=int(time.time())
    result=dict(limits=state,policy=p,at=now,version=e.live()['current'],**m['observe'](role,e.S,now))
    e.save(e.S/('sample-01.json' if role=='main' else 'sample-peer.json'),result)
    return result

def valid(row,now):
    return type(row)==dict and type(row.get('at'))==int and -30<=now-row['at']<=150 and not row.get('offline')

def clean(e,x):
    if type(x)!=dict or not valid(x,int(time.time())): raise ValueError()
    d=dict(at=x['at'],version=e.version(x['version']),policy=e.mod('limits50')['validate'](x['policy']))
    for k in ('online','connections','up','down'):
        n=x.get(k)
        d[k]=n if type(n)==int and 0<=n<=10**15 else None
    y=x['limits']
    if (type(y)!=dict or type(y.get('ok'))!=bool or y.get('status') not in ('off','limited','open','blocked','error')
        or type(y.get('ports'))!=int or not 0<=y['ports']<=8 or y.get('reason') not in ('',*ERRORS.keys())): raise ValueError()
    d['limits']={k:y[k] for k in ('ok','status','ports','reason')}
    return d

def add(e,kind,text):
    with e.lock('notices'):
        path=e.S/'notices.json'
        now=int(time.time())
        prev=e.read(path).get('items',[])
        if not any(x['text']==text and now-x['at']<120 for x in prev):
            e.save(path,dict(items=[dict(at=now,kind=kind,text=text[:180])]+prev[:24]))

def alerts(e,hosts,board,routes):
    now=int(time.time())
    day=dt.datetime.fromtimestamp(now,TZ).date()
    alarms={}
    def warn(k,v): alarms[k]=v
    health={r['id']:r for r in board.get('servers',[]) if type(r)==dict and r.get('id') in hosts}
    for k,x in hosts.items():
        tag='VPS-'+k+' · '
        if x['renew']:
            days=(dt.date.fromisoformat(x['renew'])-day).days
            if days<=7:
                warn(k+'renew',tag+('续费日期已过，请核对账单' if days<0 else '今天续费' if not days else str(days)+' 天后续费'))
        if x['offline']: warn(k+'stale',tag+'监控暂未同步');continue
        if not x['limits'].get('ok'): warn(k+'limits',tag+'策略待核对，'+x['limits']['reason'])
        if x['version']!=e.live()['current']: warn(k+'version',tag+'两台服务器版本尚未对齐')
        h=health.get(k,{})
        if not valid(h,now): warn(k+'health',tag+'V4.9 健康数据过期');continue
        if h.get('service')!='active' or (type(h.get('expected'))==int and h.get('listening')!=h.get('expected')):
            warn(k+'nodes',tag+'请检查节点服务及监听状态')
        if (h.get('disk') or 0)>=90: warn(k+'disk',tag+'磁盘使用达到 90%')
        if (h.get('memory') or 0)>=95: warn(k+'mem',tag+'内存使用达到 95%')
        t=e.read(e.PRIMARY if k=='01' else e.C/'traffic48.json')
        if valid(t,now) and t.get('expire',0)>now and not t.get('error'):
            used=t['up']+t['down']+t.get('prior',0)
            for pc in (5,15,30):
                if used*100>=(100-pc)*x['quota']*10**9:
                    warn(k+'low',tag+'剩余流量不超过 '+str(pc)+'%');break
        for site,s in zip(e.mod('route50')['SITES'],routes.get(k,[])):
            if s[3]>=3: warn(k+site,tag+site+' 连续 3 次及以上未获正常 HTTP 响应')
    state=e.read(e.S/'alarm.json')
    for k,v in alarms.items():
        if state.get(k)!=v: add(e,'warning',v)
    if alarms!=state: e.save(e.S/'alarm.json',alarms)

def publish(e):
    now=int(time.time())
    hosts=configured(e)
    for k,v in hosts.items():
        raw=e.read(e.S/('sample-'+k+'.json'))
        if k=='02' and raw.get('pair')!=e.identity(): raw={}
        try: x=clean(e,raw)
        except Exception: x=None
        if x:
            observed=x.pop('policy')
            if observed!=v['policy']: x['limits']=dict(ok=False,status='error',reason='invalid',ports=0)
            x['limits']['reason']=ERRORS.get(x['limits']['reason'],'') if observed==v['policy'] else '上次设置与实际策略不符，请重新保存'
            v.update(x,offline=False)
        else:
            v.update(at=raw.get('at',0),offline=True,limits=dict(ok=False,status='error',reason='数据过期',ports=0),
                     up=None,down=None,connections=None,online=None,version='')
    board=e.read(e.C/'board49.json')
    if board.get('peer')!=e.identity(): board={}
    routes=e.read(e.S/'routes.json')
    try: alerts(e,hosts,board,routes)
    except Exception: pass
    update=dict(current=e.live()['current'],previous=e.live()['previous'],stage='idle',latest='',checked=0,sha256='',notes='',message='',busy=False)
    update.update(e.read(e.S/'progress.json'))
    update['current']=e.live()['current'];update['previous']=e.live()['previous']
    update['busy']=(e.S/'pending.json').is_file()
    msgs=e.read(e.S/'notices.json').get('items',[])
    e.publish(dict(at=now,servers=hosts,messages=msgs,update=update,routes=routes))

def tick(e,role,required=False):
    sample(e,role)
    if role=='peer': return
    ident=e.identity()
    if not ident: return
    try:
        x=clean(e,e.rpc('get'))
        if ident!=e.identity(): raise ValueError()
        if required and x['version']!=e.live()['current']: raise ValueError()
        e.save(e.S/'sample-02.json',dict(x,pair=ident))
    except Exception:
        if required: raise e.Error('副机 V5.0 未就绪，请核对副机版本及配对。')
        e.save(e.S/'sample-02.json',{})
    board=e.read(e.C/'board49.json')
    if board.get('peer')!=ident: board={}
    try:
        path=e.S/'history.json'
        old,routes=e.mod('route50')['history'](e.read(path),board,int(time.time()))
        e.save(path,old);e.save(e.S/'routes.json',routes)
    except Exception: pass
    if e.identity()==ident: publish(e)
PYTHON50
cat > "$stage/engine50.py" <<'PYTHON50'
#!/usr/bin/python3 -I
"""V5 stable update controller. Release inputs are immutable, versioned, finite and hash checked."""
import contextlib,datetime,fcntl,hashlib,hmac,json,os,pathlib,re,resource,runpy,shutil,stat,subprocess,sys,tempfile,time,types

Path=pathlib.Path
BASE=Path('/opt/gpt-link-pro50')
ROOT=Path('/opt/gpt-link')
D=ROOT/'dual47'
C=Path('/var/lib/gpt-link-dual47')
P=Path('/opt/gpt-link-peer47')
PRIMARY=Path('/var/lib/gpt-link-traffic/snapshot.json')
CONTROL=ROOT/'control50.py'
SUDO=Path('/etc/sudoers.d/gptlink50')
U=Path('/etc/systemd/system')
BOARD=C/'center50.json'
B=BASE/'v49'
S=BASE/'state'
LIB=BASE/'releases'
LIVE=BASE/'live.json'
SOURCE=Path(__file__).resolve().parent
FILES=('limits50','route50','panel50','features50','fleet50')
TRACE=('gpt-link-fleet50.timer','gpt-link-fleet50.service')
JOBS=('gpt-link-job50.path','gpt-link-job50.service')
RAW='https://raw.githubusercontent.com/Shiwu005/gpt_Link/'
INIT='5.0.0'
OLD='4.9.0'
SYS='/usr/bin/systemctl'
PY='/usr/bin/python3'
ENV={'PATH':'/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C.UTF-8'}
class Error(Exception): pass

def require(cond,msg='版本、权限或文件校验失败。'):
    if not cond: raise Error(msg)

def unique(pairs):
    x=dict(pairs)
    if len(x)!=len(pairs): raise ValueError()
    return x

def decode(data):
    v=json.loads(data,object_pairs_hook=unique)
    if type(v)!=dict: raise ValueError()
    return v

def checked(p,limit=2048000):
    st=p.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_size<=limit)
    return p.read_bytes()

def read(p):
    try: return decode(checked(p))
    except FileNotFoundError: return {}

def trust(p):
    st=p.lstat()
    require(st.st_uid==0 and not st.st_mode&0o022 and not stat.S_ISLNK(st.st_mode))

def write(p,b,mode=0o600):
    if type(b)==str: b=b.encode()
    fd,tmp=tempfile.mkstemp(dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(b);f.flush();os.fchmod(f.fileno(),mode);os.fsync(f.fileno())
        os.replace(tmp,p)
        fd=os.open(p.parent,os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def encode(data):
    return json.dumps(data,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode()

def save(p,data): write(p,encode(data))

@contextlib.contextmanager
def lock(key,wait=True):
    file=Path('/run/gpt-link-dual47.lock') if key=='install' else S/(key+'.lock')
    with file.open('a') as f:
        try: fcntl.flock(f,fcntl.LOCK_EX|(0 if wait else fcntl.LOCK_NB))
        except BlockingIOError: raise Error('另一项任务正在执行。') from None
        yield

def sha(b): return hashlib.sha256(b).hexdigest()

def version(x):
    require(type(x)==str and bool(re.fullmatch(r'5\.(?:0|[1-9][0-9]{0,2})\.(?:0|[1-9][0-9]{0,3})',x)),'不兼容的版本。')
    return x

def parts(x): return tuple(int(n) for n in version(x).split('.'))

def digest(x):
    require(type(x)==str and bool(re.fullmatch('[a-f0-9]{64}',x)),'校验码格式不符。')
    return x

def run(args,timeout=22,stdin=None,strict=True):
    p=subprocess.run([str(a) for a in args],input=stdin,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                     env=ENV,timeout=timeout)
    if strict: require(not p.returncode,'服务或命令执行失败，请检查系统服务。')
    return p

def ctl(*args,strict=True):
    return run([SYS,*args],timeout=65,strict=strict).returncode==0

def live(): return read(LIVE)
def role(): return live()['role']
def home(r): return D if r=='main' else P/'state'
def base48(r): return home(r)/'v48.base'
def api(): return types.SimpleNamespace(**globals())

def mod(name,v=None):
    require(name in FILES)
    root=LIB/version(v or live()['current'])
    p=root/(name+'.py')
    trust(p)
    require(sha(checked(p))==read(root/'hashes.json')[name])
    return runpy.run_path(str(p))

def fleet(name,*args,**kw):
    return mod('fleet50')[name](api(),*args,**kw)

def identity():
    return runpy.run_path(str(D/'pull48.py'))['identity']()

def publish(d):
    runpy.run_path(str(D/'main47.py'))['save'](BOARD,d,True)

def rpc(cmd,**args):
    pair=identity()
    require(pair,'V4.7 配对未启用。')
    try:
        raw=runpy.run_path(str(D/'main47.py'))['remote'](read(D/'server.json'),dict(v=1,op='fleet50',action=cmd,**args))
        if type(raw)==dict and pair==identity() and raw.get('failed') is not True: return raw
    except Exception: pass
    raise Error('副机未确认操作。请检查副机版本、连接或定时器。')

def http(url,limit):
    # Fixed GitHub hosts only. No redirects, tokens, curlrc, user URLs or shell interpolation.
    require(url.startswith(RAW))
    def guard(): resource.setrlimit(resource.RLIMIT_FSIZE,(limit+1,limit+1))
    with tempfile.TemporaryFile() as f:
        try:
            cmd=['/usr/bin/curl','-q','-fsS','--proto','=https','--noproxy','*','--proxy','',
                 '--connect-timeout','5','--max-time','14','--max-filesize',str(limit),
                 '--output','-','--url',url]
            p=subprocess.run(cmd,env=ENV,stdin=subprocess.DEVNULL,stdout=f,stderr=subprocess.DEVNULL,
                             timeout=17,preexec_fn=guard)
            f.seek(0);data=f.read(limit+1)
            require(p.returncode==0 and 0<len(data)<=limit,'更新源暂不可达或下载不完整。')
            return data
        except (OSError,subprocess.SubprocessError): raise Error('获取更新超时。') from None

def channel():
    m=decode(http(RAW+'main/gpt-link-v5-channel.json',8192))
    require(set(m)=={'api','version','commit','sha256','notes'} and type(m['api'])==int and m['api']==1)
    version(m['version']);digest(m['sha256'])
    require(type(m['commit'])==str and bool(re.fullmatch('[0-9a-f]{40}',m['commit'])))
    require(type(m['notes'])==str and len(m['notes'])<=1200)
    return m

def bundle(v,code):
    version(v)
    require(type(code)==dict and set(code)==set(FILES))
    for k,t in code.items():
        require(type(t)==str and 0<len(t.encode())<200000)
        compile(t,k+'.py','exec')
    final=LIB/v
    hashes={k:sha(t.encode()) for k,t in code.items()}
    if final.exists():
        require(hashes==read(final/'hashes.json'),'同一版本内容发生变化，请等待新版。')
        for k in FILES: require(sha(checked(final/(k+'.py')))==hashes[k])
        return
    tmp=Path(tempfile.mkdtemp(dir=LIB))
    try:
        for k,t in code.items(): write(tmp/(k+'.py'),t)
        save(tmp/'hashes.json',hashes)
        os.replace(tmp,final)
    finally:
        if tmp.exists(): shutil.rmtree(tmp)

def obtain(v,approved):
    version(v);digest(approved)
    m=channel()
    require(m['version']==v and hmac.compare_digest(m['sha256'],approved),'发布版本或独立校验值有变化，请重新检查。')
    raw=http(RAW+m['commit']+'/releases/gpt-link-'+v+'.json',650000)
    require(hmac.compare_digest(sha(raw),approved),'升级包摘要不符，拒绝安装。')
    obj=decode(raw)
    require(set(obj)=={'api','version','files'} and type(obj['api'])==int and obj['api']==1 and obj['version']==v)
    bundle(v,obj['files'])

def candidate(v):
    text=checked(B/'candidate.py').decode()
    for module in ('route50','panel50','features50'):
        text=mod(module,v)['patch'](text)
    with tempfile.TemporaryDirectory(dir=BASE) as tmp:
        mod('panel50',v)['verify'](text,Path(tmp))
    return text.encode()

def test_release(r,v):
    for k in FILES: mod(k,v)
    require(mod('limits50',v)['validate'](read(S/'policy.json') or mod('fleet50',v)['BASE']))
    if r=='main': candidate(v)

def manifest(file,changes=None):
    changes=dict(changes or {})
    lines=[]
    for line in checked(file).decode().splitlines():
        mark,sep,name=line.partition('  ')
        p=Path(name)
        require(sep and p.is_absolute() and re.fullmatch('[0-9a-f]{64}',mark))
        if p in changes: mark=changes.pop(p)
        require(mark==sha(checked(p)),'已有程序与安装清单不符，停止覆盖。')
        lines.append(mark+'  '+name)
    require(not changes and lines)
    if checked(file)!=('\n'.join(lines)+'\n').encode(): write(file,'\n'.join(lines)+'\n')

def validate49(r):
    for path in (home(r),base48(r),home(r)/'pro49',U,ROOT if r=='main' else P):
        trust(path)
    for name in ('before.sha256','after.sha256'): manifest(base48(r)/name)
    manifest(home(r)/'pro49'/'installed.sha256')
    require(ctl('is-active','--quiet','gpt-link-pro49.timer'),'请先恢复 V4.9 监控定时器。')
    if r=='main':
        require((D/'active').is_file(),'请先完成双机配对。')
        verify47()
        require(checked(D/'candidate.py')==checked(ROOT/'panel.py'),'面板存在其他修改，已停止覆盖。')
        for p in (C,D/'server.json',D/'known_hosts',D/'pairkey'): trust(p)
        require(healthy(),'原面板未通过健康检查。')
    else: trust(P/'peer47.py')

def verify47():
    lines=checked(D/'verified.sha256').decode().splitlines()
    expected=[sha(checked(D/n))+'  '+n for n in ('original.py','candidate.py','main47.py','links47.py')]
    require(lines==expected,'主机现有程序校验失败。')

def healthy():
    try:
        p=run(['/usr/bin/curl','-q','--noproxy','*','--proxy','','-fsS','--max-time','2','http://127.0.0.1:8443/health'],3,strict=False)
        return not p.returncode and p.stdout.strip()==b'ok'
    except Exception: return False

def restart():
    ctl('restart','gpt-link.service')
    ctl('start','gpt-link-tunnel.service')
    for _ in range(18):
        if healthy() and ctl('is-active','--quiet','gpt-link-tunnel.service'): return
        time.sleep(.7)
    raise Error('面板重启后未通过健康检查。')

def deploy(code):
    write(D/'candidate.py',code)
    listing=''.join(sha(checked(D/n))+'  '+n+'\n' for n in ('original.py','candidate.py','main47.py','links47.py'))
    write(D/'verified.sha256',listing)
    write(ROOT/'panel.py',code,0o755)
    manifest(base48('main')/'after.sha256',{D/'candidate.py':sha(code),D/'verified.sha256':sha(listing.encode())})
    restart()


# The controller owns the host-specific bridge and systemd units. A V5 bundle
# can replace only the five role modules. Recovery does not import a failed new panel.
def peer_patch(src):
    mark="        if type(req)==dict and req.get('op')=='health49':"
    require(src.count(mark)==1 and 'fleet50' not in src)
    add="""        if type(req)==dict and req.get('op')=='fleet50':
            trusted()
            engine=pathlib.Path('/opt/gpt-link-pro50/engine50.py')
            st=engine.lstat()
            require(st.st_uid==0 and stat.S_ISREG(st.st_mode) and not st.st_mode&0o022)
            return {'ok':True,'nodes':runpy.run_path(str(engine))['peer_request'](req)}
"""
    x=src.replace(mark,add+mark)
    compile(x,'peer47.py','exec')
    return x

def provision():
    r=role()
    condition=P/'report48.py' if r=='peer' else D/'active'
    units={'gpt-link-fleet50.service':f"""[Unit]
Description=GPT-link V5 local policies and fleet readings
After=network-online.target sing-box.service
ConditionPathExists={condition}
ConditionPathExists={BASE}/enabled
[Service]
Type=oneshot
ExecStart={PY} -I {BASE}/engine50.py tick
PrivateTmp=yes
UMask=0077
Nice=8
TimeoutStartSec=100
LimitCORE=0
MemoryMax=160M
""",'gpt-link-fleet50.timer':"""[Unit]
Description=GPT-link V5 30 second observations
[Timer]
OnBootSec=20s
OnCalendar=*-*-* *:*:02,32
AccuracySec=1s
Unit=gpt-link-fleet50.service
[Install]
WantedBy=timers.target
"""}
    if r=='main':
        units['gpt-link-job50.path']=f"""[Unit]
Description=GPT-link approved administrative request
[Path]
PathExists={S}/pending.json
Unit=gpt-link-job50.service
[Install]
WantedBy=multi-user.target
"""
        units['gpt-link-job50.service']=f"""[Unit]
Description=GPT-link V5 isolated administration worker
After=network-online.target
[Service]
Type=oneshot
ExecStart={PY} -I {BASE}/engine50.py job
PrivateTmp=yes
UMask=0077
TimeoutStartSec=420
LimitCORE=0
MemoryMax=220M
"""
        command=f"""#!/usr/bin/python3 -I
import os,sys
if len(sys.argv)!=1 or os.geteuid()!=0: raise SystemExit(1)
os.execv('{PY}',['{PY}','-I','{BASE}/engine50.py','control'])
"""
        write(CONTROL,command,0o755)
        temp=BASE/'sudo'
        write(temp,'gpt-link ALL=(root) NOPASSWD: '+str(CONTROL)+' ""\n',0o440)
        run(['/usr/sbin/visudo','-cf',temp])
        write(SUDO,checked(temp),0o440)
        check=run(['/usr/sbin/runuser','-u','gpt-link','--','/usr/bin/sudo','-n','--',CONTROL],stdin=b'{"op":"test"}')
        require(decode(check.stdout).get('ok') is True,'面板受限任务通道自检未通过。')
    for filename,text in units.items(): write(U/filename,text,0o644)
    ctl('daemon-reload')

def v49_files(r):
    if r=='main': return (D/'candidate.py',D/'verified.sha256',base48(r)/'after.sha256')
    return (P/'peer47.py',base48(r)/'after.sha256')

def snapshot49(r):
    hashes={}
    for file in v49_files(r):
        data=checked(file)
        write(B/file.name,data)
        hashes[file.name]=sha(data)
    save(B/'checks.json',hashes)

def backup_ok(r):
    pins=read(B/'checks.json')
    for file in v49_files(r):
        require(sha(checked(B/file.name))==pins[file.name],'V4.9 原文件备份损坏。')

def clear_rules(r):
    if (S/'nft50.json').exists():
        require(mod('limits50')['cleanup'](r,S)['ok'],'V5 端口策略未移除，请检查 nft 状态。')

def uninstall(r,partial=False):
    # Stop only V5's own workers. Draining the active web job itself would
    # interrupt restoration while gpt-link.service is being restarted.
    backup_ok(r)
    clear_rules(r)
    (BASE/'enabled').unlink(missing_ok=True)
    for name in (['gpt-link-job50.path'] if r=='main' else [])+['gpt-link-fleet50.timer']:
        if (U/name).exists(): ctl('disable','--now',name,strict=False)
    if (U/TRACE[1]).exists(): ctl('stop',TRACE[1],strict=False)
    for file in v49_files(r):
        write(file,checked(B/file.name),0o755 if file.name=='peer47.py' else 0o600)
    if r=='main':
        if (D/'active').exists() and checked(ROOT/'panel.py')!=checked(B/'candidate.py'):
            write(ROOT/'panel.py',checked(B/'candidate.py'),0o755)
            restart()
        for p in (CONTROL,SUDO,BOARD): p.unlink(missing_ok=True)
    for name in TRACE+(JOBS if r=='main' else ()): (U/name).unlink(missing_ok=True)
    ctl('daemon-reload')
    manifest(base48(r)/'after.sha256')
    if r=='main': verify47()
    os.replace(BASE,BASE.with_name(BASE.name+'.archive.'+str(time.time_ns())))

def install(r,check=False):
    require(r in ('peer','main'))
    require((home(r)/'pro49/enabled').is_file(),'当前窗口不是指定的 V4.9 主机或副机，请检查服务器角色。')
    if os.path.lexists(BASE):
        trust(BASE)
        require(role()==r,'主副机角色不符。')
        status()
        return
    validate49(r)
    for f in tuple(U/n for n in TRACE+(JOBS if r=='main' else ()))+((SUDO,CONTROL,BOARD) if r=='main' else ()):
        require(not os.path.lexists(f),'已有同名文件，请先检查 '+str(f))
    if r=='main':
        require(ctl('is-active','--quiet','gpt-link-dual47.timer') and ctl('is-active','--quiet','gpt-link-reports48.timer'))
        try:
            peer=rpc('get')
            require(peer.get('version')==INIT and -30<=time.time()-peer['at']<150)
        except Exception: raise Error('请先在副机安装 V5.0，等副机采样成功后再升级主机。') from None
    else:
        require(ctl('is-active','--quiet','gpt-link-expire47.timer') and ctl('is-active','--quiet','gpt-link-counters48.timer'))
        peer_patch(checked(P/'peer47.py').decode())
    inputs={name:checked(SOURCE/(name+'.py')).decode() for name in FILES}
    for k,v in inputs.items(): compile(v,k,'exec')
    if check:
        print('V5.0 Pro 主副机角色与文件预检通过。')
        return
    BASE.mkdir(mode=0o700)
    dirty=False
    try:
        for p in (S,B,LIB): p.mkdir(mode=0o700)
        snapshot49(r)
        write(BASE/'engine50.py',checked(SOURCE/'engine50.py'))
        bundle(INIT,inputs)
        save(LIVE,dict(role=r,current=INIT,previous=OLD))
        test_release(r,INIT)
        fleet('tick',r,required=True)
        dirty=True
        provision()
        if r=='peer':
            code=peer_patch(checked(B/'peer47.py').decode()).encode()
            write(P/'peer47.py',code,0o755)
            manifest(base48(r)/'after.sha256',{P/'peer47.py':sha(code)})
            for req in (dict(v=1,op='fleet50',action='get'),dict(v=1,op='health49'),dict(v=1,op='report48',since=0)):
                res=decode(run(['/usr/sbin/runuser','-u','gptlink47','--','/usr/bin/sudo','-n','--',P/'peer47.py'],stdin=encode(req)).stdout)
                require(res.get('ok') is True)
                if req['op']=='fleet50': require(res['nodes']['version']==INIT)
        else:
            deploy(candidate(INIT))
            fleet('add','info','V5.0 Pro 已启用，沿用原账号、流量周期和受限配对。')
            fleet('publish')
        validate49(r)
        write(BASE/'enabled','1\n')
        write(LIB/INIT/'installed','1\n')
        ctl('enable','--now',TRACE[0]);require(ctl('is-active','--quiet',TRACE[0]))
        if r=='main':
            ctl('enable','--now',JOBS[0]);require(ctl('is-active','--quiet',JOBS[0]))
        status()
    except BaseException:
        if dirty:
            print('正在撤回本机 V5.0 变更。',file=sys.stderr)
            uninstall(r,True)
        else:
            if r=='main': BOARD.unlink(missing_ok=True)
            os.replace(BASE,BASE.with_name(BASE.name+'.uninstalled.'+str(time.time_ns())))
        raise
    print('GPT-link V5.0 Pro '+('副机升级完成，请继续升级主机。' if r=='peer' else '主机升级完成，请重新登录，展开「服务器管理中心」和「版本更新」。'))

def stash():
    # No credential databases are copied. The V4.9 daily backup is independent.
    # Retain only the recent settings snapshots plus immutable release folders.
    store=BASE/'snapshots';store.mkdir(exist_ok=True,mode=0o700)
    save(store/(str(time.time_ns())+'.json'),dict(release=live(),settings=read(S/'settings.json'),policy=read(S/'policy.json')))
    for p in sorted(store.glob('*.json'))[:-8]: p.unlink()

def swap(new,previous=None):
    before=live();old=before['current'];r=before['role']
    version(new)
    if new==old: return
    test_release(r,new)
    stash()
    marker=S/'switch.json'
    save(marker,before)
    try:
        save(LIVE,dict(current=new,previous=previous or old,role=r))
        if r=='main': deploy(candidate(new))
        fleet('tick',r,required=True)
        validate49(r)
        write(LIB/new/'installed','1\n')
    except BaseException:
        save(LIVE,before)
        if r=='main': deploy(candidate(old))
        fleet('sample',r)
        raise
    finally:
        marker.unlink(missing_ok=True)

def peer_request(req):
    require(os.geteuid()==0 and role()=='peer')
    require(type(req)==dict and req.get('op')=='fleet50' and type(req.get('v'))==int and req['v']==1)
    cmd=req.get('action')
    keys={'get':set(),'policy':{'policy'},'prepare':{'version','release'},'switch':{'version'},'restore':{'version'},'return49':set()}
    require(cmd in keys and set(req)=={'op','v','action'}|keys[cmd])
    if cmd=='get': return read(S/'sample-peer.json')
    if cmd=='policy':
        with lock('operation',False):
            out=fleet('policy','peer',req['policy'])
            if out['ok']: fleet('sample','peer')
            return out
    with lock('install',False),lock('operation',False):
        validate49('peer')
        if cmd=='return49':
            require(live()['previous']==OLD)
            uninstall('peer')
            return dict(version=OLD)
        v=version(req['version'])
        if cmd=='prepare':
            require(parts(v)>parts(live()['current']))
            obtain(v,req['release'])
            test_release('peer',v)
            save(S/'prepared.json',dict(version=v,parent=live(),until=int(time.time())+600))
            return dict(version=v)
        if cmd=='switch':
            q=read(S/'prepared.json')
            require(q.get('parent')==live() and q['version']==v and time.time()<q['until'])
            swap(v);(S/'prepared.json').unlink(missing_ok=True)
        elif cmd=='restore':
            if live()['current']!=v:
                prior=read(S/'undo.json')
                if live()['previous']==v:
                    save(S/'undo.json',dict(before=live(),after=v,until=int(time.time())+600))
                    swap(v,previous=previous_for(v))
                else:
                    require(prior.get('after')==live()['current'] and prior['before']['current']==v
                            and time.time()<prior['until'],'回滚目标与副机备份不符。')
                    swap(v,previous=prior['before']['previous'])
                    (S/'undo.json').unlink(missing_ok=True)
        return dict(version=live()['current'])

def previous_for(v):
    values=[p.name for p in LIB.iterdir() if p.is_dir() and re.fullmatch(r'5\.[0-9]{1,3}\.[0-9]{1,4}',p.name) and parts(p.name)<parts(v) and (p/'installed').is_file()]
    return max(values,key=parts) if values else OLD


def progress(stage,text,**attrs):
    p=S/'progress.json'
    x=read(p)
    x.update(stage=stage,message=text,**attrs)
    save(p,x)
    fleet('publish')

def rollback_local():
    state=live();r=state['role'];target=state['previous']
    backup_ok(r)
    if target==OLD:
        uninstall(r)
        return
    swap(target,previous_for(target))

def compensate(plan):
    # Can be retried after an interrupted commit. Restore the exact host build
    # recorded before the operation, not an arbitrary path or version.
    before=plan['before'];source=version(before['current'])
    require(plan['pair']==identity(),'配对已变化，未向其他机器发送操作。')
    if live()['current']!=source or (S/'switch.json').exists():
        save(LIVE,before)
        deploy(candidate(source))
        (S/'switch.json').unlink(missing_ok=True)
    try:
        reply=rpc('restore',version=source)
        require(reply.get('version')==source)
    except Exception:
        raise Error('主机已保留原版，尚未确认副机恢复。重连后点击检查更新以重试恢复。') from None
    (S/'transaction.json').unlink(missing_ok=True)
    fleet('tick','main')

def coordinate(req):
    state=live();source=state['current'];upgrade=req['op']=='upgrade'
    backup_ok('main')
    validate49('main')
    if not upgrade and state['previous']==OLD:
        require(source==req['release'])
        require(rpc('get').get('version')==source,'两台版本不一致，请先恢复双机同步。')
        progress('running','正在还原 V4.9 Pro，原面板将重新启动。')
        # Refuse a local table conflict before taking down the V5 peer bridge.
        clear_rules('main')
        try:
            r=rpc('return49')
            require(r.get('version')==OLD,'副机回滚未确认，暂未切换主机。')
        except Exception:
            fleet('sample','main')
            raise
        uninstall('main')
        return
    peer=rpc('get')
    require(peer.get('version')==source,'两台版本不一致，请先恢复双机同步。')
    if upgrade:
        current=read(S/'progress.json')
        dest=version(current['latest'])
        require(parts(dest)>parts(source) and digest(req['release'])==current['sha256'])
        progress('running','正在核对发布来源和主机升级包。')
        obtain(dest,req['release'])
        test_release('main',dest)
        progress('running','主机预检通过，副机正在独立校验同一版本。')
        require(rpc('prepare',version=dest,release=req['release']).get('version')==dest)
    else:
        require(source==req['release'])
        dest=version(state['previous'])
        test_release('main',dest)
    plan=dict(before=state,target=dest,pair=identity())
    save(S/'transaction.json',plan)
    try:
        progress('running','正在切换副机并核对采样。')
        require(rpc('switch' if upgrade else 'restore',version=dest).get('version')==dest)
        require(rpc('get').get('version')==dest and plan['pair']==identity())
        progress('running','副机已切换，主机即将重启网页面板。')
        swap(dest,source if upgrade else previous_for(dest))
        require(healthy() and rpc('get').get('version')==dest)
        (S/'transaction.json').unlink()
    except BaseException:
        compensate(plan)
        raise Error('升级或回滚未完成，双方已恢复至 '+source+'。') from None

def queue(req):
    require(role()=='main')
    op=req.get('op')
    if req=={'op':'test'}: return dict(ok=True)
    require(op in ('check','upgrade','rollback','save','ack'),'不支持该操作。')
    if op=='save': req=dict(op=op,**fleet('validate',{k:v for k,v in req.items() if k!='op'}))
    elif op in ('upgrade','rollback'):
        require(set(req)=={'op','release'})
        if op=='upgrade':
            p=read(S/'progress.json')
            require(digest(req['release'])==p.get('sha256') and parts(p.get('latest'))>parts(live()['current']),'请重新核对更新版本。')
        else: require(req['release']==live()['current'])
    else: require(set(req)=={'op'})
    path=S/'pending.json'
    with lock('queue',False):
        require(not path.exists(),'另一个任务正在进行。')
        require((BASE/'enabled').is_file() and ctl('is-active','--quiet',JOBS[0]),'管理任务服务未运行。')
        save(path,dict(request=req,submitted=int(time.time()),pair=identity(),source=live()['current']))
    return dict(ok=True,message='请求已提交，请留意页面状态。重启后请重新登录。')

def job():
    pending=S/'pending.json'
    if not pending.exists(): return
    with lock('install'),lock('operation'):
        if not pending.exists(): return
        op='';stage='error';text='操作未完成，请检查本机管理服务。'
        try:
            data=read(pending)
            req=data['request']
            op=req['op']
            require(role()=='main' and data['pair'] and data['pair']==identity(),'配对已变化，请刷新。')
            interrupted=read(S/'transaction.json')
            if interrupted:
                compensate(interrupted)
                if op!='check': raise Error('已撤回上次中断的切换。请重新提交。')
            require(data['source']==live()['current'] and -30<=time.time()-data['submitted']<300,'请求已过期。')
            progress('checking' if op=='check' else 'running','正在处理管理请求。')
            if op=='check':
                m=channel()
                newer=parts(m['version'])>parts(live()['current'])
                text='发现可用更新，请核对发布说明。' if newer else '已经是当前发布版本。'
                progress('checking',text,latest=m['version'],sha256=m['sha256'],notes=m['notes'],checked=int(time.time()))
            elif op=='ack':
                with lock('notices'): save(S/'notices.json',dict(items=[]))
                text='已清空消息。'
            elif op=='save':
                text=fleet('change',{k:v for k,v in req.items() if k!='op'})
                fleet('tick','main')
            elif op in ('upgrade','rollback'):
                coordinate(req)
                if not BASE.exists(): return
                text='双机已切换至 '+live()['current']+'，请重新登录查看。'
            else: raise Error('操作无效。')
            stage='success'
        except Error as ex: text=str(ex)[:300]
        except Exception: text='任务未完成。请核对版本、服务及连接状态。'
        finally:
            if BASE.exists():
                with lock('queue'):
                    pending.unlink(missing_ok=True)
                    if stage=='error' or op not in ('ack','check'):
                        fleet('add','error' if stage=='error' else 'info',text)
                    progress(stage,text)

def status():
    state=live();r=state['role']
    require((BASE/'enabled').exists() and ctl('is-active','--quiet',TRACE[0]),'V5 定时器未启动。')
    print('GPT-link V5.0 Pro · '+('主机' if r=='main' else '副机')+' · '+state['current'])
    if r=='main':
        require(ctl('is-active','--quiet',JOBS[0]),'网页任务通道未运行。')
        c=read(BOARD)
        for k in ('01','02'):
            row=c.get('servers',{}).get(k,{})
            print('VPS-'+k+' · '+('等待采样' if row.get('offline',True) or time.time()-row.get('at',0)>150 else '同步正常 · '+row.get('version','')))
        print('网页管理通道已启动 · '+str(c.get('update',{}).get('message','')))
    else:
        row=read(S/'sample-peer.json')
        print('副机样本距今 %d 秒'%max(0,time.time()-row.get('at',0)))

def main():
    os.umask(0o077)
    require(os.geteuid()==0 and len(sys.argv)==2,'请使用 root 并指定操作。')
    cmd=sys.argv[1]
    if cmd=='control':
        try: result=queue(decode(sys.stdin.buffer.read(4097)))
        except Error as ex: result=dict(ok=False,message=str(ex)[:300])
        except Exception: result=dict(ok=False,message='输入无效或服务忙。')
        print(json.dumps(result));return
    if cmd in ('main','peer','--check','install'):
        r=cmd if cmd in ('main','peer') else ('main' if (D/'pro49/enabled').is_file() else 'peer')
        with lock('install',False): install(r,cmd=='--check')
        return
    require(LIVE.exists(),'此机器尚未安装 V5.0。')
    trust(BASE)
    if cmd=='job': return job()
    if cmd=='status': return status()
    if cmd in ('sync','tick'):
        with lock('operation',False):
            if (S/'switch.json').exists():
                old=read(S/'switch.json')
                save(LIVE,old)
                if role()=='main': deploy(candidate(old['current']))
                (S/'switch.json').unlink()
            fleet('tick',role())
            if cmd=='sync': status()
        return
    if cmd=='--rollback':
        with lock('install',False),lock('operation',False):
            require(not (S/'pending.json').exists(),'网页管理任务正在运行。')
            validate49(role())
            rollback_local()
            print('已回滚到 '+(live()['current'] if LIVE.exists() else 'V4.9 Pro')+'，原账号及配对保留。')
        return
    raise Error('未知操作。')

if __name__=='__main__':
    try: main()
    except Error as ex: raise SystemExit(str(ex)) from None
    except Exception as ex: raise SystemExit('操作失败 · '+type(ex).__name__+'，请检查当前版本及服务状态。') from None
PYTHON50
/usr/bin/python3 -I "$stage/engine50.py" "$action"
