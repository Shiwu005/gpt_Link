#!/usr/bin/env bash
# GPT-link V4.0/4.1: read-only monitoring first; explicit, reversible routing changes.
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
D=/opt/gpt-link
N=/var/lib/gpt-link-network
P=$D/panel.py
fail(){ echo "错误：$*" >&2; exit 1; }
[[ $EUID == 0 ]] || fail '请使用 root'
[[ -f $P && ! -L $P && $(stat -c %u "$P") == 0 && -f $D/node.py && -d $D/backups ]] || fail '未找到现有面板'
[[ $(curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:8443/health) == ok ]] || fail '原面板健康检查失败'
for f in "$N" "$D/network.py" "$D/route41.py" /usr/local/bin/gpt-network /usr/local/bin/gpt-route /etc/systemd/system/gpt-link-network.service /etc/systemd/system/gpt-link-network.timer; do
  [[ ! -e $f && ! -L $f ]] || fail "已有V4模块：$f；停止覆盖"
done
stage=$(mktemp -d "$D/.v4-stage.XXXXXX")
backup=
changed=0
cleanup(){
  rc=$?
  trap - EXIT
  if (( changed )); then
    echo '升级失败，恢复原面板。' >&2
    systemctl disable --now gpt-link-network.timer >/dev/null 2>&1 || true
    systemctl stop gpt-link-network.service || true
    install -m 0755 "$backup/panel.py" "$P" || rc=1
    rm -f "$D/network.py" "$D/route41.py" /usr/local/bin/gpt-network /usr/local/bin/gpt-route /etc/systemd/system/gpt-link-network.service /etc/systemd/system/gpt-link-network.timer
    rm -rf -- "$N"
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
cat > "$stage/network.py" <<'PY'
#!/usr/bin/python3
import base64, concurrent.futures as cf, datetime as dt, fcntl, ipaddress, json, os, pathlib, re, statistics, struct, subprocess, sys, tempfile, time
D=pathlib.Path('/var/lib/gpt-link-network')
SERVICES={
 'Google':'https://www.google.com/generate_204',
 'YouTube':'https://www.youtube.com/',
 'Gemini':'https://gemini.google.com/',
 'Claude':'https://claude.ai/',
 'ChatGPT':'https://chatgpt.com/',
 'Google AI Studio':'https://aistudio.google.com/',
 'GitHub':'https://github.com/',
 'Hugging Face':'https://huggingface.co/',
 'Perplexity':'https://www.perplexity.ai/'}
DNS={'Cloudflare DoH':('https://cloudflare-dns.com/dns-query?name=example.com&type=A','cloudflare-dns.com:443:1.1.1.1'),
     'Google DoH':('https://dns.google/resolve?name=example.com&type=A','dns.google:443:8.8.8.8'),
     'Quad9 DoH':('https://dns.quad9.net/dns-query?name=example.com&type=A','dns.quad9.net:443:9.9.9.9')}
def load(p,default):
    try: return json.loads(p.read_text())
    except (OSError,ValueError): return default
def atomic(p,x,mode=0o644):
    fd,tmp=tempfile.mkstemp(dir=p.parent)
    try:
        with os.fdopen(fd,'w') as f:
            json.dump(x,f,ensure_ascii=False,separators=(',',':')); f.flush(); os.fsync(f.fileno())
        os.chmod(tmp,mode); os.replace(tmp,p)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
def classify(rc,code):
    if rc: return {5:'代理解析失败',6:'DNS失败',7:'连接失败',28:'超时',35:'TLS失败',60:'证书校验失败',97:'代理握手失败'}.get(rc,'请求失败')
    if 200<=code<400: return 'HTTPS可达'
    if code in (401,403,429,451): return 'HTTP受限'
    if code>=500: return '服务端异常'
    return 'HTTP已响应' if code else '无响应'
def request(url,proxy=None,body=False,resolve=None):
    args=['/usr/bin/curl','-q','--silent','--show-error','--proto','=https','--connect-timeout','5','--max-time','9','--write-out','\n%{json}']
    secret=''
    if proxy:
        args+=['--noproxy','','--proxy','socks5h://127.0.0.1:'+str(proxy['port']),'--config','-']
        secret='proxy-user = "'+proxy['user']+':'+proxy['password']+'"\n'
    else: args+=['--noproxy','*','--proxy','']
    if resolve: args+=['--resolve',resolve]
    if body: args+=['--max-filesize','65536','--header','Accept: application/dns-json, application/json']
    else: args+=['--head','--output','/dev/null']
    args+=[url]
    try:
        p=subprocess.run(args,input=secret,text=True,capture_output=True,timeout=12)
        raw,meta=p.stdout.rsplit('\n',1); m=json.loads(meta)
        code=int(m.get('http_code',0)); rc=p.returncode
        ms=lambda k: round(float(m.get(k,0))*1000)
        r=dict(status=classify(rc,code),code=code,rc=rc,ms=ms('time_total'),
               dns_ms=None if proxy else ms('time_namelookup'),
               tcp_ms=None if proxy else max(0,ms('time_connect')-ms('time_namelookup')),
               tls_ms=max(0,ms('time_appconnect')-ms('time_connect')) if ms('time_appconnect') else None,
               reachable=rc==0 and code>0)
        return r,raw
    except (OSError,ValueError,subprocess.TimeoutExpired,TypeError):
        return dict(status='检测失败',code=0,rc=-1,ms=None,dns_ms=None,tcp_ms=None,tls_ms=None,reachable=False),''
def clean(v):
    return v[:100] if isinstance(v,str) and all(ord(c)>=32 for c in v) else ''
def ip_info(proxy):
    r,raw=request('https://ipwho.is/?fields=success,ip,country,country_code,city,connection&lang=zh-CN',proxy,True)
    try:
        j=json.loads(raw)
        if not r['reachable'] or j.get('success') is not True: return None
        ip=str(ipaddress.ip_address(j['ip']))
        if not ipaddress.ip_address(ip).is_global: return None
        cc=clean(j.get('country_code')); country=clean(j.get('country')); city=clean(j.get('city'))
        names={'JP':'日本','TW':'台湾','SG':'新加坡','US':'美国','HK':'香港','KR':'韩国','GB':'英国','DE':'德国'}
        cities={'Tokyo':'东京','Osaka':'大阪','Nagoya':'名古屋','Taipei':'台北','Los Angeles':'洛杉矶','San Jose':'圣何塞','Seoul':'首尔'}
        country=names.get(cc,country); city=cities.get(city,city)
        c=j.get('connection') or {}
        return dict(ip=ip,country=country,city=city,asn=clean(str(c.get('asn',''))),isp=clean(c.get('isp')))
    except (ValueError,KeyError,TypeError,AttributeError): return None
def doh(name,pair):
    # RFC 8484 binary query; also works for providers without a JSON API.
    q=struct.pack('!6H',0,0x0100,1,0,0,0)+b'\x07example\x03com\x00'+struct.pack('!2H',1,1)
    url=pair[0].split('?')[0]
    if name=='Google DoH': url='https://dns.google/dns-query'
    url+='?dns='+base64.urlsafe_b64encode(q).decode().rstrip('=')
    try:
        p=subprocess.run(['/usr/bin/curl','-q','--silent','--show-error','--noproxy','*','--proxy','','--proto','=https','--connect-timeout','5','--max-time','9','--max-filesize','65536','--resolve',pair[1],'--header','Accept: application/dns-message','--write-out','\n%{json}',url],capture_output=True,timeout=12)
        raw,meta=p.stdout.rsplit(b'\n',1); m=json.loads(meta)
        ident,flags,qd,an,ns,ar=struct.unpack('!6H',raw[:12])
        valid=p.returncode==0 and int(m['http_code'])==200 and ident==0 and bool(flags&0x8000) and not flags&0x0200 and flags&15==0 and qd==1 and an>0
        ms=round(float(m['time_total'])*1000)
    except (OSError,ValueError,KeyError,TypeError,struct.error,subprocess.TimeoutExpired):
        valid=False; ms=None
    return name,dict(ok=valid,ms=ms,status='解析正常' if valid else '解析失败或不可用')
def ping():
    try:
        p=subprocess.run(['/usr/bin/ping','-n','-c','3','-W','2','1.1.1.1'],capture_output=True,text=True,timeout=10,env=dict(os.environ,LC_ALL='C'))
        loss=re.search(r'([\d.]+)% packet loss',p.stdout)
        rtt=re.search(r'=\s*([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+) ms',p.stdout)
        return dict(loss=float(loss[1]) if loss else None,avg=float(rtt[2]) if rtt else None,jitter=float(rtt[4]) if rtt else None)
    except (OSError,ValueError,subprocess.TimeoutExpired): return dict(loss=None,avg=None,jitter=None)
def summarize(rows):
    if not rows: return dict(samples=0,rate=None,variation=None)
    ok=[r['ms'] for r in rows if r['ok'] and r['ms'] is not None]
    return dict(samples=len(rows),rate=round(100*sum(bool(r['ok']) for r in rows)/len(rows),1),
                variation=round(statistics.pstdev(ok),1) if len(ok)>1 else None)
def tests():
    assert classify(6,0)=='DNS失败' and classify(0,403)=='HTTP受限'
    assert classify(0,204)=='HTTPS可达' and classify(0,503)=='服务端异常'
    assert summarize([dict(ok=True,ms=10),dict(ok=False,ms=20)])['rate']==50
    assert summarize([])['rate'] is None
    print('网络状态分类、24小时统计自检通过')
def main():
    if sys.argv[1:]==['selftest']: tests(); return
    if sys.argv[1:]==['show']: print((D/'snapshot.json').read_text()); return
    if sys.argv[1:]: raise ValueError('invalid arguments')
    with (D/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        now=int(time.time())
        routes={'host':None}
        probes=load(D/'probes.json',{})
        for name in ('direct','warp'):
            p=probes.get(name)
            if p and isinstance(p.get('port'),int) and 1024<=p['port']<=65535 and all(re.fullmatch('[a-f0-9]{16,64}',p.get(k,'')) for k in ('user','password')):
                routes[name]=p
        old=load(D/'state.json',{})
        hist=old.get('history',{}); lastip=old.get('lastip',{})
        result={}
        with cf.ThreadPoolExecutor(max_workers=8) as pool:
            jobs={(route,name):pool.submit(request,url,proxy) for route,proxy in routes.items() for name,url in SERVICES.items()}
            ips={route:pool.submit(ip_info,proxy) for route,proxy in routes.items()}
            ds=[pool.submit(doh,n,p) for n,p in DNS.items()]
            pi=pool.submit(ping)
            for route in routes:
                services={name:jobs[route,name].result()[0] for name in SERVICES}
                ip=ips[route].result(); prior=lastip.get(route,{})
                changed_at=prior.get('changed_at')
                if ip:
                    if prior.get('ip') and prior['ip']!=ip['ip']: changed_at=now
                    lastip[route]={'ip':ip['ip'],'changed_at':changed_at}
                test=services['Google']
                rows=[r for r in hist.get(route,[]) if now-86400<r['at']<=now]
                rows.append(dict(at=now,ok=test['reachable'],ms=test['ms']))
                hist[route]=rows[-300:]
                result[route]=dict(services=services,ip=ip,changed_at=changed_at,health=summarize(rows))
            dns=dict(f.result() for f in ds); icmp=pi.result()
        atomic(D/'state.json',dict(history=hist,lastip=lastip),0o600)
        atomic(D/'snapshot.json',dict(at=now,routes=result,dns=dns,icmp=icmp))
if __name__=='__main__': main()
PY
cat > "$stage/route41.py" <<'PY'
#!/usr/bin/python3
"""Root-only, explicit routing changes using existing GPT-link transaction helper."""
import copy, fcntl, json, os, pathlib, re, runpy, secrets, socket, sys, tempfile
D=pathlib.Path('/var/lib/gpt-link-network')
ROOT=pathlib.Path('/opt/gpt-link')
CFG=pathlib.Path('/opt/sing-box/config.json')
TAGS={'direct':'gptlink-probe-direct','warp':'gptlink-probe-warp'}
AI=['chatgpt.com','openai.com','claude.ai','anthropic.com','gemini.google.com','aistudio.google.com','generativelanguage.googleapis.com']
VIDEO=['youtube.com','youtu.be','googlevideo.com','ytimg.com','youtubei.googleapis.com']
def fail(msg): raise ValueError(msg)
def load(p,default):
    if not p.exists(): return default
    return json.loads(p.read_text())
def save(p,x):
    fd,tmp=tempfile.mkstemp(dir=p.parent)
    try:
        with os.fdopen(fd,'w') as f:
            json.dump(x,f,ensure_ascii=False); f.flush(); os.fsync(f.fileno())
        os.chmod(tmp,0o600); os.replace(tmp,p)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
def choices(c):
    items=c.get('outbounds',[])+c.get('endpoints',[])
    return {i['tag']:i['type'] for i in items if isinstance(i.get('tag'),str) and i.get('type') not in ('block','dns','selector','urltest')}
def port():
    with socket.socket() as s:
        s.bind(('127.0.0.1',0)); return s.getsockname()[1]
def rule(inbound,outbound,domains=None):
    r=dict(inbound=[inbound],action='route',outbound=outbound)
    if domains: r['domain_suffix']=domains
    return r
def is_probe(r):
    v=r.get('inbound')
    return v in ([TAGS['direct']],[TAGS['warp']])
def simple_match(r,tag):
    return set(r)<= {'inbound','outbound','action'} and r.get('action','route')=='route' and isinstance(r.get('outbound'),str) and (r.get('inbound')==tag or isinstance(r.get('inbound'),list) and tag in r['inbound'])
def policy_rules(tag,ai,video):
    return [rule(tag,ai,AI),rule(tag,video,VIDEO)]
def selftest():
    assert simple_match({'inbound':['a','b'],'outbound':'direct'},'a')
    assert not simple_match({'inbound':['a'],'outbound':'direct','domain_suffix':['x']},'a')
    assert is_probe(rule(TAGS['warp'],'w'))
    assert not is_probe(rule('normal','w'))
    assert len(policy_rules('a','d','w'))==2
    print('线路规则匹配及隔离自检通过')
def main():
    args=sys.argv[1:]
    if args==['selftest']: selftest(); return
    if os.geteuid()!=0: fail('请使用 root')
    if CFG.is_symlink(): fail('不支持符号链接配置')
    helper=runpy.run_path(str(ROOT/'node.py'))
    with (ROOT/'node.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        old=json.loads(CFG.read_text()); c=copy.deepcopy(old)
        out=choices(c); route=c.setdefault('route',{}); rules=route.setdefault('rules',[])
        if not isinstance(rules,list): fail('路由结构不支持')
        ins=c.get('inbounds',[])
        tags=[i.get('tag') for i in ins]
        pfile=D/'probes.json'; policies=D/'policies.json'; dnsfile=D/'dns-change.json'
        saved=load(policies,{})
        if args==['recommend']:
            snap=load(D/'snapshot.json',{})
            import time
            if not 0<=time.time()-snap.get('at',0)<=750: fail('监控数据未就绪或已过期')
            for name in ('direct','warp'):
                v=snap.get('routes',{}).get(name)
                if not v:
                    print(name+': 尚未启用独立探针'); continue
                tests=[v['services'].get(n,{}) for n in ('Gemini','Claude','ChatGPT','Google AI Studio')]
                ok=sum(t.get('status')=='HTTPS可达' for t in tests)
                print(name+': AI HTTPS可达 '+str(ok)+'/4；24小时Google响应率 '+str(v['health']['rate'])+'%；样本 '+str(v['health']['samples']))
            print('仅供人工选择；未进行吞吐量测试，不自动切换出口。')
            return
        if args in ([],['show']):
            print(json.dumps(dict(outbounds=out,inbounds=[i for i in tags if i not in TAGS.values()],
                dns=[{'tag':i.get('tag'),'type':i.get('type','legacy')} for i in c.get('dns',{}).get('servers',[])],
                dns_final=c.get('dns',{}).get('final'),probe_enabled=all(t in tags for t in TAGS.values()),policies=saved),ensure_ascii=False,indent=2))
            return
        if args[0]=='probes-on' and len(args) in (1,3):
            if any(t in tags for t in TAGS.values()) or any(is_probe(r) for r in rules): fail('探针已存在；先 probes-off')
            if len(args)==3: direct,warp=args[1:]
            else:
                ds=[t for t,v in out.items() if v=='direct']
                ws=[t for t,v in out.items() if 'warp' in t.lower() and v in ('wireguard','socks','direct')]
                if len(ds)!=1 or len(ws)!=1: fail('无法唯一识别普通/WARP出站；先 gpt-route show，再指定两个出站标签')
                direct,warp=ds[0],ws[0]
            if direct not in out or warp not in out or direct==warp or out[direct]!='direct': fail('出站标签无效')
            probes={}; newrules=[]
            for name,target in [('direct',direct),('warp',warp)]:
                p=port()
                while p in [v['port'] for v in probes.values()]: p=port()
                u=secrets.token_hex(16); pw=secrets.token_hex(24)
                probes[name]=dict(port=p,user=u,password=pw,outbound=target)
                ins.append(dict(type='mixed',tag=TAGS[name],listen='127.0.0.1',listen_port=p,users=[dict(username=u,password=pw)]))
                newrules.append(rule(TAGS[name],target))
            route['rules']=newrules+rules
            # Existing inbounds and rules are unchanged. Persist credentials only after successful transaction.
            helper['apply'](old,c); save(pfile,probes)
            print('双线路探针已启用；仅本机认证端口，不开放公网。')
        elif args==['probes-off']:
            c['inbounds']=[i for i in ins if i.get('tag') not in TAGS.values()]
            route['rules']=[r for r in rules if not is_probe(r)]
            helper['apply'](old,c); pfile.unlink(missing_ok=True)
            print('双线路探针已关闭')
        elif args[0]=='policy' and len(args)==4:
            tag,ai,video=args[1:]
            if tag not in tags or tag in TAGS.values() or ai not in out or video not in out: fail('标签无效')
            if not re.fullmatch(r'(?:vless-(?:reality|grpcr)|trojan-reality|vmess-ws)(?:-warp)?',tag): fail('仅允许指定已有用户节点')
            if tag in saved: fail('该节点已有策略；先 clear')
            idx=next((i for i,r in enumerate(rules) if simple_match(r,tag)),None)
            if idx is None: fail('未找到简单的入站路由；为保护原规则，拒绝自动修改')
            added=policy_rules(tag,ai,video)
            if any(r in rules for r in added): fail('相同规则已存在')
            route['rules']=rules[:idx]+added+rules[idx:]
            helper['apply'](old,c); saved[tag]=added; save(policies,saved)
            print('已应用指定节点的AI/视频分流；其他规则保持原顺序。')
        elif args[0]=='clear' and len(args)==2:
            tag=args[1]; added=saved.get(tag)
            if not added or any(rules.count(r)!=1 for r in added): fail('找不到唯一的原策略，拒绝修改')
            route['rules']=[r for r in rules if r not in added]
            helper['apply'](old,c); del saved[tag]; save(policies,saved)
            print('已移除指定节点的V4策略')
        elif args[0]=='dns' and len(args)==2:
            tag=args[1]; dns=c.get('dns')
            if not isinstance(dns,dict) or dnsfile.exists(): fail('DNS配置缺失或已有修改；先 dns-reset')
            found=[i for i in dns.get('servers',[]) if i.get('tag')==tag and (i.get('type') in ('https','tls','quic','h3') or str(i.get('address','')).startswith(('https://','tls://','quic://','h3://')))]
            if len(found)!=1: fail('只能选择已配置的加密DNS标签')
            before=dict(existed='final' in dns,value=dns.get('final'),new=tag)
            dns['final']=tag
            helper['apply'](old,c); save(dnsfile,before)
            print('默认DNS已修改；原有显式DNS规则不变。')
        elif args==['dns-reset']:
            before=load(dnsfile,None); dns=c.get('dns',{})
            if not before or dns.get('final')!=before['new']: fail('DNS已被外部修改或没有记录')
            if before['existed']: dns['final']=before['value']
            else: dns.pop('final',None)
            helper['apply'](old,c); dnsfile.unlink()
            print('已恢复原默认DNS')
        else: fail('用法: gpt-route show | recommend | probes-on [DIRECT WARP] | probes-off | policy INBOUND AI VIDEO | clear INBOUND | dns TAG | dns-reset')
if __name__=='__main__':
    try: main()
    except Exception as e:
        print('线路操作失败：'+(str(e) if isinstance(e,ValueError) else type(e).__name__),file=sys.stderr); sys.exit(1)
PY
python3 -I "$stage/network.py" selftest
python3 -I "$stage/route41.py" selftest
cat > "$stage/patch.py" <<'PY'
import pathlib,sys
src,dst=sys.argv[1:]
s=pathlib.Path(src).read_text()
def replace(old,new):
    global s
    if s.count(old)!=1: raise SystemExit('面板版本不匹配：'+old[:100])
    s=s.replace(old,new,1)
if 'def monitor_panel():' not in s or 'def shared_traffic_panel():' not in s or 'def region_payload(' not in s: raise SystemExit('需要已安装V3及地区/流量模块')
helper=r'''
def network_panel():
    try:
        x=json.loads(pathlib.Path('/var/lib/gpt-link-network/snapshot.json').read_text())
        if not 0<=time.time()-x['at']<=750: raise ValueError('stale')
    except (OSError,ValueError,KeyError,TypeError):
        return '<section><h2>AI 与网络监控</h2><p>等待首次采集或数据已过期。</p></section>'
    def ms(v): return '—' if v is None else str(v)+' ms'
    b='<section><h2>AI 与网络监控 · V4.1</h2><p>每5分钟检测；HTTP可达不代表账号可用。仅测试固定公共网址，不记录用户浏览。</p>'
    for key,label in [('host','VPS系统出口'),('direct','普通节点出站探针'),('warp','WARP指定出站探针')]:
        r=x['routes'].get(key)
        if not r:
            b+='<h3>'+label+'</h3><p>尚未启用独立探针。</p>'; continue
        b+='<h3>'+label+'</h3>'
        ip=r.get('ip')
        if ip:
            loc=' · '.join(dict.fromkeys(v for v in [ip.get('country'),ip.get('city')] if v))
            b+='<p>'+esc(loc)+' · '+esc(ip['ip'])+'<br>ASN '+esc(ip.get('asn',''))+' · '+esc(ip.get('isp',''))+'</p>'
        else: b+='<p>出口IP查询暂不可用。</p>'
        h=r['health']
        b+='<p>24小时Google HTTPS响应率：'+esc(str(h['rate'])+'%' if h['rate'] is not None else '采集中')+'（'+str(h['samples'])+'次） · 耗时波动 '+esc(ms(h['variation']))+'</p>'
        if r.get('changed_at'):
            import datetime as dt
            b+='<small>上次出口变化：'+esc(dt.datetime.fromtimestamp(r['changed_at'],dt.timezone(dt.timedelta(hours=8))).strftime('%m-%d %H:%M'))+' UTC+8</small>'
        for name,v in r['services'].items():
            cls='healthy' if v['status']=='HTTPS可达' else 'warning'
            b+='<div class="statusline"><span>'+esc(name)+'</span><span class="'+cls+'">'+esc(v['status'])+' · '+esc(ms(v['ms']))+(' · '+str(v['code']) if v['code'] else '')+'</span></div>'
            if not v['reachable']: b+='<small>DNS '+esc(ms(v['dns_ms']))+' · TCP '+esc(ms(v['tcp_ms']))+' · TLS '+esc(ms(v['tls_ms']))+'</small>'
    b+='<h3>加密DNS测试（VPS系统出口）</h3>'
    for name,v in x['dns'].items():
        b+='<div class="statusline"><span>'+esc(name)+'</span><span class="'+('healthy' if v['ok'] else 'warning')+'">'+esc(v['status'])+' · '+esc(ms(v['ms']))+'</span></div>'
    p=x['icmp']
    b+='<p>VPS到1.1.1.1：平均RTT '+esc(ms(p['avg']))+' · RTT标准差 '+esc(ms(p['jitter']))+' · ICMP丢包 '+esc(str(p['loss'])+'%' if p['loss'] is not None else '未知')+'</p>'
    b+='<small>探针不经过手机到VPS的入口链路；HTTPS耗时波动不是ICMP抖动。线路与DNS变更由管理员通过SSH显式启用，不自动更换出口。</small></section>'
    return b
'''
replace('def dashboard(s,a,csrf,msg):',helper+'\ndef dashboard(s,a,csrf,msg):')
replace("shared_traffic_panel()+monitor_panel()+'</div>'","shared_traffic_panel()+monitor_panel()+network_panel()+'</div>'")
replace("(shared_traffic_panel()+monitor_panel()).encode()","(shared_traffic_panel()+monitor_panel()+network_panel()).encode()")
replace('私人共享网络 · V3.0','私人共享网络 · V4.1')
compile(s,src,'exec')
pathlib.Path(dst).write_text(s)
print('V3增量面板补丁语法检查通过')
PY
python3 -I "$stage/patch.py" "$P" "$stage/panel.py"
cat > "$stage/network.service" <<'UNIT'
[Unit]
Description=GPT-link public service and egress health probes
After=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I /opt/gpt-link/network.py
TimeoutStartSec=150
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/gpt-link-network
UNIT
cat > "$stage/network.timer" <<'UNIT'
[Unit]
Description=GPT-link network health every five minutes
[Timer]
OnBootSec=30s
OnUnitActiveSec=300s
AccuracySec=5s
Unit=gpt-link-network.service
[Install]
WantedBy=timers.target
UNIT
cat > "$stage/gpt-network" <<'CMD'
#!/bin/bash
set -eu
case "$#" in
0) exec /usr/bin/python3 -I /opt/gpt-link/network.py show;;
1) [[ $1 == refresh && $EUID == 0 ]] || exit 2
   systemctl start gpt-link-network.service
   exec /usr/bin/python3 -I /opt/gpt-link/network.py show;;
*) exit 2;;
esac
CMD
cat > "$stage/gpt-route" <<'CMD'
#!/bin/bash
set -eu
exec /usr/bin/python3 -I /opt/gpt-link/route41.py "$@"
CMD
bash -n "$stage/gpt-network"; bash -n "$stage/gpt-route"
backup=$(mktemp -d "$D/backups/v41.XXXXXX")
cp -p "$P" "$backup/panel.py"
changed=1
install -d -m 0755 "$N"
install -m 0755 "$stage/network.py" "$D/network.py"
install -m 0755 "$stage/route41.py" "$D/route41.py"
install -m 0755 "$stage/gpt-network" /usr/local/bin/gpt-network
install -m 0755 "$stage/gpt-route" /usr/local/bin/gpt-route
install -m 0644 "$stage/network.service" /etc/systemd/system/gpt-link-network.service
install -m 0644 "$stage/network.timer" /etc/systemd/system/gpt-link-network.timer
systemctl daemon-reload
systemctl start gpt-link-network.service
runuser -u gpt-link -- /usr/bin/python3 -I "$D/network.py" show >/dev/null
install -m 0755 "$stage/panel.py" "$P"
systemctl restart gpt-link.service
systemctl start gpt-link-tunnel.service
for ((i=0;i<20;i++)); do
    [[ $(curl --noproxy '*' -fsS --max-time 2 http://127.0.0.1:8443/health 2>/dev/null || true) == ok ]] && break
    sleep 1
done
[[ $(curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:8443/health) == ok ]] || fail '面板健康检查失败'
systemctl enable --now gpt-link-network.timer
systemctl is-active --quiet gpt-link-network.timer || fail '网络采集定时器未启动'
changed=0
echo "V4.0监控与V4.1线路工具安装完成。原面板备份：$backup"
echo '默认不修改Sing-Box路由或DNS。执行 gpt-route show 查看实际标签；gpt-route probes-on 显式启用独立探针（会短暂重启Sing-Box）。'
echo '原账号、共享流量、城市标签及60秒订阅机制保留。请重新登录面板。'
/usr/local/bin/gpt-url || echo '公网未验证，请检查 gpt-status'
