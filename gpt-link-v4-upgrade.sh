#!/usr/bin/env bash
# GPT-link V4.0 read-only network monitoring + V4.1 policy readiness.
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
D=/opt/gpt-link
N=/var/lib/gpt-link-network
P=$D/panel.py
fail(){ printf '错误：%s\n' "$*" >&2; exit 1; }
[[ $EUID == 0 ]] || fail '请使用 root。'
[[ -f $P && ! -L $P && $(stat -c %u "$P") == 0 && -d $D/backups ]] || fail '原面板不存在。'
[[ -f /var/lib/gpt-link-monitor/snapshot.json && -f /var/lib/gpt-link-traffic/snapshot.json ]] || fail '请先安装V3及共享流量模块。'
[[ $(curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:8443/health) == ok ]] || fail '本地面板未就绪。'
for f in "$N" "$D/network.py" /usr/local/bin/gpt-network /etc/systemd/system/gpt-link-network.service /etc/systemd/system/gpt-link-network.timer; do
  [[ ! -e $f && ! -L $f ]] || fail "已有网络模块：$f，停止覆盖。"
done
stage=$(mktemp -d "$D/.v4-stage.XXXXXX")
backup=
changed=0
cleanup(){
  rc=$?
  trap - EXIT
  if (( changed )); then
    echo '升级失败，恢复原面板；不修改 Sing-Box 配置。' >&2
    systemctl disable --now gpt-link-network.timer >/dev/null 2>&1 || true
    systemctl stop gpt-link-network.service || true
    install -m 0755 "$backup/panel.py" "$P" || rc=1
    rm -f "$D/network.py" /usr/local/bin/gpt-network /etc/systemd/system/gpt-link-network.service /etc/systemd/system/gpt-link-network.timer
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
import concurrent.futures, fcntl, ipaddress, json, os, pathlib, re, subprocess, sys, tempfile, time
D=pathlib.Path('/var/lib/gpt-link-network')
TARGETS={'Google':'https://www.google.com/generate_204','YouTube':'https://www.youtube.com/','Gemini':'https://gemini.google.com/','Claude':'https://claude.ai/','ChatGPT':'https://chatgpt.com/','Google AI Studio':'https://aistudio.google.com/','GitHub':'https://github.com/','Hugging Face':'https://huggingface.co/'}
DNS={'Cloudflare DoH':'https://cloudflare-dns.com/dns-query?name=example.com&type=A','Google DoH':'https://dns.google/resolve?name=example.com&type=A','Quad9 DoH':'https://dns.quad9.net/dns-query?name=example.com&type=A'}
FMT='%{http_code}\t%{time_namelookup}\t%{time_connect}\t%{time_appconnect}\t%{time_starttransfer}\t%{time_total}'
def load(p,default=None):
    try: return json.loads(pathlib.Path(p).read_text())
    except (OSError,ValueError): return default
def write(p,x,mode=0o644):
    fd,tmp=tempfile.mkstemp(dir=p.parent)
    try:
        with os.fdopen(fd,'w') as f:
            json.dump(x,f,ensure_ascii=False,separators=(',',':')); f.flush(); os.fsync(f.fileno())
        os.chmod(tmp,mode); os.replace(tmp,p)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
def classify(rc,http):
    if rc==0 and 200<=http<400: return 'reachable'
    if http in (401,403,429,451) and rc==0: return 'restricted'
    if http>=500 and rc==0: return 'server_error'
    if http>=400 and rc==0: return 'http_error'
    return {5:'proxy_dns',6:'dns',7:'tcp',28:'timeout',35:'tls',60:'certificate'}.get(rc,'network_error')
def curl(url,port=None,body=False):
    args=['/usr/bin/curl','-q','--silent','--show-error','--connect-timeout','5','--max-time','10','--proto','=https','--max-filesize','65536','--output','-' if body else '/dev/null']
    if port is None: args+=['--noproxy','*']
    else: args+=['--noproxy','','--proxy','socks5h://127.0.0.1:'+str(port)]
    if body: args+=['-H','Accept: application/dns-json, application/json']
    else: args+=['--head','--write-out',FMT]
    try:
        r=subprocess.run(args+[url],capture_output=True,text=True,timeout=12,env=dict(PATH='/usr/bin:/bin',LANG='C',LC_ALL='C'))
    except (OSError,subprocess.TimeoutExpired): return None
    return r
def probe(url,port=None):
    r=curl(url,port)
    if r is None: return dict(state='timeout',http=0,ms=None)
    try:
        h,d,c,t,f,z=r.stdout.strip().split('\t')
        h=int(h); d,c,t,f,z=map(float,(d,c,t,f,z))
        ms=lambda v: round(max(0,v)*1000)
        return dict(state=classify(r.returncode,h),http=h,ms=ms(z),dns_ms=ms(d) if port is None and c>0 else None,tcp_ms=ms(c-d) if port is None and c>0 else None,tls_ms=ms(t-c) if port is None and t>0 else None,ttfb_ms=ms(f) if f>0 else None)
    except (ValueError,TypeError): return dict(state=classify(r.returncode,0),http=0,ms=None)
def doh(url):
    start=time.monotonic(); r=curl(url,body=True)
    try:
        x=json.loads(r.stdout)
        ok=r.returncode==0 and x.get('Status')==0 and any(a.get('type')==1 for a in x.get('Answer',[]))
    except (AttributeError,ValueError,TypeError): ok=False
    return dict(ok=ok,ms=round((time.monotonic()-start)*1000))
def exitip(port=None):
    r=curl('https://ipwho.is/?fields=success,ip,country,city,connection',port,True)
    try:
        x=json.loads(r.stdout)
        ip=str(ipaddress.ip_address(x['ip']))
        if r.returncode!=0 or x.get('success') is not True or not ipaddress.ip_address(ip).is_global: return None
        c=x.get('connection') or {}
        clean=lambda v: str(v)[:100] if isinstance(v,(str,int)) else ''
        return dict(ip=ip,country=clean(x.get('country')),city=clean(x.get('city')),asn=clean(c.get('asn')),isp=clean(c.get('isp')))
    except (AttributeError,ValueError,KeyError,TypeError): return None
def test_path(port=None):
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        results=dict(zip(TARGETS,pool.map(lambda url:probe(url,port),TARGETS.values())))
        ip=pool.submit(exitip,port).result()
    return dict(targets=results,exit=ip)
def route_info():
    # Only sanitized topology metadata; no credentials, addresses or rules exported.
    cfg=load('/opt/sing-box/config.json')
    if not isinstance(cfg,dict): return dict(available=False)
    types=lambda items: sorted(set(str(x.get('type','unknown'))[:32] for x in items if isinstance(x,dict)))
    return dict(available=True,outbound_types=types(cfg.get('outbounds',[])),endpoint_types=types(cfg.get('endpoints',[])),route_rules=len((cfg.get('route') or {}).get('rules',[])),dns_servers=len((cfg.get('dns') or {}).get('servers',[])))
def selftest():
    assert classify(0,204)=='reachable'
    assert classify(0,403)=='restricted'
    assert classify(0,503)=='server_error'
    assert classify(6,0)=='dns'
    assert classify(60,0)=='certificate'
    assert classify(28,0)=='timeout'
    print('HTTP、DNS、TCP、TLS 诊断分类自检通过。')
def main():
    args=sys.argv[1:]
    if args==['selftest']: selftest(); return
    if args in (['show'],['ai'],['dns'],['ip'],['route']):
        x=load(D/'snapshot.json')
        if x is None: raise SystemExit('尚未获得网络检测数据')
        if args==['ai']: x={k:v['targets'] for k,v in x['paths'].items()}
        elif args==['dns']: x=x['dns']
        elif args==['ip']: x={k:v['exit'] for k,v in x['paths'].items()}
        elif args==['route']: x=x['route']
        print(json.dumps(x,ensure_ascii=False,indent=2)); return
    if args: raise SystemExit('支持 show / ai / dns / ip / route')
    with (D/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        old=load(D/'snapshot.json',{})
        paths={'direct':test_path()}
        # Optional root-configured local SOCKS endpoint. It must be independently
        # verified to route through WARP; never discover or open a proxy port.
        portfile=D/'warp-socks-port'
        if portfile.is_file():
            v=portfile.read_text().strip()
            if re.fullmatch(r'[0-9]{1,5}',v) and 1<=int(v)<=65535:
                paths['warp_test']=test_path(int(v))
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            dns=dict(zip(DNS,pool.map(doh,DNS.values())))
        now=int(time.time())
        history=old.get('history',{})
        for k,path in paths.items():
            former=old.get('paths',{}).get(k,{}).get('exit')
            if former and path['exit'] and former['ip']!=path['exit']['ip']:
                path['changed']=now
            else: path['changed']=old.get('paths',{}).get(k,{}).get('changed')
            healthy=sum(r['state']=='reachable' for r in path['targets'].values())
            observed=len(path['targets'])
            h=[r for r in history.get(k,[]) if r['at']>=now-86400]
            h.append(dict(at=now,ok=healthy,total=observed))
            history[k]=h[-300:]
        x=dict(at=now,paths=paths,dns=dns,route=route_info(),history=history)
        write(D/'snapshot.json',x)
if __name__=='__main__': main()
PY
python3 -I "$stage/network.py" selftest
cat > "$stage/patch.py" <<'PY'
import pathlib,sys
src,dst=sys.argv[1:]; s=pathlib.Path(src).read_text()
def replace(a,b):
    global s
    if s.count(a)!=1: raise SystemExit('V3 面板版本不匹配：'+a[:80])
    s=s.replace(a,b,1)
helper=r'''
def network_panel():
    try:
        x=json.loads(pathlib.Path('/var/lib/gpt-link-network/snapshot.json').read_text())
        if not 0<=time.time()-x['at']<=720: raise ValueError('stale')
    except (OSError,ValueError,KeyError,TypeError):
        return '<section><h2>AI 与网络服务检测</h2><p>等待首次检测或数据已过期。</p></section>'
    labels={'reachable':'HTTPS 可达','restricted':'HTTP 拒绝/限流','server_error':'网站返回错误','http_error':'HTTP 错误','proxy_dns':'代理解析异常','dns':'DNS 失败','tcp':'TCP 失败','tls':'TLS 异常','certificate':'证书验证失败','timeout':'超时','network_error':'网络异常'}
    b='<section><h2>AI 与网络服务检测</h2><p>每5分钟主动检测，不记录用户浏览内容。</p>'
    for key,path in x['paths'].items():
        b+='<h3>'+('服务器系统出口（非节点端到端测试）' if key=='direct' else '已配置本地 SOCKS 测试出口（请核实 WARP 路由）')+'</h3>'
        e=path.get('exit')
        if e: b+='<p>'+esc(e['country']+' '+e['city'])+' · ASN '+esc(e['asn'])+' · '+esc(e['isp'])+'</p>'
        else: b+='<p>出口位置暂不可用</p>'
        if path.get('changed'): b+='<p class="error">检测到出口 IP 变化；不自动切换。</p>'
        hist=x.get('history',{}).get(key,[]); total=sum(h['total'] for h in hist)
        if total: b+='<small>近24小时已采集探测 HTTPS 成功率 '+esc(f"{100*sum(h['ok'] for h in hist)/total:.1f}%")+'（非线路可用率）</small>'
        for name,r in path['targets'].items():
            v=r['state']; ms=r.get('ms')
            b+='<div class="statusline"><span>'+esc(name)+'</span><span class="'+('healthy' if v=='reachable' else 'warning')+'">'+esc(labels.get(v,v))+' '+(esc(str(ms)+' ms') if ms is not None else '')+'</span></div>'
            if key=='direct' and r.get('tcp_ms') is not None:
                b+='<small>DNS '+esc(str(r['dns_ms']))+' ms · TCP '+esc(str(r['tcp_ms']))+' ms · TLS '+esc(str(r['tls_ms']))+' ms · HTTP '+esc(str(r['http']))+'</small>'
    if 'warp_test' not in x['paths']: b+='<p>WARP：独立测试入口尚未配置，未测量。</p>'
    b+='<h3>加密 DNS 测试</h3>'
    for name,r in x['dns'].items():
        b+='<div class="statusline"><span>'+esc(name)+'</span><span class="'+('healthy' if r['ok'] else 'warning')+'">'+('可解析' if r['ok'] else '未通过')+' · '+esc(str(r['ms']))+' ms</span></div>'
    b+='<h3>V4.1 线路策略建议</h3><p>AI：固定健康出口；视频：优先实测吞吐量；网页：优先低延迟。当前只读检测，原路由和 DNS 配置未修改。</p>'
    good=[(r['ms'],name) for name,r in x['dns'].items() if r['ok']]
    if good: b+='<p>本次响应较快的 DoH：'+esc(min(good)[1])+'（仅建议）</p>'
    b+='<small>HTTPS 可达不代表账号可登录、地区合规或功能可用。检测耗时不是客户端延迟，也不是 ICMP 丢包率。</small></section>'
    return b
'''
replace('def monitor_panel():',helper+'\ndef monitor_panel():')
if s.count('shared_traffic_panel()+monitor_panel()')!=2: raise SystemExit('监控插入点不匹配')
s=s.replace('shared_traffic_panel()+monitor_panel()','shared_traffic_panel()+monitor_panel()+network_panel()')
replace('私人共享网络 · V3.0','私人共享网络 · V4.0 / V4.1 策略预览')
assert "self.headers.get('Origin')!=origin()" in s and "hmac.compare_digest(csrf,f.get('csrf',''))" in s
compile(s,src,'exec'); pathlib.Path(dst).write_text(s)
PY
python3 -I "$stage/patch.py" "$P" "$stage/panel.py"
cat > "$stage/network.service" <<'UNIT'
[Unit]
Description=GPT-link read-only network diagnostics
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
Description=GPT-link network probes every five minutes
[Timer]
OnBootSec=30s
OnUnitActiveSec=5min
AccuracySec=5s
Unit=gpt-link-network.service
[Install]
WantedBy=timers.target
UNIT
cat > "$stage/gpt-network" <<'CMD'
#!/bin/bash
set -eu
exec /usr/bin/python3 -I /opt/gpt-link/network.py "${1:-show}"
CMD
bash -n "$stage/gpt-network"
backup=$(mktemp -d "$D/backups/v4.XXXXXX")
cp -p "$P" "$backup/panel.py"
changed=1
install -d -m 0755 "$N"
install -m 0755 "$stage/network.py" "$D/network.py"
install -m 0755 "$stage/gpt-network" /usr/local/bin/gpt-network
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
[[ $(curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:8443/health) == ok ]] || fail '面板健康检查失败。'
url=$(cat /run/gpt-link-tunnel/url)
[[ $url =~ ^https://[a-z0-9-]+\.ngrok-free\.(dev|app)$ ]] || fail '固定域名尚未就绪。'
host=$(printf '%s' "$url" | cut -c9-)
body=$(curl --noproxy '*' -fsS --max-time 5 -H "Host: $host" http://127.0.0.1:8443/admin/)
[[ $body == *'V4.0'* ]] || fail '新版页面未生效。'
code=$(curl --noproxy '*' -sS --max-time 5 -o /dev/null -w '%{http_code}' -H "Host: $host" http://127.0.0.1:8443/monitor)
[[ $code == 403 ]] || fail '监控认证失败。'
systemctl enable --now gpt-link-network.timer
systemctl is-active --quiet gpt-link-network.timer || fail '网络检测定时器未运行。'
changed=0
echo "V4.0 已安装；V4.1 策略建议已加入，实际路由未修改。备份：$backup"
echo '原账号、流量、地区标签、60秒订阅保留。重新登录即可查看。'
/usr/local/bin/gpt-url || echo '公网暂未验证，请检查 gpt-status。'
