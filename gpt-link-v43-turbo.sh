#!/usr/bin/env bash
# GPT-link V4.3 Turbo: single host, versioned node inventory, passive performance analysis.
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
D=/opt/gpt-link
S=/var/lib/gpt-link-turbo
P=$D/panel.py
fail(){ echo "错误：$*" >&2; exit 1; }
[[ $EUID == 0 ]] || fail '请使用root'
[[ -f $P && ! -L $P && $(stat -c %u "$P") == 0 && -d $D/backups && -f $D/policy42.py && -f $D/network.py && -x /usr/local/bin/gpt-route ]] || fail '需要现有V4.2及V4.1'
[[ $(curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:8443/health) == ok ]] || fail '原面板健康检查失败'
for f in "$S" "$D/turbo43.py" /usr/local/bin/gpt-turbo /etc/systemd/system/gpt-link-turbo.service /etc/systemd/system/gpt-link-turbo.timer; do
 [[ ! -e $f && ! -L $f ]] || fail "已有V4.3文件：$f；停止覆盖"
done
stage=$(mktemp -d "$D/.v43.XXXXXX")
changed=0
backup=
cleanup(){
 rc=$?
 trap - EXIT
 if (( changed )); then
   systemctl disable --now gpt-link-turbo.timer >/dev/null 2>&1 || true
   systemctl stop gpt-link-turbo.service || true
   install -m 0755 "$backup/panel.py" "$P" || rc=1
   rm -f "$D/turbo43.py" /usr/local/bin/gpt-turbo /etc/systemd/system/gpt-link-turbo.service /etc/systemd/system/gpt-link-turbo.timer
   rm -rf -- "$S"
   systemctl daemon-reload || rc=1
   systemctl restart gpt-link.service || rc=1
   systemctl start gpt-link-tunnel.service || rc=1
   echo '安装未完成，已尝试恢复原面板；未修改节点或内核配置。' >&2
 fi
 rm -rf -- "$stage"
 exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cat > "$stage/turbo43.py" <<'PY'
#!/usr/bin/python3
import copy, fcntl, grp, json, math, os, pathlib, re, statistics, subprocess, sys, tempfile, time, uuid
D=pathlib.Path('/var/lib/gpt-link-turbo')
N=pathlib.Path('/var/lib/gpt-link-network')
P=pathlib.Path('/var/lib/gpt-link-policy')
CFG=pathlib.Path('/opt/sing-box/config.json')
AI=('ChatGPT','Claude','Gemini','Google AI Studio')
VIDEO=('YouTube',)
THRESHOLD=50
SCHEMA=1
def load(p,default):
    try: return json.loads(p.read_text())
    except (OSError,ValueError): return default
def save(p,x,public=False):
    fd,tmp=tempfile.mkstemp(dir=p.parent)
    try:
        with os.fdopen(fd,'w') as f:
            json.dump(x,f,ensure_ascii=False,separators=(',',':')); f.write('\n'); f.flush(); os.fsync(f.fileno())
        if public: os.chown(tmp,0,grp.getgrnam('gpt-link').gr_gid)
        os.chmod(tmp,0o640 if public else 0o600); os.replace(tmp,p)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
def read(p):
    try: return pathlib.Path(p).read_text().strip()
    except OSError: return None
def command(args):
    try:
        p=subprocess.run(args,capture_output=True,text=True,timeout=8)
        return p.stdout if p.returncode==0 else ''
    except (OSError,subprocess.SubprocessError): return ''
def number(v):
    return isinstance(v,(int,float)) and not isinstance(v,bool) and math.isfinite(v) and v>=0
def interface():
    p=read('/var/lib/gpt-link-traffic/interface')
    if not p: return None
    p=p.strip()
    if re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}',p) and pathlib.Path('/sys/class/net',p).exists(): return p
    return None
def intread(p):
    v=read(p)
    return int(v) if v and v.isdigit() else None
def counters():
    s=read('/proc/net/snmp') or ''
    lines=[v.split()[1:] for v in s.splitlines() if v.startswith('Tcp:')]
    try:
        data=dict(zip(lines[-2],map(int,lines[-1])))
        return {k:data[k] for k in ('OutSegs','RetransSegs','InSegs','CurrEstab')}
    except (ValueError,IndexError,KeyError): return {}
def qdiscs(dev):
    if not dev: return []
    try: rows=json.loads(command(['tc','-j','-s','qdisc','show','dev',dev]))
    except ValueError: return []
    if not isinstance(rows,list): return []
    return [{k:r[k] for k in ('kind','handle','parent','root','backlog','qlen','drops','overlimits','requeues') if k in r} for r in rows if isinstance(r,dict)][:128]
def local():
    dev=interface()
    fields={'bbr':'tcp_congestion_control','available':'tcp_available_congestion_control','tfo':'tcp_fastopen','mtu_probing':'tcp_mtu_probing'}
    result={k:read('/proc/sys/net/ipv4/'+v) for k,v in fields.items()}
    result['default_qdisc']=read('/proc/sys/net/core/default_qdisc')
    result.update(interface=dev,mtu=intread('/sys/class/net/'+dev+'/mtu') if dev else None,queues=qdiscs(dev),tcp=counters(),boot=read('/proc/sys/kernel/random/boot_id'))
    return result
def delta(old,new,elapsed):
    if not old or old.get('boot')!=new.get('boot') or not 0<elapsed<=900: return None
    try:
        out=new['tcp']['OutSegs']-old['tcp']['OutSegs']; ret=new['tcp']['RetransSegs']-old['tcp']['RetransSegs']
        if out<0 or ret<0: return None
        return dict(out_segments=out,retrans_segments=ret,retrans_ratio=round(100*ret/out,3) if out else None,seconds=elapsed)
    except (KeyError,TypeError): return None
def pair(row,names):
    values={}
    for route in ('direct','warp'):
        tests=row.get('routes',{}).get(route,{}).get('services',{})
        vals=[]
        for name in names:
            t=tests.get(name,{})
            if t.get('status')!='HTTPS可达' or not number(t.get('ms')): return None
            vals.append(t['ms'])
        values[route]=statistics.median(vals)
    return values
def choose(rows,names,now):
    recent=[r for r in rows if 0<=now-r['at']<=1500][-3:]
    if len(recent)!=3 or any(b['at']-a['at']>750 for a,b in zip(recent,recent[1:])):
        return dict(route=None,reason='需要3轮连续、不同时间的有效双线路样本')
    pairs=[pair(r,names) for r in recent]
    if any(p is None for p in pairs): return dict(route=None,reason='至少一个服务未获得成功HTTPS响应；保持原出口')
    ds=[p['warp']-p['direct'] for p in pairs]
    vals={k:round(statistics.median(p[k] for p in pairs),1) for k in ('direct','warp')}
    route='direct' if all(x>=THRESHOLD for x in ds) else 'warp' if all(x<=-THRESHOLD for x in ds) else None
    return dict(route=route,medians=vals,reason='连续3轮差值均达到50ms' if route else '差值不足或不稳定；保持原出口')
def dns_rank(rows,now):
    rows=[r for r in rows if 0<=now-r['at']<=1500][-3:]
    if len(rows)!=3: return []
    names=set.intersection(*(set(r.get('dns',{})) for r in rows))
    result=[]
    for n in names:
        v=[r['dns'][n] for r in rows]
        if all(x.get('ok') and number(x.get('ms')) for x in v):
            result.append(dict(name=n,ms=round(statistics.median(x['ms'] for x in v),1)))
    return sorted(result,key=lambda r:r['ms'])
def inventory():
    p=D/'nodes.json'; x=load(p,None)
    if x is None:
        x=dict(schema_version=SCHEMA,local_node_id=str(uuid.uuid4()),nodes=[])
        x['nodes'].append(dict(id=x['local_node_id'],label='VPS-01',kind='local',enabled=True,transport='local'))
        save(p,x)
    if x.get('schema_version')!=SCHEMA or not isinstance(x.get('nodes'),list): raise ValueError('节点清单版本不兼容')
    return x
def sample():
    now=int(time.time())
    old=load(D/'history.json',{})
    net=load(N/'snapshot.json',{})
    rows=[r for r in old.get('rows',[]) if 0<=now-r['at']<=3600]
    if isinstance(net.get('at'),int) and 0<=now-net['at']<=750 and not any(r['at']==net['at'] for r in rows):
        rows.append(dict(at=net['at'],routes={k:dict(services=v.get('services',{})) for k,v in net.get('routes',{}).items() if k in ('direct','warp')},dns=net.get('dns',{})))
    rows=sorted(rows,key=lambda r:r['at'])[-12:]
    loc=local(); elapsed=now-old.get('at',now)
    retry=delta(old.get('local'),loc,elapsed)
    ai=choose(rows,AI,now); video=choose(rows,VIDEO,now)
    dns=dns_rank(rows,now)
    inv=inventory(); notes=[]
    kinds={r.get('kind') for r in loc['queues']}
    if loc['bbr']!='bbr': notes.append('当前默认拥塞算法不是BBR；本模块不修改')
    if not kinds: notes.append('未读取实际网卡队列；请检查 tc')
    elif not kinds.intersection({'fq','fq_codel','cake'}): notes.append('实际队列未发现fq/fq_codel/cake；需要按网卡结构评估，避免直接替换')
    if retry and retry['out_segments']>=1000 and retry['retrans_ratio'] is not None and retry['retrans_ratio']>2:
        notes.append('本机TCP重传比例偏高；先排查拥塞、丢包与MTU，不盲目调整')
    if loc['mtu_probing']=='0': notes.append('TCP黑洞MTU探测未启用；仅确认PMTU黑洞后考虑调整')
    if not rows or not rows[-1].get('routes',{}).get('direct') or not rows[-1].get('routes',{}).get('warp'):
        notes.append('独立双线路探针未就绪；请先检查gpt-route show')
    state=dict(schema_version=SCHEMA,node_id=inv['local_node_id'],at=now,mode='recommend',local={k:v for k,v in loc.items() if k not in ('boot',)},retrans=retry,ai=ai,video=video,dns=dns,notes=notes,samples=len(rows),source_at=rows[-1]['at'] if rows else None,node_count=sum(bool(n.get('enabled')) for n in inv['nodes']))
    save(D/'history.json',dict(at=now,local=loc,rows=rows)); save(D/'snapshot.json',state,True)
    return state
def guard_ok():
    # Never insert rules ahead of the existing V4.2 access guard.
    st=load(P/'state.json',{}); cfg=load(CFG,{})
    rr=cfg.get('route',{}).get('rules',[]); sets=cfg.get('route',{}).get('rule_set',[])
    wanted=st.get('installed_rules',[]); specs=st.get('installed_sets',[])
    if not wanted: return not any(x.get('tag') in ('gptlink-v42-allow','gptlink-v42-deny') for x in sets)
    return rr[:len(wanted)]==wanted and all(x in sets for x in specs)
def apply(tag):
    if not re.fullmatch(r'(?:vless-(?:reality|grpcr)|trojan-reality|vmess-ws)(?:-warp)?',tag): raise ValueError('节点标签无效')
    if not guard_ok(): raise ValueError('V4.2规则状态不一致；拒绝修改')
    x=load(D/'snapshot.json',{}); now=time.time()
    if not 0<=now-x.get('at',0)<=450 or not 0<=now-(x.get('source_at') or 0)<=750: raise ValueError('测速结果过期')
    a=x['ai']['route']; v=x['video']['route']
    # Do not change either service unless both have robust recommendations.
    if not a or not v: raise ValueError('AI与视频均需有明确建议；保持原出口')
    pr=load(N/'probes.json',{})
    cfg=load(CFG,{})
    for route in (a,v):
        p=pr.get(route,{})
        probe='gptlink-probe-'+route
        if not any(i.get('tag')==probe and i.get('listen')=='127.0.0.1' and i.get('listen_port')==p.get('port') for i in cfg.get('inbounds',[])): raise ValueError('探针配置不一致')
        if not any(r.get('inbound')==[probe] and r.get('outbound')==p.get('outbound') for r in cfg.get('route',{}).get('rules',[])): raise ValueError('探针出口不一致')
    print('将只修改指定入站的AI/视频分流；会短暂重启Sing-Box并可能中断长连接。')
    print('节点：'+tag+'；AI：'+a+'；视频：'+v)
    if input('确认执行？输入 YES：')!='YES': return
    subprocess.run(['/usr/local/bin/gpt-route','policy',tag,pr[a]['outbound'],pr[v]['outbound']],check=True)
def selftest():
    def row(t,d,w):
        return dict(at=t,routes={k:dict(services={n:dict(status='HTTPS可达',ms=z) for n in AI+VIDEO}) for k,z in [('direct',d),('warp',w)]},dns={})
    rows=[row(100,100,180),row(400,110,185),row(700,105,170)]
    assert choose(rows,AI,700)['route']=='direct'
    assert choose(rows[:2],AI,700)['route'] is None
    assert choose([row(100,100,180),row(400,110,120),row(700,105,170)],AI,700)['route'] is None
    assert choose(rows,AI,3000)['route'] is None
    assert choose([row(100,200,100),row(400,210,110),row(700,205,100)],AI,700)['route']=='warp'
    assert delta(dict(boot='a',tcp=dict(OutSegs=100,RetransSegs=2)),dict(boot='b'),30) is None
    print('连续采样、切换阈值、过期保护及重启计数自检通过')
def main():
    args=sys.argv[1:]
    if args==['selftest']: selftest(); return
    if os.geteuid()!=0: raise ValueError('需要root')
    with (D/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if args==['sample']: sample()
        elif args in ([],['show']): print(json.dumps(load(D/'snapshot.json',{}),ensure_ascii=False,indent=2))
        elif args==['nodes']: print(json.dumps(inventory(),ensure_ascii=False,indent=2))
        elif len(args)==2 and args[0]=='apply': apply(args[1])
        else: raise ValueError('gpt-turbo show | refresh | nodes | apply INBOUND')
if __name__=='__main__':
    try: main()
    except Exception as e:
        print('V4.3操作失败：'+(str(e) if isinstance(e,ValueError) else type(e).__name__),file=sys.stderr); sys.exit(1)
PY
# Remove any ambiguity about Python syntax before installation.
python3 -I "$stage/turbo43.py" selftest
cat > "$stage/patch.py" <<'PY'
import pathlib,sys
src,dst=sys.argv[1:]
s=pathlib.Path(src).read_text()
def replace(a,b):
    global s
    if s.count(a)!=1: raise SystemExit('面板版本不匹配：'+a[:90])
    s=s.replace(a,b,1)
helper=r'''
def turbo_panel(a):
    if a['role']!='super': return ''
    try:
        x=json.loads(pathlib.Path('/var/lib/gpt-link-turbo/snapshot.json').read_text())
        if not 0<=time.time()-x['at']<=450: raise ValueError('stale')
    except (OSError,ValueError,KeyError,TypeError):
        return '<section><h2>V4.3 Turbo</h2><p>性能数据暂不可用。</p></section>'
    l=x['local']
    b='<section><h2>V4.3 Turbo · 性能中心</h2><p>单节点运行 · 复用V4.1测速 · 不主动更改线路或内核</p>'
    b+='<div class="metric-grid">'
    for n,v in [('启用节点',x['node_count']),('拥塞控制',l.get('bbr') or '未知'),('MTU',l.get('mtu') or '未知'),('队列',', '.join(sorted({r.get('kind','未知') for r in l['queues']})) or '未知')]:
        b+='<div class="metric"><small>'+esc(n)+'</small><strong>'+esc(v)+'</strong></div>'
    b+='</div>'
    for n,k in [('AI出站','ai'),('视频出站','video')]:
        r=x[k]; b+='<p>'+n+'：'+esc(r.get('route') or '保持现状')+' · '+esc(r['reason'])+'</p>'
        if r.get('medians'): b+='<small>普通 '+esc(r['medians']['direct'])+' ms / WARP '+esc(r['medians']['warp'])+' ms（VPS侧HTTPS）</small>'
    b+='<h3>DNS测试</h3>'
    for r in x['dns']: b+='<p>'+esc(r['name'])+' · '+esc(r['ms'])+' ms</p>'
    if not x['dns']: b+='<p>等待连续有效样本</p>'
    if x['retrans'] and x['retrans'].get('retrans_ratio') is not None:
        b+='<p>本机TCP重传 / 发出段数（粗略比例）：'+esc(x['retrans']['retrans_ratio'])+'%</p>'
    for n in x['notes']: b+='<p>'+esc(n)+'</p>'
    b+='<small>VPS侧测速不等于手机端节点延迟。无新增公网接口。SSH：gpt-turbo show / nodes / refresh；线路调整需确认。</small></section>'
    return b
'''
replace('def dashboard(s,a,csrf,msg):',helper+'\ndef dashboard(s,a,csrf,msg):')
replace("shared_traffic_panel()+monitor_panel()+network_panel()+policy_panel(a)+'</div>'","shared_traffic_panel()+monitor_panel()+network_panel()+policy_panel(a)+turbo_panel(a)+'</div>'")
replace("(shared_traffic_panel()+monitor_panel()+network_panel()+policy_panel(a)).encode()","(shared_traffic_panel()+monitor_panel()+network_panel()+policy_panel(a)+turbo_panel(a)).encode()")
replace('私人共享网络 · V4.2','私人共享网络 · V4.3 Turbo')
compile(s,src,'exec')
pathlib.Path(dst).write_text(s)
PY
python3 -I "$stage/patch.py" "$P" "$stage/panel.py"
cat > "$stage/turbo.service" <<'UNIT'
[Unit]
Description=GPT-link V4.3 passive performance sampler
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I /opt/gpt-link/turbo43.py sample
TimeoutStartSec=35
UMask=0077
Nice=15
CPUQuota=10%
MemoryMax=96M
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/gpt-link-turbo
UNIT
cat > "$stage/turbo.timer" <<'UNIT'
[Unit]
Description=GPT-link passive performance sampling
[Timer]
OnBootSec=90s
OnUnitActiveSec=180s
AccuracySec=10s
Unit=gpt-link-turbo.service
[Install]
WantedBy=timers.target
UNIT
cat > "$stage/gpt-turbo" <<'CMD'
#!/bin/bash
set -eu
if [[ $# == 1 && $1 == refresh ]]; then
  systemctl start gpt-link-turbo.service
  exec /usr/bin/python3 -I /opt/gpt-link/turbo43.py show
fi
exec /usr/bin/python3 -I /opt/gpt-link/turbo43.py "$@"
CMD
bash -n "$stage/gpt-turbo"
backup=$(mktemp -d "$D/backups/v43.XXXXXX")
cp -p "$P" "$backup/panel.py"
changed=1
install -d -o root -g gpt-link -m 0750 "$S"
install -m 0755 "$stage/turbo43.py" "$D/turbo43.py"
install -m 0755 "$stage/gpt-turbo" /usr/local/bin/gpt-turbo
install -m 0644 "$stage/turbo.service" /etc/systemd/system/gpt-link-turbo.service
install -m 0644 "$stage/turbo.timer" /etc/systemd/system/gpt-link-turbo.timer
python3 -I "$D/turbo43.py" sample
runuser -u gpt-link -- test -r "$S/snapshot.json"
systemctl daemon-reload
install -m 0755 "$stage/panel.py" "$P"
systemctl restart gpt-link.service
systemctl start gpt-link-tunnel.service
for ((i=0;i<20;i++)); do
 [[ $(curl --noproxy '*' -fsS --max-time 2 http://127.0.0.1:8443/health 2>/dev/null || true) == ok ]] && break
 sleep 1
done
[[ $(curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:8443/health 2>/dev/null || true) == ok ]] || fail '升级后面板健康检查失败'
systemctl enable --now gpt-link-turbo.timer
systemctl is-active --quiet gpt-link-turbo.timer || fail '定时器未启动'
changed=0
echo "GPT-link V4.3 Turbo安装完成；原面板备份：$backup"
echo '没有修改BBR、DNS、MTU、网卡队列、Sing-Box或V4.2访问规则。'
echo 'gpt-turbo show 查看性能，gpt-turbo nodes 查看版本化节点清单；gpt-turbo apply INBOUND 可在测速满足条件后确认应用指定入站分流。'
/usr/local/bin/gpt-url || true
