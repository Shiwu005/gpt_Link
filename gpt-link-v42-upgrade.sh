#!/usr/bin/env bash
# GPT-link V4.2 autonomous domain policy. Install in observation mode.
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
D=/opt/gpt-link
S=/var/lib/gpt-link-policy
P=$D/panel.py
fail(){ echo "错误：$*" >&2; exit 1; }
[[ $EUID == 0 ]] || fail '请使用 root'
[[ -f $P && ! -L $P && $(stat -c %u "$P") == 0 && -f $D/node.py && -d $D/backups ]] || fail '未找到现有面板'
[[ $(curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:8443/health) == ok ]] || fail '原面板健康检查失败'
for f in "$S" "$D/policy42.py" /usr/local/bin/gpt-policy /etc/systemd/system/gpt-link-policy.service /etc/systemd/system/gpt-link-policy.timer; do
 [[ ! -e $f && ! -L $f ]] || fail "已有V4.2文件：$f；停止覆盖"
done
stage=$(mktemp -d "$D/.v42-stage.XXXXXX")
backup=
changed=0
cleanup(){
 rc=$?; trap - EXIT
 if (( changed )); then
   echo '安装失败，恢复原面板。' >&2
   systemctl disable --now gpt-link-policy.timer >/dev/null 2>&1 || true
   systemctl stop gpt-link-policy.service || true
   install -m 0755 "$backup/panel.py" "$P" || rc=1
   rm -f "$D/policy42.py" /usr/local/bin/gpt-policy /etc/systemd/system/gpt-link-policy.service /etc/systemd/system/gpt-link-policy.timer
   # Retain private state for diagnosis; no node configuration is changed by install.
   systemctl daemon-reload || rc=1
   systemctl restart gpt-link.service || rc=1
   systemctl start gpt-link-tunnel.service || rc=1
 fi
 rm -rf "$stage"; exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cat > "$stage/policy42.py" <<'PY'
#!/usr/bin/python3
import collections, datetime as dt, fcntl, getpass, grp, ipaddress, json, os, pathlib, re, resource, runpy, subprocess, sys, tempfile, time
from urllib.parse import urlencode, urlsplit
D=pathlib.Path('/var/lib/gpt-link-policy')
ROOT=pathlib.Path('/opt/gpt-link')
CFG=pathlib.Path('/opt/sing-box/config.json')
ALLOW=D/'allow.json'; DENY=D/'deny.json'
ATAG='gptlink-v42-allow'; DTAG='gptlink-v42-deny'
TZ=dt.timezone(dt.timedelta(hours=8))
DAY=100_000_000; MONTH=3_000_000_000; RESERVE=524288; CAP=131072
# Deliberately limited initial domains; public hosting suffixes are not granted wholesale.
SUFFIX=set('chatgpt.com openai.com oaistatic.com oaiusercontent.com claude.ai anthropic.com claude.com google.com gstatic.com youtube.com youtu.be googlevideo.com ytimg.com googleusercontent.com github.com githubassets.com gitlab.com huggingface.co hf.co perplexity.ai runwayml.com meshy.ai tripo3d.ai luma.ai pika.art elevenlabs.io suno.com midjourney.com leonardo.ai cursor.com cursor.sh windsurf.com modelcontextprotocol.io agentskills.io smithery.ai context7.com npmjs.com npmjs.org pypi.org pythonhosted.org canva.com figma.com notion.so notion.com vultr.com namecheap.com ngrok.com cloudflare.com mistral.ai openrouter.ai replicate.com claudeusercontent.com runway.com lumalabs.ai sora.com klingai.com kling.ai krea.ai ideogram.ai elevenlabs.io tripo3d.ai groq.com cohere.ai ollama.com'.split())
EXACT=set('api.github.com raw.githubusercontent.com objects.githubusercontent.com release-assets.githubusercontent.com avatars.githubusercontent.com api.openai.com accounts.google.com www.googleapis.com generativelanguage.googleapis.com youtubei.googleapis.com oauth2.googleapis.com fonts.googleapis.com storage.googleapis.com aistudio.google.com ai.google.dev console.cloud.google.com console.aws.amazon.com portal.azure.com challenges.cloudflare.com cdn.auth0.com api.stripe.com js.stripe.com registry.modelcontextprotocol.io static.modelcontextprotocol.io registry.npmjs.org gemini.google.com gemini.gstatic.com notebooklm.google.com notebooklm-pa.googleapis.com aiplatform.googleapis.com ai.google.dev console.aws.amazon.com login.microsoftonline.com dashboard.ngrok.com dash.cloudflare.com files.pythonhosted.org checkout.stripe.com'.split())
# Do not grant generic user-hosted endpoints automatically. Some explicitly allowed
# platforms themselves host user content; domain filtering cannot police that content.
SHARED=set('ngrok-free.app ngrok-free.dev ngrok.io trycloudflare.com workers.dev pages.dev vercel.app netlify.app github.io appspot.com web.app firebaseapp.com onrender.com railway.app fly.dev duckdns.org nip.io sslip.io amazonaws.com azurewebsites.net blob.core.windows.net cloudfront.net r2.dev githubusercontent.com'.split())
BLOCK=set('dns.google cloudflare-dns.com dns.quad9.net dns.adguard.com'.split())
# Block known generic user hosting and forwarding hosts even under seeded suffixes.
BLOCK_SUFFIX=set('sites.google.com translate.goog translate.google.com github.io github.dev ngrok-free.dev ngrok-free.app ngrok.app ngrok.io trycloudflare.com workers.dev pages.dev vercel.app netlify.app appspot.com web.app firebaseapp.com cloudfront.net hf.space'.split())
BAD_IDS={67,125,133,99,68,80,187,83,117,131,188,134,151,153,175,176,178,191,170,126,128,169,177,192}
TAG_RE=re.compile(r'(?:vless-(?:reality|grpcr)|trojan-reality|vmess-ws)(?:-warp)?\Z')
def domain(s):
    if not isinstance(s,str) or len(s)>253: return None
    try: s=s.rstrip('.').encode('idna').decode('ascii').lower()
    except UnicodeError: return None
    if not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?',s): return None
    if s.endswith(('.local','.internal','.localhost','.invalid','.test','.example','.onion','.home.arpa')): return None
    try: ipaddress.ip_address(s); return None
    except ValueError: return s
def within(d,ss): return any(d==s or d.endswith('.'+s) for s in ss)
def seed(d): return not within(d,BLOCK_SUFFIX) and (d in EXACT or within(d,SUFFIX))
def load(p,default):
    if not p.exists(): return default
    return json.loads(p.read_text())
def atomic(p,x,mode=0o600,group=None):
    fd,tmp=tempfile.mkstemp(dir=p.parent)
    try:
        with os.fdopen(fd,'w') as f:
            json.dump(x,f,ensure_ascii=False,separators=(',',':')); f.flush(); os.fsync(f.fileno())
        os.chmod(tmp,mode)
        if group is not None: os.chown(tmp,0,group)
        os.replace(tmp,p)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
def cycle(now):
    d=dt.datetime.fromtimestamp(now,TZ).date()
    if d.day>=16: return d.replace(day=16).isoformat()
    return (d.replace(day=1)-dt.timedelta(days=1)).replace(day=16).isoformat()
def day(now): return dt.datetime.fromtimestamp(now,TZ).date().isoformat()
def budget(st,now):
    b=st.setdefault('budget',{})
    if b.get('cycle')!=cycle(now): b.update(cycle=cycle(now),month=0)
    if b.get('day')!=day(now): b.update(day=day(now),today=0)
    return b
def reserve(st):
    b=budget(st,int(time.time()))
    if b['today']+RESERVE>DAY or b['month']+RESERVE>MONTH: raise RuntimeError('budget')
    b['today']+=RESERVE; b['month']+=RESERVE
    atomic(D/'state.json',st)
def get(st,url,token=None):
    # All caller URLs have fixed trusted origins. No redirects or arbitrary site crawling.
    if urlsplit(url).scheme!='https' or urlsplit(url).hostname not in ('raw.githubusercontent.com','registry.modelcontextprotocol.io','api.cloudflare.com','safebrowsing.googleapis.com'): raise ValueError('source')
    reserve(st)
    # Secrets are supplied via stdin, not argv or journal.
    if any(c in url for c in '"\\\r\n') or token and not re.fullmatch(r'[A-Za-z0-9_-]{15,256}',token): raise ValueError('invalid credential')
    config='url = "'+url+'"\n'
    if token: config+='header = "Authorization: Bearer '+token+'"\n'
    def limits(): resource.setrlimit(resource.RLIMIT_FSIZE,(CAP,CAP))
    with tempfile.TemporaryFile() as out:
        p=subprocess.run(['/usr/bin/curl','-q','--config','-','--noproxy','*','--proxy','','--proto','=https','--fail','--silent','--connect-timeout','4','--max-time','8','--limit-rate','32K','--max-filesize',str(CAP)],input=config.encode(),stdout=out,stderr=subprocess.DEVNULL,timeout=10,preexec_fn=limits)
        if p.returncode: raise RuntimeError('source unavailable')
        out.seek(0); return out.read(CAP+1)
def busy():
    try:
        x=load(pathlib.Path('/var/lib/gpt-link-monitor/snapshot.json'),{})
        if 0<=time.time()-x['at']<=150:
            return (x.get('cpu') or 0)>=75 or (x.get('up') or 0)+(x.get('down') or 0)>=5_000_000
    except (OSError,ValueError,KeyError,TypeError): pass
    return os.getloadavg()[0]>max(1,os.cpu_count() or 1)*0.8
def add_candidate(st,d,source,now):
    if not d or seed(d) or within(d,SHARED|BLOCK|BLOCK_SUFFIX): return
    c=st.setdefault('candidates',{})
    if d not in c and len(c)>=4000: return
    x=c.setdefault(d,{'sources':{},'seen':now})
    x['sources'][source]=now; x['seen']=now
def discover(st,now):
    if now-st.get('discovery_at',0)<21600: return
    st['discovery_at']=now
    # Public community list is only a discovery hint, never an authorization.
    try:
        base='https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/'
        queue=st.get('community_queue') or ['category-ai-!cn','category-ai-cn']; done=set()
        # Bound each batch, continue unfinished includes next discovery cycle.
        while queue and len(done)<12:
            name=queue.pop(0)
            if name in done or not re.fullmatch('[a-z0-9!_-]{1,80}',name): continue
            done.add(name)
            raw=get(st,base+name).decode()
            for line in raw.splitlines():
                line=line.split('#',1)[0].strip()
                if not line: continue
                if line.startswith('include:'):
                    queue.append(line[8:].split()[0]); continue
                v=line.split()[0]
                if v.startswith('full:'): v=v[5:]
                elif ':' in v: continue
                add_candidate(st,domain(v),'community',now)
        st['community_queue']=queue[:80]
        st['community']='ok'
    except Exception: st['community']='unavailable'
    try:
        raw=get(st,'https://raw.githubusercontent.com/nullgen-inc/ai-blocklist/main/lists/ai.domains.txt').decode()
        items=[domain(v.strip()) for v in raw.splitlines() if v.strip() and not v.lstrip().startswith('#')]
        if sum(bool(v) for v in items)<30: raise ValueError('unexpected AI catalog')
        for d in items: add_candidate(st,d,'second-community',now)
        st['second_community']='ok'
    except Exception: st['second_community']='unavailable'
    # Registry publisher metadata is not a security endorsement.
    try:
        since=dt.datetime.fromtimestamp(now-86400*2,dt.timezone.utc).isoformat().replace('+00:00','Z')
        params={'version':'latest','limit':10,'updated_since':since}
        cursor=st.get('registry_cursor')
        if cursor and st.get('registry_since'): params['cursor']=cursor; params['updated_since']=st['registry_since']
        j=json.loads(get(st,'https://registry.modelcontextprotocol.io/v0.1/servers?'+urlencode(params)))
        for entry in j.get('servers',[]):
            meta=entry.get('_meta',{}).get('io.modelcontextprotocol.registry/official',{})
            if meta.get('status')!='active' or meta.get('isLatest') is not True: continue
            server=entry.get('server',{})
            for remote in server.get('remotes',[]):
                u=urlsplit(remote.get('url',''))
                if u.scheme=='https' and not u.username and u.port in (None,443): add_candidate(st,domain(u.hostname),'registry',now)
        st['registry_cursor']=j.get('metadata',{}).get('nextCursor')
        st['registry_since']=params['updated_since']
        st['registry']='ok'
    except Exception: st['registry']='unavailable'
def parse_line(msg):
    # Only recognized proxy destination log lines. Never retain username, source IP,
    # URL path, query, content, or full raw journal messages.
    m=re.search(r'inbound/(?:vless|trojan|vmess)\[([a-z0-9-]+)\]:.*?\binbound (?:packet )?connection to (\S+)\s*$',msg)
    if not m or not TAG_RE.fullmatch(m[1]): return None
    target=m[2]
    if ':' not in target: return None
    host,port=target.rsplit(':',1)
    if not port.isdigit() or not 1<=int(port)<=65535: return None
    try: ipaddress.ip_address(host.strip('[]')); return ('[IP目标]',int(port))
    except ValueError: pass
    d=domain(host)
    return (d,int(port)) if d else None
def collect(st,now):
    last=st.get('last_collect',now)
    start=max(last,now-900)
    p=subprocess.run(['journalctl','-u','sing-box.service','--since','@'+str(start),'--until','@'+str(now),'--no-pager','-o','json','-n','5000'],capture_output=True,timeout=15)
    if p.returncode: st['log_status']='unavailable'; return
    rows=st.setdefault('observed',{}); count=0
    # second-resolution windows are non-overlapping by filtering the end timestamp
    for raw in p.stdout.splitlines():
        try:
            j=json.loads(raw); at=int(j['__REALTIME_TIMESTAMP'])//1000000
            if not start<=at<now: continue
            v=parse_line(j.get('MESSAGE',''))
            if not v: continue
            d,port=v; bucket=rows.setdefault(day(at),{})
            if d not in bucket and len(bucket)>=1500: d='[其他目标]'
            bucket[d]=bucket.get(d,0)+1; count+=1
            if st.get('observed_review') and d not in ('[IP目标]','[其他目标]') and port in (80,443): add_candidate(st,d,'observed',now)
        except (ValueError,KeyError,TypeError,AttributeError): continue
    cutoff=(dt.date.fromisoformat(day(now))-dt.timedelta(days=6)).isoformat()
    st['observed']={k:v for k,v in rows.items() if k>=cutoff}
    st['last_collect']=now
    st['log_status']='partial' if len(p.stdout.splitlines())>=5000 or last<start else 'matched' if count else 'no matched lines'
def cf_verdict(j,d,registry):
    if j.get('success') is not True or not isinstance(j.get('result'),dict): return 'unknown'
    r=j['result']
    if domain(r.get('domain'))!=d: return 'unknown'
    cats=r.get('content_categories'); risks=r.get('risk_types'); inherited=r.get('inherited_risk_types',[])
    if not isinstance(cats,list) or not isinstance(risks,list) or not isinstance(inherited,list): return 'unknown'
    ids={x.get('id') for x in cats if isinstance(x,dict)}
    supers={x.get('super_category_id') for x in cats if isinstance(x,dict)}
    inherited_cats=r.get('inherited_content_categories') or []
    if not isinstance(inherited_cats,list): return 'unknown'
    allids=ids|{x.get('id') for x in inherited_cats if isinstance(x,dict)}
    allsup=supers|{x.get('super_category_id') for x in inherited_cats if isinstance(x,dict)}
    if allids&BAD_IDS or allsup&{2,8,21,31,32} or risks or inherited: return 'deny'
    score=r.get('risk_score')
    if not isinstance(score,(int,float)) or not 0<=score<=0.2: return 'unknown'
    if 184 in ids: return 'pass'
    return 'unknown'
def prune(st,now):
    cutoff=(dt.date.fromisoformat(day(now))-dt.timedelta(days=6)).isoformat()
    st['observed']={k:v for k,v in st.get('observed',{}).items() if k>=cutoff}
    decisions=st.setdefault('decisions',{})
    candidates=st.setdefault('candidates',{})
    for d,x in list(decisions.items()):
        if now-x.get('at',0)>7*86400: del decisions[d]
    for d,x in list(candidates.items()):
        x['sources']={k:v for k,v in x['sources'].items() if now-v<=7*86400}
        if not x['sources'] and d not in decisions: del candidates[d]
def review(st,now):
    keys=load(D/'keys.json',{})
    if not all(keys.get(k) for k in ('account','cf','google')):
        st['review_status']='需要一次性配置分类与安全API'; return
    if busy(): st['review_status']='服务器繁忙，暂停外部审核'; return
    decisions=st.setdefault('decisions',{})
    candidates=st.setdefault('candidates',{})
    # prioritize actually requested domains, then expired grants, then discoveries
    due=[d for d,x in candidates.items() if now>=decisions.get(d,{}).get('retry',0) and not seed(d) and not within(d,SHARED) and not within(d,BLOCK|BLOCK_SUFFIX) and (st.get('observed_review') or any(k!='observed' for k in x['sources']))]
    due.sort(key=lambda d:(0 if 'observed' in candidates[d]['sources'] else 1,decisions.get(d,{}).get('retry',0),d))
    for d in due[:8]:
        try:
            if busy(): break
            account=keys['account']
            j=json.loads(get(st,'https://api.cloudflare.com/client/v4/accounts/'+account+'/intel/domain?'+urlencode({'domain':d}),keys['cf']))
            verdict=cf_verdict(j,d,'registry' in candidates[d]['sources'])
            if verdict=='deny':
                decisions[d]={'status':'deny','at':now,'retry':now+86400,'expires':now+86400,'reason':'分类或风险拒绝'}; continue
            if verdict!='pass':
                decisions[d]={'status':'pending','at':now,'retry':now+86400,'expires':0,'reason':'可信分类不足'}; continue
            # Safe Browsing v5: only root HTTPS URL; no user URL paths or identities.
            j=json.loads(get(st,'https://safebrowsing.googleapis.com/v5/urls:search?'+urlencode({'urls':'https://'+d+'/','key':keys['google']})))
            duration=j.get('cacheDuration','')
            if not re.fullmatch(r'\d+(?:\.\d+)?s',duration): raise ValueError('cache duration')
            ttl=max(0,min(86400,int(float(duration[:-1]))))
            threats=j.get('threats',[])
            if not isinstance(threats,list): raise ValueError('threats')
            if threats:
                decisions[d]={'status':'deny','at':now,'retry':now+max(300,ttl),'expires':now+ttl,'reason':'Google安全浏览命中'}
            elif ttl>=60:
                # No threat match is not proof of safety. Exact host only, expiring grant.
                decisions[d]={'status':'allow','at':now,'retry':now+max(60,ttl-300),'expires':now+ttl,'reason':'AI/MCP分类及安全检查通过'}
            else: decisions[d]={'status':'pending','at':now,'retry':now+300,'expires':0,'reason':'安全缓存有效期过短'}
            st['review_status']='自动审核运行中'
        except Exception:
            # Keep prior unexpired grant, but do not extend it on errors.
            if d in decisions: decisions[d]['retry']=now+900
            else: decisions[d]={'status':'pending','at':now,'retry':now+900,'expires':0,'reason':'外部服务暂不可用'}
            st['review_status']='外部接口不可用或预算不足；不新增授权'
            break
def rules(st,now):
    manual=st.get('manual',{})
    denied=set(BLOCK)|{d for d,v in manual.items() if v=='deny'}
    denied|={d for d,x in st.get('decisions',{}).items() if x['status']=='deny' and x['expires']>now}
    auto={d for d,x in st.get('decisions',{}).items() if x['status']=='allow' and x['expires']>now and not within(d,SHARED)}
    exact={d for d in (EXACT|auto|{d for d,v in manual.items() if v=='allow'})-denied if not within(d,BLOCK_SUFFIX)}
    # Exact denies take precedence over allowed suffixes.
    return {'version':3,'rules':[{'domain':sorted(exact),'domain_suffix':sorted(SUFFIX)}]}, {'version':3,'rules':[{'domain':sorted(denied),'domain_suffix':sorted(BLOCK_SUFFIX)}]}
def publish(st,now):
    a,b=rules(st,now)
    for path,value in ((ALLOW,a),(DENY,b)):
        if load(path,None)==value: continue
        # Validate the local rule set before atomically publishing. No service restart.
        with tempfile.TemporaryDirectory(dir=D) as tmp:
            p=pathlib.Path(tmp)/'rules.json'; p.write_text(json.dumps(value))
            subprocess.run(['/usr/local/bin/sing-box','rule-set','compile','--output',str(pathlib.Path(tmp)/'rules.srs'),str(p)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=20)
        atomic(path,value,0o640,grp.getgrnam('gpt-link').gr_gid)
def route_rules(tags):
    scope={'inbound':tags}
    def both(other): return {'type':'logical','mode':'and','rules':[scope,other],'action':'reject'}
    return [
      both({'ip_is_private':True}),
      both({'ip_cidr':['169.254.0.0/16','100.64.0.0/10','0.0.0.0/8','127.0.0.0/8','224.0.0.0/4','::1/128','fe80::/10','fc00::/7','ff00::/8']}),
      both({'network':'udp'}),
      both({'port':[80,443],'invert':True}),
      both({'rule_set':[DTAG]}),
      both({'rule_set':[ATAG],'invert':True})]
def enforcement(st,enable):
    helper=runpy.run_path(str(ROOT/'node.py'))
    with (ROOT/'node.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        if CFG.is_symlink(): raise ValueError('unsupported config')
        old=json.loads(CFG.read_text()); c=json.loads(json.dumps(old))
        route=c.setdefault('route',{}); rs=route.setdefault('rule_set',[]); rr=route.setdefault('rules',[])
        if not isinstance(rs,list) or not isinstance(rr,list): raise ValueError('unsupported route')
        if enable:
            if st.get('installed_rules') or any(x.get('tag') in (ATAG,DTAG) for x in rs): raise ValueError('已有规则，请先检查状态')
            tags=sorted(i['tag'] for i,_ in helper['eligible'](c))
            if not tags: raise ValueError('没有兼容节点')
            added=route_rules(tags)
            specs=[{'type':'local','tag':ATAG,'format':'source','path':str(ALLOW)},{'type':'local','tag':DTAG,'format':'source','path':str(DENY)}]
            route['rules']=added+rr; route['rule_set']=rs+specs
            # Persist exact rollback recipe before mutation; helper checks/restarts/rolls back.
            st['installed_rules']=added; st['installed_sets']=specs
            atomic(D/'state.json',st)
            try: helper['apply'](old,c)
            except Exception:
                st.pop('installed_rules',None); st.pop('installed_sets',None); atomic(D/'state.json',st); raise
        else:
            added=st.get('installed_rules',[]); specs=st.get('installed_sets',[])
            if not added: return
            if any(rr.count(x)!=1 for x in added) or any(rs.count(x)!=1 for x in specs): raise ValueError('配置已被外部修改；拒绝覆盖，请检查原备份')
            route['rules']=[x for x in rr if x not in added]; route['rule_set']=[x for x in rs if x not in specs]
            helper['apply'](old,c); st.pop('installed_rules',None); st.pop('installed_sets',None)
def status(st,now):
    counts=collections.Counter()
    for bucket in st.get('observed',{}).values(): counts.update(bucket)
    a,b=rules(st,now)
    approved={d for d,x in st.get('decisions',{}).items() if x['status']=='allow' and x['expires']>now}
    allowed=lambda d: not within(d,BLOCK|BLOCK_SUFFIX) and d not in b['rules'][0]['domain'] and (seed(d) or d in a['rules'][0]['domain'])
    unknown=sum(n for d,n in counts.items() if not allowed(d))
    # Confirm the actual configuration still contains all installed rules.
    cfg=load(CFG,{})
    r=cfg.get('route',{})
    installed=st.get('installed_rules',[])
    active=bool(installed and r.get('rules',[])[:len(installed)]==installed and all(x in r.get('rule_set',[]) for x in st.get('installed_sets',[])))
    out=dict(at=now,mode='enforce' if active else 'observe' if not installed else 'drift',
      api=st.get('review_status','等待首次审核'),community=st.get('community','pending'),second_community=st.get('second_community','pending'),registry=st.get('registry','pending'),audit_enabled=bool(st.get('audit_enabled')),observed_review=bool(st.get('observed_review')),
      budget=budget(st,now),log_status=st.get('log_status','pending'),total=sum(counts.values()),unlisted=unknown,
      seeds=len(EXACT|SUFFIX),auto=len(approved),pending=len(st.get('candidates',{}))-len(approved),
      top=[{'domain':d,'count':n,'policy':'允许' if allowed(d) else '未授权'} for d,n in counts.most_common(30)],
      recent=[{'domain':d,'status':x['status'],'reason':x['reason']} for d,x in sorted(st.get('decisions',{}).items(),key=lambda t:t[1]['at'],reverse=True)[:20]])
    atomic(D/'snapshot.json',out,0o640,grp.getgrnam('gpt-link').gr_gid)
    # Rolling weekly report; no individual domain history beyond the seven-day window.
    atomic(D/'weekly.json',dict(at=now,period='最近7个自然日',mode=out['mode'],observed=out['total'],unlisted=out['unlisted'],auto=out['auto'],budget=out['budget'],log_status=out['log_status'],api=out['api']))
def tests():
    assert domain('EXAMPLE.COM.')=='example.com' and domain('127.0.0.1') is None and domain('foo.local') is None
    assert within('a.google.com',{'google.com'}) and not within('evilgoogle.com',{'google.com'})
    assert parse_line('inbound/vless[vless-reality]: [name] inbound connection to chatgpt.com:443')==('chatgpt.com',443)
    assert parse_line('inbound/mixed[gptlink-probe-direct]: inbound connection to chatgpt.com:443') is None
    assert parse_line('inbound/vmess[vmess-ws]: inbound connection to [::1]:443')==('[IP目标]',443)
    j={'success':True,'result':{'domain':'ai.example.com','content_categories':[{'id':184}],'risk_types':[],'risk_score':0.1}}
    assert cf_verdict(j,'ai.example.com',False)=='pass'
    j['result']['risk_types']=[{'id':131}]; assert cf_verdict(j,'ai.example.com',False)=='deny'
    assert len(route_rules(['vless-reality']))==6
    assert not seed('sites.google.com') and seed('gemini.google.com')
    a,b=rules({'decisions':{'newai.com':{'status':'allow','expires':20},'oldai.com':{'status':'allow','expires':1}}},10)
    assert 'newai.com' in a['rules'][0]['domain'] and 'oldai.com' not in a['rules'][0]['domain']
    assert cycle(dt.datetime(2026,12,15,23,tzinfo=TZ).timestamp())=='2026-11-16'
    print('域名边界、日志最小化、分类、风险拒绝、授权过期和预算周期自检通过')
def main():
    args=sys.argv[1:]
    if args==['selftest']: tests(); return
    if os.geteuid()!=0: raise ValueError('root required')
    with (D/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        now=int(time.time()); st=load(D/'state.json',{'last_collect':now,'installed_at':now})
        prune(st,now)
        if args==['audit-on']:
            if input('已向所有使用者明确告知7天聚合目标域名统计，且获得同意？输入 YES: ')!='YES': return
            st['audit_enabled']=True; st['last_collect']=now
        elif args==['audit-off']:
            st['audit_enabled']=False; st['observed_review']=False; st['observed']={}; st['log_status']='disabled'
            for d,x in list(st.get('candidates',{}).items()):
                x['sources'].pop('observed',None)
                if not x['sources']: st['candidates'].pop(d,None); st.get('decisions',{}).pop(d,None)
        elif args==['observed-review-on']:
            if not st.get('audit_enabled'): raise ValueError('先开启并告知域名统计')
            if input('使用者已同意待审核的目标域名（不含身份、路径、内容）提交给Cloudflare和Google？输入 YES: ')!='YES': return
            st['observed_review']=True
        elif args==['observed-review-off']:
            st['observed_review']=False
            for d,x in list(st.get('candidates',{}).items()):
                x['sources'].pop('observed',None)
                if not x['sources']: st['candidates'].pop(d,None); st.get('decisions',{}).pop(d,None)
        elif args==['keys']:
            print('仅发送公开目录候选域名；若另行启用observed-review-on，才发送观察到的未知域名。不发送用户名、访问路径或内容。')
            account=input('Cloudflare Account ID: ').strip()
            cf=getpass.getpass('Cloudflare Intel Read token: ').strip()
            google=getpass.getpass('Google Safe Browsing API key: ').strip()
            if not re.fullmatch('[a-fA-F0-9]{32}',account) or not all(re.fullmatch('[A-Za-z0-9_-]{15,256}',v) for v in (cf,google)): raise ValueError('credential format')
            atomic(D/'keys.json',dict(account=account,cf=cf,google=google))
            st['review_status']='API已配置，等待实际验证'
        elif args==['enforce']:
            publish(st,now)
            if now-st.get('installed_at',now)<86400: print('注意：观察时间不足24小时，建议先完成实际客户端测试。')
            print('此模式限制所有兼容入站（包括原始凭据），拒绝UDP及非80/443端口；Sing-Box会短暂重启。')
            if input('确认已告知使用者并完成客户端测试？输入 YES: ')!='YES': return
            enforcement(st,True)
        elif args==['off']: enforcement(st,False)
        elif len(args)==2 and args[0] in ('allow','deny','forget'):
            d=domain(args[1])
            if not d: raise ValueError('invalid domain')
            if args[0]=='allow' and within(d,SHARED|BLOCK|BLOCK_SUFFIX): raise ValueError('共享托管/隧道域名不支持手动放行')
            m=st.setdefault('manual',{})
            if args[0]=='forget': m.pop(d,None)
            else: m[d]=args[0]
        elif args in (['show'],['weekly']):
            print((D/('weekly.json' if args==['weekly'] else 'snapshot.json')).read_text()); return
        elif args in (['tick'],['refresh']):
            if st.get('audit_enabled'): collect(st,now)
            else: st['log_status']='disabled'
            if not busy():
                discover(st,now); review(st,now)
            else: st['review_status']='服务器繁忙，暂停外部审核'
        elif args==['init']: pass
        else: raise ValueError('usage: gpt-policy show|weekly|keys|refresh|enforce|off|audit-on|audit-off|observed-review-on|observed-review-off|allow DOMAIN|deny DOMAIN|forget DOMAIN')
        publish(st,int(time.time()))
        atomic(D/'state.json',st)
        status(st,int(time.time()))
        print('V4.2状态已更新。')
if __name__=='__main__':
    try: main()
    except Exception as e:
        print('V4.2操作失败：'+type(e).__name__+((' '+str(e)) if isinstance(e,ValueError) else ''),file=sys.stderr); sys.exit(1)
PY
python3 -I "$stage/policy42.py" selftest
cat > "$stage/patch.py" <<'PY'
import pathlib,sys
src,dst=sys.argv[1:]
s=pathlib.Path(src).read_text()
def replace(old,new):
    global s
    if s.count(old)!=1: raise SystemExit('面板版本不匹配：'+old[:100])
    s=s.replace(old,new,1)
if 'def network_panel():' not in s or 'def monitor_panel():' not in s or 'def region_payload(' not in s: raise SystemExit('请先安装V4.1')
helper=r'''
def policy_panel(a):
    notice='<section><h2>AI生态访问政策</h2><p>私人共享网络仅用于获准的AI、Google、YouTube及相关开发服务。聚合域名统计默认关闭；经使用者知情同意后可开启，保留最近7个自然日，不采集聊天、密码、搜索词或网页内容。仅在另行同意并开启后，才提交观察到的未知域名给分类和安全服务。</p>'
    try:
        x=json.loads(pathlib.Path('/var/lib/gpt-link-policy/snapshot.json').read_text())
        if not 0<=time.time()-x['at']<=900: raise ValueError('stale')
    except (OSError,ValueError,KeyError,TypeError): return notice+'<p>策略状态暂不可用。</p></section>'
    modes={'observe':'观察模式（不拦截）','enforce':'白名单模式','drift':'配置不一致，请管理员检查'}
    b=notice+'<p>当前：'+esc(modes.get(x['mode'],'未知'))+'</p>'
    if a['role']!='super': return b+'</section>'
    b+='<h3>自动审核</h3><p>'+esc(x['api'])+'</p><p>社区来源：'+esc(x['community'])+' · 第二公开目录：'+esc(x['second_community'])+' · MCP Registry：'+esc(x['registry'])+'</p>'
    b+='<div class="metric-grid">'
    for name,val in [('基础域名',x['seeds']),('有效自动授权',x['auto']),('待处理候选',max(0,x['pending'])),('近7日观测连接',x['total'])]:
        b+='<div class="metric"><small>'+esc(name)+'</small><strong>'+esc(val)+'</strong></div>'
    b+='</div><p>近7日观测连接中，按当前规则未授权：'+esc(x['unlisted'])+'（不是实际拦截次数）。日志状态：'+esc(x['log_status'])+'</p>'
    q=x['budget']; b+='<h3>审核请求预算</h3><p>今日 '+esc(f"{q['today']/1e6:.2f}")+' / 100 MB · 本周期 '+esc(f"{q['month']/1e6:.2f}")+' / 3000 MB</p><progress max="3000000000" value="'+str(q['month'])+'"></progress><small>保守请求预留值，不是网卡实测；低优先级、限速，繁忙暂停。</small>'
    b+='<h3>近7日目标域名排行</h3><p>聚合日志：'+('已开启' if x['audit_enabled'] else '关闭')+' · 访问触发外部审核：'+('已开启' if x['observed_review'] else '关闭')+'</p>'
    for r in x['top']:
        b+='<div class="statusline"><span>'+esc(r['domain'])+'</span><span>'+esc(r['count'])+' · '+esc(r['policy'])+'</span></div>'
    b+='<h3>最近自动审核</h3>'
    for r in x['recent']:
        b+='<div class="statusline"><span>'+esc(r['domain'])+'</span><span>'+esc(r['reason'])+'</span></div>'
    b+='<small>仅总管理员可查看；连接日志可能缺失。域名级限制无法识别网站内部内容，不能证明合法性或保证安全。</small></section>'
    return b
'''
replace('def dashboard(s,a,csrf,msg):',helper+'\ndef dashboard(s,a,csrf,msg):')
replace("shared_traffic_panel()+monitor_panel()+network_panel()+'</div>'","shared_traffic_panel()+monitor_panel()+network_panel()+policy_panel(a)+'</div>'")
replace("(shared_traffic_panel()+monitor_panel()+network_panel()).encode()","(shared_traffic_panel()+monitor_panel()+network_panel()+policy_panel(a)).encode()")
replace('私人共享网络 · V4.1','私人共享网络 · V4.2')
compile(s,src,'exec')
pathlib.Path(dst).write_text(s)
PY
python3 -I "$stage/patch.py" "$P" "$stage/panel.py"
cat > "$stage/policy.service" <<'UNIT'
[Unit]
Description=GPT-link V4.2 domain discovery and audit
After=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I /opt/gpt-link/policy42.py tick
TimeoutStartSec=360
UMask=0077
Nice=15
CPUQuota=15%
MemoryMax=128M
IOSchedulingClass=idle
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/gpt-link-policy
UNIT
cat > "$stage/policy.timer" <<'UNIT'
[Unit]
Description=GPT-link V4.2 periodic lightweight review
[Timer]
OnBootSec=60s
OnUnitActiveSec=300s
AccuracySec=10s
Unit=gpt-link-policy.service
[Install]
WantedBy=timers.target
UNIT
cat > "$stage/gpt-policy" <<'CMD'
#!/bin/bash
set -eu
if [[ ${1:-} == refresh ]]; then
  systemctl start gpt-link-policy.service
  exec /usr/bin/python3 -I /opt/gpt-link/policy42.py show
fi
exec /usr/bin/python3 -I /opt/gpt-link/policy42.py "$@"
CMD
bash -n "$stage/gpt-policy"
backup=$(mktemp -d "$D/backups/v42.XXXXXX")
cp -p "$P" "$backup/panel.py"
changed=1
install -d -o root -g gpt-link -m 0750 "$S"
install -m 0755 "$stage/policy42.py" "$D/policy42.py"
install -m 0755 "$stage/gpt-policy" /usr/local/bin/gpt-policy
install -m 0644 "$stage/policy.service" /etc/systemd/system/gpt-link-policy.service
install -m 0644 "$stage/policy.timer" /etc/systemd/system/gpt-link-policy.timer
/usr/bin/python3 -I "$D/policy42.py" init
runuser -u gpt-link -- test -r "$S/snapshot.json"
install -m 0755 "$stage/panel.py" "$P"
systemctl daemon-reload
systemctl restart gpt-link.service
systemctl start gpt-link-tunnel.service
for ((i=0;i<20;i++)); do
 [[ $(curl --noproxy '*' -fsS --max-time 2 http://127.0.0.1:8443/health 2>/dev/null || true) == ok ]] && break
 sleep 1
done
[[ $(curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:8443/health) == ok ]] || fail '升级后面板健康检查失败'
systemctl enable --now gpt-link-policy.timer
systemctl is-active --quiet gpt-link-policy.timer || fail '定时器未启动'
changed=0
echo "GPT-link V4.2 安装完成（观察模式）；面板备份：$backup"
echo 'gpt-policy keys：一次性配置分类/安全API；gpt-policy show：查看状态；gpt-policy enforce：确认后启用限制；gpt-policy off：恢复原路由。'
echo '域名统计默认关闭。取得使用者同意后执行 gpt-policy audit-on；如同意外部分类观察到的未知域名，执行 gpt-policy observed-review-on。'
echo '安装不修改Sing-Box路由。原账号、流量、域名及60秒机制保留。'
/usr/local/bin/gpt-url || true
