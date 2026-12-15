#!/usr/bin/env bash
# GPT-link: label subscription nodes with the configured VPS IPv4 geolocation.
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
D=/opt/gpt-link
P=$D/panel.py
fail(){ printf '错误：%s\n' "$*" >&2; exit 1; }
[[ $EUID == 0 ]] || fail '请使用 root。'
[[ -f $P && ! -L $P && $(stat -c %u "$P") == 0 && -f $D/node-ip && -d $D/backups ]] || fail '未找到现有面板。'
[[ -f /var/lib/gpt-link/accounts.sqlite3 ]] || fail '原数据库不存在。'
systemctl is-active --quiet gpt-link.service || fail '面板未运行。'
[[ $(curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:8443/health) == ok ]] || fail '面板健康检查失败。'
for f in "$D/region.json" /usr/local/bin/gpt-region; do
  [[ ! -e $f && ! -L $f ]] || fail '地区模块已存在，请使用 gpt-region 刷新地区，不要重复安装。'
done
stage=$(mktemp -d "$D/.region-stage.XXXXXX")
backup=
changed=0
cleanup(){
  rc=$?
  trap - EXIT
  if (( changed )); then
    printf '验证失败，恢复原面板。\n' >&2
    install -m 0755 "$backup/panel.py" "$P" || rc=1
    rm -f "$D/region.json" /usr/local/bin/gpt-region
    systemctl restart gpt-link.service || rc=1
    systemctl start gpt-link-tunnel.service || rc=1
  fi
  rm -rf "$stage"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
cat > "$stage/gpt-region" <<'PY'
#!/usr/bin/python3 -I
import ipaddress,json,os,pathlib,re,subprocess,sys,tempfile,unicodedata
ROOT=pathlib.Path('/opt/gpt-link')
def main():
    if os.geteuid()!=0: raise ValueError('请使用 root')
    if len(sys.argv)>2: raise ValueError('参数错误')
    out=pathlib.Path(sys.argv[1]) if len(sys.argv)==2 else ROOT/'region.json'
    ip=str(ipaddress.IPv4Address((ROOT/'node-ip').read_text().strip()))
    if not ipaddress.IPv4Address(ip).is_global: raise ValueError('节点 IP 不是公网地址')
    # Send only the node IP to the geolocation provider, never credentials.
    raw=subprocess.check_output(['/usr/bin/curl','--noproxy','*','-fsS','--connect-timeout','8','--max-time','18','--max-filesize','32768',
        'https://ipwho.is/'+ip+'?fields=ip,success,country,country_code&lang=zh-CN'],timeout=22)
    data=json.loads(raw)
    code=data.get('country_code','')
    if data.get('success') is not True or data.get('ip')!=ip or not isinstance(code,str) or not re.fullmatch('[A-Z]{2}',code):
        raise ValueError('IP 地区查询未返回有效结果')
    names={'JP':'日本','TW':'台湾','SG':'新加坡','US':'美国','KR':'韩国','HK':'香港','CN':'中国大陆','MO':'澳门','MY':'马来西亚','TH':'泰国','VN':'越南','ID':'印度尼西亚','PH':'菲律宾','IN':'印度','GB':'英国','DE':'德国','FR':'法国','NL':'荷兰','AU':'澳大利亚','CA':'加拿大','RU':'俄罗斯','NZ':'新西兰','AE':'阿联酋','TR':'土耳其','SE':'瑞典','CH':'瑞士','FI':'芬兰','IT':'意大利','ES':'西班牙','PL':'波兰','BR':'巴西','ZA':'南非','MX':'墨西哥','IL':'以色列'}
    name=names.get(code) or data.get('country') or code
    if not isinstance(name,str) or not 1<=len(name)<=48 or any(unicodedata.category(c).startswith('C') or c in '|#<>' for c in name):
        name=code
    flag=''.join(chr(0x1f1e6+ord(c)-65) for c in code)
    fd,tmp=tempfile.mkstemp(prefix='.region.',dir=out.parent)
    try:
        with os.fdopen(fd,'w') as f:
            json.dump(dict(ip=ip,code=code,name=name,flag=flag),f,ensure_ascii=False)
            f.write('\n'); f.flush(); os.fsync(f.fileno())
        os.chmod(tmp,0o644); os.replace(tmp,out)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
    print('地区查询成功：'+flag+' '+name+'；WARP 标记为入口地区。')
if __name__=='__main__':
    try: main()
    except Exception as e:
        print('地区查询失败：'+type(e).__name__+'；原配置保留。',file=sys.stderr); sys.exit(1)
PY
# Query before modifying the live panel. An API failure does not change anything.
python3 -I "$stage/gpt-region" "$stage/region.json"
cat > "$stage/patch.py" <<'PY'
import ast,base64,json,pathlib,sys
src,dst,region_path=sys.argv[1:]
s=pathlib.Path(src).read_text()
helper=r'''
# Add a label to the presentation fields only; never rewrite addresses or credentials.
def region_payload(payload,region=None):
    from urllib.parse import quote,unquote,urlsplit
    try:
        if region is None:
            region=json.loads(pathlib.Path('/opt/gpt-link/region.json').read_text())
        ip=region['ip']; flag=region['flag']; name=region['name']
        original=base64.b64decode(payload,validate=True).decode('utf-8')
        result=[]
        def label(tag):
            return flag+' '+name+('入口' if tag.endswith('-warp') else '')+' | '+tag
        for line in original.splitlines():
            if line.startswith('vmess://'):
                value=json.loads(base64.b64decode(line[8:],validate=True))
                if value.get('add')==ip and isinstance(value.get('ps'),str):
                    value['ps']=label(value['ps'])
                    line='vmess://'+base64.b64encode(json.dumps(value,ensure_ascii=False,separators=(',',':')).encode()).decode()
            elif line.startswith(('vless://','trojan://')):
                parsed=urlsplit(line)
                if parsed.hostname==ip and parsed.fragment:
                    line=line.rsplit('#',1)[0]+'#'+quote(label(unquote(parsed.fragment)),safe='')
            result.append(line)
        return base64.b64encode(('\n'.join(result)+('\n' if original.endswith('\n') else '')).encode()).decode()
    except (OSError,ValueError,KeyError,TypeError,UnicodeError,AttributeError):
        return payload
'''
old="payload=helper('links',uid=a['uid'])['payload']; decoded=base64.b64decode(payload,validate=True)"
new="payload=region_payload(helper('links',uid=a['uid'])['payload']); decoded=base64.b64decode(payload,validate=True)"
if s.count(old)!=1 or s.count('class State:')!=1 or 'def region_payload(' in s:
    raise SystemExit('现有面板版本不匹配，未修改。')
s=s.replace('class State:',helper+'\nclass State:',1).replace(old,new,1)
compile(s,src,'exec')
# Execute only the isolated label function with synthetic credentials.
tree=ast.parse(s)
fn=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='region_payload')
env={'base64':base64,'json':json,'pathlib':pathlib}
exec(compile(ast.Module(body=[fn],type_ignores=[]),'<region-test>','exec'),env)
f=env['region_payload']
from urllib.parse import unquote
v='vless://test@192.0.2.1:443?security=reality#vless-reality'
t='trojan://test@192.0.2.1:443?security=reality#trojan-reality-warp'
m={'ps':'vmess-ws','add':'192.0.2.1','id':'synthetic','port':'1234','path':'/test'}
mv='vmess://'+base64.b64encode(json.dumps(m).encode()).decode()
other='vless://test@192.0.2.2:443#other'
p=base64.b64encode(('\n'.join([v,t,mv,other])+'\n').encode()).decode()
for name,flag in [('日本','🇯🇵'),('台湾','🇹🇼'),('新加坡','🇸🇬')]:
    result=base64.b64decode(f(p,dict(ip='192.0.2.1',name=name,flag=flag))).decode().splitlines()
    assert result[0].split('#')[0]==v.split('#')[0]
    assert unquote(result[0].split('#')[1])==flag+' '+name+' | vless-reality'
    assert unquote(result[1].split('#')[1])==flag+' '+name+'入口 | trojan-reality-warp'
    parsed=json.loads(base64.b64decode(result[2][8:]))
    assert parsed.pop('ps')==flag+' '+name+' | vmess-ws'
    assert parsed=={k:v for k,v in m.items() if k!='ps'}
    assert result[3]==other
assert f('invalid',dict(ip='192.0.2.1',name='日本',flag='🇯🇵'))=='invalid'
pathlib.Path(dst).write_text(s)
print('VLESS、Trojan、VMess 地区标签及凭证不变自检通过。')
PY
python3 -I "$stage/patch.py" "$P" "$stage/panel.py" "$stage/region.json"
backup=$(mktemp -d "$D/backups/region.XXXXXX")
cp -p "$P" "$backup/panel.py"
changed=1
install -m 0644 "$stage/region.json" "$D/region.json"
install -m 0755 "$stage/gpt-region" /usr/local/bin/gpt-region
install -m 0755 "$stage/panel.py" "$P"
runuser -u gpt-link -- test -r "$D/region.json" || fail '面板无法读取地区缓存。'
systemctl restart gpt-link.service
systemctl start gpt-link-tunnel.service
for ((i=0;i<20;i++)); do
  if [[ $(curl --noproxy '*' -fsS --max-time 2 http://127.0.0.1:8443/health 2>/dev/null || true) == ok ]]; then break; fi
  sleep 1
done
[[ $(curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:8443/health) == ok ]] || fail '升级后面板健康检查失败。'
changed=0
printf '地区标签升级完成；备份：%s\n' "$backup"
printf '原账号、节点地址、凭证、流量模块、60秒机制均保留。请重新获取订阅。\n'
printf '以后更换服务器节点公网IP后，执行 gpt-region 刷新地区缓存。\n'
/usr/local/bin/gpt-url || printf '公网暂未验证，请检查 gpt-status。\n'
