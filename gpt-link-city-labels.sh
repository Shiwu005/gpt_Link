#!/usr/bin/env bash
# Upgrade the installed GPT-link region cache to city-level labels.
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
D=/opt/gpt-link
G=/usr/local/bin/gpt-region
fail(){ printf '错误：%s\n' "$*" >&2; exit 1; }
[[ $EUID == 0 ]] || fail '请使用 root。'
for f in "$G" "$D/region.json" "$D/panel.py" "$D/node-ip"; do
  [[ -f $f && ! -L $f && $(stat -c %u "$f") == 0 ]] || fail "地区模块文件缺失或权限异常：$f"
done
[[ -d $D/backups ]] || fail '备份目录缺失。'
grep -Fq 'def region_payload(payload,region=None):' "$D/panel.py" || fail '原地区标签功能未安装。'
grep -Fq 'fields=ip,success,country,country_code' "$G" || fail '现有地区查询模块不匹配。'
stage=$(mktemp -d "$D/.city-stage.XXXXXX")
backup=
changed=0
cleanup(){
  rc=$?
  trap - EXIT
  if (( changed )); then
    printf '恢复原地区查询模块和缓存。\n' >&2
    install -m 0755 "$backup/gpt-region" "$stage/restore-helper" && mv -f "$stage/restore-helper" "$G" || rc=1
    install -m 0644 "$backup/region.json" "$stage/restore-cache" && mv -f "$stage/restore-cache" "$D/region.json" || rc=1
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
def city_label(code,name,city):
    if not isinstance(city,str): return ''
    city=city.strip()
    if not 1<=len(city)<=64 or any(unicodedata.category(c).startswith('C') or c in '|#<>' for c in city): return ''
    maps={
        'JP':{'tokyo':'东京','tokyo-to':'东京','東京':'东京','東京都':'东京','osaka':'大阪','大阪市':'大阪','nagoya':'名古屋','名古屋市':'名古屋','yokohama':'横滨','横浜':'横滨','fukuoka':'福冈','福岡':'福冈','sapporo':'札幌','kyoto':'京都','kobe':'神户','神戸':'神户','sendai':'仙台','saitama':'埼玉','chiba':'千叶','千葉':'千叶','hiroshima':'广岛','広島':'广岛'},
        'TW':{'taipei':'台北','taipei city':'台北','臺北':'台北','臺北市':'台北','台北市':'台北','kaohsiung':'高雄','高雄市':'高雄','taichung':'台中','臺中':'台中','臺中市':'台中','台中市':'台中','tainan':'台南','臺南':'台南','new taipei':'新北','new taipei city':'新北','taoyuan':'桃园','桃園':'桃园','桃園市':'桃园'},
        'SG':{'singapore':'新加坡','singapore city':'新加坡'},
        'US':{'los angeles':'洛杉矶','san jose':'圣何塞','san francisco':'旧金山','seattle':'西雅图','new york':'纽约','chicago':'芝加哥','dallas':'达拉斯','miami':'迈阿密','atlanta':'亚特兰大','ashburn':'阿什本','phoenix':'凤凰城','fremont':'弗里蒙特','santa clara':'圣克拉拉','las vegas':'拉斯维加斯'},
        'KR':{'seoul':'首尔','busan':'釜山','incheon':'仁川','首爾':'首尔'},
        'HK':{'hong kong':'香港','hong kong city':'香港','central':'中环','kowloon':'九龙','tsuen wan':'荃湾'},
        'MY':{'kuala lumpur':'吉隆坡','johor bahru':'新山','penang':'槟城'},
        'TH':{'bangkok':'曼谷'},
        'GB':{'london':'伦敦','manchester':'曼彻斯特'},
        'DE':{'frankfurt':'法兰克福','frankfurt am main':'法兰克福','berlin':'柏林'},
        'FR':{'paris':'巴黎'},'NL':{'amsterdam':'阿姆斯特丹'},
        'AU':{'sydney':'悉尼','melbourne':'墨尔本','perth':'珀斯'},
        'CA':{'toronto':'多伦多','vancouver':'温哥华','montreal':'蒙特利尔'},
    }
    if city.casefold() in ('unknown','n/a','null','none','-','未知'): return ''
    city=maps.get(code,{}).get(city.casefold(),city)
    if city.casefold()==name.casefold(): return ''
    return city
def main():
    if os.geteuid()!=0: raise ValueError('请使用 root')
    if len(sys.argv)>2: raise ValueError('参数错误')
    out=pathlib.Path(sys.argv[1]) if len(sys.argv)==2 else ROOT/'region.json'
    ip=str(ipaddress.IPv4Address((ROOT/'node-ip').read_text().strip()))
    if not ipaddress.IPv4Address(ip).is_global: raise ValueError('节点 IP 不是公网地址')
    # Send only the node IP to the geolocation provider, never credentials.
    raw=subprocess.check_output(['/usr/bin/curl','--noproxy','*','-fsS','--connect-timeout','8','--max-time','18','--max-filesize','32768',
        'https://ipwho.is/'+ip+'?fields=ip,success,country,country_code,city&lang=zh-CN'],timeout=22)
    data=json.loads(raw)
    code=data.get('country_code','')
    if data.get('success') is not True or data.get('ip')!=ip or not isinstance(code,str) or not re.fullmatch('[A-Z]{2}',code):
        raise ValueError('IP 地区查询未返回有效结果')
    names={'JP':'日本','TW':'台湾','SG':'新加坡','US':'美国','KR':'韩国','HK':'香港','CN':'中国大陆','MO':'澳门','MY':'马来西亚','TH':'泰国','VN':'越南','ID':'印度尼西亚','PH':'菲律宾','IN':'印度','GB':'英国','DE':'德国','FR':'法国','NL':'荷兰','AU':'澳大利亚','CA':'加拿大','RU':'俄罗斯','NZ':'新西兰','AE':'阿联酋','TR':'土耳其','SE':'瑞典','CH':'瑞士','FI':'芬兰','IT':'意大利','ES':'西班牙','PL':'波兰','BR':'巴西','ZA':'南非','MX':'墨西哥','IL':'以色列'}
    name=names.get(code) or data.get('country') or code
    if not isinstance(name,str) or not 1<=len(name)<=48 or any(unicodedata.category(c).startswith('C') or c in '|#<>' for c in name):
        name=code
    country=name
    city=city_label(code,country,data.get('city'))
    name=country+('·'+city if city else '')
    flag=''.join(chr(0x1f1e6+ord(c)-65) for c in code)
    fd,tmp=tempfile.mkstemp(prefix='.region.',dir=out.parent)
    try:
        with os.fdopen(fd,'w') as f:
            json.dump(dict(ip=ip,code=code,name=name,flag=flag,country=country,city=city),f,ensure_ascii=False)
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
python3 -I - "$stage/gpt-region" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); env={'__name__':'test'}
exec(compile(p.read_text(),str(p),'exec'),env)
f=env['city_label']
for code,country,city,want in [('JP','日本','Tokyo','东京'),('JP','日本','Osaka','大阪'),('JP','日本','Nagoya','名古屋'),('TW','台湾','Taipei City','台北'),('SG','新加坡','Singapore',''),('US','美国','San Jose','圣何塞'),('JP','日本',None,''),('JP','日本','unknown',''),('JP','日本','bad\ncity','')]:
    assert f(code,country,city)==want,(code,city)
print('城市名称、缺失城市及重复地名自检通过。')
PY
# Query and validate before changing any installed files.
python3 -I "$stage/gpt-region" "$stage/region.json"
python3 -I - "$stage/region.json" "$D/region.json" <<'PY'
import json,sys
new,old=(json.load(open(p)) for p in sys.argv[1:])
assert new['ip'] and new['code'] and new['country'] and new['name'] and new['flag']
if old['ip']==new['ip'] and old['code']!=new['code']:
    print('注意：地理位置数据库返回了不同国家/地区，请核对 VPS 机房。')
PY
backup=$(mktemp -d "$D/backups/city-region.XXXXXX")
cp -p "$G" "$D/region.json" "$backup/"
changed=1
install -m 0755 "$stage/gpt-region" "$stage/new-helper"
install -m 0644 "$stage/region.json" "$stage/new-cache"
mv -f "$stage/new-helper" "$G"
mv -f "$stage/new-cache" "$D/region.json"
runuser -u gpt-link -- test -r "$D/region.json" || fail '面板无法读取新地区缓存。'
changed=0
printf '城市识别升级成功，原配置备份：%s\n' "$backup"
printf '无需重启面板。若订阅已开启，请先关闭，再重新获取订阅并更新小火箭。\n'
printf '后续可运行 gpt-region 刷新城市识别。\n'
