#!/usr/bin/env bash
# GPT-link: migrate existing installation to an assigned ngrok HTTPS dev domain.
set +x
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
D=/opt/gpt-link
unit=gpt-link-tunnel.service
drop=/etc/systemd/system/gpt-link-tunnel.service.d/90-gpt-link-ngrok.conf
fail(){ printf '错误：%s\n' "$*" >&2; exit 1; }
[[ $EUID == 0 && -t 0 ]] || fail '请使用 root 交互式 SSH。'
domain="$1"
[[ $domain =~ ^[a-z0-9-]+\.ngrok-free\.(dev|app)$ ]] || fail '请输入 ngrok 已分配的免费域名，不带 https://。'
for f in "$D/panel.py" "$D/tunnel.py" /usr/local/bin/gpt-url; do
  [[ -f $f && ! -L $f && $(stat -c %u "$f") == 0 ]] || fail "现有文件缺失或权限异常：$f"
done
[[ -d "$D/backups" && -f /var/lib/gpt-link/accounts.sqlite3 ]] || fail '原安装不完整。'
for f in "$D/ngrok-agent.yml" "$D/ngrok-domain" "$drop"; do
  [[ ! -e $f && ! -L $f ]] || fail '已有 ngrok 接入配置，停止以保护数据。'
done
systemctl is-active --quiet gpt-link.service || fail '本地面板未启动。'
[[ $(curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:8443/health) == ok ]] || fail '本地面板健康检查失败。'
stage=$(mktemp -d /tmp/gpt-link-ngrok.XXXXXX)
backup=
changed=0
cleanup(){
  rc=$?
  trap - EXIT
  if (( changed )); then
    printf '\n切换未通过验证，恢复原访问配置...\n' >&2
    systemctl stop "$unit" || true
    install -m 0755 "$backup/panel.py" "$D/panel.py" || rc=1
    install -m 0755 "$backup/tunnel.py" "$D/tunnel.py" || rc=1
    install -m 0755 "$backup/gpt-url" /usr/local/bin/gpt-url || rc=1
    rm -f "$drop" "$D/ngrok-agent.yml" "$D/ngrok-domain"
    systemctl daemon-reload || rc=1
    systemctl restart gpt-link.service || rc=1
    systemctl start "$unit" || rc=1
    printf '已尝试回滚。备份：%s。请运行 gpt-status 检查。\n' "$backup" >&2
  fi
  rm -rf "$stage"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
if ! command -v ngrok >/dev/null; then
  [[ $(uname -m) == x86_64 ]] || fail '自动安装仅支持 AMD64。'
  printf '下载 ngrok 官方 Linux AMD64 客户端...\n'
  curl -fL --retry 2 --max-time 180 https://bin.ngrok.com/c/bNyj1mQVY4c/ngrok-v3-stable-linux-amd64.tgz -o "$stage/ngrok.tgz"
  tar -xOzf "$stage/ngrok.tgz" ngrok > "$stage/ngrok"
  install -m 0755 "$stage/ngrok" /usr/local/bin/ngrok
fi
bin=$(command -v ngrok)
[[ $bin == /* && -x $bin ]] || fail 'ngrok 客户端路径无效。'
"$bin" version
while true; do
  read -r -s -p '请输入新 ngrok Authtoken（输入时不显示）: ' token </dev/tty; echo
  [[ $token =~ ^[A-Za-z0-9_-]{16,512}$ ]] && break
  printf '密钥格式无效，请复制 Authtoken 而不是域名 ID。\n'
done
printf 'version: 3\nagent:\n  authtoken: "%s"\n  web_addr: "false"\n  update_check: false\n' "$token" > "$stage/ngrok.yml"
unset token
"$bin" config check --config "$stage/ngrok.yml" >/dev/null || fail 'ngrok 配置校验失败。'
python3 - "$D/panel.py" "$stage/panel.py" "$domain" <<'PY'
import pathlib,re,sys
s=pathlib.Path(sys.argv[1]).read_text()
domain=sys.argv[3]
if not re.fullmatch(r'[a-z0-9-]+\.ngrok-free\.(?:dev|app)',domain):
    raise SystemExit('domain validation failed')
pattern=r"URL_RE=re\.compile\(r'[^'\n]+'\)"
matches=re.findall(pattern,s)
if len(matches)!=1 or 'trycloudflare' not in matches[0]:
    raise SystemExit('现有面板版本不匹配')
replacement="URL_RE=re.compile(r'https://"+re.escape(domain)+r"\Z')"
s=re.sub(pattern,lambda _:replacement,s,count=1)
compile(s,sys.argv[2],'exec')
pathlib.Path(sys.argv[2]).write_text(s)
PY
printf '%s\n' "$domain" > "$stage/domain"
python3 - "$stage/tunnel.py" "$bin" <<'PY'
import pathlib,sys
code="""#!/usr/bin/python3
import os,pathlib,re
p=pathlib.Path('/run/gpt-link-tunnel/url')
domain=pathlib.Path('/opt/gpt-link/ngrok-domain').read_text().strip()
if not re.fullmatch(r'[a-z0-9-]+\\.ngrok-free\\.(?:dev|app)',domain):
    raise SystemExit('Invalid configured domain')
config=pathlib.Path(os.environ['CREDENTIALS_DIRECTORY'])/'ngrok.yml'
if not config.is_file():
    raise SystemExit('Missing systemd credential')
url='https://'+domain
tmp=p.with_suffix('.tmp')
tmp.write_text(url+'\\n')
tmp.chmod(0o644)
os.replace(tmp,p)
BIN=__BIN__
os.execv(BIN,[BIN,'http','http://127.0.0.1:8443','--url',url,'--config',str(config),'--inspect=false','--log=stdout'])
""".replace('__BIN__',repr(sys.argv[2]))
compile(code,sys.argv[1],'exec')
pathlib.Path(sys.argv[1]).write_text(code)
PY
cat > "$stage/drop.conf" <<'UNIT'
[Service]
LoadCredential=ngrok.yml:/opt/gpt-link/ngrok-agent.yml
UNIT
cat > "$stage/gpt-url" <<'CMD'
#!/usr/bin/env bash
set -eu
fail(){ printf '%s\n' "$*" >&2; exit 1; }
systemctl is-active --quiet gpt-link.service || fail '面板未运行。'
systemctl is-active --quiet gpt-link-tunnel.service || fail 'ngrok 未运行。'
[[ $(curl --noproxy '*' -fsS --max-time 3 http://127.0.0.1:8443/health) == ok ]] || fail '本地健康检查失败。'
host=$(cat /opt/gpt-link/ngrok-domain)
[[ $host =~ ^[a-z0-9-]+\.ngrok-free\.(dev|app)$ ]] || fail '固定域名格式无效。'
u="https://$host"
[[ $(cat /run/gpt-link-tunnel/url 2>/dev/null) == "$u" ]] || fail '隧道尚未就绪。'
body=$(curl --noproxy '*' -fsS --connect-timeout 5 --max-time 10 "$u/admin/") || fail '公网 HTTPS 登录页暂未就绪。'
[[ $body == *'<title>GPT-link</title>'* ]] || fail '公网响应不是 GPT-link 登录页。'
printf 'GPT-link 当前访问地址（公网验证通过）：\n%s/admin/\n' "$u"
CMD
bash -n "$stage/gpt-url"
backup=$(mktemp -d "$D/backups/ngrok-switch.XXXXXX")
cp -p "$D/panel.py" "$D/tunnel.py" "$backup/"
cp -p /usr/local/bin/gpt-url "$backup/gpt-url"
printf '已备份原访问模块：%s\n' "$backup"
changed=1
systemctl stop "$unit"
install -m 0600 "$stage/ngrok.yml" "$D/ngrok-agent.yml"
install -m 0644 "$stage/domain" "$D/ngrok-domain"
install -m 0755 "$stage/panel.py" "$D/panel.py"
install -m 0755 "$stage/tunnel.py" "$D/tunnel.py"
install -m 0755 "$stage/gpt-url" /usr/local/bin/gpt-url
install -d -m 0755 /etc/systemd/system/gpt-link-tunnel.service.d
install -m 0644 "$stage/drop.conf" "$drop"
systemctl daemon-reload
systemctl restart gpt-link.service
systemctl start "$unit"
printf '验证固定域名的公网登录页面...\n'
for ((i=1;i<=18;i++)); do
  if /usr/local/bin/gpt-url; then
    changed=0
    printf 'ngrok 切换成功。原账号和数据库保留；旧会话及临时订阅已结束。首次浏览器访问可能需要点击 Visit Site。\n'
    exit 0
  fi
  sleep 5
done
fail '未验证公网登录页面，自动回滚。检查 journalctl -u gpt-link-tunnel.service 的历史错误（不要公开密钥）。'
