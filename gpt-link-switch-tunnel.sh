#!/usr/bin/env bash
# GPT-link v1.2: support app.lhr.life free domains, with rollback.
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
D=/opt/gpt-link
fail(){ printf '错误：%s\n' "$*" >&2; exit 1; }
[[ $EUID == 0 ]] || fail '请使用 root 执行。'
for f in "$D/panel.py" "$D/tunnel.py" /usr/local/bin/gpt-url; do
  [[ -f $f && ! -L $f && $(stat -c %u "$f") == 0 ]] || fail "文件缺失或权限异常：$f"
done
[[ -d "$D/backups" && -f /var/lib/gpt-link/accounts.sqlite3 ]] || fail '现有安装不完整。'
systemctl is-active --quiet gpt-link.service || fail '本地面板未启动。'
[[ $(curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:8443/health) == ok ]] || fail '本地健康检查失败。'
for c in ssh ssh-keyscan ssh-keygen python3 curl; do command -v "$c" >/dev/null || fail "缺少命令：$c"; done
[[ -x /usr/bin/ssh ]] || fail 'SSH 客户端路径不兼容。'
grep -Fq "'/usr/bin/cloudflared'" "$D/tunnel.py" || fail '当前不是原 Cloudflare 隧道，停止覆盖。'
[[ ! -e "$D/lhr-known-hosts" && ! -L "$D/lhr-known-hosts" ]] || fail '已有替代隧道密钥文件，请检查。'
printf '检查 localhost.run SSH 主机密钥...\n'
stage=$(mktemp -d /tmp/gpt-link-lhr.XXXXXX)
backup=
changed=0
cleanup(){
  rc=$?
  trap - EXIT
  if (( changed )); then
    printf '\n切换未完成，正在恢复原访问配置...\n' >&2
    systemctl stop gpt-link-tunnel.service || true
    install -m 0755 "$backup/panel.py" "$D/panel.py" || rc=1
    install -m 0755 "$backup/tunnel.py" "$D/tunnel.py" || rc=1
    install -m 0755 "$backup/gpt-url" /usr/local/bin/gpt-url || rc=1
    rm -f "$D/lhr-known-hosts"
    systemctl restart gpt-link.service || rc=1
    systemctl start gpt-link-tunnel.service || rc=1
    printf '已尝试回滚，备份：%s；请执行 gpt-status 核对。\n' "$backup" >&2
  fi
  rm -rf "$stage"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
ssh-keyscan -T 8 -t ed25519 localhost.run > "$stage/known_hosts" 2>/dev/null || fail '无法连接 localhost.run SSH 端口。原系统未改变。'
# Fingerprint from https://localhost.run/docs/security
[[ -s "$stage/known_hosts" ]] || fail '没有取得 SSH 主机密钥。'
ssh-keygen -lf "$stage/known_hosts" -E sha256 > "$stage/fingerprints"
awk 'NF {n++; if ($2!="SHA256:pG6qrBxubYfWa1Zadu/V0NUgjEDiBds/7e2xzte/QNM") bad=1} END {exit (!n||bad)}' "$stage/fingerprints" || fail 'SSH 主机密钥与官方公布指纹不同，拒绝连接。'
printf 'SSH 主机密钥验证通过。\n'
python3 - "$D/panel.py" "$stage/panel.py" <<'PY'
import pathlib,sys
s=pathlib.Path(sys.argv[1]).read_text()
old=r"https://[a-z0-9-]+\.trycloudflare\.com\Z"
new=r"https://[a-z0-9-]+\.(?:trycloudflare\.com|(?:app\.)?lhr\.life|localhost\.run)\Z"
if s.count(old)!=1: raise SystemExit("面板 URL 校验版本不匹配")
s=s.replace(old,new)
old="    def host_ok(self): return bool(origin() and self.headers.get('Host','').lower()==urlsplit(origin()).netloc)"
new="""    def host_ok(self):
        current=origin()
        if not current or self.headers.get('Host','').lower()!=urlsplit(current).netloc:
            return False
        if urlsplit(current).netloc.endswith(('.lhr.life','.localhost.run')):
            return self.headers.get('X-Forwarded-Proto','').lower()=='https'
        return True"""
if s.count(old)!=1: raise SystemExit("面板 Host 校验版本不匹配")
s=s.replace(old,new)
compile(s,sys.argv[2],"exec")
pathlib.Path(sys.argv[2]).write_text(s)
PY
cat > "$stage/tunnel.py" <<'PY'
#!/usr/bin/python3
import os,pathlib,re,signal,subprocess,sys
p=pathlib.Path('/run/gpt-link-tunnel/url')
p.unlink(missing_ok=True)
args=['/usr/bin/ssh','-F','/dev/null','-T','-o','BatchMode=yes',
      '-o','StrictHostKeyChecking=yes','-o','UserKnownHostsFile=/opt/gpt-link/lhr-known-hosts',
      '-o','GlobalKnownHostsFile=/dev/null','-o','HostKeyAlgorithms=ssh-ed25519',
      '-o','IdentityAgent=none','-o','IdentityFile=none','-o','ForwardAgent=no',
      '-o','ClearAllForwardings=no','-o','ExitOnForwardFailure=yes',
      '-o','ConnectTimeout=12','-o','ServerAliveInterval=25','-o','ServerAliveCountMax=3',
      '-R','80:127.0.0.1:8443','nokey@localhost.run']
proc=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                      stderr=subprocess.STDOUT,text=True,errors='replace',bufsize=1)
def stop(*_):
    if proc.poll() is None: proc.terminate()
signal.signal(signal.SIGTERM,stop)
signal.signal(signal.SIGINT,stop)
pattern=re.compile(r'(?<![a-zA-Z0-9.-])(?:https://)?([a-z0-9-]+\.(?:app\.)?lhr\.life)(?![a-zA-Z0-9.-])')
try:
    for line in proc.stdout:
        print(line.rstrip(),flush=True)
        # Free-tier notices can contain a bare hostname rather than an HTTPS URL.
        # Only accept provider-owned lhr.life candidates; gpt-url verifies the actual page.
        clean=re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', line)
        matches=pattern.findall(clean)
        if matches:
            u='https://'+matches[-1]
            tmp=p.with_suffix('.tmp')
            tmp.write_text(u+'\n')
            tmp.chmod(0o644)
            os.replace(tmp,p)
    sys.exit(proc.wait() or 1)
finally:
    p.unlink(missing_ok=True)
    if proc.poll() is None: proc.terminate()
PY
python3 - "$stage/tunnel.py" <<'PY'
import sys,pathlib
compile(pathlib.Path(sys.argv[1]).read_text(),sys.argv[1],"exec")
PY
cat > "$stage/gpt-url" <<'CMD'
#!/bin/bash
set -eu
fail(){ printf '%s\n' "$*" >&2; exit 1; }
systemctl is-active --quiet gpt-link.service || fail '面板未运行。'
systemctl is-active --quiet gpt-link-tunnel.service || fail '隧道未运行。'
[[ $(curl --noproxy '*' -fsS --max-time 3 http://127.0.0.1:8443/health) == ok ]] || fail '本地健康检查失败。'
p=/run/gpt-link-tunnel/url
[[ -r $p ]] || fail '隧道尚未取得候选域名。'
u=$(cat "$p")
[[ $u =~ ^https://[a-z0-9-]+\.(trycloudflare\.com|(app\.)?lhr\.life|localhost\.run)$ ]] || fail '候选域名不符合要求。'
host=$(printf '%s' "$u" | cut -c9-)
code=$(curl --noproxy '*' -sS --max-time 5 -H "Host: $host" -H 'X-Forwarded-Proto: https' -o /dev/null -w '%{http_code}' http://127.0.0.1:8443/admin/) || fail '本地登录请求失败。'
[[ $code == 200 ]] || fail "本地登录页面 HTTP $code"
body=$(curl --noproxy '*' -fsS --connect-timeout 5 --max-time 10 "$u/admin/") || fail "公网 DNS 或 HTTPS 请求失败：$host"
[[ $body == *'<title>GPT-link</title>'* ]] || fail '公网响应不是 GPT-link 登录页面。'
[[ $(cat "$p") == "$u" ]] || fail '域名已更换，请重试。'
printf 'GPT-link 当前访问地址（公网登录页已验证）：\n%s/admin/\n' "$u"
CMD
bash -n "$stage/gpt-url"
backup=$(mktemp -d "$D/backups/lhr-switch.XXXXXX")
cp -p "$D/panel.py" "$D/tunnel.py" "$backup/"
cp -p /usr/local/bin/gpt-url "$backup/gpt-url"
printf '原访问模块已备份：%s\n' "$backup"
changed=1
systemctl stop gpt-link-tunnel.service
install -m 0644 "$stage/known_hosts" "$D/lhr-known-hosts"
install -m 0755 "$stage/panel.py" "$D/panel.py"
install -m 0755 "$stage/tunnel.py" "$D/tunnel.py"
install -m 0755 "$stage/gpt-url" /usr/local/bin/gpt-url
systemctl restart gpt-link.service
systemctl start gpt-link-tunnel.service
printf '正在检查替代隧道公网 HTTPS 登录页面...\n'
for ((i=1;i<=24;i++)); do
  if /usr/local/bin/gpt-url; then
    changed=0
    printf '切换成功。服务沿用原开机自启配置。原账号保留；旧登录会话和临时订阅已结束。\n'
    printf '请在手机浏览器测试。免费域名可能轮换，执行 gpt-url 查询。\n'
    exit 0
  fi
  sleep 5
done
journalctl -u gpt-link-tunnel.service -n 15 --no-pager || true
fail '替代隧道未通过公网登录页验证，触发回滚。'
