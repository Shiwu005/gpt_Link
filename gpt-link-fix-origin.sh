#!/usr/bin/env bash
# GPT-link browser form compatibility hotfix; retain exact Host/Origin and CSRF checks.
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
D=/opt/gpt-link
f="$D/panel.py"
fail(){ printf '错误：%s\n' "$*" >&2; exit 1; }
[[ $EUID == 0 ]] || fail '请使用 root 执行。'
[[ -f $f && ! -L $f && $(stat -c %u "$f") == 0 && -d "$D/backups" ]] || fail '面板文件不存在或权限异常。'
[[ -r /run/gpt-link-tunnel/url ]] || fail '现有隧道尚未就绪。'
u=$(cat /run/gpt-link-tunnel/url)
[[ $u =~ ^https://[a-z0-9-]+\.ngrok-free\.(dev|app)$ ]] || fail '当前不是 ngrok 固定域名。'
host=$(printf '%s' "$u" | cut -c9-)
[[ $(curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:8443/health) == ok ]] || fail '本地面板未就绪。'
tmp=$(mktemp "$D/.panel-fix.XXXXXX")
backup=
changed=0
cleanup(){
  rc=$?
  trap - EXIT
  if (( changed )); then
    printf '检测失败，恢复原面板文件。\n' >&2
    install -m 0755 "$backup" "$f" || rc=1
    systemctl restart gpt-link.service || rc=1
    systemctl start gpt-link-tunnel.service || rc=1
  fi
  rm -f "$tmp"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
python3 - "$f" "$tmp" <<'PY'
import pathlib,sys
s=pathlib.Path(sys.argv[1]).read_text()
old="self.send_header('Referrer-Policy','no-referrer')"
new="self.send_header('Referrer-Policy','same-origin' if ctype.startswith('text/html') else 'no-referrer')"
guard="if not self.host_ok() or self.headers.get('Origin')!=origin():"
if s.count(guard)!=1: raise SystemExit("Origin 安全校验版本不匹配")
if s.count(old)==1 and new not in s: s=s.replace(old,new,1)
elif s.count(new)!=1: raise SystemExit("面板版本不匹配")
compile(s,sys.argv[2],'exec')
pathlib.Path(sys.argv[2]).write_text(s)
PY
if ! cmp -s "$f" "$tmp"; then
  backup=$(mktemp "$D/backups/panel-origin.XXXXXX")
  cat "$f" > "$backup"
  printf '原面板已备份：%s\n' "$backup"
  changed=1
  chmod 0755 "$tmp"
  mv -f "$tmp" "$f"
  systemctl restart gpt-link.service
  systemctl start gpt-link-tunnel.service
fi
for ((i=0;i<15;i++)); do
  if [[ $(curl --noproxy '*' -fsS --max-time 3 http://127.0.0.1:8443/health 2>/dev/null || true) == ok && $(cat /run/gpt-link-tunnel/url 2>/dev/null || true) == "$u" ]]; then break; fi
  sleep 1
done
headers=$(curl --noproxy '*' -fsS --max-time 5 -D - -o /dev/null -H "Host: $host" http://127.0.0.1:8443/admin/)
printf '%s\n' "$headers" | tr -d '\r' | grep -qi '^Referrer-Policy: same-origin$' || fail '登录页来源策略检测失败。'
# Empty POST probes never reach password checking or modify accounts.
for origin in "$u" null https://example.invalid; do
  code=$(curl --noproxy '*' -sS --max-time 5 -o /dev/null -w '%{http_code}' -H "Host: $host" -H "Origin: $origin" -H 'Content-Type: application/x-www-form-urlencoded' -d '' http://127.0.0.1:8443/login)
  if [[ $origin == "$u" ]]; then expected=400; else expected=403; fi
  [[ $code == "$expected" ]] || fail "来源校验测试失败：HTTP $code，预期 $expected"
  printf '来源校验测试：%s -> HTTP %s（符合预期）\n' "$origin" "$code"
done
changed=0
printf '\n修复通过。请关闭旧网页，重新打开：\n%s/admin/\n' "$u"
printf '原账号、密码、数据库及节点配置未直接修改。面板重启会清除旧登录会话和临时订阅。\n'
/usr/local/bin/gpt-url || printf '公网暂未验证，请检查 gpt-status。\n'
