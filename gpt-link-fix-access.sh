#!/usr/bin/env bash
# GPT-link: validate public access and retry Quick Tunnel, without touching accounts or Sing-Box.
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
fail(){ printf '错误：%s\n' "$*" >&2; exit 1; }
[[ $EUID == 0 ]] || fail '请以 root 执行。'
[[ -d /opt/gpt-link/backups && -f /opt/gpt-link/panel.py && -f /opt/gpt-link/tunnel.py ]] || fail '没有找到现有 GPT-link 安装。'
[[ -f /usr/local/bin/gpt-url && ! -L /usr/local/bin/gpt-url && $(stat -c %u /usr/local/bin/gpt-url) == 0 ]] || fail 'gpt-url 文件不存在或所有者异常。'
systemctl is-active --quiet gpt-link.service || fail '面板未启动，请检查 gpt-status。'
[[ $(curl --noproxy '*' -fsS --max-time 5 http://127.0.0.1:8443/health) == ok ]] || fail '本地面板健康检查失败。'
grep -Fq 'trycloudflare' /usr/local/bin/gpt-url || fail '现有 gpt-url 与此修复版本不兼容。'
grep -Fq 'def host_ok(self)' /opt/gpt-link/panel.py || fail '现有面板版本不匹配。'
tmp=$(mktemp /usr/local/bin/.gpt-url.XXXXXX)
trap 'rm -f "$tmp"' EXIT
cat > "$tmp" <<'CMD'
#!/usr/bin/env bash
# GPT-link public access verification v1.1
set -eu
fail(){ printf '%s\n' "$*" >&2; exit 1; }
systemctl is-active --quiet gpt-link.service || fail '管理面板未运行。'
systemctl is-active --quiet gpt-link-tunnel.service || fail '隧道未运行。'
[[ $(curl --noproxy '*' -fsS --max-time 3 http://127.0.0.1:8443/health) == ok ]] || fail '本地面板尚未就绪。'
p=/run/gpt-link-tunnel/url
[[ -r $p ]] || fail '隧道尚未取得域名。'
u=$(cat "$p")
[[ $u =~ ^https://[a-z0-9-]+\.trycloudflare\.com$ ]] || fail '没有有效候选域名。'
host=$(printf '%s' "$u" | cut -c9-)
local_code=$(curl --noproxy '*' -sS --max-time 5 -H "Host: $host" -o /dev/null -w '%{http_code}' http://127.0.0.1:8443/admin/) || fail '本地登录页面请求失败。'
[[ $local_code == 200 ]] || fail "本地登录页 HTTP $local_code（使用正确 Host），未确认可访问。"
public_code=$(curl --noproxy '*' -sS --connect-timeout 5 --max-time 8 -o /dev/null -w '%{http_code}' "$u/admin/") || fail "公网 DNS 或 HTTPS 连接失败：$host"
[[ $public_code == 200 ]] || fail "公网登录页 HTTP $public_code：$host"
[[ $(cat "$p") == "$u" ]] || fail '检测期间域名已更换，请重试。'
printf 'GPT-link 当前访问地址（本机 HTTPS 检测通过）：\n%s/admin/\n' "$u"
CMD
bash -n "$tmp"
if ! cmp -s "$tmp" /usr/local/bin/gpt-url; then
  backup=$(mktemp /opt/gpt-link/backups/gpt-url.XXXXXX)
  cat /usr/local/bin/gpt-url > "$backup"
  chmod 600 "$backup"
  chmod 0755 "$tmp"
  mv -f "$tmp" /usr/local/bin/gpt-url
  printf '已更新 gpt-url，原命令已备份：%s\n' "$backup"
fi
printf '\n本地健康检查通过。开始检查公网登录页，仅在失败时更换临时域名。\n'
for attempt in 0 1 2; do
  if (( attempt > 0 )); then
    printf '\n重新申请 Quick Tunnel 域名（%s/2）...\n' "$attempt"
    systemctl restart gpt-link-tunnel.service
  fi
  for poll in 1 2 3 4 5 6; do
    if /usr/local/bin/gpt-url; then
      printf '公网 GET 检测通过。请在手机浏览器测试登录。\n'
      exit 0
    fi
    if (( poll < 6 )); then sleep 8; fi
  done
done
printf '\nCloudflare 临时域名仍未通过公网访问验证，已停止重试。\n' >&2
if [[ -r /run/gpt-link-tunnel/url ]]; then
  candidate=$(cat /run/gpt-link-tunnel/url)
  printf '最后候选域名（未验证可用）：%s\n' "$candidate" >&2
  if [[ $candidate =~ ^https://[a-z0-9-]+\.trycloudflare\.com$ ]]; then
    host=$(printf '%s' "$candidate" | cut -c9-)
    curl --noproxy '*' -sS --max-time 8 "https://dns.google/resolve?name=$host&type=A" || true
    printf '\n'
  fi
fi
printf '账号数据库、面板、Sing-Box 配置及防火墙均未修改。请保留此输出。\n' >&2
exit 1
