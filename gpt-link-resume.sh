#!/usr/bin/env bash
# GPT-link recovery: only for interrupted v1.0 installation before administrator initialization.
set -Eeuo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
D=/opt/gpt-link
U=gpt-link
fail(){ printf '\n错误：%s\n' "$*" >&2; exit 1; }
[[ $EUID == 0 && -t 0 ]] || fail '请使用 root 交互式 SSH。'
[[ -d /run/systemd/system ]] || fail '需要 systemd。'
[[ -d "$D" && -d "$D/backups" && -d /var/lib/gpt-link ]] || fail '未找到原安装目录。'
for f in "$D/node.py" "$D/panel.py" "$D/tunnel.py" "$D/node-ip" /etc/sudoers.d/gpt-link; do
  [[ -f $f && ! -L $f && $(stat -c %u "$f") == 0 ]] || fail "原安装文件缺失或所有者异常：$f"
done
getent passwd "$U" >/dev/null && getent group "$U" >/dev/null || fail '原服务账号不存在。'
[[ $(stat -c %U /var/lib/gpt-link) == "$U" ]] || fail '数据库目录所有者异常。'
for f in /var/lib/gpt-link/accounts.sqlite3 /var/lib/gpt-link/accounts.sqlite3-wal /var/lib/gpt-link/accounts.sqlite3-shm /var/lib/gpt-link/accounts.sqlite3-journal /etc/systemd/system/gpt-link.service /etc/systemd/system/gpt-link-tunnel.service; do
  [[ ! -e $f && ! -L $f ]] || fail "发现已有数据库或服务，停止以保护数据：$f"
done
for n in url status start stop restart renew backup; do [[ ! -e /usr/local/bin/gpt-$n && ! -L /usr/local/bin/gpt-$n ]] || fail "已有管理命令：gpt-$n"; done
[[ -x /usr/bin/cloudflared ]] || fail 'Cloudflared 未安装。'
systemctl is-active --quiet sing-box.service || fail 'Sing-Box 未运行。'
[[ ! -e /opt/sing-box/sub.env ]] && ! systemctl is-active --quiet sing-box-plus-sub.service || fail '请先关闭原脚本订阅。'
grep -Fxq 'gpt-link ALL=(root) NOPASSWD: /opt/gpt-link/node.py ""' /etc/sudoers.d/gpt-link || fail 'sudo 规则不匹配。'
visudo -cf /etc/sudoers.d/gpt-link
printf '{"op":"check"}\n' | "$D/node.py" || fail '节点配置检查失败。'
printf '\n=== GPT-link 恢复安装 ===\n仅继续管理员初始化及服务启动；不重装依赖。\n初始化独立节点凭证可能短暂重启 Sing-Box。\n'
while true; do
  read -r -p '总管理员账号 [admin]: ' ADMIN </dev/tty
  ADMIN=${ADMIN:-admin}
  [[ $ADMIN =~ ^[A-Za-z0-9_.-]{1,64}$ ]] && break
  printf '账号仅允许英文字母、数字、下划线、点和连字符。请重试。\n'
done
while true; do
  read -r -s -p '总管理员密码（至少12字符，输入时不显示）: ' PASS </dev/tty; echo
  if (( ${#PASS} < 12 || ${#PASS} > 256 )); then
    printf '密码长度必须为12至256字符，请重试。\n'; unset PASS; continue
  fi
  read -r -s -p '再次输入相同密码: ' PASS2 </dev/tty; echo
  if [[ $PASS != "$PASS2" ]]; then
    printf '两次密码不一致，请重试。\n'; unset PASS PASS2; continue
  fi
  break
done
printf '%s\n%s\n' "$ADMIN" "$PASS" | runuser -u "$U" -- /usr/bin/python3 -I "$D/panel.py" init
unset PASS PASS2
cat >/etc/systemd/system/gpt-link.service <<'UNIT'
[Unit]
Description=GPT-link account and temporary subscription manager
After=network-online.target sing-box.service
Wants=network-online.target
Wants=sing-box.service
StartLimitIntervalSec=120
StartLimitBurst=4
[Service]
Type=simple
User=gpt-link
Group=gpt-link
UMask=0077
WorkingDirectory=/opt/gpt-link
ExecStart=/usr/bin/python3 -I /opt/gpt-link/panel.py
Restart=on-failure
RestartSec=5
TimeoutStopSec=150
PrivateTmp=true
[Install]
WantedBy=multi-user.target
UNIT
cat >/etc/systemd/system/gpt-link-tunnel.service <<'UNIT'
[Unit]
Description=GPT-link temporary HTTPS Quick Tunnel
After=network-online.target gpt-link.service
Wants=network-online.target
Requires=gpt-link.service
StartLimitIntervalSec=0
[Service]
Type=simple
DynamicUser=yes
RuntimeDirectory=gpt-link-tunnel
RuntimeDirectoryMode=0755
StateDirectory=gpt-link-tunnel
Environment=HOME=/var/lib/gpt-link-tunnel
ExecStart=/usr/bin/python3 -I /opt/gpt-link/tunnel.py
Restart=always
RestartSec=10
NoNewPrivileges=yes
PrivateTmp=true
ProtectSystem=strict
ProtectHome=yes
[Install]
WantedBy=multi-user.target
UNIT
chmod 0644 /etc/systemd/system/gpt-link.service /etc/systemd/system/gpt-link-tunnel.service
cat >/usr/local/bin/gpt-url <<'CMD'
#!/bin/bash
set -eu
if ! systemctl is-active --quiet gpt-link || ! systemctl is-active --quiet gpt-link-tunnel; then echo '管理系统或隧道未运行，请运行 gpt-status。' >&2; exit 1; fi
curl -fsS --max-time 3 http://127.0.0.1:8443/health >/dev/null || { echo '面板尚未就绪。' >&2; exit 1; }
p=/run/gpt-link-tunnel/url
[[ -r $p ]] || { echo '隧道尚未取得域名，请运行 gpt-status。' >&2; exit 1; }
u=$(cat "$p")
[[ $u =~ ^https://[a-z0-9-]+\.trycloudflare\.com$ ]] || { echo '无有效域名。' >&2; exit 1; }
printf 'GPT-link 当前访问地址：\n%s/admin/\n' "$u"
CMD
cat >/usr/local/bin/gpt-status <<'CMD'
#!/bin/bash
systemctl --no-pager status gpt-link gpt-link-tunnel
CMD
cat >/usr/local/bin/gpt-start <<'CMD'
#!/bin/bash
set -e
systemctl start gpt-link gpt-link-tunnel
CMD
cat >/usr/local/bin/gpt-stop <<'CMD'
#!/bin/bash
set -e
systemctl stop gpt-link-tunnel gpt-link
CMD
cat >/usr/local/bin/gpt-restart <<'CMD'
#!/bin/bash
set -e
systemctl stop gpt-link-tunnel
systemctl restart gpt-link
systemctl start gpt-link-tunnel
CMD
cat >/usr/local/bin/gpt-renew <<'CMD'
#!/bin/bash
set -e
systemctl restart gpt-link-tunnel
CMD
cat >/usr/local/bin/gpt-backup <<'CMD'
#!/bin/bash
set -eu
umask 077
[[ $EUID == 0 ]] || { echo '请使用 root。'; exit 1; }
/usr/bin/python3 -I - <<'PY'
import sqlite3,pathlib,time,os
p=pathlib.Path('/opt/gpt-link/backups')/('accounts-'+str(time.time_ns())+'.sqlite3')
a=sqlite3.connect('file:/var/lib/gpt-link/accounts.sqlite3?mode=ro',uri=True); b=sqlite3.connect(p); a.backup(b); b.close(); a.close(); os.chmod(p,0o600); print(p)
PY
CMD
chmod 0755 /usr/local/bin/gpt-{url,status,start,stop,restart,renew,backup}
systemctl daemon-reload
systemctl enable --now gpt-link.service gpt-link-tunnel.service
printf '\n正在检测面板和免费隧道状态...\n'
for ((i=0;i<45;i++)); do
  if /usr/local/bin/gpt-url 2>/dev/null; then
    printf '\n安装完成。本地面板与隧道已启动。请在浏览器测试登录及节点连接。\n查询新域名：gpt-url；查看状态：gpt-status\n'
    exit 0
  fi
  sleep 1
done
printf '\n面板及隧道服务已安装，但尚未确认域名就绪。请执行 gpt-status 和 journalctl -u gpt-link-tunnel -n 30 --no-pager。不要重复安装。\n' >&2
exit 1