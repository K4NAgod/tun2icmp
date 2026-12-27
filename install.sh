#!/bin/bash
# Installs tun2icmp as a systemd service, asking for what it needs to know.
#
#   install.sh [server|client|add|status|uninstall]    without arguments: a menu
#
# It looks for the program next to itself and in the build directory; set
# TUN2ICMP to use another one.
set -u
PROGRAM=/usr/local/bin/tun2icmp
DIR=/etc/tun2icmp
CONF=$DIR/tun2icmp.conf
NAT=$DIR/nat.nft
UNIT=/etc/systemd/system/tun2icmp.service
SYSCTL=/etc/sysctl.d/90-tun2icmp.conf
IGNORE_ALL=/proc/sys/net/ipv4/icmp_echo_ignore_all
umask 077 # the configuration holds private keys

say()  { printf '%s\n' "$*"; }
ok()   { printf '\033[32m✓\033[0m %s\n' "$*"; }
warn() { printf '\033[33m! %s\033[0m\n' "$*"; }
die()  { printf '\033[31m错误：%s\033[0m\n' "$*" >&2; exit 1; }

ask() { # variable, question, default
  local _input # a name no caller uses, or the result would end up in here
  read -rp "$2${3:+ [$3]}: " _input || die "输入已结束"
  printf -v "$1" '%s' "${_input:-${3:-}}"
}

yes() { # question, default y or n
  local reply
  ask reply "$1 (y/n)" "$2"
  [[ $reply == [yY]* ]]
}

is_ipv4() {
  local part
  [[ $1 =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
  for part in ${1//./ }; do ((10#$part <= 255)) || return 1; done
}

is_private() { [[ $1 =~ ^(10|127|169\.254|192\.168|172\.(1[6-9]|2[0-9]|3[01])|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7]))\. ]]; }

setting() { sed -n "s/^$1 *= *//p" "$CONF" | head -1; }

require_installed() { [ -f "$CONF" ] || die "还没有安装"; }

is_server() { ! grep -q '^Endpoint' "$CONF"; }

prepare() {
  local need source
  for need in systemctl ip base64; do command -v $need >/dev/null || die "缺少命令 $need"; done
  [ -c /dev/net/tun ] || modprobe tun 2>/dev/null
  [ -c /dev/net/tun ] || die "没有 /dev/net/tun，这台机器（可能是容器）不支持 TUN 网卡"

  local here; here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
  for source in "${TUN2ICMP:-}" "$here/tun2icmp" "$here/target/x86_64-unknown-linux-musl/release/tun2icmp" "$PROGRAM"; do
    [ -f "$source" ] && break
  done
  [ -f "$source" ] || die "找不到 tun2icmp 程序。请先编译（见 README），再把它和本脚本放在同一目录"

  if [ -f "$CONF" ]; then
    yes "已经安装过，要覆盖现有配置吗？旧配置会备份" n || exit 0
    cp "$CONF" "$CONF.$(date +%Y%m%d-%H%M%S).bak"
  fi
  systemctl stop tun2icmp 2>/dev/null
  if [ "$source" != "$PROGRAM" ]; then
    install -m 755 "$source" "$PROGRAM" || die "无法安装到 $PROGRAM"
  fi
  "$PROGRAM" genkey >/dev/null 2>&1 || die "$source 无法在这台机器上运行，请确认是 $(uname -m) 的 Linux 版本"
  mkdir -p "$DIR"
}

write_unit() { # server|client
  local extra=
  if [ "$1" = server ]; then
    extra="ExecStartPre=$(command -v nft) -f $NAT
ExecStopPost=-$(command -v nft) delete table ip tun2icmp"
    # The program restores this itself, unless it crashes.
    [ "$(cat $IGNORE_ALL)" = 0 ] && extra+="
ExecStopPost=-/bin/sh -c 'echo 0 >$IGNORE_ALL'"
  fi
  cat >"$UNIT" <<UNIT
[Unit]
Description=tun2icmp VPN ($1)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
ExecStart=$PROGRAM run -c $CONF
${extra:+$extra
}Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
UNIT
  chmod 644 "$UNIT"
}

start() {
  systemctl daemon-reload
  systemctl enable -q tun2icmp && systemctl restart tun2icmp
  sleep 1.5
  systemctl is-active -q tun2icmp && return
  journalctl -u tun2icmp -n 8 --no-pager -o cat
  die "服务没有启动成功，原因见上面的日志"
}

install_server() {
  local address guess net existing
  command -v nft >/dev/null || die "缺少命令 nft，请先安装 nftables"
  prepare
  guess=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')
  if [ -n "$guess" ] && is_private "$guess"; then
    warn "本机网卡上是内网地址 $guess，请填写客户端能访问到的公网地址"
    guess=
  fi
  while ask address "服务端的公网 IPv4 或域名" "$guess"; [[ ! $address =~ ^[A-Za-z0-9.-]+$ ]]; do warn "格式不对"; done
  while :; do
    ask net "隧道网段（/24）" 10.9.0.0
    net=${net%/24}
    if ! is_ipv4 "$net" || [[ $net != *.0 ]]; then warn "请填写类似 10.9.0.0 的网段"; continue; fi
    existing=$(ip -4 route show root "$net/24" | grep -v ' dev t2i0 ')
    [ -z "$existing" ] && break
    warn "这个网段已被占用：$existing"
  done
  net=${net%.0}

  cat >"$CONF" <<CONF
# Server: $address
[Interface]
PrivateKey = $("$PROGRAM" genkey)
Address = $net.1/24
CONF
  cat >"$NAT" <<NFT
table ip tun2icmp
delete table ip tun2icmp
table ip tun2icmp {
  chain post {
    type nat hook postrouting priority srcnat;
    ip saddr $net.0/24 oifname != "t2i0" masquerade
  }
}
NFT
  if [ "$(cat /proc/sys/net/ipv4/ip_forward)" = 0 ]; then
    say "net.ipv4.ip_forward = 1" >"$SYSCTL"
    chmod 644 "$SYSCTL"
    sysctl -q -p "$SYSCTL" || warn "无法打开 IP 转发，客户端将不能经服务端上网"
  fi
  write_unit server
  new_client
  ok "服务端已启动，并会开机自动运行"
  if nft list ruleset | grep -q 'hook forward .*policy drop'; then
    warn "本机防火墙默认丢弃转发流量（常见于 Docker 或 ufw），需要另外放行网卡 t2i0，客户端才能上网"
  fi
  say "请确认云服务商的安全组允许入站 ICMP。"
}

# Adds a client to the server's configuration and shows its connection code.
new_client() {
  local name server net n key code
  server=$(sed -n 's/^# Server: //p' "$CONF")
  net=$(setting Address); net=${net%.*}
  for n in $(seq 2 254); do grep -q "^AllowedIPs = $net\.$n/32" "$CONF" || break; done
  grep -q "^AllowedIPs = $net\.$n/32" "$CONF" && die "网段里的地址已用完"
  ask name "给客户端起个名字" "client$((n - 1))"
  name=${name//[^[:alnum:]._-]/_}
  key=$("$PROGRAM" genkey)
  cat >>"$CONF" <<CONF

# Client: $name
[Peer]
PublicKey = $("$PROGRAM" pubkey <<<"$key")
AllowedIPs = $net.$n/32
CONF
  start
  code=$(base64 -w0 <<CONF
[Interface]
PrivateKey = $key
Address = $net.$n/24

[Peer]
PublicKey = $(setting PrivateKey | "$PROGRAM" pubkey)
Endpoint = $server
AllowedIPs = $net.0/24
CONF
)
  say
  say "客户端 $name 的连接码（一整行，里面有私钥，请像密码一样保管，它不会再次显示）："
  say
  say "$code"
  say
  say "在客户端机器上运行本脚本，选择“安装客户端”，再粘贴连接码。"
}

add_client() {
  require_installed
  is_server || die "这台机器是客户端，请在服务端添加"
  yes "添加后要重启服务，已连接的客户端会中断几十秒。继续吗？" y || exit 0
  new_client
}

install_client() {
  local code text net choice default=1
  prepare
  while :; do
    ask code "粘贴服务端给出的连接码"
    text=$(base64 -d <<<"${code//[[:space:]]/}" 2>/dev/null | tr -d '\0')
    [[ $text == "[Interface]"*PrivateKey*Endpoint*AllowedIPs* ]] && break
    warn "连接码不完整或有误，请整行复制"
  done
  say "哪些流量走隧道？"
  say "  1) 全部 IPv4 流量，经服务端上网"
  say "  2) 只有隧道网段，用来访问服务端"
  if [ -n "${SSH_CONNECTION:-}" ]; then
    default=2
    warn "你正通过 SSH 操作这台机器。选 1 会改变回程路由，SSH 很可能断开并且连不回来"
  fi
  while ask choice "请选择" $default; [[ $choice != [12] ]]; do :; done
  [ "$choice" = 1 ] && text=$(sed 's|^AllowedIPs = .*|AllowedIPs = 0.0.0.0/0|' <<<"$text")
  printf '%s\n' "$text" >"$CONF"
  rm -f "$NAT" "$SYSCTL" # in case this was a server before
  write_unit client
  start
  net=$(setting Address); net=${net%.*}
  if ping -c 1 -W 2 "$net.1" >/dev/null 2>&1 || ping -c 3 -W 2 "$net.1" >/dev/null 2>&1; then
    ok "已连上服务端，隧道延迟 $(ping -c 3 -i 0.3 -q "$net.1" | sed -n 's/.*= [0-9.]*\/\([0-9.]*\)\/.*/\1/p') ms，并会开机自动运行"
  else
    warn "服务已启动，但还 ping 不通 $net.1。请检查："
    say "  - 能否 ping 通服务端地址 $(setting Endpoint)"
    say "  - 服务端的安全组和防火墙是否放行 ICMP"
    say "  - 服务端是否在运行：在服务端执行 systemctl status tun2icmp"
  fi
}

status() {
  require_installed
  systemctl status tun2icmp --no-pager -n 5
  say
  ip -br addr show dev t2i0 2>/dev/null
  if is_server; then
    say "客户端："
    awk '/^# Client: /{name=$3} /^AllowedIPs/{print "  " name, $3}' "$CONF"
  fi
}

uninstall() {
  [ -f "$UNIT" ] || [ -f "$CONF" ] || die "还没有安装"
  yes "确定要卸载 tun2icmp 吗？" n || exit 0
  systemctl disable -q --now tun2icmp 2>/dev/null
  rm -f "$UNIT" "$PROGRAM"
  systemctl daemon-reload
  if [ -f "$SYSCTL" ]; then
    rm -f "$SYSCTL"
    say "IP 转发在重启前保持打开，以免影响其他程序。"
  fi
  if yes "同时删除配置和密钥（$DIR）吗？删除后无法恢复" n; then rm -rf "$DIR"; fi
  ok "已卸载"
}

[ "$(uname -s)" = Linux ] || die "只支持 Linux"
[ "$(id -u)" = 0 ] || die "请用 root 运行"
choice=${1:-}
if [ -z "$choice" ]; then
  say "tun2icmp 安装脚本"
  say "  1) 安装服务端"
  say "  2) 安装客户端"
  say "  3) 添加客户端（在服务端运行）"
  say "  4) 查看状态"
  say "  5) 卸载"
  ask choice "请选择"
fi
case $choice in
1 | server) install_server ;;
2 | client) install_client ;;
3 | add) add_client ;;
4 | status) status ;;
5 | uninstall) uninstall ;;
*) die "没有这个选项：$choice" ;;
esac
