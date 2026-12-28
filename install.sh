#!/bin/bash
# Builds tun2icmp from its source, sets it up as a systemd service, and later
# updates or removes it.
#
#   install.sh [install|config|add|status|update|uninstall]    or a menu without
#
# Everything needed for building goes to a temporary directory and is deleted
# afterwards, including the packages that had to be installed for it. Set TUN2ICMP
# to the path of a program built elsewhere to skip building.
set -u
REPO=https://github.com/K4NAgod/tun2icmp
BRANCH=main
RUST_OFFICIAL=https://static.rust-lang.org
# For mainland China, by the University of Science and Technology of China. Cargo
# checks what it downloads against the hashes in Cargo.lock.
RUST_MIRROR=https://mirrors.ustc.edu.cn/rust-static
CRATES_MIRROR=https://mirrors.ustc.edu.cn/crates.io-index/
PROGRAM=/usr/local/bin/tun2icmp
MANAGER=/usr/local/bin/tun2icmp-ctl
DIR=/etc/tun2icmp
CONF=$DIR/tun2icmp.conf
NAT=$DIR/nat.nft
VERSION=$DIR/version
UNIT=/etc/systemd/system/tun2icmp.service
SYSCTL=/etc/sysctl.d/90-tun2icmp.conf
IGNORE_ALL=/proc/sys/net/ipv4/icmp_echo_ignore_all
FORWARD=/proc/sys/net/ipv4/ip_forward
IPV6=/proc/sys/net/ipv6
BUILDS=/var/tmp/tun2icmp-build # on disk, as /tmp is often in memory
MIN_DISK=1800   # MB, building takes 1300
MIN_MEMORY=1500 # MB, including swap; building takes up to 900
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

has_ipv6() { [ "$(cat "$IPV6/conf/default/disable_ipv6" 2>/dev/null)" = 0 ]; }

# The address this machine uses on the internet, if any.
own_address() { # 4|6
  local to=1.1.1.1
  [ "$1" = 6 ] && to=2606:4700:4700::1111
  ip "-$1" route get $to 2>/dev/null | sed -n 's/.* src \([0-9a-f.:]*\).*/\1/p'
}

setting() { sed -n "s/^$1 *= *//p" "$CONF" | head -1; }

require_config() { [ -f "$CONF" ] || die "还没有安装或配置，请先运行 install"; }

is_server() { ! grep -q '^Endpoint' "$CONF"; }

check_system() {
  local need
  for need in systemctl ip base64; do command -v $need >/dev/null || die "缺少命令 $need"; done
  [[ $(uname -m) =~ ^(x86_64|aarch64)$ ]] || die "不支持 $(uname -m) 处理器"
  [ -c /dev/net/tun ] || modprobe tun 2>/dev/null
  [ -c /dev/net/tun ] || die "没有 /dev/net/tun，这台机器（可能是容器）不支持 TUN 网卡"
}

# --- Building ---

WORK=  # temporary directory
SWAP=  # temporary swap file in it
ADDED= # packages installed for building
COMMIT=

cleanup() {
  [ -n "$WORK" ] || return 0
  say "正在删除源码和编译环境……"
  [ -n "$SWAP" ] && swapoff "$SWAP"
  if [ -n "${ADDED// /}" ]; then
    # shellcheck disable=SC2086 # one argument per package
    apt purge $ADDED >"$WORK/purge.log" 2>&1 ||
      warn "没能移除这些软件包：$ADDED"
  fi
  rm -rf "$WORK"
  WORK='' SWAP='' ADDED=''
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

apt() ( # waits for other package managers, and keeps no downloads
  umask 022
  DEBIAN_FRONTEND=noninteractive apt-get -y -q -o DPkg::Lock::Timeout=300 -o APT::Keep-Downloaded-Packages=false "$@"
)

packages() { dpkg-query -W -f '${db:Status-Abbrev} ${binary:Package}\n' | sed -n 's/^ii *//p' | sort; }

install_for_build() { # Debian packages
  local log=$WORK/apt.log
  command -v apt-get >/dev/null || die "编译需要 gcc、libc 头文件、curl 和 tar，请先用系统的包管理器安装"
  say "安装编译工具：$*（编译后会移除）"
  packages >"$WORK/before"
  if ! { apt update && apt install --no-install-recommends "$@"; } >"$log" 2>&1; then
    tail -5 "$log"
    die "软件包安装失败"
  fi
  packages >"$WORK/after"
  ADDED+=" $(comm -13 "$WORK/before" "$WORK/after" | xargs)"
}

download() { # address, file, more arguments for curl; gives up on dead connections
  curl -fL --retry 3 --connect-timeout 15 --speed-limit 1000 --speed-time 30 -o "$2" "${@:3}" "$1"
}

fetch() {
  WORK=$(mktemp -d "$BUILDS.XXXXXX") || die "无法创建临时目录"
  command -v curl >/dev/null || install_for_build curl ca-certificates
  say "从 $REPO 下载源码……"
  download "$REPO/archive/refs/heads/$BRANCH.tar.gz" "$WORK/source.tar.gz" -sS || die "源码下载失败"
  # Git writes the commit into the archives it makes.
  COMMIT=$(gzip -dc "$WORK/source.tar.gz" 2>/dev/null | head -c 1024 | grep -ao 'comment=[0-9a-f]\{40\}')
  COMMIT=${COMMIT#comment=}
  mkdir "$WORK/source" && tar -xzf "$WORK/source.tar.gz" -C "$WORK/source" --strip-components=1 || die "源码包损坏"
}

# Sets where rustup and cargo download from.
choose_source() {
  local choice default=1
  export RUSTUP_HOME=$WORK/rustup CARGO_HOME=$WORK/cargo RUSTUP_DIST_SERVER=$RUST_OFFICIAL
  say "正在测试下载速度……"
  # Two megabytes in five seconds, or some 200 MB would take too long.
  curl -fs -r 0-2097151 -m 5 -o /dev/null "$RUST_OFFICIAL/rustup/dist/$(uname -m)-unknown-linux-gnu/rustup-init" || default=2
  say "Rust 编译器和依赖包从哪里下载？"
  say "  1) 官方源"
  say "  2) 中国大陆镜像（中国科学技术大学）"
  [ $default = 2 ] && say "这台机器连接官方源很慢，建议选 2"
  while ask choice "请选择" $default; [[ $choice != [12] ]]; do :; done
  if [ "$choice" = 2 ]; then
    RUSTUP_DIST_SERVER=$RUST_MIRROR
    mkdir "$CARGO_HOME"
    cat >"$CARGO_HOME/config.toml" <<CARGO
[source.crates-io]
replace-with = "mirror"
[source.mirror]
registry = "sparse+$CRATES_MIRROR"
CARGO
  fi
}

can_compile() { gcc -x c -include stdio.h -o "$WORK/test" - <<<'int main() { return 0; }' 2>/dev/null; }

compile() {
  local memory jobs rust start=$SECONDS
  local free; free=$(df -Pm "$WORK" | awk 'NR == 2 { print $4 }')
  ((free >= MIN_DISK)) || die "编译需要约 $MIN_DISK MB 磁盘空间，$WORK 所在的分区只剩 $free MB"
  choose_source
  can_compile || install_for_build gcc libc6-dev
  can_compile || die "gcc 不能正常工作"

  memory=$(awk '/^(MemAvailable|SwapFree):/ { sum += $2 } END { print int(sum / 1024) }' /proc/meminfo)
  if ((memory < MIN_MEMORY)); then
    say "可用内存只有 $memory MB，临时增加 2 GB 交换空间"
    if ((free >= MIN_DISK + 2048)) && (fallocate -l 2G "$WORK/swap" && mkswap "$WORK/swap" && swapon "$WORK/swap") >/dev/null 2>&1; then
      SWAP=$WORK/swap
    else
      rm -f "$WORK/swap"
      warn "无法增加交换空间，编译可能因内存不足而失败"
    fi
  fi
  jobs=$((memory / 500)) # megabytes per compiler process
  ((jobs > $(nproc))) && jobs=$(nproc)
  ((jobs < 1)) && jobs=1

  rust=$(sed -n 's/^rust-version = "\(.*\)"/\1/p' "$WORK/source/Cargo.toml")
  say "下载 Rust $rust 编译器，约 200 MB……"
  # Without the first toolchain rustup-init has nothing to say, and rustup itself
  # shows its progress.
  { download "$RUSTUP_DIST_SERVER/rustup/dist/$(uname -m)-unknown-linux-gnu/rustup-init" "$WORK/rustup-init" --progress-bar &&
    chmod +x "$WORK/rustup-init" &&
    RUSTUP_INIT_SKIP_PATH_CHECK=yes "$WORK/rustup-init" -y -q --no-modify-path --default-toolchain none >/dev/null &&
    "$CARGO_HOME/bin/rustup" toolchain install "$rust" --profile minimal --no-self-update; } || die "Rust 编译器安装失败"
  # With all downloads in one connection, large ones time out on some networks.
  export CARGO_HTTP_MULTIPLEXING=false CARGO_NET_RETRY=10
  say "开始编译，配置低的机器需要多等一会儿……"
  TMPDIR=$WORK CARGO_TARGET_DIR=$WORK/target "$CARGO_HOME/bin/cargo" "+$rust" build --release --locked --jobs $jobs \
    --manifest-path "$WORK/source/Cargo.toml" || die "编译失败"
  "$WORK/target/release/tun2icmp" genkey >/dev/null || die "编译出的程序无法运行"
  ok "编译完成，用时 $(((SECONDS - start) / 60)) 分 $(((SECONDS - start) % 60)) 秒"
}

install_built() {
  mkdir -p "$DIR"
  install -m 755 "$WORK/target/release/tun2icmp" "$PROGRAM" &&
    install -m 755 "$WORK/source/install.sh" "$MANAGER" &&
    say "$COMMIT" >"$VERSION" || die "无法安装到 $PROGRAM"
}

# --- Installing and updating ---

install_all() {
  check_system
  if [ -n "${TUN2ICMP:-}" ]; then
    "$TUN2ICMP" genkey >/dev/null || die "$TUN2ICMP 无法在这台机器上运行"
    mkdir -p "$DIR"
    install -m 755 "$TUN2ICMP" "$PROGRAM" || die "无法安装到 $PROGRAM"
    [ -f "$0" ] && install -m 755 "$0" "$MANAGER"
    rm -f "$VERSION"
    if [ -f "$CONF" ]; then
      start
      ok "程序已替换，配置不变"
      return
    fi
  elif [ -x "$PROGRAM" ] && [ -f "$VERSION" ] && [ ! -f "$CONF" ]; then
    say "程序已经编译好了，直接开始配置。"
  else
    [ -f "$CONF" ] && die "已经安装过。更新请用 update，修改配置请用 config"
    fetch
    compile
    install_built
    cleanup
  fi
  configure
}

update() {
  require_config
  check_system
  local old from; old=$(cat "$VERSION" 2>/dev/null)
  from=${old:0:7} from=${from:-旧版本}
  fetch
  if [ -n "$COMMIT" ] && [ "$COMMIT" = "$old" ]; then
    ok "已经是最新版本（$from）"
    yes "仍要重新编译吗？" n || return 0
  fi
  compile
  cp -p "$PROGRAM" "$WORK/previous"
  cp -p "$MANAGER" "$WORK/previous-manager" 2>/dev/null
  install_built
  if restart; then
    if [ "$COMMIT" = "$old" ]; then ok "已重新编译并重启"; return; fi
    ok "已从 $from 更新到 ${COMMIT:0:7}。建议把另一端也更新到同一版本"
    return
  fi
  journalctl -u tun2icmp -n 8 --no-pager -o cat
  install -m 755 "$WORK/previous" "$PROGRAM"
  [ -f "$WORK/previous-manager" ] && install -m 755 "$WORK/previous-manager" "$MANAGER"
  say "$old" >"$VERSION"
  restart && die "新版本无法启动，已退回原来的版本，服务正常运行"
  die "新版本无法启动，退回原来的版本后仍然无法启动，原因见 journalctl -u tun2icmp"
}

configure() {
  local role
  [ -x "$PROGRAM" ] || die "还没有安装，请先运行 install"
  if [ -f "$CONF" ]; then
    yes "要覆盖现有配置吗？旧配置会备份" n || return 0
    cp "$CONF" "$CONF.$(date +%Y%m%d-%H%M%S).bak"
  fi
  say "这台机器用作："
  say "  1) 服务端，有公网 IPv4 或 IPv6 地址"
  say "  2) 客户端"
  while ask role "请选择"; [[ $role != [12] ]]; do :; done
  systemctl stop tun2icmp 2>/dev/null
  if [ "$role" = 1 ]; then configure_server; else configure_client; fi
  say "以后用 tun2icmp-ctl 添加客户端、查看状态、更新或卸载。"
}

write_unit() { # server|client
  local extra='' file
  if [ "$1" = server ]; then
    extra="ExecStartPre=$(command -v nft) -f $NAT
ExecStopPost=-$(command -v nft) delete table ip tun2icmp"
    offers_ipv6 && extra+="
ExecStopPost=-$(command -v nft) delete table ip6 tun2icmp"
    # The program restores these itself, unless it crashes.
    for file in "$IGNORE_ALL" "$IPV6/icmp/echo_ignore_all"; do
      [ "$(cat "$file" 2>/dev/null)" = 0 ] && extra+="
ExecStopPost=-/bin/sh -c 'echo 0 >$file'"
    done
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

restart() {
  systemctl daemon-reload
  systemctl enable -q tun2icmp && systemctl restart tun2icmp
  sleep 1.5
  systemctl is-active -q tun2icmp
}

start() {
  restart && return
  journalctl -u tun2icmp -n 8 --no-pager -o cat
  die "服务没有启动成功，原因见上面的日志"
}

# Whether this server passes IPv6 on to the internet.
offers_ipv6() { grep -q '^table ip6' "$NAT"; }

configure_server() {
  local address guess guess6 net net6='' existing
  if ! command -v nft >/dev/null; then
    command -v apt-get >/dev/null && yes "服务端需要 nftables，现在安装吗？" y &&
      apt install nftables >/dev/null
    command -v nft >/dev/null || die "请先安装 nftables，再运行一次本脚本"
  fi
  guess=$(own_address 4) guess6=$(own_address 6)
  [[ $guess6 == f[cde]* ]] && guess6= # not a public address
  if [ -z "$guess" ] || is_private "$guess"; then
    [ -n "$guess" ] && warn "本机网卡上的 IPv4 是内网地址 $guess，请填写客户端能访问到的公网地址"
    guess=$guess6
  elif [ -n "$guess6" ]; then
    say "这台机器也有 IPv6 地址 $guess6，客户端连哪个都可以。"
  fi
  while ask address "服务端的公网 IP 或域名" "$guess"; [[ ! $address =~ ^[A-Za-z0-9.:-]+$ ]]; do warn "格式不对"; done
  while :; do
    ask net "隧道网段（/24）" 10.9.0.0
    net=${net%/24}
    if ! is_ipv4 "$net" || [[ $net != *.0 ]]; then warn "请填写类似 10.9.0.0 的网段"; continue; fi
    existing=$(ip -4 route show root "$net/24" | grep -v ' dev t2i0 ')
    [ -z "$existing" ] && break
    warn "这个网段已被占用：$existing"
  done
  net=${net%.0}
  # A random private network, as RFC 4193 asks for.
  has_ipv6 && net6=fd$(od -An -N5 -tx1 /dev/urandom | tr -d ' \n' | sed 's/^\(..\)\(....\)/\1:\2:/')

  cat >"$CONF" <<CONF
# Server: $address
[Interface]
PrivateKey = $("$PROGRAM" genkey)
Address = $net.1/24${net6:+, $net6::1/64}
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
  if [ -n "$net6" ] && [ -n "$guess6" ]; then
    cat >>"$NAT" <<NFT
table ip6 tun2icmp
delete table ip6 tun2icmp
table ip6 tun2icmp {
  chain post {
    type nat hook postrouting priority srcnat;
    ip6 saddr $net6::/64 oifname != "t2i0" masquerade
  }
}
NFT
  fi
  enable_forwarding
  write_unit server
  new_client
  ok "服务端已启动，并会开机自动运行"
  if nft list ruleset 2>/dev/null | grep -q 'hook forward .*policy drop'; then
    warn "本机防火墙默认丢弃转发流量（常见于 Docker 或 ufw），需要另外放行网卡 t2i0，客户端才能上网"
  fi
  offers_ipv6 || say "服务端没有可用的公网 IPv6，客户端只能通过隧道访问 IPv4 网站。"
  say "请确认云服务商的安全组允许入站 ICMP，用 IPv6 连接时是 ICMPv6。"
}

enable_forwarding() {
  local dev
  [ "$(cat "$FORWARD")" = 0 ] && say "net.ipv4.ip_forward = 1" >>"$SYSCTL"
  if offers_ipv6 && [ "$(cat "$IPV6/conf/all/forwarding")" = 0 ]; then
    # Forwarding stops the kernel from listening to other routers, from which this
    # machine may have its address and its default route. 2 makes it listen anyway.
    for dev in $(ip -6 route show default | sed -n 's/.* dev \([^ ]*\).*/\1/p' | sort -u); do
      [ "$(cat "$IPV6/conf/$dev/accept_ra")" = 1 ] && say "net/ipv6/conf/$dev/accept_ra = 2" >>"$SYSCTL"
    done
    say "net.ipv6.conf.all.forwarding = 1" >>"$SYSCTL"
  fi
  [ -f "$SYSCTL" ] || return 0
  chmod 644 "$SYSCTL"
  sysctl -q -p "$SYSCTL" || warn "无法打开 IP 转发，客户端将不能经服务端上网"
}

# In a connection code: the server can reach the internet over IPv6.
IPV6_NOTE="# IPv6"

# Adds a client to the server's configuration and shows its connection code.
new_client() {
  local name server net net6 n key code
  server=$(sed -n 's/^# Server: //p' "$CONF")
  net=$(setting Address); net=${net%.*}
  net6=$(setting Address | sed -n 's/.*, \(.*\)::1\/64$/\1/p')
  for n in $(seq 2 254); do grep -q "^AllowedIPs = $net\.$n/32" "$CONF" || break; done
  grep -q "^AllowedIPs = $net\.$n/32" "$CONF" && die "网段里的地址已用完"
  ask name "给客户端起个名字" "client$((n - 1))"
  name=${name//[^[:alnum:]._-]/_}
  key=$("$PROGRAM" genkey)
  cat >>"$CONF" <<CONF

# Client: $name
[Peer]
PublicKey = $("$PROGRAM" pubkey <<<"$key")
AllowedIPs = $net.$n/32${net6:+, $net6::$n/128}
CONF
  start
  code=$(base64 -w0 <<CONF
[Interface]
PrivateKey = $key
Address = $net.$n/24${net6:+, $net6::$n/64}

[Peer]
PublicKey = $(setting PrivateKey | "$PROGRAM" pubkey)
Endpoint = $server
AllowedIPs = $net.0/24${net6:+, $net6::/64}$(offers_ipv6 && printf '\n%s' "$IPV6_NOTE")
CONF
)
  say
  say "客户端 $name 的连接码（一整行，里面有私钥，请像密码一样保管，它不会再次显示）："
  say
  say "$code"
  say
  say "在客户端机器上运行本脚本，安装后选择“客户端”，再粘贴连接码。"
}

add_client() {
  require_config
  is_server || die "这台机器是客户端，请在服务端添加"
  yes "添加后要重启服务，已连接的客户端会中断几十秒。继续吗？" y || exit 0
  new_client
}

configure_client() {
  local code text net choice default=1 all="0.0.0.0/0"
  while :; do
    ask code "粘贴服务端给出的连接码"
    text=$(base64 -d <<<"${code//[[:space:]]/}" 2>/dev/null | tr -d '\0')
    [[ $text == "[Interface]"*PrivateKey*Endpoint*AllowedIPs* ]] && break
    warn "连接码不完整或有误，请整行复制"
  done
  # Without IPv6 on this machine the program could not set these addresses.
  has_ipv6 || text=$(sed "s|, fd[0-9a-f:]*/[0-9]*||; /^$IPV6_NOTE/d" <<<"$text")
  say "哪些流量走隧道？"
  if grep -q "^$IPV6_NOTE" <<<"$text"; then
    all="0.0.0.0/0, ::/0"
    say "  1) 全部流量，包括 IPv6，经服务端上网"
  else
    say "  1) 全部 IPv4 流量，经服务端上网。服务端或本机没有 IPv6，如有 IPv6 流量则不走隧道"
  fi
  say "  2) 只有隧道网段，用来访问服务端"
  if [ -n "${SSH_CONNECTION:-}" ]; then
    default=2
    warn "你正通过 SSH 操作这台机器。选 1 会改变回程路由，SSH 很可能断开并且连不回来"
  fi
  while ask choice "请选择" $default; [[ $choice != [12] ]]; do :; done
  [ "$choice" = 1 ] && text=$(sed "s|^AllowedIPs = [^,]*|AllowedIPs = $all|" <<<"$text")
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
  require_config
  systemctl status tun2icmp --no-pager -n 5
  say
  ip -br addr show dev t2i0 2>/dev/null
  if is_server; then
    say "客户端："
    awk '/^# Client: /{name=$3} /^AllowedIPs/{sub(/^AllowedIPs = /, ""); print "  " name, $0}' "$CONF"
  fi
}

uninstall() {
  local keep=no leftover default=y changed dev
  [ -f "$UNIT" ] || [ -d "$DIR" ] || [ -f "$PROGRAM" ] || die "还没有安装"
  say "将停止服务，并删除程序、管理命令、开机自启、NAT 规则、配置和密钥。"
  yes "确定要卸载吗？" n || return 0
  [ -f "$CONF" ] && yes "保留配置和密钥，方便以后重装吗？" n && keep=yes

  systemctl disable -q --now tun2icmp 2>/dev/null
  rm -f "$UNIT" "$PROGRAM" "$MANAGER" "$VERSION"
  systemctl daemon-reload
  systemctl reset-failed tun2icmp 2>/dev/null
  command -v nft >/dev/null && { nft delete table ip tun2icmp; nft delete table ip6 tun2icmp; } 2>/dev/null
  if [ -f "$SYSCTL" ]; then
    changed=$(cat "$SYSCTL")
    rm -f "$SYSCTL"
    ip -br link | grep -qE '^(docker|br-|virbr|cni|wg|lxc)' && default=n
    yes "IP 转发是安装时打开的，现在关闭吗？如果 Docker、虚拟机等还要用，请选 n" $default && {
      grep -q ip_forward <<<"$changed" && echo 0 >"$FORWARD"
      grep -q ipv6.conf.all.forwarding <<<"$changed" && echo 0 >"$IPV6/conf/all/forwarding"
      for dev in $(sed -n 's|^net/ipv6/conf/\(.*\)/accept_ra.*|\1|p' <<<"$changed"); do
        echo 1 >"$IPV6/conf/$dev/accept_ra"
      done
    }
  fi
  [ $keep = yes ] || rm -rf "$DIR"
  # Left behind only if a build was killed.
  for leftover in "$BUILDS".*; do
    [ -d "$leftover" ] || continue
    swapoff "$leftover/swap" 2>/dev/null
    rm -rf "$leftover"
  done
  if [ $keep = yes ]; then ok "已卸载，配置保留在 $DIR"; else ok "已彻底卸载"; fi
}

menu() {
  local choice
  say "tun2icmp 管理脚本"
  if [ ! -f "$CONF" ]; then
    say "  1) 安装：下载源码、编译、清理，然后配置"
    say "  2) 卸载残留文件"
    ask choice "请选择" 1
    case $choice in 1) install_all ;; 2) uninstall ;; *) die "没有这个选项：$choice" ;; esac
    return
  fi
  say "  1) 查看状态"
  say "  2) 添加客户端（仅服务端）"
  say "  3) 更新到最新版本"
  say "  4) 重新配置"
  say "  5) 卸载"
  ask choice "请选择" 1
  case $choice in
  1) status ;;
  2) add_client ;;
  3) update ;;
  4) configure ;;
  5) uninstall ;;
  *) die "没有这个选项：$choice" ;;
  esac
}

main() {
  [ "$(uname -s)" = Linux ] || die "只支持 Linux"
  [ "$(id -u)" = 0 ] || die "请用 root 运行"
  case ${1:-} in
  "") menu ;;
  install) install_all ;;
  config) configure ;;
  add) add_client ;;
  status) status ;;
  update) update ;;
  uninstall) uninstall ;;
  *) die "没有这个命令：$1" ;;
  esac
}

# In one line, so that bash has read all of the file before an update replaces it.
main "$@"; exit
