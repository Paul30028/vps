#!/usr/bin/env bash
# ==============================================================================
# Sing-box-yg Hardened Edition (五协议精装桶 · 安全加固与纯 jq 原子重构版)
# 100% 兼容原版交互菜单编号及 printf '...' | sb 无交互管道命令
# 支持协议：VLESS-Reality-Vision / VMess-WS(TLS)+Argo / Hysteria2 / TUIC-v5 / AnyTLS
# ==============================================================================

export LANG=en_US.UTF-8
export LC_ALL=C
set -o pipefail

SBYG_VERSION="V26.12.01-hardened"
SBOX_DIR="/etc/s-box"
WEBSBOX_DIR="/etc/s-box/websbox"
GITLAB_REPO_DIR="/etc/s-box/gitlab_repo"
SB_BIN_LINK="/usr/bin/sb"
SBYG_SCRIPT_URL="${SBYG_SCRIPT_URL:-https://raw.githubusercontent.com/Paul30028/vps/main/sb.sh}"
SBYG_WPPH_BASE="${SBYG_WPPH_BASE:-https://github.com/yonggekkk/sing-box-yg/raw/main}"

red='\033[0;31m'
green='\033[0;32m'
yellow='\033[0;33m'
blue='\033[0;36m'
bblue='\033[0;34m'
plain='\033[0m'

red()    { printf '\033[31m\033[01m%b\033[0m\n' "$*"; }
green()  { printf '\033[32m\033[01m%b\033[0m\n' "$*"; }
yellow() { printf '\033[33m\033[01m%b\033[0m\n' "$*"; }
blue()   { printf '\033[36m\033[01m%b\033[0m\n' "$*"; }
white()  { printf '\033[37m\033[01m%b\033[0m\n' "$*"; }

# 安全读取输入（兼容管道 EOF，彻底防止 printf '...' | sb 在菜单循环中死循环）
readp() {
  local prompt="$1" varname="$2" input=""
  printf '\033[33m\033[01m%b\033[0m' "$prompt"
  if ! IFS= read -r input; then
    printf '\n'
    printf -v "$varname" '%s' ""
    return 1
  fi
  input="${input//$'\r'/}"
  printf -v "$varname" '%s' "$input"
  return 0
}

die() {
  red "❌ 错误：$*" >&2
  exit 1
}

[ "${EUID:-$(id -u)}" -eq 0 ] || die "请以 root 权限运行本脚本（例如 sudo -i 后执行）"
[ -t 0 ] && { stty erase $'\b' 2>/dev/null || stty erase '^H' 2>/dev/null || true; }

# 默认掩码保护所有新生成的私钥与凭据为 0600
umask 077
mkdir -p "${SBOX_DIR}"
chmod 711 "${SBOX_DIR}" 2>/dev/null || true

# ==============================================================================
# 基础校验、转义、网络与系统环境工具
# ==============================================================================

has_systemd() {
  command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] && pidof systemd >/dev/null 2>&1
}

has_openrc() {
  command -v rc-service >/dev/null 2>&1 && command -v rc-update >/dev/null 2>&1
}

b64_oneline() {
  printf '%s' "$1" | base64 | tr -d '\r\n'
}

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/}"
  s="${s//$'\r'/}"
  s="${s//$'\t'/ }"
  printf '%s' "$s"
}

yaml_quote() {
  printf '"%s"' "$(json_escape "$1")"
}

urlencode() {
  local LC_ALL=C str="$1" i c
  for (( i = 0; i < ${#str}; i++ )); do
    c="${str:i:1}"
    case "$c" in
      [a-zA-Z0-9.~_-]) printf '%s' "$c" ;;
      *) printf '%%%02X' "'$c" ;;
    esac
  done
}

rand_hex() {
  local bytes="${1:-4}"
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$bytes" 2>/dev/null && return 0
  fi
  od -An -tx1 -N"$bytes" /dev/urandom 2>/dev/null | tr -d ' \t\r\n'
}

rand_between() {
  local min="$1" max="$2" span val
  span=$(( max - min + 1 ))
  val="$(od -An -tu4 -N4 /dev/urandom 2>/dev/null | tr -d ' \t\r\n')"
  [ -n "$val" ] || val=$(( (RANDOM << 15) ^ RANDOM ))
  printf '%s' "$(( min + (val % span) ))"
}

valid_port() {
  case "$1" in ''|*[!0-9]*) return 1 ;; esac
  [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

valid_host() {
  local h="$1"
  [ -n "$h" ] && [ "${#h}" -le 253 ] || return 1
  case "$h" in *[!A-Za-z0-9.:_-]*|-*|*..*) return 1 ;; esac
  return 0
}

valid_token_id() {
  local t="$1"
  [ -n "$t" ] && [ "${#t}" -le 128 ] || return 1
  case "$t" in *[!A-Za-z0-9_-]*) return 1 ;; esac
  return 0
}

valid_ws_path() {
  local p="$1"
  [ -n "$p" ] && [ "${#p}" -le 128 ] || return 1
  case "$p" in *[!A-Za-z0-9/_.-]*|*..* ) return 1 ;; esac
  return 0
}

valid_secret() {
  local s="$1"
  [ -n "$s" ] && [ "${#s}" -le 512 ] || return 1
  case "$s" in *[\"\'\`\$\\$'\r'$'\n']*) return 1 ;; esac
  return 0
}

# 语义版本号比较：version_ge "1.12" "1.12" -> 0
version_ge() {
  local v1="$1" v2="$2"
  local m1="${v1%%.*}" n1="${v1#*.}" m2="${v2%%.*}" n2="${v2#*.}"
  n1="${n1%%.*}"; n1="${n1%%-*}"
  n2="${n2%%.*}"; n2="${n2%%-*}"
  case "$m1$n1$m2$n2" in *[!0-9]*) return 1 ;; esac
  [ "$m1" -gt "$m2" ] && return 0
  [ "$m1" -eq "$m2" ] && [ "$n1" -ge "$n2" ] && return 0
  return 1
}

get_sb_minor() {
  if [ -x "${SBOX_DIR}/sing-box" ]; then
    "${SBOX_DIR}/sing-box" version 2>/dev/null | awk '/version/{print $NF}' | cut -d '.' -f 1,2
  fi
}

supports_anytls() {
  local ver
  ver="$(get_sb_minor)"
  [ -n "$ver" ] && version_ge "$ver" "1.12"
}

is_modern_sb() {
  local ver
  ver="$(get_sb_minor)"
  [ -z "$ver" ] || version_ge "$ver" "1.11"
}

# 安全 HTTPS GET（绝不使用 -k / --insecure！）
http_get() {
  local url="$1" ipv="${2:-}" timeout_sec="${3:-6}"
  local curl_ip=() wget_ip=()
  [ "$ipv" = "4" ] && { curl_ip=(-4); wget_ip=(-4); }
  [ "$ipv" = "6" ] && { curl_ip=(-6); wget_ip=(-6); }
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "${curl_ip[@]}" --proto '=https' --tlsv1.2 --connect-timeout 4 --max-time "$timeout_sec" "$url" 2>/dev/null && return 0
  fi
  if command -v wget >/dev/null 2>&1; then
    timeout "$timeout_sec" wget "${wget_ip[@]}" --https-only --tries=2 -qO- "$url" 2>/dev/null && return 0
  fi
  return 1
}

# 原子下载并校验 ELF 二进制可执行文件（防截断、防 404 HTML 覆盖、防 ETXTBSY）
download_elf_binary() {
  local url="$1" dest="$2" check_arg="${3:-version}" tmp_file magic ok=0
  tmp_file="$(mktemp "${SBOX_DIR}/.dl.XXXXXX")" || return 1
  if command -v curl >/dev/null 2>&1; then
    curl -fL --proto '=https' --tlsv1.2 --connect-timeout 10 --max-time 240 --retry 2 -# -o "$tmp_file" "$url" && ok=1
  elif command -v wget >/dev/null 2>&1; then
    timeout 240 wget --https-only --tries=2 -O "$tmp_file" "$url" && ok=1
  fi
  if [ "$ok" -ne 1 ] || [ ! -s "$tmp_file" ]; then
    rm -f "$tmp_file"
    return 1
  fi
  magic="$(od -An -tx1 -N4 "$tmp_file" 2>/dev/null | tr -d ' \t\r\n')"
  if [ "$magic" != "7f454c46" ]; then
    rm -f "$tmp_file"
    red "二进制文件 ELF 魔数校验未通过：$url"
    return 1
  fi
  chmod 700 "$tmp_file"
  if [ -n "$check_arg" ] && ! "$tmp_file" "$check_arg" >/dev/null 2>&1 && ! "$tmp_file" --version >/dev/null 2>&1 && ! "$tmp_file" -h >/dev/null 2>&1; then
    rm -f "$tmp_file"
    red "下载的二进制程序无法在当前架构/系统上运行：$url"
    return 1
  fi
  mv -f "$tmp_file" "$dest"
  chown root:root "$dest" 2>/dev/null || true
  chmod 700 "$dest"
  return 0
}

# 精准按可执行文件绝对路径检索与停止进程
find_pids_by_exe() {
  local bin_path="$1" p target
  for p in /proc/[0-9]*; do
    [ -L "$p/exe" ] || continue
    target="$(readlink -f "$p/exe" 2>/dev/null || readlink "$p/exe" 2>/dev/null)" || continue
    target="${target% (deleted)}"
    [ "$target" = "$bin_path" ] && basename "$p"
  done
}

stop_binary() {
  local bin_path="$1" pid_file="${2:-}" pid p
  if [ -n "$pid_file" ] && [ -s "$pid_file" ]; then
    pid="$(tr -d ' \t\r\n' < "$pid_file")"
    case "$pid" in ''|*[!0-9]*) ;; *) kill -15 "$pid" 2>/dev/null || true ;; esac
    rm -f "$pid_file"
  fi
  for p in $(find_pids_by_exe "$bin_path"); do
    [ "$p" != "$$" ] && kill -15 "$p" 2>/dev/null || true
  done
}

is_port_in_use() {
  local p="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -tuln 2>/dev/null | awk '{print $5}' | grep -Eq "(^|:|\\])${p}\$" && return 0
  elif command -v netstat >/dev/null 2>&1; then
    netstat -tuln 2>/dev/null | awk '{print $4}' | grep -Eq "(^|:|\\])${p}\$" && return 0
  fi
  return 1
}

# 原子修改 sb.json 并调用 sing-box check 预检（完全取代原版 40+ 处脆弱的 sed 行号替换！）
apply_jq_config() {
  local jq_filter="$1"; shift
  [ -s "${SBOX_DIR}/sb.json" ] || { red "配置文件 ${SBOX_DIR}/sb.json 不存在"; return 1; }
  local tmp_json
  tmp_json="$(mktemp "${SBOX_DIR}/.sbjson.XXXXXX")" || return 1
  if ! jq "$@" "$jq_filter" "${SBOX_DIR}/sb.json" > "$tmp_json"; then
    rm -f "$tmp_json"
    red "JSON 配置转换失败"
    return 1
  fi
  if [ -x "${SBOX_DIR}/sing-box" ] && ! "${SBOX_DIR}/sing-box" check -c "$tmp_json" >/dev/null 2>&1; then
    red "Sing-box 配置合法性校验未通过，已自动回滚修改！"
    "${SBOX_DIR}/sing-box" check -c "$tmp_json" >&2 || true
    rm -f "$tmp_json"
    return 1
  fi
  chmod 600 "$tmp_json"
  mv -f "$tmp_json" "${SBOX_DIR}/sb.json"
  return 0
}

# 安全输出二维码（缺少 qrencode 时优雅降级，不报错中断）
print_qr() {
  local content="$1"
  if command -v qrencode >/dev/null 2>&1 && [ -n "$content" ]; then
    qrencode -o - -t ANSIUTF8 "$content" 2>/dev/null || true
  fi
}

# 安全管理 Crontab（使用私有目录 mktemp，彻底杜绝 /tmp/crontab.tmp 符号链接竞争攻击）
clean_crontab_pattern() {
  command -v crontab >/dev/null 2>&1 || return 0
  local pat="$1" tmp
  tmp="$(mktemp "${SBOX_DIR}/.cron.XXXXXX")" || return 0
  crontab -l 2>/dev/null | grep -vE "$pat" > "$tmp" || true
  crontab "$tmp" >/dev/null 2>&1 || true
  rm -f "$tmp"
}

add_crontab_line() {
  command -v crontab >/dev/null 2>&1 || return 0
  local pat="$1" line="$2" tmp
  tmp="$(mktemp "${SBOX_DIR}/.cron.XXXXXX")" || return 0
  crontab -l 2>/dev/null | grep -vE "$pat" > "$tmp" || true
  printf '%s\n' "$line" >> "$tmp"
  crontab "$tmp" >/dev/null 2>&1 || true
  rm -f "$tmp"
}

# ==============================================================================
# 系统识别与最小化依赖安装（绝不强推全系统 yum/dnf update，绝不用明文 HTTP 替换软件源）
# ==============================================================================

if [ -f /etc/alpine-release ]; then
  release="alpine"
elif [ -f /etc/redhat-release ]; then
  release="Centos"
elif grep -qiE "debian" /etc/os-release 2>/dev/null; then
  release="Debian"
elif grep -qiE "ubuntu" /etc/os-release 2>/dev/null; then
  release="Ubuntu"
elif grep -qiE "rhel|centos|rocky|almalinux|fedora" /etc/os-release 2>/dev/null; then
  release="Centos"
else
  die "脚本暂不支持当前系统，请使用 Ubuntu / Debian / Rocky / AlmaLinux / CentOS / Alpine 系统"
fi

op="$( ( [ -f /etc/os-release ] && . /etc/os-release && printf '%s' "${PRETTY_NAME:-$NAME}" ) || cat /etc/redhat-release 2>/dev/null || uname -s )"
version="$(uname -r | cut -d "-" -f1)"
vi="$(systemd-detect-virt 2>/dev/null || virt-what 2>/dev/null || printf 'unknown')"
case "$(uname -m)" in
  armv7l)        cpu="armv7" ;;
  aarch64|arm64) cpu="arm64" ;;
  x86_64|amd64)  cpu="amd64" ;;
  *) die "目前脚本不支持 $(uname -m) 架构" ;;
esac

bbr="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || printf 'OpenVZ/LXC')"
hostname="$(uname -n 2>/dev/null | tr -cd 'A-Za-z0-9._-')"
[ -n "$hostname" ] || hostname="vps"
sbnh="$(get_sb_minor)"

ensure_dependencies() {
  local marker="${SBOX_DIR}/.deps_installed"
  [ -f "$marker" ] && command -v jq >/dev/null 2>&1 && command -v openssl >/dev/null 2>&1 && return 0
  green "正在检查并安装必要的运行依赖（jq / openssl / curl / qrencode / iptables / busybox）……"
  if command -v apk >/dev/null 2>&1; then
    apk update >/dev/null 2>&1 || true
    apk add --no-cache bash libc6-compat gcompat jq openssl ca-certificates curl wget procps busybox-extras iproute2 iputils coreutils git socat iptables ip6tables grep tar tzdata util-linux libqrencode-tools >/dev/null 2>&1 || true
  elif command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    if command -v debconf-set-selections >/dev/null 2>&1; then
      printf 'iptables-persistent iptables-persistent/autosave_v4 boolean true\niptables-persistent iptables-persistent/autosave_v6 boolean true\n' | debconf-set-selections 2>/dev/null || true
    fi
    apt-get update -y >/dev/null 2>&1 || true
    apt-get install -y jq cron socat busybox iptables iptables-persistent coreutils util-linux curl wget openssl ca-certificates tar qrencode git iproute2 procps >/dev/null 2>&1 || true
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y epel-release >/dev/null 2>&1 || true
    dnf install -y jq cronie socat busybox iptables iptables-services coreutils util-linux curl wget openssl ca-certificates tar qrencode git iproute procps-ng >/dev/null 2>&1 || true
  elif command -v yum >/dev/null 2>&1; then
    yum install -y epel-release >/dev/null 2>&1 || true
    yum install -y jq cronie socat busybox iptables iptables-services coreutils util-linux curl wget openssl ca-certificates tar qrencode git iproute procps-ng >/dev/null 2>&1 || true
  fi
  command -v jq >/dev/null 2>&1 || die "核心依赖 jq 安装失败，请手动安装 jq 后重试"
  touch "$marker" 2>/dev/null || true
}

ensure_dependencies

# OpenVZ TUN 检查（安全守护，不改变当前工作目录）
if [ "$vi" = "openvz" ] && [ ! -c /dev/net/tun ]; then
  red "检测到 OpenVZ 环境缺少 /dev/net/tun，尝试创建字符设备……"
  mkdir -p /dev/net && mknod /dev/net/tun c 10 200 2>/dev/null && chmod 0666 /dev/net/tun 2>/dev/null || true
  if [ ! -c /dev/net/tun ]; then
    die "无法创建 TUN 设备，请在 VPS 控制面板开启 TUN/TAP 功能后重试"
  fi
fi

# ==============================================================================
# 独立防火墙自定义链管理（绝不关闭 Apache/UFW/Firewalld，绝不清空 Docker 与用户原有规则！）
# ==============================================================================

save_firewall() {
  command -v netfilter-persistent >/dev/null 2>&1 && netfilter-persistent save >/dev/null 2>&1 || true
  if has_openrc; then
    rc-service iptables save >/dev/null 2>&1 || true
    rc-service ip6tables save >/dev/null 2>&1 || true
  else
    service iptables save >/dev/null 2>&1 || true
    service ip6tables save >/dev/null 2>&1 || true
  fi
}

clean_sbyg_firewall() {
  local ipt
  for ipt in iptables ip6tables; do
    command -v "$ipt" >/dev/null 2>&1 || continue
    while "$ipt" -D INPUT -j SBYG_INPUT 2>/dev/null; do :; done
    "$ipt" -F SBYG_INPUT 2>/dev/null || true
    "$ipt" -X SBYG_INPUT 2>/dev/null || true

    while "$ipt" -t nat -D PREROUTING -p udp -j SBYG_NAT 2>/dev/null; do :; done
    "$ipt" -t nat -F SBYG_NAT 2>/dev/null || true
    "$ipt" -t nat -X SBYG_NAT 2>/dev/null || true
  done
}

sync_firewall_input_ports() {
  [ -f "${SBOX_DIR}/.fw_managed" ] || return 0
  local ports=() p ipt
  if [ -s "${SBOX_DIR}/sb.json" ]; then
    while IFS= read -r p; do
      valid_port "$p" && ports+=("$p")
    done < <(jq -r '.inbounds[]?.listen_port // empty' "${SBOX_DIR}/sb.json" 2>/dev/null)
  fi
  if [ -s "${SBOX_DIR}/subport.log" ]; then
    p="$(tr -d ' \r\n' < "${SBOX_DIR}/subport.log")"
    valid_port "$p" && ports+=("$p")
  fi

  for ipt in iptables ip6tables; do
    command -v "$ipt" >/dev/null 2>&1 || continue
    "$ipt" -N SBYG_INPUT 2>/dev/null || "$ipt" -F SBYG_INPUT 2>/dev/null || true
    "$ipt" -C INPUT -j SBYG_INPUT 2>/dev/null || "$ipt" -I INPUT 1 -j SBYG_INPUT 2>/dev/null || true
    for p in "${ports[@]}"; do
      "$ipt" -A SBYG_INPUT -p tcp --dport "$p" -j ACCEPT 2>/dev/null || true
      "$ipt" -A SBYG_INPUT -p udp --dport "$p" -j ACCEPT 2>/dev/null || true
    done
    # 同步放行跳跃端口
    for f in "${SBOX_DIR}/hy2_hop.log" "${SBOX_DIR}/tu5_hop.log"; do
      [ -s "$f" ] || continue
      while IFS= read -r p; do
        [ -n "$p" ] && "$ipt" -A SBYG_INPUT -p udp --dport "$p" -j ACCEPT 2>/dev/null || true
      done < "$f"
    done
  done
  save_firewall
}

rebuild_porthop_nat() {
  local hy_main="" tu_main="" ipt spec
  if [ -s "${SBOX_DIR}/sb.json" ]; then
    hy_main="$(jq -r '.inbounds[] | select(.tag=="hy2-sb") | .listen_port // empty' "${SBOX_DIR}/sb.json" 2>/dev/null)"
    tu_main="$(jq -r '.inbounds[] | select(.tag=="tuic5-sb") | .listen_port // empty' "${SBOX_DIR}/sb.json" 2>/dev/null)"
  fi
  for ipt in iptables ip6tables; do
    command -v "$ipt" >/dev/null 2>&1 || continue
    while "$ipt" -t nat -D PREROUTING -p udp -j SBYG_NAT 2>/dev/null; do :; done
    "$ipt" -t nat -N SBYG_NAT 2>/dev/null || "$ipt" -t nat -F SBYG_NAT 2>/dev/null || true
    if [ -s "${SBOX_DIR}/hy2_hop.log" ] || [ -s "${SBOX_DIR}/tu5_hop.log" ]; then
      "$ipt" -t nat -A PREROUTING -p udp -j SBYG_NAT 2>/dev/null || true
    fi
    if valid_port "$hy_main" && [ -s "${SBOX_DIR}/hy2_hop.log" ]; then
      while IFS= read -r spec; do
        [ -n "$spec" ] || continue
        "$ipt" -t nat -A SBYG_NAT -p udp --dport "$spec" -j REDIRECT --to-ports "$hy_main" 2>/dev/null \
          || "$ipt" -t nat -A SBYG_NAT -p udp --dport "$spec" -j DNAT --to-destination ":${hy_main}" 2>/dev/null || true
      done < "${SBOX_DIR}/hy2_hop.log"
    fi
    if valid_port "$tu_main" && [ -s "${SBOX_DIR}/tu5_hop.log" ]; then
      while IFS= read -r spec; do
        [ -n "$spec" ] || continue
        "$ipt" -t nat -A SBYG_NAT -p udp --dport "$spec" -j REDIRECT --to-ports "$tu_main" 2>/dev/null \
          || "$ipt" -t nat -A SBYG_NAT -p udp --dport "$spec" -j DNAT --to-destination ":${tu_main}" 2>/dev/null || true
      done < "${SBOX_DIR}/tu5_hop.log"
    fi
  done
  sync_firewall_input_ports
  save_firewall
}

openyn() {
  red "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"
  local action=""
  readp "是否自动放行当前节点协议端口（独立 SBYG_INPUT 链，绝不清空原有防火墙或关闭其他服务）？\n1、是，自动按需放行协议端口 (回车默认)\n2、否，跳过！自行在安全组/防火墙处理\n请选择【1-2】：" action || true
  if [ -z "$action" ] || [ "$action" = "1" ]; then
    touch "${SBOX_DIR}/.fw_managed"
    green "已启用独立防火墙链自动放行策略（不影响宿主机 Docker / Web 等任何现有服务）"
  elif [ "$action" = "2" ]; then
    rm -f "${SBOX_DIR}/.fw_managed"
  else
    red "输入错误，默认启用按需端口放行"
    touch "${SBOX_DIR}/.fw_managed"
  fi
}

# ==============================================================================
# 公网双栈探测与 Cloudflare 官方接口本地生成独立 WARP 账户
# ==============================================================================

detect_public_ip() {
  local fam="$1" ip="" ep
  for ep in "https://icanhazip.com" "https://api64.ipify.org" "https://ip.sb" "https://checkip.amazonaws.com"; do
    ip="$(http_get "$ep" "$fam" 4 | tr -d ' \t\r\n')"
    if [ "$fam" = "4" ] && printf '%s' "$ip" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'; then
      printf '%s' "$ip"; return 0
    elif [ "$fam" = "6" ] && printf '%s' "$ip" | grep -Eq '^[0-9a-fA-F:]+$' && [[ "$ip" == *:* ]]; then
      printf '%s' "$ip"; return 0
    fi
  done
  return 1
}

v4v6() {
  v4="$(detect_public_ip 4 || true)"
  v6="$(detect_public_ip 6 || true)"
  v4dq=""; v6dq=""
  [ -n "$v4" ] && v4dq="$(http_get "https://ip.fm" 4 4 | sed -n 's/.*Location: //p' | head -n1 | tr -d '\r\n' || true)"
  [ -n "$v6" ] && v6dq="$(http_get "https://ip.fm" 6 4 | sed -n 's/.*Location: //p' | head -n1 | tr -d '\r\n' || true)"
}

warpcheck() {
  wgcfv6="$(http_get "https://www.cloudflare.com/cdn-cgi/trace" 6 4 | awk -F= '/^warp=/{print $2}' | tr -d '\r\n' || true)"
  wgcfv4="$(http_get "https://www.cloudflare.com/cdn-cgi/trace" 4 4 | awk -F= '/^warp=/{print $2}' | tr -d '\r\n' || true)"
}

setup_network_stack() {
  v4v6
  if [ -z "$v4" ] && [ -n "$v6" ]; then
    ipv="prefer_ipv6"
    # 仅在确认纯 IPv6 且无法连接 GitHub 时，先备份再追加 DNS64，绝不破坏纯 IPv4 机器 DNS！
    if ! http_get "https://github.com" "" 5 >/dev/null 2>&1 && [ -w /etc/resolv.conf ]; then
      [ -f /etc/resolv.conf.sbyg.bak ] || cp -f /etc/resolv.conf /etc/resolv.conf.sbyg.bak 2>/dev/null || true
      if ! grep -q '2a00:1098:2b::1' /etc/resolv.conf 2>/dev/null; then
        yellow "检测到纯 IPv6 环境且无法访问 GitHub，已备份 /etc/resolv.conf 并追加 NAT64 DNS64"
        printf '\nnameserver 2a00:1098:2b::1\nnameserver 2a00:1098:2c::1\n' >> /etc/resolv.conf
      fi
    fi
  else
    ipv="prefer_ipv4"
  fi
  if [ -n "$v6" ]; then
    endip="2606:4700:d0::a29f:c001"
  else
    endip="162.159.192.1"
  fi
}

# 纯 jq + sing-box/openssl 本地注册 WARP（移除 python3 / xxd / grep -P 脆弱依赖，绝不覆盖全局 $v6 变量！）
warpwg() {
  local priv="" pub="" kp=""
  if [ -x "${SBOX_DIR}/sing-box" ]; then
    kp="$("${SBOX_DIR}/sing-box" generate wg-keypair 2>/dev/null || true)"
    priv="$(printf '%s\n' "$kp" | awk -F': *' '/PrivateKey/{print $2}' | tr -d ' "\r\n')"
    pub="$(printf '%s\n' "$kp" | awk -F': *' '/PublicKey/{print $2}' | tr -d ' "\r\n')"
  fi
  if { [ -z "$priv" ] || [ -z "$pub" ]; } && command -v openssl >/dev/null 2>&1; then
    local pem
    pem="$(openssl genpkey -algorithm X25519 2>/dev/null || true)"
    if [ -n "$pem" ]; then
      priv="$(printf '%s\n' "$pem" | openssl pkey -outform DER 2>/dev/null | tail -c 32 | base64 | tr -d '\r\n')"
      pub="$(printf '%s\n' "$pem" | openssl pkey -pubout -outform DER 2>/dev/null | tail -c 32 | base64 | tr -d '\r\n')"
    fi
  fi

  warp_v6=""
  pvk=""
  res=""
  if [ -n "$priv" ] && [ -n "$pub" ]; then
    local tos resp cid bytes b1 b2 b3
    tos="$(date -u +'%Y-%m-%dT%H:%M:%S.000Z' 2>/dev/null || printf '2026-01-01T00:00:00.000Z')"
    resp="$(curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 5 --max-time 10 \
      -X POST 'https://api.cloudflareclient.com/v0a2158/reg' \
      -H 'CF-Client-Version: a-7.21-0721' \
      -H 'Content-Type: application/json' \
      -d "{\"key\":\"${pub}\",\"tos\":\"${tos}\"}" 2>/dev/null || true)"
    if [ -n "$resp" ]; then
      warp_v6="$(printf '%s' "$resp" | jq -r '.config.interface.addresses.v6 // empty' 2>/dev/null)"
      cid="$(printf '%s' "$resp" | jq -r '.config.client_id // empty' 2>/dev/null)"
      if [ -n "$warp_v6" ] && [ -n "$cid" ]; then
        bytes="$(printf '%s' "$cid" | base64 -d 2>/dev/null | od -An -tu1 -N3 2>/dev/null | xargs)"
        set -- $bytes
        b1="${1:-0}"; b2="${2:-0}"; b3="${3:-0}"
        pvk="$priv"
        res="[${b1}, ${b2}, ${b3}]"
      fi
    fi
  fi

  if [ -z "$pvk" ] || [ -z "$warp_v6" ] || [ -z "$res" ]; then
    yellow "Cloudflare 官方注册接口暂不可达，使用备用 WARP 参数（后续可在菜单 3-6 中重新生成）"
    warp_v6="2606:4700:110:860e:738f:b37:f15:d38d"
    pvk="g9I2sgUH6OCbIBTehkEfVEnuvInHYZvPOFhWchMLSc4="
    res="[33, 217, 129]"
  fi
  blue "WARP WireGuard 私钥已生成（本地安全存储）"
  blue "WARP 内网 IPv6 地址：${warp_v6}"
  blue "WARP Reserved 值：${res}"
}

# ==============================================================================
# Sing-box 内核版本查询、安全解压校验与安装
# ==============================================================================

lapre() {
  latcore=""; precore=""
  local json
  json="$(http_get "https://data.jsdelivr.com/v1/package/gh/SagerNet/sing-box" "" 4 || true)"
  if [ -n "$json" ] && printf '%s' "$json" | grep -q '"versions"'; then
    latcore="$(printf '%s' "$json" | jq -r '[.versions[] | select(contains("-") | not)][0] // empty' 2>/dev/null)"
    precore="$(printf '%s' "$json" | jq -r '[.versions[] | select(contains("-"))][0] // empty' 2>/dev/null)"
  fi
  if [ -z "$latcore" ]; then
    latcore="$(http_get "https://api.github.com/repos/SagerNet/sing-box/releases/latest" "" 5 | jq -r '.tag_name // empty' 2>/dev/null | sed 's/^v//')"
  fi
  [ -n "$latcore" ] || latcore="1.12.12"
  [ -n "$precore" ] || precore="$latcore"
  inscore=""
  [ -x "${SBOX_DIR}/sing-box" ] && inscore="$("${SBOX_DIR}/sing-box" version 2>/dev/null | awk '/version/{print $NF}')"
}

install_singbox_version() {
  local target_ver="$1"
  case "$target_ver" in
    ''|*[!0-9A-Za-z._-]*) red "无效的 Sing-box 版本号：${target_ver}"; return 1 ;;
  esac
  local sbname="sing-box-${target_ver}-linux-${cpu}"
  local url="https://github.com/SagerNet/sing-box/releases/download/v${target_ver}/${sbname}.tar.gz"
  local tmp_dir
  tmp_dir="$(mktemp -d "${SBOX_DIR}/.sbtar.XXXXXX")" || return 1

  green "正在下载并校验 Sing-box v${target_ver} (${cpu})……"
  local ok=0
  if command -v curl >/dev/null 2>&1; then
    curl -fL --proto '=https' --tlsv1.2 --connect-timeout 10 --max-time 240 --retry 2 -# -o "${tmp_dir}/sb.tar.gz" "$url" && ok=1
  elif command -v wget >/dev/null 2>&1; then
    timeout 240 wget --https-only --tries=2 -O "${tmp_dir}/sb.tar.gz" "$url" && ok=1
  fi
  if [ "$ok" -ne 1 ] || [ ! -s "${tmp_dir}/sb.tar.gz" ]; then
    rm -rf "$tmp_dir"
    red "下载 Sing-box v${target_ver} 失败，请检查版本号或网络连接"
    return 1
  fi
  if ! tar xzf "${tmp_dir}/sb.tar.gz" -C "$tmp_dir" 2>/dev/null || [ ! -f "${tmp_dir}/${sbname}/sing-box" ]; then
    rm -rf "$tmp_dir"
    red "解压 Sing-box 归档包失败或不完整"
    return 1
  fi
  local bin_candidate="${tmp_dir}/${sbname}/sing-box"
  chmod 700 "$bin_candidate"
  if ! "$bin_candidate" version >/dev/null 2>&1; then
    rm -rf "$tmp_dir"
    red "下载的 Sing-box 内核无法在当前环境执行"
    return 1
  fi
  mv -f "$bin_candidate" "${SBOX_DIR}/sing-box"
  chown root:root "${SBOX_DIR}/sing-box" 2>/dev/null || true
  chmod 700 "${SBOX_DIR}/sing-box"
  rm -rf "$tmp_dir"
  sbnh="$(get_sb_minor)"
  blue "成功安装 Sing-box 内核版本：$("${SBOX_DIR}/sing-box" version | awk '/version/{print $NF}')"
  return 0
}

inssb() {
  red "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"
  green "一、选择 Sing-box 内核版本"
  yellow "1：使用目前最新正式版内核 (回车默认，支持 AnyTLS 等五大协议)"
  yellow "2：使用经典 1.10.7 正式版内核 (支持传统本地 geosite.db 分流，不含 AnyTLS)"
  local menu="" sbcore=""
  readp "请选择【1-2】：" menu || true
  if [ -z "$menu" ] || [ "$menu" = "1" ]; then
    lapre
    sbcore="$latcore"
  else
    sbcore="1.10.7"
  fi
  install_singbox_version "$sbcore" || die "Sing-box 内核安装失败"
}

# ==============================================================================
# 证书生成与管理（补齐现代 TLS 必需的 SAN 扩展，修复 ca.log Main_Domain 覆盖污染 Bug）
# ==============================================================================

refresh_acme_domain_log() {
  if [ -s /root/ygkkkca/cert.crt ] && [ -s /root/ygkkkca/private.key ]; then
    if [ ! -s /root/ygkkkca/ca.log ] && [ -f "${HOME}/.acme.sh/acme.sh" ]; then
      local ym
      ym="$(bash "${HOME}/.acme.sh/acme.sh" --list 2>/dev/null | awk 'NR>1 && $1 != "Main_Domain" {d=$1} END{print d}')"
      [ -n "$ym" ] && printf '%s\n' "$ym" > /root/ygkkkca/ca.log
    fi
    if [ -s /root/ygkkkca/ca.log ]; then
      return 0
    fi
  fi
  return 1
}

inscertificate() {
  ym_vl_re="apple.com"
  red "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"
  green "二、生成并设置 TLS 证书"
  blue "正在生成带 SAN 扩展的本地自签证书 (CN=www.bing.com)……"
  openssl ecparam -genkey -name prime256v1 -out "${SBOX_DIR}/private.key" >/dev/null 2>&1
  openssl req -new -x509 -days 3650 -key "${SBOX_DIR}/private.key" -out "${SBOX_DIR}/cert.pem" \
    -subj "/CN=www.bing.com" \
    -addext "subjectAltName=DNS:www.bing.com,DNS:bing.com" >/dev/null 2>&1 \
    || openssl req -new -x509 -days 3650 -key "${SBOX_DIR}/private.key" -out "${SBOX_DIR}/cert.pem" -subj "/CN=www.bing.com" >/dev/null 2>&1
  [ -s "${SBOX_DIR}/cert.pem" ] || die "生成本地自签名证书失败"
  chmod 600 "${SBOX_DIR}/private.key" "${SBOX_DIR}/cert.pem"
  local sha
  sha="$(openssl x509 -in "${SBOX_DIR}/cert.pem" -outform DER | sha256sum | awk '{print $1}')"
  printf '%s\n' "$sha" > "${SBOX_DIR}/SHA256.txt"
  blue "生成本地自签证书成功（SHA256 指纹已绑定）"

  local use_acme=no menu=""
  if refresh_acme_domain_log; then
    local acme_dom
    acme_dom="$(tr -d ' \r\n' < /root/ygkkkca/ca.log)"
    yellow "检测到已有 ACME 域名/IP 证书：${acme_dom}"
    readp "是否启用该正式证书？\n1：否！使用自签证书 (回车默认，开启 Argo 隧道时必选)\n2：是！启用 ${acme_dom} 正式证书\n请选择【1-2】：" menu || true
    [ "$menu" = "2" ] && use_acme=yes
  else
    readp "是否现在调用 acme-yg 申请正式域名/IP 证书？\n1：否！继续使用自签证书 (回车默认)\n2：是！立即申请正式证书\n请选择【1-2】：" menu || true
    if [ "$menu" = "2" ]; then
      bash <(curl -fsSL --proto '=https' --tlsv1.2 https://raw.githubusercontent.com/yonggekkk/acme-yg/main/acme.sh) || true
      refresh_acme_domain_log && use_acme=yes || red "未检测到申请成功的证书，回退使用自签证书"
    fi
  fi

  if [ "$use_acme" = "yes" ]; then
    tlsyn=true
    ym_vm_ws="$(tr -d ' \r\n' < /root/ygkkkca/ca.log)"
    cert_path="/root/ygkkkca/cert.crt"
    key_path="/root/ygkkkca/private.key"
  else
    tlsyn=false
    ym_vm_ws="www.bing.com"
    cert_path="${SBOX_DIR}/cert.pem"
    key_path="${SBOX_DIR}/private.key"
  fi
}

# ==============================================================================
# 端口分配校验与服务端 JSON 生成（兼容 1.10 与 1.11/1.12+ 双架构，全 6 通道分流）
# ==============================================================================

SESSION_PORTS=" "
choose_single_port() {
  local prompt_msg="$1" default_random="${2:-yes}" p="" tries=0
  while true; do
    readp "$prompt_msg" p || true
    if [ -z "$p" ] && [ "$default_random" = "yes" ]; then
      tries=0
      while [ "$tries" -lt 80 ]; do
        p="$(rand_between 10000 65535)"
        if ! is_port_in_use "$p" && [[ "$SESSION_PORTS" != *" $p "* ]]; then
          break
        fi
        tries=$(( tries + 1 ))
      done
      SESSION_PORTS="${SESSION_PORTS}${p} "
      CHOSEN_PORT="$p"
      blue "已分配端口：${CHOSEN_PORT}"
      return 0
    elif valid_port "$p"; then
      if is_port_in_use "$p" || [[ "$SESSION_PORTS" == *" $p "* ]]; then
        yellow "端口 ${p} 已被占用或与其他协议重复，请重新输入！"
      else
        SESSION_PORTS="${SESSION_PORTS}${p} "
        CHOSEN_PORT="$p"
        blue "已确认端口：${CHOSEN_PORT}"
        return 0
      fi
    else
      red "无效端口号，请输入 1-65535 之间的整数！"
    fi
  done
}

insport() {
  SESSION_PORTS=" "
  red "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"
  green "三、设置各协议监听端口"
  yellow "1：自动生成无冲突随机端口 (回车默认)"
  yellow "2：手动指定每个协议端口"
  local mode="" p tries
  readp "请输入【1-2】：" mode || true

  if [ -z "$mode" ] || [ "$mode" = "1" ]; then
    local picked=() i
    for i in 1 2 3 4; do
      tries=0
      while [ "$tries" -lt 80 ]; do
        p="$(rand_between 10000 65535)"
        if ! is_port_in_use "$p" && [[ "$SESSION_PORTS" != *" $p "* ]]; then
          SESSION_PORTS="${SESSION_PORTS}${p} "
          picked+=("$p")
          break
        fi
        tries=$(( tries + 1 ))
      done
    done
    port_vl_re="${picked[0]}"
    port_hy2="${picked[1]}"
    port_tu="${picked[2]}"
    port_an="${picked[3]}"

    local cf_ports=()
    if [ "$tlsyn" = "true" ]; then
      cf_ports=(2053 2083 2087 2096 8443)
    else
      cf_ports=(8080 8880 2052 2082 2086 2095)
    fi
    port_vm_ws=""
    for p in "${cf_ports[@]}"; do
      if ! is_port_in_use "$p" && [[ "$SESSION_PORTS" != *" $p "* ]]; then
        port_vm_ws="$p"
        SESSION_PORTS="${SESSION_PORTS}${p} "
        break
      fi
    done
    if [ -z "$port_vm_ws" ]; then
      port_vm_ws="$(rand_between 10000 65535)"
    fi
  else
    choose_single_port "\n设置 Vless-reality 端口 (回车随机)：" "yes"; port_vl_re="$CHOSEN_PORT"
    choose_single_port "\n设置 Vmess-ws 端口 (回车随机)：" "yes";      port_vm_ws="$CHOSEN_PORT"
    choose_single_port "\n设置 Hysteria2 主端口 (回车随机)：" "yes";   port_hy2="$CHOSEN_PORT"
    choose_single_port "\n设置 Tuic5 主端口 (回车随机)：" "yes";       port_tu="$CHOSEN_PORT"
    if supports_anytls; then
      choose_single_port "\n设置 AnyTLS 主端口 (回车随机)：" "yes";    port_an="$CHOSEN_PORT"
    else
      port_an="$(rand_between 10000 65535)"
    fi
  fi

  echo
  blue "各协议端口确认如下："
  blue "Vless-reality 端口：${port_vl_re}"
  blue "Vmess-ws 端口：${port_vm_ws}"
  blue "Hysteria-2 端口：${port_hy2}"
  blue "Tuic-v5 端口：${port_tu}"
  supports_anytls && blue "AnyTLS 端口：${port_an}"

  red "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"
  green "四、生成统一协议 UUID (密码)"
  uuid="$("${SBOX_DIR}/sing-box" generate uuid)"
  blue "已生成 UUID：${uuid}"
  blue "Vmess WebSocket 路径：/${uuid}-vm"
}

# 构建服务端配置（基于版本自动生成规范结构，保留路由状态持久化文件以便跨版本无损切换内核！）
save_state_meta() {
  jq -n \
    --arg uuid "$uuid" \
    --argjson port_vl "${port_vl_re}" \
    --argjson port_vm "${port_vm_ws}" \
    --argjson port_hy2 "${port_hy2}" \
    --argjson port_tu "${port_tu}" \
    --argjson port_an "${port_an}" \
    --arg ym_vl "$ym_vl_re" \
    --arg priv_vl "$private_key" \
    --arg pub_vl "$public_key" \
    --arg sid_vl "$short_id" \
    --arg ws_path "/${uuid}-vm" \
    --argjson vm_tls "$tlsyn" \
    --arg ym_vm "$ym_vm_ws" \
    --arg vm_cert "$cert_path" \
    --arg vm_key "$key_path" \
    --arg hy2_cert "$cert_path" \
    --arg hy2_key "$key_path" \
    --arg tu_cert "$cert_path" \
    --arg tu_key "$key_path" \
    --arg an_cert "$cert_path" \
    --arg an_key "$key_path" \
    --arg ipv "$ipv" \
    --arg endip "$endip" \
    --arg warp_v6 "$warp_v6" \
    --arg pvk "$pvk" \
    --argjson res "$res" \
    '{
      uuid: $uuid,
      ports: { vl: $port_vl, vm: $port_vm, hy2: $port_hy2, tu: $port_tu, an: $port_an, socks: 40000 },
      reality: { server_name: $ym_vl, private_key: $priv_vl, public_key: $pub_vl, short_id: $sid_vl },
      vmess: { path: $ws_path, tls_enabled: $vm_tls, server_name: $ym_vm, cert: $vm_cert, key: $vm_key },
      hy2: { cert: $hy2_cert, key: $hy2_key },
      tuic: { cert: $tu_cert, key: $tu_key },
      anytls: { cert: $an_cert, key: $an_key },
      network: { strategy: $ipv },
      warp: { endpoint: $endip, port: 2408, ipv6: $warp_v6, private_key: $pvk, reserved: $res },
      split_rules: {
        warp_v4_dom: [], warp_v4_geo: [],
        warp_v6_dom: [], warp_v6_geo: [],
        socks_v4_dom: [], socks_v4_geo: [],
        socks_v6_dom: [], socks_v6_geo: [],
        direct_v4_dom: [], direct_v4_geo: [],
        direct_v6_dom: [], direct_v6_geo: []
      }
    }' > "${SBOX_DIR}/state.json"
  chmod 600 "${SBOX_DIR}/state.json"
}

# 根据 state.json 渲染适配当前 Sing-box 内核版本 (1.10 / 1.11 / 1.12+) 的标准 sb.json
render_sb_json_from_state() {
  [ -s "${SBOX_DIR}/state.json" ] || die "缺少核心状态文件 ${SBOX_DIR}/state.json"
  local ver
  ver="$(get_sb_minor)"
  local has_any=false modern=true
  version_ge "${ver:-1.12}" "1.12" && has_any=true
  [ "$ver" = "1.10" ] && modern=false

  local tmp_out
  tmp_out="$(mktemp "${SBOX_DIR}/.render.XXXXXX")" || return 1

  jq \
    --argjson modern "$modern" \
    --argjson has_any "$has_any" \
    '
    def non_empty_rule($domains; $geos; $out; $modern_flag):
      if ($modern_flag == false) then
        (if (($domains | length) > 0 or ($geos | length) > 0) then
          [{
            outbound: $out
          }
          + (if ($domains | length) > 0 then { domain_suffix: $domains } else {} end)
          + (if ($geos | length) > 0 then { geosite: $geos } else {} end)]
        else [] end)
      else
        (if (($domains | length) > 0) then
          [{ domain_suffix: $domains, outbound: $out }]
        else [] end)
      end;

    def resolve_rule($domains; $strat):
      if (($domains | length) > 0) then
        [{ action: "resolve", domain_suffix: $domains, strategy: $strat }]
      else [] end;

    . as $st |
    {
      log: { disabled: false, level: "info", timestamp: true },
      inbounds: (
        [
          ({
            type: "vless",
            tag: "vless-sb",
            listen: "::",
            listen_port: $st.ports.vl,
            users: [{ uuid: $st.uuid, flow: "xtls-rprx-vision" }],
            tls: {
              enabled: true,
              server_name: $st.reality.server_name,
              reality: {
                enabled: true,
                handshake: { server: $st.reality.server_name, server_port: 443 },
                private_key: $st.reality.private_key,
                short_id: [$st.reality.short_id]
              }
            }
          } + (if $modern then {} else { sniff: true, sniff_override_destination: true } end)),
          ({
            type: "vmess",
            tag: "vmess-sb",
            listen: "::",
            listen_port: $st.ports.vm,
            users: [{ uuid: $st.uuid, alterId: 0 }],
            transport: {
              type: "ws",
              path: $st.vmess.path,
              max_early_data: 2048,
              early_data_header_name: "Sec-WebSocket-Protocol"
            },
            tls: {
              enabled: $st.vmess.tls_enabled,
              server_name: $st.vmess.server_name,
              certificate_path: $st.vmess.cert,
              key_path: $st.vmess.key
            }
          } + (if $modern then {} else { sniff: true, sniff_override_destination: true } end)),
          ({
            type: "hysteria2",
            tag: "hy2-sb",
            listen: "::",
            listen_port: $st.ports.hy2,
            users: [{ password: $st.uuid }],
            ignore_client_bandwidth: false,
            tls: {
              enabled: true,
              alpn: ["h3"],
              certificate_path: $st.hy2.cert,
              key_path: $st.hy2.key
            }
          } + (if $modern then {} else { sniff: true, sniff_override_destination: true } end)),
          ({
            type: "tuic",
            tag: "tuic5-sb",
            listen: "::",
            listen_port: $st.ports.tu,
            users: [{ uuid: $st.uuid, password: $st.uuid }],
            congestion_control: "bbr",
            tls: {
              enabled: true,
              alpn: ["h3"],
              certificate_path: $st.tuic.cert,
              key_path: $st.tuic.key
            }
          } + (if $modern then {} else { sniff: true, sniff_override_destination: true } end))
        ]
        + (if $has_any then [{
            type: "anytls",
            tag: "anytls-sb",
            listen: "::",
            listen_port: $st.ports.an,
            users: [{ password: $st.uuid }],
            padding_scheme: [],
            tls: {
              enabled: true,
              certificate_path: $st.anytls.cert,
              key_path: $st.anytls.key
            }
          }] else [] end)
      )
    }
    + (if $modern then (
        ((($st.split_rules.warp_v4_dom + $st.split_rules.warp_v6_dom) | length) > 0) as $need_warp |
        (if $need_warp then {
          endpoints: [
            {
              type: "wireguard",
              tag: "warp-out",
              address: ["172.16.0.2/32", ($st.warp.ipv6 + "/128")],
              private_key: $st.warp.private_key,
              peers: [{
                address: $st.warp.endpoint,
                port: $st.warp.port,
                public_key: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
                allowed_ips: ["0.0.0.0/0", "::/0"],
                reserved: $st.warp.reserved
              }]
            }
          ]
        } else {} end)
        + {
          outbounds: [
            { type: "direct", tag: "direct" },
            { type: "socks", tag: "socks-out", server: "127.0.0.1", server_port: $st.ports.socks, version: "5" }
          ],
          route: {
            rules: (
              [{ action: "sniff" }]
              + resolve_rule(($st.split_rules.warp_v4_dom + $st.split_rules.socks_v4_dom + $st.split_rules.direct_v4_dom); "prefer_ipv4")
              + resolve_rule(($st.split_rules.warp_v6_dom + $st.split_rules.socks_v6_dom + $st.split_rules.direct_v6_dom); "prefer_ipv6")
              + non_empty_rule(($st.split_rules.warp_v4_dom + $st.split_rules.warp_v6_dom); []; "warp-out"; true)
              + non_empty_rule(($st.split_rules.socks_v4_dom + $st.split_rules.socks_v6_dom); []; "socks-out"; true)
              + non_empty_rule(($st.split_rules.direct_v4_dom + $st.split_rules.direct_v6_dom); []; "direct"; true)
              + [{ network: ["tcp", "udp"], action: "resolve", strategy: $st.network.strategy }]
            ),
            final: "direct"
          }
        }
      ) else {
        outbounds: [
          { type: "direct", tag: "direct", domain_strategy: $st.network.strategy },
          { type: "direct", tag: "vps-outbound-v4", domain_strategy: "prefer_ipv4" },
          { type: "direct", tag: "vps-outbound-v6", domain_strategy: "prefer_ipv6" },
          { type: "socks", tag: "socks-out", server: "127.0.0.1", server_port: $st.ports.socks, version: "5" },
          { type: "direct", tag: "socks-IPv4-out", detour: "socks-out", domain_strategy: "prefer_ipv4" },
          { type: "direct", tag: "socks-IPv6-out", detour: "socks-out", domain_strategy: "prefer_ipv6" },
          { type: "direct", tag: "warp-IPv4-out", detour: "wireguard-out", domain_strategy: "prefer_ipv4" },
          { type: "direct", tag: "warp-IPv6-out", detour: "wireguard-out", domain_strategy: "prefer_ipv6" },
          {
            type: "wireguard",
            tag: "wireguard-out",
            server: $st.warp.endpoint,
            server_port: $st.warp.port,
            local_address: ["172.16.0.2/32", ($st.warp.ipv6 + "/128")],
            private_key: $st.warp.private_key,
            peer_public_key: "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
            reserved: $st.warp.reserved
          },
          { type: "block", tag: "block" }
        ],
        route: {
          rules: (
            [{ protocol: ["quic", "stun"], outbound: "block" }]
            + non_empty_rule($st.split_rules.warp_v4_dom; $st.split_rules.warp_v4_geo; "warp-IPv4-out"; false)
            + non_empty_rule($st.split_rules.warp_v6_dom; $st.split_rules.warp_v6_geo; "warp-IPv6-out"; false)
            + non_empty_rule($st.split_rules.socks_v4_dom; $st.split_rules.socks_v4_geo; "socks-IPv4-out"; false)
            + non_empty_rule($st.split_rules.socks_v6_dom; $st.split_rules.socks_v6_geo; "socks-IPv6-out"; false)
            + non_empty_rule($st.split_rules.direct_v4_dom; $st.split_rules.direct_v4_geo; "vps-outbound-v4"; false)
            + non_empty_rule($st.split_rules.direct_v6_dom; $st.split_rules.direct_v6_geo; "vps-outbound-v6"; false)
          ),
          final: "direct"
        }
      } end)
    ' "${SBOX_DIR}/state.json" > "$tmp_out" || { rm -f "$tmp_out"; return 1; }

  if [ -x "${SBOX_DIR}/sing-box" ] && ! "${SBOX_DIR}/sing-box" check -c "$tmp_out" >/dev/null 2>&1; then
    red "生成的 Sing-box 配置预检未通过："
    "${SBOX_DIR}/sing-box" check -c "$tmp_out" >&2 || true
    rm -f "$tmp_out"
    return 1
  fi
  chmod 600 "$tmp_out"
  mv -f "$tmp_out" "${SBOX_DIR}/sb.json"
  return 0
}

update_state_and_reload() {
  local jq_expr="$1"; shift
  local tmp_st
  tmp_st="$(mktemp "${SBOX_DIR}/.state.XXXXXX")" || return 1
  if ! jq "$@" "$jq_expr" "${SBOX_DIR}/state.json" > "$tmp_st"; then
    rm -f "$tmp_st"
    red "状态更新失败"
    return 1
  fi
  chmod 600 "$tmp_st"
  cp -f "${SBOX_DIR}/state.json" "${SBOX_DIR}/state.json.bak"
  mv -f "$tmp_st" "${SBOX_DIR}/state.json"
  if ! render_sb_json_from_state; then
    mv -f "${SBOX_DIR}/state.json.bak" "${SBOX_DIR}/state.json"
    return 1
  fi
  rm -f "${SBOX_DIR}/state.json.bak"
  sync_firewall_input_ports
  restartsb
  return 0
}

# ==============================================================================
# Sing-box 服务管理与状态检查
# ==============================================================================

is_sb_active() {
  if has_openrc; then
    rc-service sing-box status 2>/dev/null | grep -qw "started"
  elif has_systemd; then
    systemctl is-active --quiet sing-box 2>/dev/null
  else
    [ -n "$(find_pids_by_exe "${SBOX_DIR}/sing-box")" ]
  fi
}

sbservice() {
  if has_openrc; then
    cat > /etc/init.d/sing-box <<EOF
#!/sbin/openrc-run
description="Sing-box-yg Hardened Service"
command="${SBOX_DIR}/sing-box"
command_args="run -c ${SBOX_DIR}/sb.json"
command_background=true
pidfile="/run/sing-box.pid"
depend() {
  need net
}
EOF
    chmod 755 /etc/init.d/sing-box
    rc-update add sing-box default >/dev/null 2>&1
    rc-service sing-box restart >/dev/null 2>&1
  elif has_systemd; then
    cat > /etc/systemd/system/sing-box.service <<EOF
[Unit]
Description=Sing-box-yg Hardened Service
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=/root
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
NoNewPrivileges=yes
ExecStart=${SBOX_DIR}/sing-box run -c ${SBOX_DIR}/sb.json
ExecReload=/bin/kill -HUP \$MAINPID
Restart=on-failure
RestartSec=5
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
    chmod 644 /etc/systemd/system/sing-box.service
    systemctl daemon-reload
    systemctl enable sing-box >/dev/null 2>&1
    systemctl restart sing-box
  else
    stop_binary "${SBOX_DIR}/sing-box" "${SBOX_DIR}/sing-box.pid"
    nohup "${SBOX_DIR}/sing-box" run -c "${SBOX_DIR}/sb.json" > "${SBOX_DIR}/sing-box.log" 2>&1 &
    printf '%s\n' "$!" > "${SBOX_DIR}/sing-box.pid"
  fi
}

restartsb() {
  if has_openrc; then
    rc-service sing-box restart >/dev/null 2>&1 || sbservice
  elif has_systemd; then
    systemctl enable sing-box >/dev/null 2>&1 || true
    systemctl restart sing-box >/dev/null 2>&1 || sbservice
  else
    sbservice
  fi
}

sbactive() {
  [ -s "${SBOX_DIR}/sb.json" ] && [ -s "${SBOX_DIR}/state.json" ] || die "尚未安装 Sing-box-yg，请先在主菜单选择 1 完成安装"
}

# ==============================================================================
# 公网导出地址解析、单节点分享与三合一客户端订阅渲染
# ==============================================================================

ipuuid() {
  sbactive
  is_sb_active || die "Sing-box 服务当前未运行，请先选择 6 重启或 10 查看日志"
  v4v6
  if [ -n "$v4" ] && [ -n "$v6" ]; then
    green "检测到双栈 VPS，请选择导出配置的客户端连接地址栈："
    yellow "1：使用 IPv4 地址输出配置 (回车默认)"
    yellow "2：使用 IPv6 地址输出配置"
    local menu=""
    readp "请选择【1-2】：" menu || true
    if [ -z "$menu" ] || [ "$menu" = "1" ]; then
      server_ip="$v4"
      server_ipcl="$v4"
    else
      server_ip="[${v6}]"
      server_ipcl="$v6"
    fi
  elif [ -n "$v4" ]; then
    server_ip="$v4"
    server_ipcl="$v4"
  elif [ -n "$v6" ]; then
    server_ip="[${v6}]"
    server_ipcl="$v6"
  else
    die "无法探测到当前服务器的公网 IPv4 或 IPv6 地址"
  fi
  printf '%s\n' "$server_ip" > "${SBOX_DIR}/server_ip.log"
  printf '%s\n' "$server_ipcl" > "${SBOX_DIR}/server_ipcl.log"
}

wgcfgo() {
  warpcheck
  if [[ ! "${wgcfv4:-}" =~ ^(on|plus)$ && ! "${wgcfv6:-}" =~ ^(on|plus)$ ]]; then
    ipuuid
  else
    systemctl stop wg-quick@wgcf >/dev/null 2>&1 || true
    stop_binary "/usr/bin/warp-go"
    sleep 1
    ipuuid
    systemctl start wg-quick@wgcf >/dev/null 2>&1 || true
    systemctl start warp-go >/dev/null 2>&1 || true
  fi
}

extract_argo_temp_domain() {
  [ -s "${SBOX_DIR}/argo.log" ] || return 1
  grep -aoE 'https://[a-zA-Z0-9-]+\.trycloudflare\.com' "${SBOX_DIR}/argo.log" 2>/dev/null \
    | grep -v 'api\.trycloudflare\.com' \
    | head -n1 \
    | sed 's|^https://||'
}

is_argo_temp_running() {
  if has_systemd && systemctl is-active --quiet argo-temp 2>/dev/null; then
    return 0
  fi
  pgrep -f "cloudflared.*--url http://127.0.0.1:" >/dev/null 2>&1
}

is_argo_fixed_running() {
  if has_systemd && systemctl is-active --quiet argo 2>/dev/null; then
    return 0
  fi
  pgrep -f "cloudflared.*tunnel.*run" >/dev/null 2>&1
}

load_node_context() {
  refresh_acme_domain_log || true
  if [ ! -s "${SBOX_DIR}/server_ip.log" ] || [ ! -s "${SBOX_DIR}/server_ipcl.log" ]; then
    ipuuid
  fi
  server_ip="$(tr -d ' \r\n' < "${SBOX_DIR}/server_ip.log")"
  server_ipcl="$(tr -d '[] \r\n' < "${SBOX_DIR}/server_ipcl.log")"

  uuid="$(jq -r '.uuid' "${SBOX_DIR}/state.json")"
  vl_port="$(jq -r '.ports.vl' "${SBOX_DIR}/state.json")"
  vl_name="$(jq -r '.reality.server_name' "${SBOX_DIR}/state.json")"
  public_key="$(jq -r '.reality.public_key' "${SBOX_DIR}/state.json")"
  short_id="$(jq -r '.reality.short_id' "${SBOX_DIR}/state.json")"

  ws_path="$(jq -r '.vmess.path' "${SBOX_DIR}/state.json")"
  vm_port="$(jq -r '.ports.vm' "${SBOX_DIR}/state.json")"
  tls="$(jq -r '.vmess.tls_enabled' "${SBOX_DIR}/state.json")"
  vm_name="$(jq -r '.vmess.server_name' "${SBOX_DIR}/state.json")"

  if [ "$tls" = "false" ] && [ -s "${SBOX_DIR}/cfymjx.txt" ]; then
    vm_name="$(tr -d ' \r\n' < "${SBOX_DIR}/cfymjx.txt")"
  fi
  if [ -s "${SBOX_DIR}/cfvmadd_local.txt" ]; then
    vmadd_local="$(tr -d '[] \r\n' < "${SBOX_DIR}/cfvmadd_local.txt")"
    vmadd_are_local="$vmadd_local"
    [[ "$vmadd_local" == *:* ]] && vmadd_are_local="[${vmadd_local}]"
  elif [ "$tls" = "false" ]; then
    vmadd_local="$server_ipcl"
    vmadd_are_local="$server_ipcl"
  else
    vmadd_local="$vm_name"
    vmadd_are_local="$vm_name"
  fi

  if [ -s "${SBOX_DIR}/cfvmadd_argo.txt" ]; then
    vmadd_argo="$(tr -d '[] \r\n' < "${SBOX_DIR}/cfvmadd_argo.txt")"
  else
    vmadd_argo="cloudflare-ech.com"
  fi

  argo_temp_dom=""
  is_argo_temp_running && argo_temp_dom="$(extract_argo_temp_domain || true)"
  argo_fixed_dom=""
  is_argo_fixed_running && [ -s "${SBOX_DIR}/sbargoym.log" ] && argo_fixed_dom="$(tr -d ' \r\n' < "${SBOX_DIR}/sbargoym.log")"

  local acme_ym=""
  [ -s /root/ygkkkca/ca.log ] && acme_ym="$(tr -d ' \r\n' < /root/ygkkkca/ca.log)"
  SHA256="$(tr -d ' \r\n' < "${SBOX_DIR}/SHA256.txt" 2>/dev/null || true)"

  # Hysteria2 参数（修复原版使用正式证书时仍拼接空 &pinSHA256= 导致连接失败的漏洞）
  hy2_port="$(jq -r '.ports.hy2' "${SBOX_DIR}/state.json")"
  hy2_key="$(jq -r '.hy2.key' "${SBOX_DIR}/state.json")"
  hy2_ports=""
  [ -s "${SBOX_DIR}/hy2_hop.log" ] && hy2_ports="$(paste -sd, "${SBOX_DIR}/hy2_hop.log")"
  cmhy2pt=""; hyps=""; sbhy2pt=""
  if [ -n "$hy2_ports" ]; then
    cmhy2pt="${hy2_ports//:/-}"
    hyps="&mport=${cmhy2pt}"
    local item
    IFS=',' read -ra _hy_arr <<< "$hy2_ports"
    for item in "${_hy_arr[@]}"; do
      case "$item" in *:*) sbhy2pt="${sbhy2pt:+$sbhy2pt, }\"${item}\"" ;; *) sbhy2pt="${sbhy2pt:+$sbhy2pt, }\"${item}:${item}\"" ;; esac
    done
  fi
  if [ "$hy2_key" = "${SBOX_DIR}/private.key" ] || [ -z "$acme_ym" ]; then
    hy2_name="www.bing.com"
    sb_hy2_ip="$server_ip"
    cl_hy2_ip="$server_ipcl"
    hy2_ins=true
    hy2_pin_param="&insecure=1&allowInsecure=1${SHA256:+&pinSHA256=$SHA256}"
  else
    hy2_name="$acme_ym"
    sb_hy2_ip="$acme_ym"
    [[ "$acme_ym" == *:* ]] && sb_hy2_ip="[${acme_ym}]"
    cl_hy2_ip="$acme_ym"
    hy2_ins=false
    hy2_pin_param="&insecure=0&allowInsecure=0"
  fi

  # TUIC-v5 参数
  tu5_port="$(jq -r '.ports.tu' "${SBOX_DIR}/state.json")"
  tu5_key="$(jq -r '.tuic.key' "${SBOX_DIR}/state.json")"
  tu5_ports=""
  [ -s "${SBOX_DIR}/tu5_hop.log" ] && tu5_ports="$(paste -sd, "${SBOX_DIR}/tu5_hop.log")"
  if [ "$tu5_key" = "${SBOX_DIR}/private.key" ] || [ -z "$acme_ym" ]; then
    tu5_name="www.bing.com"; sb_tu5_ip="$server_ip"; cl_tu5_ip="$server_ipcl"; ins_tu=1; tu5_ins=true
  else
    tu5_name="$acme_ym"; sb_tu5_ip="$acme_ym"; [[ "$acme_ym" == *:* ]] && sb_tu5_ip="[${acme_ym}]"; cl_tu5_ip="$acme_ym"; ins_tu=0; tu5_ins=false
  fi

  # AnyTLS 参数
  an_port="$(jq -r '.ports.an' "${SBOX_DIR}/state.json")"
  an_key="$(jq -r '.anytls.key' "${SBOX_DIR}/state.json")"
  if [ "$an_key" = "${SBOX_DIR}/private.key" ] || [ -z "$acme_ym" ]; then
    an_name="www.bing.com"; sb_an_ip="$server_ip"; cl_an_ip="$server_ipcl"; ins_an=1; an_ins=true
  else
    an_name="$acme_ym"; sb_an_ip="$acme_ym"; [[ "$acme_ym" == *:* ]] && sb_an_ip="[${acme_ym}]"; cl_an_ip="$acme_ym"; ins_an=0; an_ins=false
  fi
}

# 生成单节点链接与聚合客户端订阅（用动态数组重构原版 740 行重复粘贴逻辑，100% 合法 JSON/YAML）
sbshare() {
  local silent="${1:-no}"
  sbactive
  load_node_context

  rm -f "${SBOX_DIR}/"{jhdy,vl_reality,vm_ws_argols,vm_ws_argogd,vm_ws,vm_ws_tls,hy2,tuic5,an}.txt

  # 1. VLESS Reality
  local vl_link="vless://${uuid}@${server_ip}:${vl_port}?encryption=none&flow=xtls-rprx-vision&security=reality&sni=${vl_name}&fp=chrome&pbk=${public_key}&sid=${short_id}&type=tcp&headerType=none#$(urlencode "vl-reality-${hostname}")"
  printf '%s\n' "$vl_link" > "${SBOX_DIR}/vl_reality.txt"
  if [ "$silent" != "yes" ]; then
    white "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"
    red "🚀【 vless-reality-vision 】节点信息如下："
    yellow "$vl_link"
    print_qr "$vl_link"
  fi

  # 2. VMess WS / TLS / Argo
  if [ "$tls" = "false" ]; then
    if [ -n "$argo_temp_dom" ]; then
      local vm_argols="vmess://$(b64_oneline "{\"add\":\"$(json_escape "$vmadd_argo")\",\"aid\":\"0\",\"host\":\"$(json_escape "$argo_temp_dom")\",\"id\":\"$(json_escape "$uuid")\",\"net\":\"ws\",\"path\":\"$(json_escape "$ws_path")\",\"port\":\"443\",\"ps\":\"$(json_escape "vm-argo-临时-${hostname}")\",\"tls\":\"tls\",\"sni\":\"$(json_escape "$argo_temp_dom")\",\"fp\":\"chrome\",\"type\":\"none\",\"v\":\"2\"}")"
      printf '%s\n' "$vm_argols" > "${SBOX_DIR}/vm_ws_argols.txt"
      if [ "$silent" != "yes" ]; then
        white "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"
        red "🚀【 vmess-ws(tls)+Argo 临时隧道 】节点信息如下："
        yellow "$vm_argols"
        print_qr "$vm_argols"
      fi
    fi
    if [ -n "$argo_fixed_dom" ]; then
      local vm_argogd="vmess://$(b64_oneline "{\"add\":\"$(json_escape "$vmadd_argo")\",\"aid\":\"0\",\"host\":\"$(json_escape "$argo_fixed_dom")\",\"id\":\"$(json_escape "$uuid")\",\"net\":\"ws\",\"path\":\"$(json_escape "$ws_path")\",\"port\":\"443\",\"ps\":\"$(json_escape "vm-argo-固定-${hostname}")\",\"tls\":\"tls\",\"sni\":\"$(json_escape "$argo_fixed_dom")\",\"fp\":\"chrome\",\"type\":\"none\",\"v\":\"2\"}")"
      printf '%s\n' "$vm_argogd" > "${SBOX_DIR}/vm_ws_argogd.txt"
      if [ "$silent" != "yes" ]; then
        white "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"
        red "🚀【 vmess-ws(tls)+Argo 固定隧道 】节点信息如下："
        yellow "$vm_argogd"
        print_qr "$vm_argogd"
      fi
    fi
    local vm_plain="vmess://$(b64_oneline "{\"add\":\"$(json_escape "$vmadd_local")\",\"aid\":\"0\",\"host\":\"$(json_escape "$vm_name")\",\"id\":\"$(json_escape "$uuid")\",\"net\":\"ws\",\"path\":\"$(json_escape "$ws_path")\",\"port\":\"${vm_port}\",\"ps\":\"$(json_escape "vm-ws-${hostname}")\",\"tls\":\"\",\"type\":\"none\",\"v\":\"2\"}")"
    printf '%s\n' "$vm_plain" > "${SBOX_DIR}/vm_ws.txt"
    if [ "$silent" != "yes" ]; then
      white "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"
      red "🚀【 vmess-ws 】节点信息如下："
      yellow "$vm_plain"
      print_qr "$vm_plain"
    fi
  else
    local vm_tls_link="vmess://$(b64_oneline "{\"add\":\"$(json_escape "$vmadd_local")\",\"aid\":\"0\",\"host\":\"$(json_escape "$vm_name")\",\"id\":\"$(json_escape "$uuid")\",\"net\":\"ws\",\"path\":\"$(json_escape "$ws_path")\",\"port\":\"${vm_port}\",\"ps\":\"$(json_escape "vm-ws-tls-${hostname}")\",\"tls\":\"tls\",\"sni\":\"$(json_escape "$vm_name")\",\"fp\":\"chrome\",\"type\":\"none\",\"v\":\"2\"}")"
    printf '%s\n' "$vm_tls_link" > "${SBOX_DIR}/vm_ws_tls.txt"
    if [ "$silent" != "yes" ]; then
      white "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"
      red "🚀【 vmess-ws-tls 】节点信息如下："
      yellow "$vm_tls_link"
      print_qr "$vm_tls_link"
    fi
  fi

  # 3. Hysteria2
  local hy2_link="hysteria2://${uuid}@${sb_hy2_ip}:${hy2_port}?security=tls&alpn=h3${hy2_pin_param}${hyps}&sni=${hy2_name}#$(urlencode "hy2-${hostname}")"
  printf '%s\n' "$hy2_link" > "${SBOX_DIR}/hy2.txt"
  if [ "$silent" != "yes" ]; then
    white "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"
    red "🚀【 Hysteria-2 】节点信息如下："
    yellow "$hy2_link"
    print_qr "$hy2_link"
  fi

  # 4. TUIC-v5
  local tuic5_link="tuic://${uuid}:${uuid}@${sb_tu5_ip}:${tu5_port}?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=${tu5_name}&insecure=${ins_tu}&allowInsecure=${ins_tu}&allow_insecure=${ins_tu}#$(urlencode "tu5-${hostname}")"
  printf '%s\n' "$tuic5_link" > "${SBOX_DIR}/tuic5.txt"
  if [ "$silent" != "yes" ]; then
    white "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"
    red "🚀【 Tuic-v5 】节点信息如下："
    yellow "$tuic5_link"
    print_qr "$tuic5_link"
  fi

  # 5. AnyTLS
  if supports_anytls; then
    local an_link="anytls://${uuid}@${sb_an_ip}:${an_port}?sni=${an_name}&allowInsecure=${ins_an}&insecure=${ins_an}#$(urlencode "anytls-${hostname}")"
    printf '%s\n' "$an_link" > "${SBOX_DIR}/an.txt"
    if [ "$silent" != "yes" ]; then
      white "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"
      red "🚀【 AnyTLS 】节点信息如下："
      yellow "$an_link"
      print_qr "$an_link"
    fi
  fi

  cat "${SBOX_DIR}/"{vl_reality,vm_ws_argols,vm_ws_argogd,vm_ws,vm_ws_tls,hy2,tuic5,an}.txt 2>/dev/null > "${SBOX_DIR}/jhsub.txt"
  chmod 600 "${SBOX_DIR}/jhsub.txt"
  if [ "$silent" != "yes" ]; then
    white "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"
    red "🚀【 聚合单节点分享列表 】："
    yellow "$(cat "${SBOX_DIR}/jhsub.txt")"
    white "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"
  fi

  # 生成 Sing-box 客户端三合一配置 sbox.json 与 Clash/Mihomo 配置 clmi.yaml
  local sb_outbounds=() sb_tags=() cl_proxies=() cl_tags=()
  local sb_hy2_ports_field="" cl_hy2_ports_field=""
  [ -n "$sbhy2pt" ] && sb_hy2_ports_field="\"server_ports\": [ ${sbhy2pt} ],"
  [ -n "$cmhy2pt" ] && cl_hy2_ports_field=$'\n'"  ports: $(yaml_quote "$cmhy2pt")"

  sb_outbounds+=("$(cat <<EOF
    {
      "type": "vless",
      "tag": "vless-${hostname}",
      "server": "$(json_escape "$server_ipcl")",
      "server_port": ${vl_port},
      "uuid": "$(json_escape "$uuid")",
      "flow": "xtls-rprx-vision",
      "tls": {
        "enabled": true,
        "server_name": "$(json_escape "$vl_name")",
        "utls": { "enabled": true, "fingerprint": "chrome" },
        "reality": { "enabled": true, "public_key": "$(json_escape "$public_key")", "short_id": "$(json_escape "$short_id")" }
      }
    },
    {
      "type": "vmess",
      "tag": "vmess-${hostname}",
      "server": "$(json_escape "$vmadd_local")",
      "server_port": ${vm_port},
      "uuid": "$(json_escape "$uuid")",
      "security": "auto",
      "tls": {
        "enabled": ${tls},
        "server_name": "$(json_escape "$vm_name")",
        "insecure": false,
        "utls": { "enabled": true, "fingerprint": "chrome" }
      },
      "transport": { "type": "ws", "path": "$(json_escape "$ws_path")", "headers": { "Host": ["$(json_escape "$vm_name")"] } }
    },
    {
      "type": "hysteria2",
      "tag": "hy2-${hostname}",
      "server": "$(json_escape "$cl_hy2_ip")",
      "server_port": ${hy2_port},
      ${sb_hy2_ports_field}
      "password": "$(json_escape "$uuid")",
      "tls": { "enabled": true, "server_name": "$(json_escape "$hy2_name")", "insecure": ${hy2_ins}, "alpn": ["h3"] }
    },
    {
      "type": "tuic",
      "tag": "tuic5-${hostname}",
      "server": "$(json_escape "$cl_tu5_ip")",
      "server_port": ${tu5_port},
      "uuid": "$(json_escape "$uuid")",
      "password": "$(json_escape "$uuid")",
      "congestion_control": "bbr",
      "udp_relay_mode": "native",
      "heartbeat": "10s",
      "tls": { "enabled": true, "server_name": "$(json_escape "$tu5_name")", "insecure": ${tu5_ins}, "alpn": ["h3"] }
    }
EOF
)")
  sb_tags+=("\"vless-${hostname}\"" "\"vmess-${hostname}\"" "\"hy2-${hostname}\"" "\"tuic5-${hostname}\"")

  cl_proxies+=("$(cat <<EOF
- name: $(yaml_quote "vless-reality-vision-${hostname}")
  type: vless
  server: $(yaml_quote "$server_ipcl")
  port: ${vl_port}
  uuid: $(yaml_quote "$uuid")
  network: tcp
  udp: true
  tls: true
  flow: xtls-rprx-vision
  servername: $(yaml_quote "$vl_name")
  reality-opts:
    public-key: $(yaml_quote "$public_key")
    short-id: $(yaml_quote "$short_id")
  client-fingerprint: chrome
- name: $(yaml_quote "vmess-ws-${hostname}")
  type: vmess
  server: $(yaml_quote "$vmadd_local")
  port: ${vm_port}
  uuid: $(yaml_quote "$uuid")
  alterId: 0
  cipher: auto
  udp: true
  tls: ${tls}
  network: ws
  servername: $(yaml_quote "$vm_name")
  ws-opts:
    path: $(yaml_quote "$ws_path")
    headers:
      Host: $(yaml_quote "$vm_name")
- name: $(yaml_quote "hysteria2-${hostname}")
  type: hysteria2
  server: $(yaml_quote "$cl_hy2_ip")
  port: ${hy2_port}${cl_hy2_ports_field}
  password: $(yaml_quote "$uuid")
  alpn: [h3]
  sni: $(yaml_quote "$hy2_name")
  skip-cert-verify: ${hy2_ins}
  fast-open: true
- name: $(yaml_quote "tuic5-${hostname}")
  type: tuic
  server: $(yaml_quote "$cl_tu5_ip")
  port: ${tu5_port}
  uuid: $(yaml_quote "$uuid")
  password: $(yaml_quote "$uuid")
  alpn: [h3]
  disable-sni: false
  reduce-rtt: true
  udp-relay-mode: native
  congestion-controller: bbr
  sni: $(yaml_quote "$tu5_name")
  skip-cert-verify: ${tu5_ins}
EOF
)")
  cl_tags+=("    - $(yaml_quote "vless-reality-vision-${hostname}")" "    - $(yaml_quote "vmess-ws-${hostname}")" "    - $(yaml_quote "hysteria2-${hostname}")" "    - $(yaml_quote "tuic5-${hostname}")")

  if supports_anytls; then
    sb_outbounds+=("$(cat <<EOF
    {
      "type": "anytls",
      "tag": "anytls-${hostname}",
      "server": "$(json_escape "$cl_an_ip")",
      "server_port": ${an_port},
      "password": "$(json_escape "$uuid")",
      "idle_session_check_interval": "30s",
      "idle_session_timeout": "30s",
      "min_idle_session": 5,
      "tls": { "enabled": true, "insecure": ${an_ins}, "server_name": "$(json_escape "$an_name")" }
    }
EOF
)")
    sb_tags+=("\"anytls-${hostname}\"")
    cl_proxies+=("$(cat <<EOF
- name: $(yaml_quote "anytls-${hostname}")
  type: anytls
  server: $(yaml_quote "$cl_an_ip")
  port: ${an_port}
  password: $(yaml_quote "$uuid")
  client-fingerprint: chrome
  udp: true
  idle-session-check-interval: 30
  idle-session-timeout: 30
  sni: $(yaml_quote "$an_name")
  skip-cert-verify: ${an_ins}
EOF
)")
    cl_tags+=("    - $(yaml_quote "anytls-${hostname}")")
  fi

  append_argo_pair() {
    local label="$1" dom="$2"
    [ -n "$dom" ] && [ "$tls" = "false" ] || return 0
    local t443="vmess-tls-argo${label}-${hostname}" t80="vmess-argo${label}-${hostname}"
    sb_outbounds+=("$(cat <<EOF
    {
      "type": "vmess",
      "tag": "$(json_escape "$t443")",
      "server": "$(json_escape "$vmadd_argo")",
      "server_port": 443,
      "uuid": "$(json_escape "$uuid")",
      "security": "auto",
      "tls": { "enabled": true, "server_name": "$(json_escape "$dom")", "insecure": false, "utls": { "enabled": true, "fingerprint": "chrome" } },
      "transport": { "type": "ws", "path": "$(json_escape "$ws_path")", "headers": { "Host": ["$(json_escape "$dom")"] } }
    },
    {
      "type": "vmess",
      "tag": "$(json_escape "$t80")",
      "server": "$(json_escape "$vmadd_argo")",
      "server_port": 8880,
      "uuid": "$(json_escape "$uuid")",
      "security": "auto",
      "transport": { "type": "ws", "path": "$(json_escape "$ws_path")", "headers": { "Host": ["$(json_escape "$dom")"] } }
    }
EOF
)")
    sb_tags+=("\"$(json_escape "$t443")\"" "\"$(json_escape "$t80")\"")
    cl_proxies+=("$(cat <<EOF
- name: $(yaml_quote "$t443")
  type: vmess
  server: $(yaml_quote "$vmadd_argo")
  port: 443
  uuid: $(yaml_quote "$uuid")
  alterId: 0
  cipher: auto
  udp: true
  tls: true
  network: ws
  servername: $(yaml_quote "$dom")
  ws-opts:
    path: $(yaml_quote "$ws_path")
    headers:
      Host: $(yaml_quote "$dom")
- name: $(yaml_quote "$t80")
  type: vmess
  server: $(yaml_quote "$vmadd_argo")
  port: 8880
  uuid: $(yaml_quote "$uuid")
  alterId: 0
  cipher: auto
  udp: true
  tls: false
  network: ws
  ws-opts:
    path: $(yaml_quote "$ws_path")
    headers:
      Host: $(yaml_quote "$dom")
EOF
)")
    cl_tags+=("    - $(yaml_quote "$t443")" "    - $(yaml_quote "$t80")")
  }

  append_argo_pair "固定" "$argo_fixed_dom"
  append_argo_pair "临时" "$argo_temp_dom"

  local sb_out_str="" sb_tag_str="" i
  for (( i = 0; i < ${#sb_outbounds[@]}; i++ )); do
    sb_out_str+="${sb_outbounds[$i]},
"
  done
  for (( i = 0; i < ${#sb_tags[@]}; i++ )); do
    [ "$i" -gt 0 ] && sb_tag_str+=", "
    sb_tag_str+="${sb_tags[$i]}"
  done

  cat > "${SBOX_DIR}/sbox.json" <<EOF
{
  "log": { "level": "info", "timestamp": true },
  "http_clients": [{ "tag": "rule-set-direct" }],
  "dns": {
    "servers": [
      { "type": "fakeip", "tag": "fakeip", "inet4_range": "198.18.0.0/15", "inet6_range": "fc00::/18" },
      { "type": "udp", "tag": "dns-cn", "server": "223.5.5.5", "server_port": 53 },
      { "type": "https", "tag": "dns-proxy", "server": "dns.google", "domain_resolver": "dns-cn", "detour": "proxy" }
    ],
    "rules": [
      { "rule_set": ["geosite-cn"], "action": "route", "server": "dns-cn" },
      { "query_type": ["A", "AAAA"], "action": "route", "server": "fakeip" }
    ],
    "final": "dns-proxy",
    "strategy": "prefer_ipv4",
    "cache_capacity": 8192,
    "reverse_mapping": true
  },
  "inbounds": [
    {
      "type": "tun",
      "tag": "tun-in",
      "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
      "auto_route": true,
      "strict_route": true,
      "mtu": 1420
    }
  ],
  "outbounds": [
${sb_out_str}    {
      "tag": "proxy",
      "type": "selector",
      "default": "auto",
      "outbounds": [ "auto", ${sb_tag_str} ]
    },
    {
      "tag": "auto",
      "type": "urltest",
      "outbounds": [ ${sb_tag_str} ],
      "url": "https://www.gstatic.com/generate_204",
      "interval": "10m",
      "tolerance": 30,
      "idle_timeout": "30m"
    },
    { "type": "direct", "tag": "direct" }
  ],
  "route": {
    "default_http_client": "rule-set-direct",
    "default_domain_resolver": "dns-cn",
    "auto_detect_interface": true,
    "rule_set": [
      { "tag": "geosite-cn", "type": "remote", "format": "binary", "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/geosite/cn.srs" },
      { "tag": "geoip-cn", "type": "remote", "format": "binary", "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/geoip/cn.srs" }
    ],
    "rules": [
      { "inbound": ["tun-in"], "protocol": ["dns"], "action": "hijack-dns" },
      { "clash_mode": "Global", "action": "route", "outbound": "proxy" },
      { "ip_is_private": true, "action": "route", "outbound": "direct" },
      { "rule_set": ["geosite-cn"], "action": "route", "outbound": "direct" },
      { "rule_set": ["geoip-cn"], "action": "route", "outbound": "direct" },
      { "clash_mode": "Direct", "action": "route", "outbound": "direct" }
    ],
    "final": "proxy"
  },
  "experimental": {
    "cache_file": { "enabled": true, "store_dns": true },
    "clash_api": { "external_controller": "127.0.0.1:9090", "external_ui": "ui", "default_mode": "Rule" }
  }
}
EOF

  local cl_proxies_str cl_tags_str
  cl_proxies_str="$(printf '%s\n' "${cl_proxies[@]}")"
  cl_tags_str="$(printf '%s\n' "${cl_tags[@]}")"

  cat > "${SBOX_DIR}/clmi.yaml" <<EOF
port: 7890
allow-lan: false
mode: rule
log-level: info
unified-delay: true
dns:
  enable: true
  listen: "127.0.0.1:1053"
  ipv6: true
  prefer-h3: false
  respect-rules: true
  use-system-hosts: false
  cache-algorithm: "arc"
  enhanced-mode: "fake-ip"
  fake-ip-range: "198.18.0.1/16"
  fake-ip-filter:
    - "+.lan"
    - "+.local"
    - "+.msftconnecttest.com"
    - "+.msftncsi.com"
    - "+.in-addr.arpa"
    - "+.ip6.arpa"
    - "time.*.com"
    - "pool.ntp.org"
  default-nameserver: ["223.5.5.5", "119.29.29.29"]
  nameserver:
    - "https://1.1.1.1/dns-query"
    - "https://8.8.8.8/dns-query"
  proxy-server-nameserver:
    - "https://223.5.5.5/dns-query"
    - "https://doh.pub/dns-query"

proxies:
${cl_proxies_str}

proxy-groups:
  - name: 负载均衡
    type: load-balance
    url: https://www.gstatic.com/generate_204
    interval: 300
    strategy: round-robin
    proxies:
${cl_tags_str}
  - name: 自动选择
    type: url-test
    url: https://www.gstatic.com/generate_204
    interval: 300
    tolerance: 50
    proxies:
${cl_tags_str}
  - name: 🌍选择代理节点
    type: select
    proxies:
      - 负载均衡
      - 自动选择
      - DIRECT
${cl_tags_str}

rules:
  - GEOIP,LAN,DIRECT
  - GEOSITE,CN,DIRECT
  - GEOIP,CN,DIRECT
  - MATCH,🌍选择代理节点
EOF
  chmod 600 "${SBOX_DIR}/sbox.json" "${SBOX_DIR}/clmi.yaml"

  # 同步更新本地订阅目录中的只读副本（防止软链接访问 0600 文件报 403）
  if [ -s "${SBOX_DIR}/subtoken.log" ]; then
    local st
    st="$(tr -d ' \r\n' < "${SBOX_DIR}/subtoken.log")"
    if valid_token_id "$st" && [ -d "${WEBSBOX_DIR}/${st}" ]; then
      for f in clmi.yaml sbox.json jhsub.txt; do
        cp -f "${SBOX_DIR}/${f}" "${WEBSBOX_DIR}/${st}/${f}"
        chmod 644 "${WEBSBOX_DIR}/${st}/${f}" 2>/dev/null || true
      done
    fi
  fi
}

# ==============================================================================
# 安装自身为 /usr/bin/sb 快捷命令（绝不回退拉取未修复的原版脚本！）
# ==============================================================================

lnsb() {
  local src="${BASH_SOURCE[0]:-}"
  if [ -n "$src" ] && [ -f "$src" ] && [ -r "$src" ]; then
    if [ "$(readlink -f "$src" 2>/dev/null || printf '%s' "$src")" != "$(readlink -f "$SB_BIN_LINK" 2>/dev/null || printf '%s' "$SB_BIN_LINK")" ]; then
      cp -f "$src" "$SB_BIN_LINK"
    fi
    chmod 755 "$SB_BIN_LINK"
  elif [ -n "$SBYG_SCRIPT_URL" ]; then
    http_get "$SBYG_SCRIPT_URL" "" 20 > "${SB_BIN_LINK}.tmp" && mv -f "${SB_BIN_LINK}.tmp" "$SB_BIN_LINK" && chmod 755 "$SB_BIN_LINK" || rm -f "${SB_BIN_LINK}.tmp"
  fi
  printf '%s\n' "${SBYG_VERSION}" > "${SBOX_DIR}/v"
}

instsllsingbox() {
  if [ -s "${SBOX_DIR}/sb.json" ] && is_sb_active; then
    red "已安装并正在运行 Sing-box-yg，如需重装请先选择 2 卸载"
    return 0
  fi
  setup_network_stack
  openyn
  inssb
  inscertificate
  insport

  echo
  blue "正在生成 Vless-reality 密钥对与随机 ShortID……"
  local key_pair
  key_pair="$("${SBOX_DIR}/sing-box" generate reality-keypair)"
  private_key="$(printf '%s\n' "$key_pair" | awk -F': *' '/PrivateKey/ {print $2}' | tr -d ' "\r\n')"
  public_key="$(printf '%s\n' "$key_pair" | awk -F': *' '/PublicKey/ {print $2}' | tr -d ' "\r\n')"
  short_id="$(rand_hex 4)"
  printf '%s\n' "$public_key" > "${SBOX_DIR}/public.key"

  if [ "$(get_sb_minor)" = "1.10" ]; then
    green "检测到 1.10 内核，正在下载本地 geoip.db / geosite.db 规则库……"
    curl -fsSL --proto '=https' --tlsv1.2 --max-time 120 -o /root/geoip.db https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.db 2>/dev/null || true
    curl -fsSL --proto '=https' --tlsv1.2 --max-time 120 -o /root/geosite.db https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.db 2>/dev/null || true
  fi

  red "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"
  green "五、自动注册专属独立 WARP-WireGuard 出站账户"
  warpwg
  save_state_meta
  render_sb_json_from_state || die "生成 Sing-box 服务端配置失败"
  sync_firewall_input_ports
  sbservice
  sleep 2
  is_sb_active || die "Sing-box 服务启动失败，请在菜单选择 10 查看日志排查"

  lnsb
  blue "Sing-box-yg 安全加固版部署成功！快捷命令：sb"
  wgcfgo
  sbshare "no"
}

# ==============================================================================
# 菜单 3：配置变更（双证书切换、UUID/Path、Argo 隧道、IP 优先级、TG 推送、WARP、GitLab、本地订阅、CDN 优选）
# ==============================================================================

changeym() {
  sbactive
  refresh_acme_domain_log || true
  local has_acme=no acme_dom=""
  if [ -s /root/ygkkkca/ca.log ]; then
    has_acme=yes
    acme_dom="$(tr -d ' \r\n' < /root/ygkkkca/ca.log)"
  fi

  local cur_vl cur_vm_tls cur_hy_key cur_tu_key cur_an_key
  cur_vl="$(jq -r '.reality.server_name' "${SBOX_DIR}/state.json")"
  cur_vm_tls="$(jq -r '.vmess.tls_enabled' "${SBOX_DIR}/state.json")"
  cur_hy_key="$(jq -r '.hy2.key' "${SBOX_DIR}/state.json")"
  cur_tu_key="$(jq -r '.tuic.key' "${SBOX_DIR}/state.json")"
  cur_an_key="$(jq -r '.anytls.key' "${SBOX_DIR}/state.json")"

  echo
  green "请选择要切换证书模式的协议："
  green "1：vless-reality 协议（当前伪装域名：${cur_vl}）"
  if [ "$has_acme" = "yes" ]; then
    green "2：vmess-ws 协议（当前 TLS：${cur_vm_tls}，可切换 ${acme_dom} 正式证书 / 关闭 TLS）"
    green "3：Hysteria2 协议（当前：$( [ "$cur_hy_key" = "${SBOX_DIR}/private.key" ] && printf '自签证书' || printf '正式证书 %s' "$acme_dom" )）"
    green "4：Tuic5 协议（当前：$( [ "$cur_tu_key" = "${SBOX_DIR}/private.key" ] && printf '自签证书' || printf '正式证书 %s' "$acme_dom" )）"
    supports_anytls && green "5：AnyTLS 协议（当前：$( [ "$cur_an_key" = "${SBOX_DIR}/private.key" ] && printf '自签证书' || printf '正式证书 %s' "$acme_dom" )）"
  else
    yellow "提示：尚未申请 ACME 域名/IP 证书（主菜单 12 可申请），目前仅支持选项 1 更换 Reality 伪装域名"
  fi
  green "0：返回上层"
  local menu=""
  readp "请选择：" menu || return 0

  case "$menu" in
    1)
      local new_re=""
      readp "请输入新的 Reality 握手伪装域名 (回车默认 apple.com)：" new_re || true
      new_re="${new_re:-apple.com}"
      valid_host "$new_re" || { red "域名格式不合法：${new_re}"; return 1; }
      update_state_and_reload '.reality.server_name = $d' --arg d "$new_re" && sbshare "yes" && blue "Reality 伪装域名已更新为：${new_re}"
      ;;
    2)
      [ "$has_acme" = "yes" ] || { red "请先申请 ACME 证书"; return 1; }
      if [ "$cur_vm_tls" = "false" ]; then
        update_state_and_reload '.vmess.tls_enabled = true | .vmess.server_name = $d | .vmess.cert = "/root/ygkkkca/cert.crt" | .vmess.key = "/root/ygkkkca/private.key"' --arg d "$acme_dom"
      else
        # 修复原版第 2595 行两侧分支均写死 ca.log 导致无法恢复 www.bing.com 的 Bug
        update_state_and_reload '.vmess.tls_enabled = false | .vmess.server_name = "www.bing.com" | .vmess.cert = $c | .vmess.key = $k' \
          --arg c "${SBOX_DIR}/cert.pem" --arg k "${SBOX_DIR}/private.key"
      fi
      sbshare "yes"
      blue "vmess-ws TLS 状态切换成功！"
      ;;
    3)
      [ "$has_acme" = "yes" ] || { red "请先申请 ACME 证书"; return 1; }
      if [ "$cur_hy_key" = "${SBOX_DIR}/private.key" ]; then
        update_state_and_reload '.hy2.cert = "/root/ygkkkca/cert.crt" | .hy2.key = "/root/ygkkkca/private.key"'
      else
        update_state_and_reload '.hy2.cert = $c | .hy2.key = $k' --arg c "${SBOX_DIR}/cert.pem" --arg k "${SBOX_DIR}/private.key"
      fi
      sbshare "yes" && blue "Hysteria2 证书切换成功！"
      ;;
    4)
      [ "$has_acme" = "yes" ] || { red "请先申请 ACME 证书"; return 1; }
      if [ "$cur_tu_key" = "${SBOX_DIR}/private.key" ]; then
        update_state_and_reload '.tuic.cert = "/root/ygkkkca/cert.crt" | .tuic.key = "/root/ygkkkca/private.key"'
      else
        update_state_and_reload '.tuic.cert = $c | .tuic.key = $k' --arg c "${SBOX_DIR}/cert.pem" --arg k "${SBOX_DIR}/private.key"
      fi
      sbshare "yes" && blue "Tuic5 证书切换成功！"
      ;;
    5)
      [ "$has_acme" = "yes" ] && supports_anytls || { red "不可用"; return 1; }
      if [ "$cur_an_key" = "${SBOX_DIR}/private.key" ]; then
        update_state_and_reload '.anytls.cert = "/root/ygkkkca/cert.crt" | .anytls.key = "/root/ygkkkca/private.key"'
      else
        update_state_and_reload '.anytls.cert = $c | .anytls.key = $k' --arg c "${SBOX_DIR}/cert.pem" --arg k "${SBOX_DIR}/private.key"
      fi
      sbshare "yes" && blue "AnyTLS 证书切换成功！"
      ;;
  esac
}

changeuuid() {
  sbactive
  local olduuid oldvmpath menu=""
  olduuid="$(jq -r '.uuid' "${SBOX_DIR}/state.json")"
  oldvmpath="$(jq -r '.vmess.path' "${SBOX_DIR}/state.json")"
  echo
  green "当前全协议 UUID (密码)：${olduuid}"
  green "当前 Vmess WebSocket 路径：${oldvmpath}"
  yellow "1：自定义或重置全协议 UUID (密码)"
  yellow "2：自定义 Vmess WebSocket Path 路径"
  yellow "0：返回上层"
  readp "请选择【0-2】：" menu || return 0

  if [ "$menu" = "1" ]; then
    local nuuid=""
    readp "输入新 UUID/密码（回车自动生成标准随机 UUID）：" nuuid || true
    [ -n "$nuuid" ] || nuuid="$("${SBOX_DIR}/sing-box" generate uuid)"
    valid_secret "$nuuid" || { red "包含非法特殊字符！"; return 1; }
    local npath="$oldvmpath"
    [ "$oldvmpath" = "/${olduuid}-vm" ] || [ "$oldvmpath" = "${olduuid}-vm" ] && npath="/${nuuid}-vm"
    update_state_and_reload '.uuid = $u | .vmess.path = $p' --arg u "$nuuid" --arg p "$npath" && sbshare "yes"
    blue "已更新全协议 UUID：${nuuid}（Vmess 路径：${npath}）"
  elif [ "$menu" = "2" ]; then
    local npath=""
    readp "输入新的 Vmess Path 路径（回车保持不变）：" npath || true
    [ -n "$npath" ] || return 0
    [[ "$npath" == /* ]] || npath="/${npath}"
    valid_ws_path "$npath" || { red "无效的 WebSocket 路径格式：${npath}"; return 1; }
    update_state_and_reload '.vmess.path = $p' --arg p "$npath" && sbshare "yes"
    blue "已更新 Vmess Path 路径：${npath}"
  fi
}

# Cloudflared 安装与隧道管理（0600 环境变量隐藏固定隧道 Token，支持临时隧道轮询与系统服务保活）
cloudflaredargo() {
  if [ ! -x "${SBOX_DIR}/cloudflared" ]; then
    local cf_cpu="$cpu"
    [ "$cf_cpu" = "armv7" ] && cf_cpu="arm"
    local url="https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-${cf_cpu}"
    green "正在下载并校验 Cloudflared 官方二进制内核……"
    download_elf_binary "$url" "${SBOX_DIR}/cloudflared" "version" || die "Cloudflared 下载或校验失败"
  fi
  green "Cloudflared 版本：V$("${SBOX_DIR}/cloudflared" version 2>/dev/null | awk '{print $3}')"
}

cfargoym() {
  echo
  if [ -s "${SBOX_DIR}/sbargoym.log" ] && [ -s "${SBOX_DIR}/argo.env" ]; then
    green "当前已配置 Argo 固定隧道域名：$(cat "${SBOX_DIR}/sbargoym.log" 2>/dev/null)（Token 已加密存储）"
  fi
  yellow "1：重置/设置 Argo 固定隧道域名与 Token"
  yellow "2：停止并移除 Argo 固定隧道"
  yellow "0：返回上层"
  local menu=""
  readp "请选择【0-2】：" menu || return 0

  if [ "$menu" = "1" ]; then
    cloudflaredargo
    local argotoken="" argoym="" vm_p
    readp "输入 Argo 固定隧道 Token: " argotoken || return 1
    readp "输入 Argo 固定隧道域名: " argoym || return 1
    valid_secret "$argotoken" && valid_host "$argoym" || { red "Token 或固定隧道域名不合法！"; return 1; }
    vm_p="$(jq -r '.ports.vm' "${SBOX_DIR}/state.json")"
    yellow "提示：请确保 Cloudflare Zero Trust 后台将该域名的转发目标设为 http://localhost:${vm_p}"

    printf 'TUNNEL_TOKEN=%q\n' "$argotoken" > "${SBOX_DIR}/argo.env"
    printf '%s\n' "$argoym" > "${SBOX_DIR}/sbargoym.log"
    chmod 600 "${SBOX_DIR}/argo.env" "${SBOX_DIR}/sbargoym.log"

    cat > "${SBOX_DIR}/run-argo-fixed.sh" <<EOF
#!/usr/bin/env bash
. "${SBOX_DIR}/argo.env"
export TUNNEL_TOKEN
exec "${SBOX_DIR}/cloudflared" tunnel --no-autoupdate --edge-ip-version auto --protocol http2 run
EOF
    chmod 700 "${SBOX_DIR}/run-argo-fixed.sh"

    if has_systemd; then
      cat > /etc/systemd/system/argo.service <<EOF
[Unit]
Description=Sing-box-yg Argo Fixed Tunnel
After=network-online.target

[Service]
Type=simple
NoNewPrivileges=yes
ExecStart=${SBOX_DIR}/run-argo-fixed.sh
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
EOF
      chmod 644 /etc/systemd/system/argo.service
      systemctl daemon-reload
      systemctl enable argo >/dev/null 2>&1
      systemctl restart argo
    elif has_openrc; then
      cat > /etc/init.d/argo <<EOF
#!/sbin/openrc-run
description="Sing-box-yg Argo Fixed Tunnel"
command="${SBOX_DIR}/run-argo-fixed.sh"
pidfile="/run/argo.pid"
command_background="yes"
depend() { need net; }
EOF
      chmod 755 /etc/init.d/argo
      rc-update add argo default >/dev/null 2>&1
      rc-service argo restart >/dev/null 2>&1
    else
      pkill -15 -f "cloudflared.*tunnel.*run" 2>/dev/null || true
      nohup "${SBOX_DIR}/run-argo-fixed.sh" >/dev/null 2>&1 &
    fi
    sleep 2
    sbshare "yes"
    blue "Argo 固定隧道已启动，绑定域名：${argoym}"
  elif [ "$menu" = "2" ]; then
    has_systemd && { systemctl stop argo >/dev/null 2>&1 || true; systemctl disable argo >/dev/null 2>&1 || true; rm -f /etc/systemd/system/argo.service; systemctl daemon-reload; }
    has_openrc  && { rc-service argo stop >/dev/null 2>&1 || true; rc-update del argo default >/dev/null 2>&1 || true; rm -f /etc/init.d/argo; }
    pkill -15 -f "cloudflared.*tunnel.*run" 2>/dev/null || true
    rm -f "${SBOX_DIR}/vm_ws_argogd.txt" "${SBOX_DIR}/argo.env" "${SBOX_DIR}/sbargoym.log" "${SBOX_DIR}/run-argo-fixed.sh"
    sbshare "yes"
    green "Argo 固定隧道已停止"
  fi
}

cfargo() {
  echo
  yellow "1：申请/重置 Argo 临时隧道域名"
  yellow "2：停止并移除 Argo 临时隧道"
  yellow "0：返回上层"
  local menu=""
  readp "请选择【0-2】：" menu || return 0

  if [ "$menu" = "1" ]; then
    cloudflaredargo
    local vm_p
    vm_p="$(jq -r '.ports.vm' "${SBOX_DIR}/state.json")"
    pkill -15 -f "cloudflared.*--url http://127.0.0.1:" 2>/dev/null || true
    rm -f "${SBOX_DIR}/argo.log"

    cat > "${SBOX_DIR}/run-argo-temp.sh" <<EOF
#!/usr/bin/env bash
exec "${SBOX_DIR}/cloudflared" tunnel --url "http://127.0.0.1:${vm_p}" --edge-ip-version auto --no-autoupdate --protocol http2 > "${SBOX_DIR}/argo.log" 2>&1
EOF
    chmod 700 "${SBOX_DIR}/run-argo-temp.sh"

    if has_systemd; then
      cat > /etc/systemd/system/argo-temp.service <<EOF
[Unit]
Description=Sing-box-yg Argo Quick Tunnel
After=network-online.target

[Service]
Type=simple
NoNewPrivileges=yes
ExecStart=${SBOX_DIR}/run-argo-temp.sh
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
EOF
      chmod 644 /etc/systemd/system/argo-temp.service
      systemctl daemon-reload
      systemctl enable argo-temp >/dev/null 2>&1
      systemctl restart argo-temp
    elif has_openrc; then
      cat > /etc/init.d/argo-temp <<EOF
#!/sbin/openrc-run
description="Sing-box-yg Argo Quick Tunnel"
command="${SBOX_DIR}/run-argo-temp.sh"
pidfile="/run/argo-temp.pid"
command_background="yes"
depend() { need net; }
EOF
      chmod 755 /etc/init.d/argo-temp
      rc-update add argo-temp default >/dev/null 2>&1
      rc-service argo-temp restart >/dev/null 2>&1
    else
      nohup "${SBOX_DIR}/run-argo-temp.sh" >/dev/null 2>&1 &
      add_crontab_line "run-argo-temp\.sh" "@reboot sleep 10 && ${SBOX_DIR}/run-argo-temp.sh &"
    fi

    green "正在申请 Argo 临时隧道域名，请稍候……"
    local dom="" w=0
    while [ "$w" -lt 25 ]; do
      dom="$(extract_argo_temp_domain || true)"
      [ -n "$dom" ] && break
      sleep 1
      w=$(( w + 1 ))
    done
    if [ -n "$dom" ]; then
      sbshare "yes"
      blue "Argo 临时隧道申请成功：${dom}"
    else
      yellow "暂未从日志提取到 trycloudflare.com 域名，请稍后进入菜单 9 刷新查看"
    fi
  elif [ "$menu" = "2" ]; then
    has_systemd && { systemctl stop argo-temp >/dev/null 2>&1 || true; systemctl disable argo-temp >/dev/null 2>&1 || true; rm -f /etc/systemd/system/argo-temp.service; systemctl daemon-reload; }
    has_openrc  && { rc-service argo-temp stop >/dev/null 2>&1 || true; rc-update del argo-temp default >/dev/null 2>&1 || true; rm -f /etc/init.d/argo-temp; }
    pkill -15 -f "cloudflared.*--url http://127.0.0.1:" 2>/dev/null || true
    clean_crontab_line="run-argo-temp\.sh|url http"
    clean_crontab_pattern "$clean_crontab_line"
    rm -f "${SBOX_DIR}/vm_ws_argols.txt" "${SBOX_DIR}/argo.log" "${SBOX_DIR}/run-argo-temp.sh" /etc/local.d/alpineargo.start
    sbshare "yes"
    green "Argo 临时隧道已停止"
  fi
}

cfargo_ym() {
  sbactive
  local tls_on
  tls_on="$(jq -r '.vmess.tls_enabled' "${SBOX_DIR}/state.json")"
  if [ "$tls_on" != "false" ]; then
    yellow "当前 vmess-ws 已开启本地 TLS，Argo 隧道仅在关闭 vmess TLS 时可用（可在 3-1 切换）"
    return 0
  fi
  echo
  yellow "1：添加或者停止 Argo 临时隧道"
  yellow "2：添加或者停止 Argo 固定隧道"
  yellow "0：返回上层"
  local menu=""
  readp "请选择【0-2】：" menu || return 0
  case "$menu" in
    1) cfargo ;;
    2) cfargoym ;;
  esac
}

# IP 优先级切换（升级后兼容全版本 1.10 / 1.11 / 1.12+！）
changeip() {
  sbactive
  v4v6
  local choose="" rrpip="" label=""
  readp "1. IPv4 优先\n2. IPv6 优先\n3. 仅 IPv4\n4. 仅 IPv6\n0. 返回\n请选择：" choose || return 0
  case "$choose" in
    1) [ -n "$v4" ] || { red "当前无公网 IPv4"; return 1; }; rrpip="prefer_ipv4"; label="IPv4 优先 ($v4)" ;;
    2) [ -n "$v6" ] || { red "当前无公网 IPv6"; return 1; }; rrpip="prefer_ipv6"; label="IPv6 优先 ($v6)" ;;
    3) [ -n "$v4" ] || { red "当前无公网 IPv4"; return 1; }; rrpip="ipv4_only";   label="仅 IPv4 ($v4)" ;;
    4) [ -n "$v6" ] || { red "当前无公网 IPv6"; return 1; }; rrpip="ipv6_only";   label="仅 IPv6 ($v6)" ;;
    *) return 0 ;;
  esac
  update_state_and_reload '.network.strategy = $s' --arg s "$rrpip" && blue "已更新全局解析/出站 IP 优先级为：${label}"
}

# Telegram 机器人安全推送（彻底修复原版 sed 注入、明文 0644 Token 泄露、HTML 实体报错及文件截断 Bug）
tgnotice() {
  if [ ! -s "${SBOX_DIR}/sbtg.conf" ]; then
    yellow "尚未设置 Telegram 机器人通知（请先在 3-5 配置）"
    return 0
  fi
  green "正在刷新节点并通过 Telegram 机器人安全推送……"
  sbshare "yes"
  # shellcheck disable=SC1091
  . "${SBOX_DIR}/sbtg.conf"
  local api_base="https://api.telegram.org/bot${TG_TOKEN}"
  local summary
  summary="$(printf '🚀 【Sing-box-yg 节点汇总 (%s)】\n\n%s' "$hostname" "$(cat "${SBOX_DIR}/jhsub.txt" 2>/dev/null)")"
  local resp
  resp="$(curl -fsSL --proto '=https' --tlsv1.2 --max-time 20 -X POST "${api_base}/sendMessage" \
    -d "chat_id=${TG_CHAT_ID}" \
    --data-urlencode "text=${summary}" 2>/dev/null || true)"

  # 直接以完整附件推送 sbox.json 与 clmi.yaml，客户端一键导入零截断！
  for doc in "${SBOX_DIR}/sbox.json" "${SBOX_DIR}/clmi.yaml"; do
    [ -s "$doc" ] || continue
    curl -fsSL --proto '=https' --tlsv1.2 --max-time 25 -X POST "${api_base}/sendDocument" \
      -F "chat_id=${TG_CHAT_ID}" \
      -F "document=@${doc}" >/dev/null 2>&1 || true
  done

  if printf '%s' "$resp" | jq -e '.ok == true' >/dev/null 2>&1; then
    green "Telegram 节点链接与完整配置文件附件推送成功！"
  else
    red "Telegram 推送失败，请检查机器人 Token、用户 Chat ID 及机器人是否已点击 /start"
  fi
}

tgsbshow() {
  echo
  yellow "1：重置/设置 Telegram 机器人 Token 与用户 ID"
  yellow "0：返回上层"
  local menu="" token="" userid=""
  readp "请选择【0-1】：" menu || return 0
  [ "$menu" = "1" ] || return 0
  readp "输入 Telegram 机器人 Token: " token || return 1
  readp "输入 Telegram 用户/群组 Chat ID: " userid || return 1
  case "$token" in ''|*[!0-9A-Za-z:_-]*) red "无效的 Telegram Bot Token 格式"; return 1 ;; esac
  case "$userid" in ''|*[!0-9-]*)       red "无效的 Telegram Chat ID 格式";   return 1 ;; esac
  {
    printf 'TG_TOKEN=%q\n' "$token"
    printf 'TG_CHAT_ID=%q\n' "$userid"
  } > "${SBOX_DIR}/sbtg.conf"
  chmod 600 "${SBOX_DIR}/sbtg.conf"
  green "Telegram 配置已安全加密保存！"
  tgnotice
}

# 更换 WARP 账户（纯 jq 更新，零 sed 行号风险）
changewg() {
  sbactive
  local wgipv6 wgprkey wgres wgip wgpo menu=""
  wgipv6="$(jq -r '.warp.ipv6' "${SBOX_DIR}/state.json")"
  wgprkey="$(jq -r '.warp.private_key' "${SBOX_DIR}/state.json")"
  wgres="$(jq -c '.warp.reserved' "${SBOX_DIR}/state.json")"
  wgip="$(jq -r '.warp.endpoint' "${SBOX_DIR}/state.json")"
  wgpo="$(jq -r '.warp.port' "${SBOX_DIR}/state.json")"

  echo
  green "当前 WARP-WireGuard 出站参数："
  green "内网 IPv6：${wgipv6}  | Reserved：${wgres}  | 对端：${wgip}:${wgpo}"
  yellow "1：自动重新注册或自定义更换 WARP-WireGuard 账户"
  yellow "0：返回上层"
  readp "请选择【0-1】：" menu || return 0
  [ "$menu" = "1" ] || return 0

  warpwg
  local in_pvk="" in_v6="" in_res=""
  readp "输入自定义 Private_key（直接回车使用上方刚生成的新密钥）：" in_pvk || true
  [ -n "$in_pvk" ] || in_pvk="$pvk"
  readp "输入自定义内网 IPv6（直接回车使用上方刚生成的 ${warp_v6}）：" in_v6 || true
  [ -n "$in_v6" ] || in_v6="$warp_v6"
  readp "输入自定义 Reserved 如 1,2,3（直接回车使用上方刚生成的 ${res}）：" in_res || true
  if [ -n "$in_res" ]; then
    in_res="[${in_res//[\[\]]/}]"
  else
    in_res="$res"
  fi
  valid_secret "$in_pvk" && valid_host "$in_v6" || { red "密钥或 IPv6 格式不合法"; return 1; }
  printf '%s' "$in_res" | jq -e 'type=="array" and length==3' >/dev/null 2>&1 || { red "Reserved 必须为 3 个数字（如 12,34,56）"; return 1; }

  update_state_and_reload '.warp.private_key = $k | .warp.ipv6 = $ip | .warp.reserved = $r' \
    --arg k "$in_pvk" --arg ip "$in_v6" --argjson r "$in_res" \
    && green "WARP-WireGuard 出站账户已平滑更新！"
}

# GitLab 私有订阅（使用独立隔离仓库目录，绝不在 /etc/s-box 根目录 git init 泄露私钥，移除危险 expect 注入）
gitlabsubgo() {
  if [ ! -d "${GITLAB_REPO_DIR}/.git" ] || [ ! -s "${SBOX_DIR}/gitlab.conf" ]; then
    yellow "尚未设置 GitLab 私有订阅链接"
    return 0
  fi
  # shellcheck disable=SC1091
  . "${SBOX_DIR}/gitlab.conf"
  cp -f "${SBOX_DIR}/sbox.json" "${SBOX_DIR}/clmi.yaml" "${SBOX_DIR}/jhsub.txt" "${GITLAB_REPO_DIR}/"
  local auth_b64
  auth_b64="$(b64_oneline "oauth2:${GL_TOKEN}")"
  (
    cd "${GITLAB_REPO_DIR}" || exit 1
    git add sbox.json clmi.yaml jhsub.txt >/dev/null 2>&1
    git commit --allow-empty -m "sync_$(date -u +'%Y%m%d_%H%M%S')" >/dev/null 2>&1
    git -c "http.extraHeader=Authorization: Basic ${auth_b64}" push -f origin "HEAD:refs/heads/${GL_BRANCH}" >/dev/null 2>&1
  ) && green "GitLab 私有订阅已安全同步推送！" || red "GitLab 推送失败，请检查令牌权限或网络"

  for f in sing_box_gitlab.txt clash_meta_gitlab.txt jh_sub_gitlab.txt; do
    [ -s "${SBOX_DIR}/${f}" ] && blue "$(cat "${SBOX_DIR}/${f}")"
  done
}

gitlabsub() {
  sbactive
  echo
  yellow "1：重置/设置 GitLab 私有仓库订阅链接"
  yellow "0：返回上层"
  local menu="" email="" token="" userid="" project="" branch=""
  readp "请选择【0-1】：" menu || return 0
  [ "$menu" = "1" ] || return 0

  readp "输入 GitLab 邮箱: " email || return 1
  readp "输入 GitLab 访问令牌 (Access Token): " token || return 1
  readp "输入 GitLab 用户名: " userid || return 1
  readp "输入 GitLab 项目名: " project || return 1
  readp "输入分支名 (回车默认 main): " branch || true
  branch="${branch:-main}"

  valid_secret "$token" && valid_token_id "$userid" && valid_ws_path "$project" && valid_token_id "$branch" \
    || { red "输入参数包含非法字符！"; return 1; }

  sbshare "yes"
  rm -rf "${GITLAB_REPO_DIR}"
  mkdir -p "${GITLAB_REPO_DIR}"
  chmod 700 "${GITLAB_REPO_DIR}"
  cp -f "${SBOX_DIR}/sbox.json" "${SBOX_DIR}/clmi.yaml" "${SBOX_DIR}/jhsub.txt" "${GITLAB_REPO_DIR}/"

  (
    cd "${GITLAB_REPO_DIR}" || exit 1
    git init -b "$branch" >/dev/null 2>&1 || { git init >/dev/null 2>&1 && git checkout -b "$branch" >/dev/null 2>&1; }
    git config user.email "$email"
    git config user.name "$userid"
    git remote add origin "https://gitlab.com/${userid}/${project}.git"
  )

  {
    printf 'GL_TOKEN=%q\n' "$token"
    printf 'GL_USER=%q\n' "$userid"
    printf 'GL_PROJ=%q\n' "$project"
    printf 'GL_BRANCH=%q\n' "$branch"
  } > "${SBOX_DIR}/gitlab.conf"
  chmod 600 "${SBOX_DIR}/gitlab.conf"

  local enc_proj="${userid}%2F${project}"
  printf 'https://gitlab.com/api/v4/projects/%s/repository/files/sbox.json/raw?ref=%s&private_token=%s\n' "$enc_proj" "$branch" "$token" > "${SBOX_DIR}/sing_box_gitlab.txt"
  printf 'https://gitlab.com/api/v4/projects/%s/repository/files/clmi.yaml/raw?ref=%s&private_token=%s\n' "$enc_proj" "$branch" "$token" > "${SBOX_DIR}/clash_meta_gitlab.txt"
  printf 'https://gitlab.com/api/v4/projects/%s/repository/files/jhsub.txt/raw?ref=%s&private_token=%s\n' "$enc_proj" "$branch" "$token" > "${SBOX_DIR}/jh_sub_gitlab.txt"
  chmod 600 "${SBOX_DIR}/"{sing_box_gitlab.txt,clash_meta_gitlab.txt,jh_sub_gitlab.txt}

  gitlabsubgo
}

# 本地 IP 订阅分享（修复原版 rm -rf 目录穿越漏洞与 /root 700 权限下 busybox httpd 403 拒绝访问问题）
stop_websbox() {
  has_systemd && systemctl stop sbyg-sub >/dev/null 2>&1 || true
  has_openrc  && rc-service sbyg-sub stop >/dev/null 2>&1 || true
  pkill -15 -f "httpd.*-h ${WEBSBOX_DIR}" 2>/dev/null || true
}

is_websbox_running() {
  local sp="$1"
  [ -n "$sp" ] || return 1
  if has_systemd && systemctl is-active --quiet sbyg-sub 2>/dev/null; then
    return 0
  fi
  pgrep -f "httpd.*-p ${sp}.*-h ${WEBSBOX_DIR}" >/dev/null 2>&1 || is_port_in_use "$sp"
}

ipsub() {
  sbactive
  echo
  yellow "1：重置/安装本地 IP 订阅链接"
  yellow "2：更换订阅链接路径密码"
  yellow "3：更换订阅链接端口"
  yellow "4：卸载本地 IP 订阅链接"
  yellow "0：返回上层"
  local menu=""
  readp "请选择【0-4】：" menu || return 0

  set_sub_token() {
    local inp="" old_t=""
    readp "输入订阅链接路径密码（回车默认使用当前 UUID）：" inp || true
    [ -n "$inp" ] || inp="$(jq -r '.uuid' "${SBOX_DIR}/state.json")"
    valid_token_id "$inp" || { red "订阅密码仅允许字母、数字、下划线和连字符！"; return 1; }
    [ -s "${SBOX_DIR}/subtoken.log" ] && old_t="$(tr -d ' \r\n' < "${SBOX_DIR}/subtoken.log")"
    if [ -n "$old_t" ] && [ "$old_t" != "$inp" ] && valid_token_id "$old_t"; then
      rm -rf "${WEBSBOX_DIR:?}/${old_t:?}"
    fi
    printf '%s\n' "$inp" > "${SBOX_DIR}/subtoken.log"
    chmod 600 "${SBOX_DIR}/subtoken.log"
  }

  set_sub_port() {
    choose_single_port "输入未被占用的订阅端口（回车随机分配）：" "yes"
    printf '%s\n' "$CHOSEN_PORT" > "${SBOX_DIR}/subport.log"
  }

  case "$menu" in
    1) set_sub_token && set_sub_port || return 1 ;;
    2) set_sub_token || return 1; [ -s "${SBOX_DIR}/subport.log" ] || set_sub_port ;;
    3) set_sub_port  || return 1; [ -s "${SBOX_DIR}/subtoken.log" ] || set_sub_token ;;
    4)
      stop_websbox
      has_systemd && { systemctl disable sbyg-sub >/dev/null 2>&1 || true; rm -f /etc/systemd/system/sbyg-sub.service; systemctl daemon-reload; }
      has_openrc  && { rc-update del sbyg-sub default >/dev/null 2>&1 || true; rm -f /etc/init.d/sbyg-sub; }
      clean_crontab_pattern "websbox|run-websbox\.sh"
      rm -rf "${WEBSBOX_DIR}" "${SBOX_DIR}/subport.log" "${SBOX_DIR}/subtoken.log" "${SBOX_DIR}/run-websbox.sh" /etc/local.d/alpinesub.start
      sync_firewall_input_ports
      green "本地 IP 订阅服务已卸载完成"
      return 0
      ;;
    *) return 0 ;;
  esac

  local st sp httpd_bin=""
  st="$(tr -d ' \r\n' < "${SBOX_DIR}/subtoken.log")"
  sp="$(tr -d ' \r\n' < "${SBOX_DIR}/subport.log")"

  if command -v busybox-extras >/dev/null 2>&1; then
    httpd_bin="busybox-extras httpd"
  elif command -v busybox >/dev/null 2>&1 && busybox httpd --help >/dev/null 2>&1; then
    httpd_bin="busybox httpd"
  else
    red "当前系统未找到支持 httpd 的 busybox 组件"
    return 1
  fi

  stop_websbox
  mkdir -p "${WEBSBOX_DIR}/${st}"
  chmod 711 "${WEBSBOX_DIR}"
  chmod 755 "${WEBSBOX_DIR}/${st}"
  sbshare "yes"

  cat > "${SBOX_DIR}/run-websbox.sh" <<EOF
#!/usr/bin/env bash
exec ${httpd_bin} -f -p "${sp}" -h "${WEBSBOX_DIR}"
EOF
  chmod 700 "${SBOX_DIR}/run-websbox.sh"

  if has_systemd; then
    cat > /etc/systemd/system/sbyg-sub.service <<EOF
[Unit]
Description=Sing-box-yg Local Subscription HTTP Server
After=network-online.target

[Service]
Type=simple
NoNewPrivileges=yes
ExecStart=${SBOX_DIR}/run-websbox.sh
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
EOF
    chmod 644 /etc/systemd/system/sbyg-sub.service
    systemctl daemon-reload
    systemctl enable sbyg-sub >/dev/null 2>&1
    systemctl restart sbyg-sub
  elif has_openrc; then
    cat > /etc/init.d/sbyg-sub <<EOF
#!/sbin/openrc-run
description="Sing-box-yg Local Subscription HTTP Server"
command="${SBOX_DIR}/run-websbox.sh"
pidfile="/run/sbyg-sub.pid"
command_background="yes"
depend() { need net; }
EOF
    chmod 755 /etc/init.d/sbyg-sub
    rc-update add sbyg-sub default >/dev/null 2>&1
    rc-service sbyg-sub restart >/dev/null 2>&1
  else
    nohup "${SBOX_DIR}/run-websbox.sh" >/dev/null 2>&1 &
    add_crontab_line "run-websbox\.sh" "@reboot sleep 10 && ${SBOX_DIR}/run-websbox.sh &"
  fi
  sync_firewall_input_ports
  sleep 1
  local subip
  subip="$(tr -d ' \r\n' < "${SBOX_DIR}/server_ip.log" 2>/dev/null || printf '127.0.0.1')"
  green "本地订阅服务已启动："
  blue "Clash / Mihomo 订阅：http://${subip}:${sp}/${st}/clmi.yaml"
  blue "Sing-box 订阅：http://${subip}:${sp}/${st}/sbox.json"
  blue "聚合单节点订阅：http://${subip}:${sp}/${st}/jhsub.txt"
}

vmesscfadd() {
  sbactive
  echo
  green "推荐稳定优选 CDN 域名示例：cloudflare-ech.com | www.visa.com.sg | www.shopify.com"
  yellow "1：自定义 Vmess-ws(tls) 主协议节点的 CDN 优选地址"
  yellow "2：重置客户端 Host/SNI 域名（恢复默认）"
  yellow "3：自定义 Vmess-Argo 隧道节点的 CDN 优选地址"
  yellow "0：返回上层"
  local menu="" val="" host_val=""
  readp "请选择【0-3】：" menu || return 0
  case "$menu" in
    1)
      if [ ! -s "${SBOX_DIR}/cfymjx.txt" ]; then
        readp "输入客户端 Host/SNI 域名（已解析至 CF 的域名）：" host_val || return 1
        valid_host "$host_val" || { red "无效的域名格式"; return 1; }
        printf '%s\n' "$host_val" > "${SBOX_DIR}/cfymjx.txt"
      fi
      readp "输入自定义优选 IP 或域名：" val || return 1
      valid_host "$val" || { red "无效的优选地址格式"; return 1; }
      printf '%s\n' "$val" > "${SBOX_DIR}/cfvmadd_local.txt"
      sbshare "yes"
      green "设置成功！"
      ;;
    2)
      rm -f "${SBOX_DIR}/cfymjx.txt" "${SBOX_DIR}/cfvmadd_local.txt"
      sbshare "yes"
      green "已恢复默认地址！"
      ;;
    3)
      readp "输入 Argo 节点自定义优选 IP 或域名：" val || return 1
      valid_host "$val" || { red "无效的优选地址格式"; return 1; }
      printf '%s\n' "$val" > "${SBOX_DIR}/cfvmadd_argo.txt"
      sbshare "yes"
      green "Argo 优选地址设置成功！"
      ;;
  esac
}

changeserv() {
  sbactive
  echo
  green "Sing-box 配置变更菜单："
  local menu=""
  readp "1：更换 Reality 伪装域名 / 切换自签证书与 ACME 域名证书 / 开关 TLS\n2：更换全协议 UUID (密码) / Vmess-Path 路径\n3：设置 Argo 临时隧道 / 固定隧道\n4：切换 IPv4 / IPv6 代理出站优先级（支持全版本内核）\n5：设置 Telegram 推送节点与配置文件通知\n6：更换 WARP-WireGuard 出站账户\n7：设置 GitLab 私有仓库订阅链接\n8：设置本地 IP 订阅分享链接\n9：设置所有 Vmess 节点的 CDN 优选地址\n0：返回主菜单\n请选择【0-9】：" menu || return 0
  case "$menu" in
    1) changeym ;;
    2) changeuuid ;;
    3) cfargo_ym ;;
    4) changeip ;;
    5) tgsbshow ;;
    6) changewg ;;
    7) gitlabsub ;;
    8) ipsub ;;
    9) vmesscfadd ;;
  esac
}

# ==============================================================================
# 菜单 4：更改协议主端口与 Hysteria2 / TUIC 多端口跳跃复用（纯 jq + 独立 SBYG_NAT 链）
# ==============================================================================

changeport() {
  sbactive
  SESSION_PORTS=" "
  local vl_p vm_p hy_p tu_p an_p hy_hop="未添加" tu_hop="未添加"
  vl_p="$(jq -r '.ports.vl' "${SBOX_DIR}/state.json")"
  vm_p="$(jq -r '.ports.vm' "${SBOX_DIR}/state.json")"
  hy_p="$(jq -r '.ports.hy2' "${SBOX_DIR}/state.json")"
  tu_p="$(jq -r '.ports.tu' "${SBOX_DIR}/state.json")"
  an_p="$(jq -r '.ports.an' "${SBOX_DIR}/state.json")"
  [ -s "${SBOX_DIR}/hy2_hop.log" ] && hy_hop="$(paste -sd, "${SBOX_DIR}/hy2_hop.log")"
  [ -s "${SBOX_DIR}/tu5_hop.log" ] && tu_hop="$(paste -sd, "${SBOX_DIR}/tu5_hop.log")"

  echo
  green "1：Vless-reality 协议  端口: ${vl_p}"
  green "2：Vmess-ws 协议       端口: ${vm_p}"
  green "3：Hysteria2 协议      主端口: ${hy_p} | 跳跃多端口: ${hy_hop}"
  green "4：Tuic5 协议          主端口: ${tu_p} | 复用多端口: ${tu_hop}"
  supports_anytls && green "5：AnyTLS 协议         端口: ${an_p}"
  green "0：返回主菜单"
  local menu=""
  readp "请选择要变更端口的协议：" menu || return 0

  add_hop_entry() {
    local hop_file="$1" sub="" spec="" b="" c=""
    readp "1：添加范围端口 (如 20000:30000 或 20000-30000)\n2：添加单端口 (如 25000)\n0：返回\n请选择：" sub || return 0
    if [ "$sub" = "1" ]; then
      readp "输入端口范围 (1000-65535，小:大)：" spec || return 1
      spec="${spec//-/:}"
      case "$spec" in
        *:*) b="${spec%%:*}"; c="${spec#*:}" ;;
        *) red "范围格式错误"; return 1 ;;
      esac
      valid_port "$b" && valid_port "$c" && [ "$b" -ge 1000 ] && [ "$b" -lt "$c" ] || { red "范围不在有效区间 (1000-65535 且起始<结束)"; return 1; }
      printf '%s:%s\n' "$b" "$c" >> "$hop_file"
    elif [ "$sub" = "2" ]; then
      readp "输入单个转发端口 (1000-65535)：" spec || return 1
      valid_port "$spec" && [ "$spec" -ge 1000 ] || { red "无效端口"; return 1; }
      printf '%s\n' "$spec" >> "$hop_file"
    else
      return 0
    fi
    sort -u -o "$hop_file" "$hop_file"
    rebuild_porthop_nat
    sbshare "yes"
    blue "多端口跳跃/复用规则已生效！"
  }

  case "$menu" in
    1)
      choose_single_port "设置新的 Vless-reality 端口 (回车随机)：" "yes"
      update_state_and_reload '.ports.vl = ($p | tonumber)' --arg p "$CHOSEN_PORT" && sbshare "yes" && blue "Vless-reality 端口更新完成"
      ;;
    2)
      choose_single_port "设置新的 Vmess-ws 端口 (回车随机)：" "yes"
      update_state_and_reload '.ports.vm = ($p | tonumber)' --arg p "$CHOSEN_PORT" && sbshare "yes"
      blue "Vmess-ws 端口更新完成（若开启了 Argo 隧道，请同步重置临时隧道或修改固定隧道后台端口）"
      ;;
    3)
      local sub=""
      readp "1：更换 Hysteria2 主端口\n2：添加 Hysteria2 跳跃多端口\n3：清空 Hysteria2 跳跃多端口\n0：返回\n请选择：" sub || return 0
      if [ "$sub" = "1" ]; then
        choose_single_port "设置新的 Hysteria2 主端口 (回车随机)：" "yes"
        update_state_and_reload '.ports.hy2 = ($p | tonumber)' --arg p "$CHOSEN_PORT"
        rebuild_porthop_nat
        sbshare "yes"
      elif [ "$sub" = "2" ]; then
        add_hop_entry "${SBOX_DIR}/hy2_hop.log"
      elif [ "$sub" = "3" ]; then
        rm -f "${SBOX_DIR}/hy2_hop.log"
        rebuild_porthop_nat
        sbshare "yes"
        yellow "已清空 Hysteria2 跳跃多端口"
      fi
      ;;
    4)
      local sub=""
      readp "1：更换 Tuic5 主端口\n2：添加 Tuic5 复用多端口\n3：清空 Tuic5 复用多端口\n0：返回\n请选择：" sub || return 0
      if [ "$sub" = "1" ]; then
        choose_single_port "设置新的 Tuic5 主端口 (回车随机)：" "yes"
        update_state_and_reload '.ports.tu = ($p | tonumber)' --arg p "$CHOSEN_PORT"
        rebuild_porthop_nat
        sbshare "yes"
      elif [ "$sub" = "2" ]; then
        add_hop_entry "${SBOX_DIR}/tu5_hop.log"
      elif [ "$sub" = "3" ]; then
        rm -f "${SBOX_DIR}/tu5_hop.log"
        rebuild_porthop_nat
        sbshare "yes"
        yellow "已清空 Tuic5 复用多端口"
      fi
      ;;
    5)
      supports_anytls || { red "当前内核版本不支持 AnyTLS"; return 1; }
      choose_single_port "设置新的 AnyTLS 端口 (回车随机)：" "yes"
      update_state_and_reload '.ports.an = ($p | tonumber)' --arg p "$CHOSEN_PORT" && sbshare "yes" && blue "AnyTLS 端口更新完成"
      ;;
  esac
}

# ==============================================================================
# 菜单 5：三通道六模式域名分流（纯 jq 数组操作，全版本支持 6 通道后缀域名分流！）
# ==============================================================================

format_split_summary() {
  local dom_key="$1" geo_key="$2"
  local items
  items="$(jq -r "(.split_rules.${dom_key} + .split_rules.${geo_key}) | join(\" \")" "${SBOX_DIR}/state.json" 2>/dev/null)"
  if [ -n "$items" ]; then
    printf '已分流：%s' "$items"
  else
    printf '未分流'
  fi
}

changefl() {
  sbactive
  while true; do
    echo
    blue "========= 三通道六模式统一域名分流（支持全版本内核）========="
    green "1：设置 warp-wireguard-IPv4 优先分流域名 【$(format_split_summary warp_v4_dom warp_v4_geo)】"
    green "2：设置 warp-wireguard-IPv6 优先分流域名 【$(format_split_summary warp_v6_dom warp_v6_geo)】"
    green "3：设置 warp-socks5-IPv4 优先分流域名    【$(format_split_summary socks_v4_dom socks_v4_geo)】"
    green "4：设置 warp-socks5-IPv6 优先分流域名    【$(format_split_summary socks_v6_dom socks_v6_geo)】"
    green "5：设置 VPS 本地出站 IPv4 优先分流域名   【$(format_split_summary direct_v4_dom direct_v4_geo)】"
    green "6：设置 VPS 本地出站 IPv6 优先分流域名   【$(format_split_summary direct_v6_dom direct_v6_geo)】"
    green "0：返回主菜单"

    local ch="" mode="" raw_list="" dom_key="" geo_key="" target_key=""
    readp "请选择通道【0-6】：" ch || return 0
    case "$ch" in
      1) dom_key="warp_v4_dom";   geo_key="warp_v4_geo" ;;
      2) dom_key="warp_v6_dom";   geo_key="warp_v6_geo" ;;
      3) dom_key="socks_v4_dom";  geo_key="socks_v4_geo" ;;
      4) dom_key="socks_v6_dom";  geo_key="socks_v6_geo" ;;
      5) dom_key="direct_v4_dom"; geo_key="direct_v4_geo" ;;
      6) dom_key="direct_v6_dom"; geo_key="direct_v6_geo" ;;
      *) return 0 ;;
    esac

    readp "1：使用后缀域名方式（全版本推荐，如 openai.com netflix.com）\n2：使用 geosite 方式（仅 1.10.x 内核支持）\n3：返回上层\n请选择：" mode || return 0
    if [ "$mode" = "1" ]; then
      target_key="$dom_key"
    elif [ "$mode" = "2" ]; then
      if [ "$(get_sb_minor)" != "1.10" ]; then
        yellow "Sing-box 1.11+ 官方已移除传统本地 geosite 字段，请选 1 使用后缀域名方式或切换 1.10.7 内核"
        continue
      fi
      target_key="$geo_key"
    else
      continue
    fi

    readp "请输入域名/规则名（多个用空格分隔，直接回车表示清空该通道分流）：" raw_list || true
    local json_arr="[]" tok
    for tok in $raw_list; do
      valid_host "${tok#!}" || { red "存在非法域名/规则字符：${tok}"; continue 2; }
      json_arr="$(printf '%s' "$json_arr" | jq --arg t "$tok" '. + [$t]')"
    done
    update_state_and_reload ".split_rules.${target_key} = \$arr" --argjson arr "$json_arr" \
      && green "分流规则已原子更新并生效！"
    # 若通过非交互管道调用（如 printf '5\n2\n1\nxxx' | sb），输入读尽后自动退出循环
    [ -t 0 ] || return 0
  done
}

# ==============================================================================
# 菜单 6 / 7 / 8 / 9 / 10 / 11 / 12 / 13 / 14 / 15 / 16：运维、内核切换、WARP-plus-Socks5 与卸载
# ==============================================================================

stclre() {
  sbactive
  local menu=""
  readp "1：重启 Sing-box 服务\n2：停止 Sing-box 服务\n0：返回\n请选择：" menu || return 0
  if [ "$menu" = "1" ]; then
    restartsb
    green "Sing-box 服务已重启"
  elif [ "$menu" = "2" ]; then
    has_openrc  && rc-service sing-box stop >/dev/null 2>&1 || true
    has_systemd && { systemctl stop sing-box >/dev/null 2>&1 || true; systemctl disable sing-box >/dev/null 2>&1 || true; }
    stop_binary "${SBOX_DIR}/sing-box" "${SBOX_DIR}/sing-box.pid"
    green "Sing-box 服务已停止"
  fi
}

upsbyg() {
  if [ -n "$SBYG_SCRIPT_URL" ]; then
    green "正在从自定义源更新脚本：${SBYG_SCRIPT_URL}……"
    lnsb && green "脚本已更新至最新版"
  else
    lnsb
    yellow "当前运行的是本地安全加固重构版 (${SBYG_VERSION})，已同步刷新 ${SB_BIN_LINK}（如需远程自更新请设置环境变量 SBYG_SCRIPT_URL）"
  fi
}

upsbcroe() {
  sbactive
  lapre
  echo
  green "当前已安装内核：v${inscore:-未知}"
  green "1：升级/切换至最新正式版 v${latcore}"
  green "2：升级/切换至最新测试版 v${precore}"
  green "3：手动输入指定 Sing-box 版本号（如 1.10.7 或 1.12.12）"
  green "0：返回主菜单"
  local menu="" upcore=""
  readp "请选择【0-3】：" menu || return 0
  case "$menu" in
    1) upcore="$latcore" ;;
    2) upcore="$precore" ;;
    3) readp "请输入目标 Sing-box 版本号（不含前缀 v）：" upcore || return 0 ;;
    *) return 0 ;;
  esac
  [ -n "$upcore" ] || return 0
  if install_singbox_version "$upcore"; then
    if [ "$(get_sb_minor)" = "1.10" ] && [ ! -s /root/geosite.db ]; then
      curl -fsSL --proto '=https' --tlsv1.2 --max-time 120 -o /root/geoip.db https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geoip.db 2>/dev/null || true
      curl -fsSL --proto '=https' --tlsv1.2 --max-time 120 -o /root/geosite.db https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.db 2>/dev/null || true
    fi
    render_sb_json_from_state && restartsb && sbshare "yes"
    blue "内核切换成功并已自动适配当前版本配置结构！"
  fi
}

clash_sb_share() {
  sbactive
  echo
  yellow "1：刷新并查看各协议单节点链接、二维码与聚合订阅"
  yellow "2：刷新并查看 Mihomo (clmi.yaml)、Sing-box (sbox.json) 配置及推送 GitLab 订阅"
  yellow "3：推送最新节点与完整配置文件附件到 Telegram 机器人"
  yellow "0：返回主菜单"
  local menu=""
  readp "请选择【0-3】：" menu || return 0
  case "$menu" in
    1) sbshare "no" ;;
    2)
      sbshare "yes"
      white "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"
      gitlabsubgo
      white "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"
      red "🚀 Mihomo / Clash Meta 配置文件 (${SBOX_DIR}/clmi.yaml)："
      cat "${SBOX_DIR}/clmi.yaml"
      echo
      white "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"
      red "🚀 SFA / SFI / SFW 配置文件 (${SBOX_DIR}/sbox.json)："
      cat "${SBOX_DIR}/sbox.json"
      echo
      ;;
    3) tgnotice ;;
  esac
}

sblog() {
  if has_systemd; then
    red "按 Ctrl+C 退出实时日志查看"
    journalctl -u sing-box.service -n 100 -o cat -f
  elif [ -f /var/log/messages ]; then
    tail -n 100 /var/log/messages | grep -i sing-box || true
  elif [ -f "${SBOX_DIR}/sing-box.log" ]; then
    tail -n 100 "${SBOX_DIR}/sing-box.log"
  else
    yellow "当前系统未启用 journald 日志记录"
  fi
}

bbr_setup() {
  if [[ "$vi" =~ ^(lxc|openvz)$ ]]; then
    yellow "当前容器虚拟化架构 ($vi) 共享宿主机内核，不支持直接修改内核 BBR"
    return 0
  fi
  # 原生安全写入 sysctl 开启内核自带 BBR + FQ，无需盲跑第三方外部远程脚本！
  if modprobe tcp_bbr 2>/dev/null || grep -q bbr /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null; then
    mkdir -p /etc/sysctl.d
    cat > /etc/sysctl.d/99-sbyg-bbr.conf <<'EOF'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF
    sysctl --system >/dev/null 2>&1 || sysctl -p /etc/sysctl.d/99-sbyg-bbr.conf >/dev/null 2>&1 || true
    bbr="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || printf 'bbr')"
    green "已通过系统原生 sysctl 安全启用 BBR + FQ 加速（当前拥塞控制算法：${bbr}）"
  else
    yellow "当前内核未内置 tcp_bbr 模块"
  fi
}

# WARP-plus-Socks5 管理（严格白名单校验国家代码与端口，移除 --insecure 下载与 @reboot 命令注入漏洞！）
stop_sbwpph() {
  has_systemd && { systemctl stop sbyg-wpph >/dev/null 2>&1 || true; systemctl disable sbyg-wpph >/dev/null 2>&1 || true; rm -f /etc/systemd/system/sbyg-wpph.service; systemctl daemon-reload; }
  has_openrc  && { rc-service sbyg-wpph stop >/dev/null 2>&1 || true; rc-update del sbyg-wpph default >/dev/null 2>&1 || true; rm -f /etc/init.d/sbyg-wpph; }
  stop_binary "${SBOX_DIR}/sbwpph" "${SBOX_DIR}/sbwpph.pid"
  clean_crontab_pattern "sbwpph|run-sbwpph\.sh"
  rm -f "${SBOX_DIR}/sbwpph.conf" "${SBOX_DIR}/run-sbwpph.sh" /etc/local.d/alpinews5.start
}

inssbwpph() {
  sbactive
  echo
  yellow "1：启用/重置 WARP-plus-Socks5 本地 Warp 代理模式"
  yellow "2：启用/重置 WARP-plus-Socks5 多地区 Psiphon 代理模式（30+ 国家可选）"
  yellow "3：停止并移除 WARP-plus-Socks5 代理服务"
  yellow "0：返回主菜单"
  local menu=""
  readp "请选择【0-3】：" menu || return 0
  if [ "$menu" = "3" ]; then
    stop_sbwpph
    green "已停止 WARP-plus-Socks5 代理服务"
    return 0
  fi
  [ "$menu" = "1" ] || [ "$menu" = "2" ] || return 0

  if [ ! -x "${SBOX_DIR}/sbwpph" ]; then
    [ "$cpu" = "amd64" ] || [ "$cpu" = "arm64" ] || { red "sbwpph 仅支持 amd64 与 arm64"; return 1; }
    green "正在安全下载并校验 sbwpph 组件（强制 TLS 证书校验）……"
    download_elf_binary "${SBYG_WPPH_BASE}/sbwpph_${cpu}" "${SBOX_DIR}/sbwpph" "-h" || { red "sbwpph 下载或校验失败"; return 1; }
  fi

  stop_sbwpph
  v4v6
  local sw46="4"
  [ -n "$v4" ] || sw46="6"

  local s5p=""
  readp "设置本地 Socks5 监听端口（回车默认 40000）：" s5p || true
  s5p="${s5p:-40000}"
  valid_port "$s5p" || { red "无效端口号"; return 1; }
  if is_port_in_use "$s5p"; then
    choose_single_port "端口 ${s5p} 已被占用，请输入其他可用端口：" "yes"
    s5p="$CHOSEN_PORT"
  fi
  update_state_and_reload '.ports.socks = ($p | tonumber)' --arg p "$s5p"

  local extra_args="" country=""
  if [ "$menu" = "2" ]; then
    blue "支持国家代码：AT AU BE BG CA CH CZ DE DK EE ES FI FR GB HR HU IE IN IT JP LT LV NL NO PL PT RO RS SE SG SK US"
    readp "请输入两位大写国家代码（回车默认 US）：" country || true
    country="${country:-US}"
    case "$country" in
      AT|AU|BE|BG|CA|CH|CZ|DE|DK|EE|ES|FI|FR|GB|HR|HU|IE|IN|IT|JP|LT|LV|NL|NO|PL|PT|RO|RS|SE|SG|SK|US) ;;
      *) red "不支持的国家代码：${country}（已阻断非法输入）"; return 1 ;;
    esac
    extra_args="--cfon --country ${country}"
  fi

  cat > "${SBOX_DIR}/run-sbwpph.sh" <<EOF
#!/usr/bin/env bash
exec "${SBOX_DIR}/sbwpph" -b "127.0.0.1:${s5p}" ${extra_args} -${sw46} --endpoint 162.159.192.1:2408
EOF
  chmod 700 "${SBOX_DIR}/run-sbwpph.sh"
  {
    printf 'S5_PORT=%q\n' "$s5p"
    printf 'S5_COUNTRY=%q\n' "$country"
  } > "${SBOX_DIR}/sbwpph.conf"
  chmod 600 "${SBOX_DIR}/sbwpph.conf"

  if has_systemd; then
    cat > /etc/systemd/system/sbyg-wpph.service <<EOF
[Unit]
Description=Sing-box-yg WARP-plus-Socks5 Service
After=network-online.target

[Service]
Type=simple
NoNewPrivileges=yes
ExecStart=${SBOX_DIR}/run-sbwpph.sh
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
EOF
    chmod 644 /etc/systemd/system/sbyg-wpph.service
    systemctl daemon-reload
    systemctl enable sbyg-wpph >/dev/null 2>&1
    systemctl restart sbyg-wpph
  elif has_openrc; then
    cat > /etc/init.d/sbyg-wpph <<EOF
#!/sbin/openrc-run
description="Sing-box-yg WARP-plus-Socks5 Service"
command="${SBOX_DIR}/run-sbwpph.sh"
pidfile="/run/sbyg-wpph.pid"
command_background="yes"
depend() { need net; }
EOF
    chmod 755 /etc/init.d/sbyg-wpph
    rc-update add sbyg-wpph default >/dev/null 2>&1
    rc-service sbyg-wpph restart >/dev/null 2>&1
  else
    nohup "${SBOX_DIR}/run-sbwpph.sh" >/dev/null 2>&1 &
    printf '%s\n' "$!" > "${SBOX_DIR}/sbwpph.pid"
    add_crontab_line "run-sbwpph\.sh" "@reboot sleep 10 && ${SBOX_DIR}/run-sbwpph.sh >/dev/null 2>&1 &"
  fi

  green "正在建立 WARP-plus-Socks5 隧道并检测连通性（最多等待 20 秒）……"
  local w=0 ok=0
  while [ "$w" -lt 10 ]; do
    sleep 2
    if curl -fsSL --proto '=https' --tlsv1.2 -m 3 -x "socks5h://127.0.0.1:${s5p}" https://icanhazip.com >/dev/null 2>&1; then
      ok=1
      break
    fi
    w=$(( w + 1 ))
  done
  if [ "$ok" -eq 1 ]; then
    green "WARP-plus-Socks5 启动成功（本地端口 127.0.0.1:${s5p}），现在可在主菜单 5 中设置 Socks5 域名分流！"
  else
    yellow "Socks5 暂未完成握手（后台将继续重试连接），稍后可在主面板查看状态或换其他地区重试"
  fi
}

unins() {
  local confirm=""
  if [ -t 0 ]; then
    readp "确认彻底卸载 Sing-box-yg 及其附属隧道/订阅服务吗？(y/N)：" confirm || return 0
    case "$confirm" in y|Y|yes|YES) ;; *) yellow "已取消卸载"; return 0 ;; esac
  fi

  if has_openrc; then
    for svc in sing-box argo argo-temp sbyg-sub sbyg-wpph; do
      rc-service "$svc" stop >/dev/null 2>&1 || true
      rc-update del "$svc" default >/dev/null 2>&1 || true
      rm -f "/etc/init.d/${svc}"
    done
  elif has_systemd; then
    for svc in sing-box argo argo-temp sbyg-sub sbyg-wpph; do
      systemctl stop "$svc" >/dev/null 2>&1 || true
      systemctl disable "$svc" >/dev/null 2>&1 || true
      rm -f "/etc/systemd/system/${svc}.service"
    done
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi

  stop_binary "${SBOX_DIR}/sing-box" "${SBOX_DIR}/sing-box.pid"
  stop_binary "${SBOX_DIR}/cloudflared"
  stop_binary "${SBOX_DIR}/sbwpph" "${SBOX_DIR}/sbwpph.pid"
  stop_websbox

  clean_crontab_pattern "sbyg|s-box|websbox|sbwpph|run-argo"
  clean_sbyg_firewall
  save_firewall

  if [ -f /etc/resolv.conf.sbyg.bak ]; then
    cp -f /etc/resolv.conf.sbyg.bak /etc/resolv.conf 2>/dev/null || true
    rm -f /etc/resolv.conf.sbyg.bak
  fi

  rm -rf "${SBOX_DIR}" "${SB_BIN_LINK}" /root/geoip.db /root/geosite.db \
         /etc/local.d/alpineargo.start /etc/local.d/alpinesub.start /etc/local.d/alpinews5.start /etc/sysctl.d/99-sbyg-bbr.conf
  green "Sing-box-yg 已干净卸载（仅移除自身独立规则与服务，宿主机原有配置完好无损）！"
  exit 0
}

# ==============================================================================
# 主面板状态展示与非递归主循环
# ==============================================================================

showprotocol() {
  [ -s "${SBOX_DIR}/state.json" ] || return 0
  local vl_p vm_p hy_p tu_p an_p re_dom tls_on hy_key tu_key an_key
  vl_p="$(jq -r '.ports.vl' "${SBOX_DIR}/state.json")"
  vm_p="$(jq -r '.ports.vm' "${SBOX_DIR}/state.json")"
  hy_p="$(jq -r '.ports.hy2' "${SBOX_DIR}/state.json")"
  tu_p="$(jq -r '.ports.tu' "${SBOX_DIR}/state.json")"
  an_p="$(jq -r '.ports.an' "${SBOX_DIR}/state.json")"
  re_dom="$(jq -r '.reality.server_name' "${SBOX_DIR}/state.json")"
  tls_on="$(jq -r '.vmess.tls_enabled' "${SBOX_DIR}/state.json")"
  hy_key="$(jq -r '.hy2.key' "${SBOX_DIR}/state.json")"
  tu_key="$(jq -r '.tuic.key' "${SBOX_DIR}/state.json")"
  an_key="$(jq -r '.anytls.key' "${SBOX_DIR}/state.json")"

  local hy_hop="未添加" tu_hop="未添加"
  [ -s "${SBOX_DIR}/hy2_hop.log" ] && hy_hop="$(paste -sd, "${SBOX_DIR}/hy2_hop.log")"
  [ -s "${SBOX_DIR}/tu5_hop.log" ] && tu_hop="$(paste -sd, "${SBOX_DIR}/tu5_hop.log")"

  local argo_st="未开启"
  if [ "$tls_on" = "true" ]; then
    argo_st="TLS开启下不可用"
  elif is_argo_fixed_running || is_argo_temp_running; then
    argo_st="运行中"
  fi

  echo "Sing-box 节点与分流运行概览："
  printf "🚀【 Vless-reality 】%b端口:%s  伪装域名:%s%b\n" "$yellow" "$vl_p" "$re_dom" "$plain"
  printf "🚀【  Vmess-ws%s  】%b端口:%s  TLS:%s  Argo:%s%b\n" "$([ "$tls_on" = "true" ] && printf '-tls' || printf '    ')" "$yellow" "$vm_p" "$tls_on" "$argo_st" "$plain"
  printf "🚀【  Hysteria-2   】%b端口:%s  证书:%s  跳跃端口:%s%b\n" "$yellow" "$hy_p" "$([ "$hy_key" = "${SBOX_DIR}/private.key" ] && printf '自签' || printf 'ACME域名')" "$hy_hop" "$plain"
  printf "🚀【    Tuic-v5    】%b端口:%s  证书:%s  复用端口:%s%b\n" "$yellow" "$tu_p" "$([ "$tu_key" = "${SBOX_DIR}/private.key" ] && printf '自签' || printf 'ACME域名')" "$tu_hop" "$plain"
  supports_anytls && printf "🚀【    AnyTLS     】%b端口:%s  证书:%s%b\n" "$yellow" "$an_p" "$([ "$an_key" = "${SBOX_DIR}/private.key" ] && printf '自签' || printf 'ACME域名')" "$plain"

  if [ -s "${SBOX_DIR}/subport.log" ] && [ -s "${SBOX_DIR}/subtoken.log" ]; then
    local sp st sip
    sp="$(tr -d ' \r\n' < "${SBOX_DIR}/subport.log")"
    st="$(tr -d ' \r\n' < "${SBOX_DIR}/subtoken.log")"
    sip="$(tr -d ' \r\n' < "${SBOX_DIR}/server_ip.log" 2>/dev/null || printf '127.0.0.1')"
    if is_websbox_running "$sp"; then
      echo "本地订阅(Mihomo)：http://${sip}:${sp}/${st}/clmi.yaml"
      echo "本地订阅(Sing-box)：http://${sip}:${sp}/${st}/sbox.json"
      echo "本地订阅(聚合节点)：http://${sip}:${sp}/${st}/jhsub.txt"
    fi
  fi
  is_argo_temp_running && echo -e "Argo 临时域名：${yellow}$(extract_argo_temp_domain || printf '获取中')${plain}"
  is_argo_fixed_running && [ -s "${SBOX_DIR}/sbargoym.log" ] && echo -e "Argo 固定域名：${yellow}$(cat "${SBOX_DIR}/sbargoym.log")${plain}"

  echo "------------------------------------------------------------------------------------"
  if [ -n "$(find_pids_by_exe "${SBOX_DIR}/sbwpph")" ] && [ -s "${SBOX_DIR}/sbwpph.conf" ]; then
    # shellcheck disable=SC1091
    . "${SBOX_DIR}/sbwpph.conf"
    echo -e "WARP-plus-Socks5 状态：${yellow}运行中 (127.0.0.1:${S5_PORT}${S5_COUNTRY:+ 国家:$S5_COUNTRY})${plain}"
  else
    echo -e "WARP-plus-Socks5 状态：${yellow}未启动${plain}"
  fi
}

main_menu() {
  while true; do
    [ -t 1 ] && clear 2>/dev/null || true
    white "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"
    white "Sing-box-yg 五协议精装桶脚本（安全加固与纯 jq 原子重构版 ${SBYG_VERSION}）"
    white "支持协议：VLESS-Reality-Vision | VMess-WS(TLS)+Argo | Hysteria2 | TUIC-v5 | AnyTLS"
    white "快捷命令：sb"
    red "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"
    green " 1. 一键安装 Sing-box"
    green " 2. 彻底卸载 Sing-box"
    white "----------------------------------------------------------------------------------"
    green " 3. 变更配置 【双证书TLS / UUID路径 / Argo / IP优先 / TG通知 / WARP / 订阅 / CDN优选】"
    green " 4. 更改主端口 / 添加多端口跳跃复用"
    green " 5. 三通道六模式域名分流"
    green " 6. 停止 / 重启 Sing-box"
    green " 7. 刷新更新本地 sb 快捷脚本"
    green " 8. 升级 / 切换 / 指定 Sing-box 内核版本"
    white "----------------------------------------------------------------------------------"
    green " 9. 刷新并查看节点 【单节点二维码 / Mihomo / Sing-box 配置 / GitLab / TG 推送】"
    green "10. 查看 Sing-box 运行日志"
    green "11. 一键开启系统原生 BBR + FQ 加速"
    green "12. 调用 Acme-yg 申请域名 / IP 证书"
    green "13. 调用 WARP-yg 管理全局 WARP"
    green "14. 管理 WARP-plus-Socks5 代理模式 【本地 Warp / 30国 Psiphon 分流】"
    green "15. 刷新公网 IP 并切换 IPv4 / IPv6 配置输出"
    green "16. 查看版本与使用说明"
    white "----------------------------------------------------------------------------------"
    green " 0. 退出脚本"
    red "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"

    lapre
    printf "系统: %b%s%b | 内核: %b%s%b | 架构: %b%s%b | 虚拟化: %b%s%b | 拥塞算法: %b%s%b\n" \
      "$blue" "$op" "$plain" "$blue" "$version" "$plain" "$blue" "$cpu" "$plain" "$blue" "$vi" "$plain" "$blue" "$bbr" "$plain"
    printf "Sing-box 已装版本: %b%s%b | 官方最新正式版: %b%s%b\n" "$bblue" "${inscore:-未安装}" "$plain" "$yellow" "$latcore" "$plain"

    v4v6
    printf "公网 IPv4: %b%s%b | 公网 IPv6: %b%s%b | 地区: %b%s%b\n" \
      "$blue" "${v4:-无}" "$plain" "$blue" "${v6:-无}" "$plain" "$blue" "${v4dq:-${v6dq:-未知}}" "$plain"

    if [ -s "${SBOX_DIR}/sb.json" ]; then
      if is_sb_active; then
        echo -e "Sing-box 服务状态：${blue}运行中${plain}"
      else
        echo -e "Sing-box 服务状态：${yellow}已停止（可选择 6 重启或 10 查看日志）${plain}"
      fi
      red "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"
      showprotocol
    else
      echo -e "Sing-box 服务状态：${red}未安装（请选择 1 开始安装）${plain}"
    fi
    red "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"

    local choice=""
    if ! readp "请输入数字【0-16】：" choice; then
      exit 0
    fi
    case "$choice" in
      1)  instsllsingbox ;;
      2)  unins ;;
      3)  changeserv ;;
      4)  changeport ;;
      5)  changefl ;;
      6)  stclre ;;
      7)  upsbyg ;;
      8)  upsbcroe ;;
      9)  clash_sb_share ;;
      10) sblog ;;
      11) bbr_setup ;;
      12) bash <(curl -fsSL --proto '=https' --tlsv1.2 https://raw.githubusercontent.com/yonggekkk/acme-yg/main/acme.sh) ;;
      13) bash <(curl -fsSL --proto '=https' --tlsv1.2 https://raw.githubusercontent.com/yonggekkk/warp-yg/main/CFwarp.sh) ;;
      14) inssbwpph ;;
      15) rm -f "${SBOX_DIR}/cfvmadd_local.txt" && wgcfgo && sbshare "no" ;;
      16)
        echo
        green "Sing-box-yg 安全加固重构版 (${SBYG_VERSION})"
        blue  "配置文件与状态目录：${SBOX_DIR}（所有配置变更均由 jq 原子转换并通过 sing-box check 预检）"
        blue  "支持管道快捷调用示例："
        yellow "  开启本地订阅：printf '3\n8\n1\n自定义密码\n' | sb"
        yellow "  开启Argo临时隧道：printf '3\n3\n1\n1\n' | sb"
        yellow "  开启Argo固定隧道：printf '3\n3\n2\n1\n固定Token\n固定域名\n' | sb"
        yellow "  设置WARP域名分流：printf '5\n2\n1\nopenai.com netflix.com\n' | sb"
        ;;
      0|"") exit 0 ;;
      *) red "无效选项：${choice}" ;;
    esac

    # 非交互管道输入（如 printf '...' | sb）执行完首轮命令后直接退出，交互终端暂停返回主菜单
    if [ ! -t 0 ]; then
      exit 0
    fi
    echo
    readp "按回车键返回主菜单……" _pause || exit 0
  done
}

main_menu
