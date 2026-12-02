#!/usr/bin/env bash
# ==============================================================================
# ArgoSBX Hardened Edition (安全加固与可靠性重构版)
# 基于 yonggekkk/argosbx 协议逻辑重构，100% 兼容原版环境变量与快捷子命令
# ==============================================================================

export LANG=en_US.UTF-8
export LC_ALL=C

set -o pipefail

AGSBX_VERSION="V26.12.01-hardened"
AGSBX_DIR="${HOME}/agsbx"
WEBSBX_DIR="${HOME}/websbx"
BIN_DIR="${HOME}/bin"
SCRIPT_PATH="${BIN_DIR}/agsbx"
AGSBX_SCRIPT_URL="${AGSBX_SCRIPT_URL:-https://raw.githubusercontent.com/Paul30028/vps/main/argosbx.sh}"
XRAY_RELEASE_BASE="${XRAY_RELEASE_BASE:-https://github.com/yonggekkk/argosbx/releases/download/argosbx}"
SINGBOX_RELEASE_BASE="${SINGBOX_RELEASE_BASE:-https://github.com/yonggekkk/argosbx/releases/download/argosbx}"
CLOUDFLARED_RELEASE_BASE="${CLOUDFLARED_RELEASE_BASE:-https://github.com/cloudflare/cloudflared/releases/latest/download}"

# 保护密钥与配置文件默认权限为 0600 / 目录 0700
umask 077
mkdir -p "${AGSBX_DIR}"
chmod 700 "${AGSBX_DIR}" 2>/dev/null || true

# ==============================================================================
# 基础工具与安全校验函数
# ==============================================================================

log_info()  { printf '%s\n' "$*"; }
log_warn()  { printf '⚠️  警告：%s\n' "$*" >&2; }
log_err()   { printf '❌ 错误：%s\n' "$*" >&2; }
die()       { log_err "$*"; exit 1; }

is_root() {
  [ "${EUID:-$(id -u)}" -eq 0 ]
}

has_systemd() {
  is_root && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] && pidof systemd >/dev/null 2>&1
}

has_openrc() {
  is_root && command -v rc-service >/dev/null 2>&1 && command -v rc-update >/dev/null 2>&1
}

# 跨平台单行 Base64（修复 Alpine BusyBox base64 不支持 -w0 导致分享链接为空的漏洞）
b64_oneline() {
  printf '%s' "$1" | base64 | tr -d '\r\n'
}

# JSON 字符串安全转义（防止引号、反斜杠、控制字符破坏 JSON 结构或注入字段）
json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/}"
  s="${s//$'\r'/}"
  s="${s//$'\t'/ }"
  printf '%s' "$s"
}

# YAML 双引号字符串安全转义
yaml_quote() {
  local s
  s="$(json_escape "$1")"
  printf '"%s"' "$s"
}

# URI Fragment / Query 安全 URL 编码
urlencode() {
  local LC_ALL=C
  local str="$1"
  local i c
  for (( i = 0; i < ${#str}; i++ )); do
    c="${str:i:1}"
    case "$c" in
      [a-zA-Z0-9.~_-]) printf '%s' "$c" ;;
      *) printf '%%%02X' "'$c" ;;
    esac
  done
}

# 密码学安全随机十六进制字符串（替代原版可预测的 date +%s%N）
rand_hex() {
  local bytes="${1:-4}"
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$bytes" 2>/dev/null && return 0
  fi
  od -An -tx1 -N"$bytes" /dev/urandom 2>/dev/null | tr -d ' \t\r\n'
}

# 安全随机数生成（闭区间 min..max）
rand_between() {
  local min="$1" max="$2" span val
  span=$(( max - min + 1 ))
  val=$(od -An -tu4 -N4 /dev/urandom 2>/dev/null | tr -d ' \t\r\n')
  if [ -z "$val" ]; then
    val=$(( (RANDOM << 15) ^ RANDOM ))
  fi
  printf '%s' "$(( min + (val % span) ))"
}

# 校验合法端口号 1..65535
valid_port() {
  case "$1" in
    ''|*[!0-9]*) return 1 ;;
  esac
  [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

# 校验域名或 IP 字面量（防命令注入与配置注入）
valid_host() {
  local h="$1"
  [ -n "$h" ] && [ "${#h}" -le 253 ] || return 1
  case "$h" in
    *[!A-Za-z0-9.:_-]*|-*|*..* ) return 1 ;;
  esac
  return 0
}

# 校验安全标识符（用于 subid 等路径型参数，彻底阻断 ../ 目录穿越删除漏洞）
valid_token_id() {
  local t="$1"
  [ -n "$t" ] && [ "${#t}" -le 128 ] || return 1
  case "$t" in
    *[!A-Za-z0-9_-]*) return 1 ;;
  esac
  return 0
}

# 校验 UUID 或自定义密码（禁止换行、引号、控制字符）
sanitize_secret() {
  local s="$1"
  s="${s//$'\r'/}"
  s="${s//$'\n'/}"
  case "$s" in
    *[\"\'\`\$\\]*) die "参数包含非法特殊字符（引号/反引号/\$/反斜杠），已拒绝执行！" ;;
  esac
  printf '%s' "$s"
}

# 检测本机端口是否已被占用或在本轮分配中重复
ALLOCATED_PORTS=" "
is_port_in_use() {
  local p="$1"
  case "$ALLOCATED_PORTS" in
    *" $p "*) return 0 ;;
  esac
  if command -v ss >/dev/null 2>&1; then
    ss -tuln 2>/dev/null | awk '{print $5}' | grep -Eq "(^|:|\\])${p}\$" && return 0
  elif command -v netstat >/dev/null 2>&1; then
    netstat -tuln 2>/dev/null | awk '{print $4}' | grep -Eq "(^|:|\\])${p}\$" && return 0
  fi
  return 1
}

# 分配或校验协议端口（持久化或新随机分配，自动避开冲突端口）
resolve_port() {
  local req_port="$1" port_file="$2" chosen="" tries=0
  if [ -n "$req_port" ]; then
    valid_port "$req_port" || die "无效端口号：${req_port}（范围必须为 1-65535）"
    case "$ALLOCATED_PORTS" in
      *" $req_port "*) die "协议端口冲突：端口 ${req_port} 被多个协议同时指定！" ;;
    esac
    chosen="$req_port"
    printf '%s\n' "$chosen" > "$port_file"
  elif [ -s "$port_file" ]; then
    chosen="$(tr -d ' \t\r\n' < "$port_file")"
    if ! valid_port "$chosen" || [[ "$ALLOCATED_PORTS" == *" $chosen "* ]]; then
      chosen=""
    fi
  fi
  if [ -z "$chosen" ]; then
    while [ "$tries" -lt 60 ]; do
      chosen="$(rand_between 10000 65535)"
      if ! is_port_in_use "$chosen"; then
        break
      fi
      tries=$(( tries + 1 ))
    done
    printf '%s\n' "$chosen" > "$port_file"
  fi
  ALLOCATED_PORTS="${ALLOCATED_PORTS}${chosen} "
  printf '%s' "$chosen"
}

# 安全 HTTPS 文本请求（绝不使用 curl -k 关闭证书校验！）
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

# 原子下载并校验 ELF 可执行二进制（修复原版 timeout 3 截断与 404 覆盖损坏问题）
download_binary() {
  local url="$1" dest="$2" check_arg="${3:-version}" tmp_file magic
  tmp_file="$(mktemp "${AGSBX_DIR}/.dl.XXXXXX")" || die "无法创建临时下载文件"
  local ok=0
  if command -v curl >/dev/null 2>&1; then
    curl -fL --proto '=https' --tlsv1.2 --connect-timeout 10 --max-time 240 --retry 2 -# -o "$tmp_file" "$url" && ok=1
  elif command -v wget >/dev/null 2>&1; then
    timeout 240 wget --https-only --tries=2 -O "$tmp_file" "$url" && ok=1
  else
    rm -f "$tmp_file"
    die "系统既无 curl 也无 wget，无法下载组件"
  fi
  if [ "$ok" -ne 1 ] || [ ! -s "$tmp_file" ]; then
    rm -f "$tmp_file"
    log_err "下载失败或文件为空：$url"
    return 1
  fi
  # 校验 ELF 魔数 (7f 45 4c 46)
  magic="$(od -An -tx1 -N4 "$tmp_file" 2>/dev/null | tr -d ' \t\r\n')"
  if [ "$magic" != "7f454c46" ]; then
    rm -f "$tmp_file"
    log_err "二进制文件校验失败（非合法 Linux ELF 可执行文件）：$url"
    return 1
  fi
  chmod 700 "$tmp_file"
  if [ -n "$check_arg" ] && ! "$tmp_file" "$check_arg" >/dev/null 2>&1 && ! "$tmp_file" --version >/dev/null 2>&1; then
    rm -f "$tmp_file"
    log_err "下载的内核无法在当前系统正常执行：$url"
    return 1
  fi
  mv -f "$tmp_file" "$dest"
  chmod 700 "$dest"
  return 0
}

# 精准进程查询与停止（修复原版 pgrep -f 'agsbx/s' 误杀编辑器和自身脚本的漏洞）
find_pids_by_exe() {
  local bin_path="$1" p target
  for p in /proc/[0-9]*; do
    [ -L "$p/exe" ] || continue
    target="$(readlink -f "$p/exe" 2>/dev/null || readlink "$p/exe" 2>/dev/null)" || continue
    target="${target% (deleted)}"
    if [ "$target" = "$bin_path" ]; then
      basename "$p"
    fi
  done
}

stop_binary() {
  local bin_path="$1" pid_file="${2:-}" pid p
  if [ -n "$pid_file" ] && [ -s "$pid_file" ]; then
    pid="$(tr -d ' \t\r\n' < "$pid_file")"
    case "$pid" in
      ''|*[!0-9]*) ;;
      *) kill -15 "$pid" 2>/dev/null || true ;;
    esac
    rm -f "$pid_file"
  fi
  for p in $(find_pids_by_exe "$bin_path"); do
    [ "$p" != "$$" ] && kill -15 "$p" 2>/dev/null || true
  done
}

is_bin_running() {
  local bin_path="$1"
  [ -n "$(find_pids_by_exe "$bin_path")" ]
}

stop_websbx() {
  local pid_file="${AGSBX_DIR}/websbx.pid" pid
  if has_systemd; then
    systemctl stop agsbx-sub >/dev/null 2>&1 || true
  elif has_openrc; then
    rc-service agsbx-sub stop >/dev/null 2>&1 || true
  fi
  if [ -s "$pid_file" ]; then
    pid="$(tr -d ' \t\r\n' < "$pid_file")"
    case "$pid" in ''|*[!0-9]*) ;; *) kill -15 "$pid" 2>/dev/null || true ;; esac
    rm -f "$pid_file"
  fi
  # 精准匹配 busybox httpd 的根目录参数，避免误杀其他进程
  if command -v pkill >/dev/null 2>&1; then
    pkill -15 -f "httpd.*-h ${WEBSBX_DIR}" 2>/dev/null || true
  fi
}

is_installed() {
  [ -s "${AGSBX_DIR}/xr.json" ] || [ -s "${AGSBX_DIR}/sb.json" ] || is_bin_running "${AGSBX_DIR}/xray" || is_bin_running "${AGSBX_DIR}/sing-box"
}

# 安全更新 ~/.bashrc 标记块（绝不误删用户原有配置，绝不拼接未转义字符串导致 RCE）
remove_bashrc_hook() {
  local rc="${HOME}/.bashrc" tmp
  [ -f "$rc" ] || return 0
  tmp="$(mktemp "${AGSBX_DIR}/.bashrc.XXXXXX")" || return 0
  awk '
    /^# >>> agsbx >>>$/ { skip=1; next }
    /^# <<< agsbx <<<$/ { skip=0; next }
    !skip { print }
  ' "$rc" > "$tmp" && mv -f "$tmp" "$rc"
  rm -f "$tmp"
}

install_bashrc_hook() {
  local rc="${HOME}/.bashrc" profile="${HOME}/.bash_profile"
  [ -f "$rc" ] || touch "$rc"
  remove_bashrc_hook
  {
    printf '%s\n' '# >>> agsbx >>>'
    printf '%s\n' 'export PATH="$HOME/bin:$PATH"'
    if ! has_systemd && ! has_openrc; then
      printf '%s\n' 'if [ -x "$HOME/bin/agsbx" ] && { [ -s "$HOME/agsbx/xr.json" ] || [ -s "$HOME/agsbx/sb.json" ]; }; then'
      printf '%s\n' '  "$HOME/bin/agsbx" auto-recover >/dev/null 2>&1 || true'
      printf '%s\n' 'fi'
    fi
    printf '%s\n' '# <<< agsbx <<<'
  } >> "$rc"
  if [ -f "$profile" ]; then
    grep -qxF '[ -f ~/.bashrc ] && . ~/.bashrc' "$profile" 2>/dev/null || grep -q 'bashrc' "$profile" 2>/dev/null || printf '\n[ -f ~/.bashrc ] && . ~/.bashrc\n' >> "$profile"
  else
    printf '[ -f ~/.bashrc ] && . ~/.bashrc\n' > "$profile"
  fi
}

# 安全编辑 Crontab（使用 mktemp 替代 /tmp/crontab.tmp，修复符号链接攻击与多用户竞争）
update_crontab_entries() {
  command -v crontab >/dev/null 2>&1 || return 0
  local mode="$1" tmp
  tmp="$(mktemp "${AGSBX_DIR}/.cron.XXXXXX")" || return 0
  crontab -l 2>/dev/null | grep -v '# agsbx-managed' | grep -vE 'agsbx/(sing-box|xray|cloudflared)|websbx' > "$tmp" || true
  if [ "$mode" = "install" ]; then
    if ! has_systemd && ! has_openrc; then
      if [ -s "${AGSBX_DIR}/sb.json" ]; then
        printf '@reboot sleep 10 && "%s/sing-box" run -c "%s/sb.json" >/dev/null 2>&1 & # agsbx-managed\n' "${AGSBX_DIR}" "${AGSBX_DIR}" >> "$tmp"
      fi
      if [ -s "${AGSBX_DIR}/xr.json" ]; then
        printf '@reboot sleep 10 && "%s/xray" run -c "%s/xr.json" >/dev/null 2>&1 & # agsbx-managed\n' "${AGSBX_DIR}" "${AGSBX_DIR}" >> "$tmp"
      fi
      if [ -s "${AGSBX_DIR}/run-argo.sh" ]; then
        printf '@reboot sleep 12 && "%s/run-argo.sh" >/dev/null 2>&1 & # agsbx-managed\n' "${AGSBX_DIR}" >> "$tmp"
      fi
      if [ -s "${AGSBX_DIR}/run-websbx.sh" ]; then
        printf '@reboot sleep 12 && "%s/run-websbx.sh" >/dev/null 2>&1 & # agsbx-managed\n' "${AGSBX_DIR}" >> "$tmp"
      fi
    fi
  fi
  crontab "$tmp" >/dev/null 2>&1 || true
  rm -f "$tmp"
}

# 独立防火墙自定义链管理（绝不清空 Docker / 用户原有的 PREROUTING 与 INPUT 规则！）
clean_firewall_rules() {
  is_root || return 0
  local ipt
  for ipt in iptables ip6tables; do
    command -v "$ipt" >/dev/null 2>&1 || continue
    while "$ipt" -t nat -D PREROUTING -p udp -j AGSBX_HY2 2>/dev/null; do :; done
    "$ipt" -t nat -F AGSBX_HY2 2>/dev/null || true
    "$ipt" -t nat -X AGSBX_HY2 2>/dev/null || true

    while "$ipt" -D INPUT -j AGSBX_INPUT 2>/dev/null; do :; done
    "$ipt" -F AGSBX_INPUT 2>/dev/null || true
    "$ipt" -X AGSBX_INPUT 2>/dev/null || true
  done
}

save_firewall_rules() {
  is_root || return 0
  command -v netfilter-persistent >/dev/null 2>&1 && netfilter-persistent save >/dev/null 2>&1 || true
  if has_openrc; then
    rc-service iptables save >/dev/null 2>&1 || true
    rc-service ip6tables save >/dev/null 2>&1 || true
  fi
}

open_service_ports() {
  is_root || return 0
  local ipt p
  for ipt in iptables ip6tables; do
    command -v "$ipt" >/dev/null 2>&1 || continue
    "$ipt" -N AGSBX_INPUT 2>/dev/null || "$ipt" -F AGSBX_INPUT 2>/dev/null || true
    "$ipt" -C INPUT -j AGSBX_INPUT 2>/dev/null || "$ipt" -I INPUT 1 -j AGSBX_INPUT 2>/dev/null || true
    for p in $ALLOCATED_PORTS; do
      valid_port "$p" || continue
      "$ipt" -A AGSBX_INPUT -p tcp --dport "$p" -j ACCEPT 2>/dev/null || true
      "$ipt" -A AGSBX_INPUT -p udp --dport "$p" -j ACCEPT 2>/dev/null || true
    done
  done
  save_firewall_rules
}

apply_hy2_porthop() {
  local spec="$1" hy_port="$2" token start_p end_p norm_list="" ipt
  [ -n "$spec" ] && valid_port "$hy_port" || return 0
  for token in $spec; do
    # 兼容用户填写 10000-20000 或 10000:20000
    token="${token//-/:}"
    case "$token" in
      *:*)
        start_p="${token%%:*}"
        end_p="${token#*:}"
        valid_port "$start_p" && valid_port "$end_p" && [ "$start_p" -le "$end_p" ] || die "无效的 Hysteria2 跳跃端口范围：$token"
        norm_list="${norm_list:+$norm_list }${start_p}:${end_p}"
        ;;
      *)
        valid_port "$token" || die "无效的 Hysteria2 跳跃端口：$token"
        norm_list="${norm_list:+$norm_list }${token}"
        ;;
    esac
  done
  printf '%s\n' "${norm_list// /,}" > "${AGSBX_DIR}/hyjpt.log"
  if ! is_root; then
    log_warn "当前非 root 用户，无法配置 iptables NAT 端口跳跃，仅保留主端口 ${hy_port}"
    rm -f "${AGSBX_DIR}/hyjpt.log"
    return 0
  fi
  echo
  log_info "设置 Hysteria2 协议跳跃端口（独立自定义链 AGSBX_HY2，不影响现有防火墙/Docker）：${norm_list}"
  for ipt in iptables ip6tables; do
    command -v "$ipt" >/dev/null 2>&1 || continue
    while "$ipt" -t nat -D PREROUTING -p udp -j AGSBX_HY2 2>/dev/null; do :; done
    "$ipt" -t nat -N AGSBX_HY2 2>/dev/null || "$ipt" -t nat -F AGSBX_HY2 2>/dev/null || true
    "$ipt" -t nat -A PREROUTING -p udp -j AGSBX_HY2 2>/dev/null || true

    "$ipt" -N AGSBX_INPUT 2>/dev/null || true
    "$ipt" -C INPUT -j AGSBX_INPUT 2>/dev/null || "$ipt" -I INPUT 1 -j AGSBX_INPUT 2>/dev/null || true

    for token in $norm_list; do
      "$ipt" -t nat -A AGSBX_HY2 -p udp --dport "$token" -j REDIRECT --to-ports "$hy_port" 2>/dev/null \
        || "$ipt" -t nat -A AGSBX_HY2 -p udp --dport "$token" -j DNAT --to-destination ":${hy_port}" 2>/dev/null || true
      "$ipt" -A AGSBX_INPUT -p udp --dport "$token" -j ACCEPT 2>/dev/null || true
    done
  done
  if has_openrc; then
    rc-update show default 2>/dev/null | grep -q 'iptables' || rc-update add iptables default >/dev/null 2>&1 || true
    rc-update show default 2>/dev/null | grep -q 'ip6tables' || rc-update add ip6tables default >/dev/null 2>&1 || true
  fi
  save_firewall_rules
}

# ==============================================================================
# 参数解析、持久化命令记录与安装前校验
# ==============================================================================

ACTION="${1:-}"

# 记录最近一次配置参数（权限 0600，自动使用 printf %q 转义防止特殊字符破坏，展示时脱敏 Token）
case "$ACTION" in
  list|del|upx|ups|upa|res|status|auto-recover|help|-h|--help) ;;
  *)
    saved_env=""
    masked_display=""
    for v in agqc sub subid subpt snpt uuid vlpt vmpt vwpt hypt tupt xhpt vxpt anpt arpt sspt sopt nvpt xupt xcpt reym cdnym argo agn agk warp name oap cfip alns hyjpt ippz; do
      if [ -n "${!v+x}" ]; then
        printf -v escaped_val '%q' "${!v}"
        saved_env+="${v}=${escaped_val} "
        if [ "$v" = "agk" ] && [ -n "${!v}" ]; then
          masked_display+="${v}=\"***REDACTED***\" "
        else
          masked_display+="${v}=\"${!v}\" "
        fi
      fi
    done
    if [ -n "$saved_env" ]; then
      printf '%s\n' "$saved_env" > "${AGSBX_DIR}/env.conf"
      chmod 600 "${AGSBX_DIR}/env.conf"
      runner_hint="${AGSBX_SCRIPT_URL:+bash <(curl -fsSL ${AGSBX_SCRIPT_URL})}"
      runner_hint="${runner_hint:-agsbx}"
      printf '%s%s%s\n' "$masked_display" "$runner_hint" "${ACTION:+ $ACTION}" > "${AGSBX_DIR}/sh.txt"
      chmod 600 "${AGSBX_DIR}/sh.txt"
    fi
    ;;
esac

# 协议启用状态判定（若启用了 argo=vmpt/vwpt/vxpt，自动联动开启对应主协议，防止静默失效）
if [ -n "${argo:-}" ]; then
  case "${argo}" in
    vmpt) [ -n "${vmpt+x}" ] || vmpt="" ;;
    vwpt) [ -n "${vwpt+x}" ] || vwpt="" ;;
    vxpt) [ -n "${vxpt+x}" ] || vxpt="" ;;
    *) die "无效的 argo 参数值：${argo}（仅支持 vmpt / vwpt / vxpt）" ;;
  esac
fi

[ -z "${vlpt+x}" ] || vlp=yes
[ -z "${vmpt+x}" ] || { vmp=yes; vmag=yes; }
[ -z "${vwpt+x}" ] || { vwp=yes; vmag=yes; }
[ -z "${hypt+x}" ] || hyp=yes
[ -z "${tupt+x}" ] || tup=yes
[ -z "${xhpt+x}" ] || xhp=yes
[ -z "${vxpt+x}" ] || { vxp=yes; vmag=yes; }
[ -z "${anpt+x}" ] || anp=yes
[ -z "${sspt+x}" ] || ssp=yes
[ -z "${arpt+x}" ] || arp=yes
[ -z "${sopt+x}" ] || sop=yes
[ -z "${warp+x}" ] || wap=yes
[ -z "${nvpt+x}" ] || nvp=yes
[ -z "${xupt+x}" ] || xupt_on=yes
[ -z "${xcpt+x}" ] || xcpt_on=yes
[ -z "${snpt+x}" ] || snp=yes

any_proto_selected() {
  [ "${snp:-}" = yes ] || [ "${xcpt_on:-}" = yes ] || [ "${xupt_on:-}" = yes ] || \
  [ "${nvp:-}" = yes ] || [ "${vwp:-}" = yes ] || [ "${sop:-}" = yes ] || \
  [ "${vxp:-}" = yes ] || [ "${ssp:-}" = yes ] || [ "${vlp:-}" = yes ] || \
  [ "${vmp:-}" = yes ] || [ "${hyp:-}" = yes ] || [ "${tup:-}" = yes ] || \
  [ "${xhp:-}" = yes ] || [ "${anp:-}" = yes ] || [ "${arp:-}" = yes ]
}

# 修复原版第 30-36 行重大 Bug：原版当服务崩溃退出时拒绝执行 res / list / upx / ups / upa
case "$ACTION" in
  del|help|-h|--help) ;;
  auto-recover)
    if ! is_installed; then exit 0; fi
    ;;
  list|res|upx|ups|upa|status)
    if ! is_installed; then
      die "尚未安装 Argosbx 节点配置，请先至少设置一个协议变量进行安装！"
    fi
    ;;
  rep)
    any_proto_selected || die "提示：rep 重置协议时，请在命令前至少设置一个协议变量！"
    ;;
  "")
    if ! is_installed && ! any_proto_selected; then
      die "提示：未安装 Argosbx 脚本，请在脚本前至少设置一个协议变量（如 vlpt=\"\"）哦，再见！💣"
    fi
    ;;
  *)
    die "未知子命令：${ACTION}（支持：list | rep | res | upx | ups | upa | status | del）"
    ;;
esac

# 读取并严格校验外部传入的变量
uuid="$(sanitize_secret "${uuid:-}")"
port_vl_re="${vlpt:-}"
port_vm_ws="${vmpt:-}"
port_vw="${vwpt:-}"
port_hy2="${hypt:-}"
port_tu="${tupt:-}"
port_xh="${xhpt:-}"
port_vx="${vxpt:-}"
port_an="${anpt:-}"
port_ar="${arpt:-}"
port_ss="${sspt:-}"
port_so="${sopt:-}"
port_nv="${nvpt:-}"
port_xu="${xupt:-}"
port_xc="${xcpt:-}"
port_sn="${snpt:-}"
ym_vl_re="${reym:-}"
cdnym="${cdnym:-}"
argo="${argo:-}"
ARGO_DOMAIN="${agn:-}"
ARGO_AUTH="$(sanitize_secret "${agk:-}")"
agqc="${agqc:-}"
ippz="${ippz:-}"
warp="${warp:-}"
name="$(sanitize_secret "${name:-}")"
oap="${oap:-}"
cfip="${cfip:-}"
alns="${alns:-}"
hyjpt="${hyjpt:-}"
sub="${sub:-}"
subid="${subid:-}"
subpt="${subpt:-}"

[ -z "$ym_vl_re" ] || valid_host "$ym_vl_re" || die "无效的 Reality 域名 reym：${ym_vl_re}"
[ -z "$cdnym" ]    || valid_host "$cdnym"    || die "无效的 CDN 域名 cdnym：${cdnym}"
[ -z "$ARGO_DOMAIN" ] || valid_host "$ARGO_DOMAIN" || die "无效的 Argo 固定隧道域名 agn：${ARGO_DOMAIN}"
[ -z "$ippz" ] || [ "$ippz" = "4" ] || [ "$ippz" = "6" ] || die "无效的 ippz 参数：${ippz}（仅支持 4 或 6）"
[ -z "$subid" ] || valid_token_id "$subid" || die "无效的订阅密码 subid（仅允许字母、数字、下划线和连字符，长度 <=128）"
[ -z "$subpt" ] || valid_port "$subpt" || die "无效的订阅端口 subpt：${subpt}"

showmode() {
  [ -s "${AGSBX_DIR}/sh.txt" ] && log_info "上次输入的配置命令（敏感凭据已脱敏）：$(cat "${AGSBX_DIR}/sh.txt")"
  log_info "Argosbx 一键命令生成器网页：https://yonggekkk.github.io/argosbx/"
  log_info "本地快捷命令：agsbx （首次安装后重连 SSH 或执行 export PATH=\"\$HOME/bin:\$PATH\" 生效）"
  log_info "显示节点信息：agsbx list           | 指定导出栈：ippz=4 agsbx list 或 ippz=6 agsbx list"
  log_info "查看运行状态：agsbx status         | 重启所有内核：agsbx res"
  log_info "重置协议组合：<协议变量组> agsbx rep"
  log_info "升级三大内核：agsbx upx (Xray) | agsbx ups (Sing-box) | agsbx upa (Cloudflared)"
  log_info "彻底卸载脚本：agsbx del"
  log_info "---------------------------------------------------------"
  echo
}

if [ "$ACTION" = "help" ] || [ "$ACTION" = "-h" ] || [ "$ACTION" = "--help" ]; then
  showmode
  exit 0
fi

if [ "$ACTION" != "auto-recover" ]; then
  echo "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"
  echo "ArgoSBX 一键无交互小钢炮脚本💣（安全加固重构版）"
  echo "当前版本：${AGSBX_VERSION}"
  echo "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"
fi

hostname="$(uname -n 2>/dev/null | tr -cd 'A-Za-z0-9._-')"
[ -n "$hostname" ] || hostname="vps"
op="$( ( [ -f /etc/os-release ] && . /etc/os-release && printf '%s' "${PRETTY_NAME:-$NAME}" ) || cat /etc/redhat-release 2>/dev/null || uname -s )"
case "$(uname -m)" in
  arm64|aarch64) cpu="arm64" ;;
  amd64|x86_64)  cpu="amd64" ;;
  *) die "目前脚本不支持 $(uname -m) 架构（仅支持 amd64/x86_64 与 arm64/aarch64）" ;;
esac

# ==============================================================================
# 系统依赖安装（跨发行版兼容：apt / apk / dnf / yum / zypper / pacman）
# 修复原版在当前目录写入 sbx_update 及 Alpine 缺少 coreutils 等问题
# ==============================================================================

ensure_dependencies() {
  [ "$ACTION" = "del" ] || [ "$ACTION" = "list" ] || [ "$ACTION" = "status" ] || [ "$ACTION" = "auto-recover" ] && return 0
  local marker="${AGSBX_DIR}/.deps_installed"
  [ -f "$marker" ] && return 0
  if ! is_root; then
    touch "$marker" 2>/dev/null || true
    return 0
  fi
  log_info "正在检查并安装必要的系统运行依赖，请稍候……"
  if command -v apk >/dev/null 2>&1; then
    apk update >/dev/null 2>&1 || true
    apk add --no-cache bash coreutils busybox-extras gcompat libc6-compat iptables ip6tables openssl curl ca-certificates procps iproute2 >/dev/null 2>&1 || true
  elif command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    if command -v debconf-set-selections >/dev/null 2>&1; then
      printf 'iptables-persistent iptables-persistent/autosave_v4 boolean true\niptables-persistent iptables-persistent/autosave_v6 boolean true\n' | debconf-set-selections 2>/dev/null || true
    fi
    apt-get update -y >/dev/null 2>&1 || true
    apt-get install -y busybox coreutils util-linux procps iproute2 iptables iptables-persistent cron openssl curl ca-certificates >/dev/null 2>&1 || true
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y coreutils util-linux procps-ng iproute iptables cronie openssl curl ca-certificates busybox >/dev/null 2>&1 || true
  elif command -v yum >/dev/null 2>&1; then
    yum install -y coreutils util-linux procps-ng iproute iptables cronie openssl curl ca-certificates >/dev/null 2>&1 || true
  elif command -v pacman >/dev/null 2>&1; then
    pacman -Sy --noconfirm coreutils util-linux procps-ng iproute2 iptables cronie openssl curl ca-certificates >/dev/null 2>&1 || true
  fi
  touch "$marker" 2>/dev/null || true
}

ensure_dependencies

# ==============================================================================
# 网络栈探测与本地自注册 Cloudflare WARP 凭据生成
# 修复原版向未知第三方 warp.xijp.eu.org 禁用证书校验拉取私钥及共用硬编码私钥的重大安全隐患
# ==============================================================================

detect_public_ip() {
  local fam="$1" ip="" ep
  for ep in "https://icanhazip.com" "https://api64.ipify.org" "https://ip.sb" "https://checkip.amazonaws.com"; do
    ip="$(http_get "$ep" "$fam" 4 | tr -d ' \t\r\n')"
    if [ "$fam" = "4" ] && printf '%s' "$ip" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'; then
      printf '%s' "$ip"
      return 0
    elif [ "$fam" = "6" ] && printf '%s' "$ip" | grep -Eq '^[0-9a-fA-F:]+$' && [[ "$ip" == *:* ]]; then
      printf '%s' "$ip"
      return 0
    fi
  done
  return 1
}

v4v6() {
  v4="$(detect_public_ip 4 || true)"
  v6="$(detect_public_ip 6 || true)"
  v4dq=""
  v6dq=""
  if [ -n "$v4" ]; then
    v4dq="$(http_get "https://ip.fm" 4 4 | sed -n 's/.*Location: //p' | head -n1 | tr -d '\r\n' || true)"
  fi
  if [ -n "$v6" ]; then
    v6dq="$(http_get "https://ip.fm" 6 4 | sed -n 's/.*Location: //p' | head -n1 | tr -d '\r\n' || true)"
  fi
}

# 本地生成 WireGuard X25519 密钥对并直接向 Cloudflare 官方接口注册独立 WARP 账户
generate_wg_keypair() {
  local out priv="" pub=""
  if [ -x "${AGSBX_DIR}/sing-box" ]; then
    out="$("${AGSBX_DIR}/sing-box" generate wg-keypair 2>/dev/null || true)"
    priv="$(printf '%s\n' "$out" | awk -F': *' '/PrivateKey/{print $2}' | tr -d ' "\r\n')"
    pub="$(printf '%s\n' "$out" | awk -F': *' '/PublicKey/{print $2}' | tr -d ' "\r\n')"
  fi
  if { [ -z "$priv" ] || [ -z "$pub" ]; } && command -v wg >/dev/null 2>&1; then
    priv="$(wg genkey 2>/dev/null | tr -d ' \r\n')"
    [ -n "$priv" ] && pub="$(printf '%s' "$priv" | wg pubkey 2>/dev/null | tr -d ' \r\n')"
  fi
  if { [ -z "$priv" ] || [ -z "$pub" ]; } && command -v openssl >/dev/null 2>&1; then
    local pem
    pem="$(openssl genpkey -algorithm X25519 2>/dev/null || true)"
    if [ -n "$pem" ]; then
      priv="$(printf '%s\n' "$pem" | openssl pkey -outform DER 2>/dev/null | tail -c 32 | base64 | tr -d '\r\n')"
      pub="$(printf '%s\n' "$pem" | openssl pkey -pubout -outform DER 2>/dev/null | tail -c 32 | base64 | tr -d '\r\n')"
    fi
  fi
  if [ -n "$priv" ] && [ -n "$pub" ]; then
    printf '%s|%s' "$priv" "$pub"
    return 0
  fi
  return 1
}

ensure_warp_credentials() {
  local cache_file="${AGSBX_DIR}/warp_account.conf"
  if [ -s "$cache_file" ]; then
    # shellcheck disable=SC1090
    . "$cache_file"
    if [ -n "${pvk:-}" ] && [ -n "${wpv6:-}" ] && [ -n "${res:-}" ]; then
      return 0
    fi
  fi

  local kp priv pub reg_json cid hex b1 b2 b3
  kp="$(generate_wg_keypair || true)"
  if [ -n "$kp" ] && command -v curl >/dev/null 2>&1; then
    priv="${kp%%|*}"
    pub="${kp#*|}"
    local tos
    tos="$(date -u +%Y-%m-%dT%H:%M:%S.000Z 2>/dev/null || printf '2026-01-01T00:00:00.000Z')"
    reg_json="$(curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 6 --max-time 12 \
      -X POST 'https://api.cloudflareclient.com/v0a2158/reg' \
      -H 'Content-Type: application/json' \
      -H 'Accept: application/json' \
      -d "{\"key\":\"${pub}\",\"install_id\":\"\",\"fcm_token\":\"\",\"tos\":\"${tos}\",\"model\":\"PC\",\"serial_number\":\"$(rand_hex 6)\",\"locale\":\"en_US\"}" 2>/dev/null || true)"
    if [ -n "$reg_json" ]; then
      wpv6="$(printf '%s' "$reg_json" | grep -oE '"v6":"[0-9a-fA-F:]+"' | head -n1 | cut -d'"' -f4)"
      cid="$(printf '%s' "$reg_json" | grep -oE '"client_id":"[A-Za-z0-9+/=]+"' | head -n1 | cut -d'"' -f4)"
      if [ -n "$wpv6" ] && [ -n "$cid" ]; then
        hex="$(printf '%s' "$cid" | base64 -d 2>/dev/null | od -An -tu1 -N3 2>/dev/null | xargs)"
        set -- $hex
        b1="${1:-0}"; b2="${2:-0}"; b3="${3:-0}"
        pvk="$priv"
        res="[${b1}, ${b2}, ${b3}]"
        {
          printf 'pvk=%q\n' "$pvk"
          printf 'wpv6=%q\n' "$wpv6"
          printf 'res=%q\n' "$res"
        } > "$cache_file"
        chmod 600 "$cache_file"
        log_info "已通过 Cloudflare 官方接口在本地生成专属独立 WARP WireGuard 密钥"
        return 0
      fi
    fi
  fi

  log_warn "无法直连 Cloudflare 官方注册接口（可能当前网络受限），回退使用内置备用 WARP 参数"
  wpv6='2606:4700:110:8d8d:1845:c39f:2dd5:a03a'
  pvk='52cuYFgCJXp0LAq7+nWJIbCXXgU9eGggOc+Hlfz5u6A='
  res='[215, 69, 233]'
}

warpsx() {
  if [ -n "$name" ]; then
    sxname="${name}-"
    printf '%s\n' "$sxname" > "${AGSBX_DIR}/name"
    echo
    log_info "所有节点名称前缀：${name}"
  fi

  v4v6
  use_warp_xr=no
  use_warp_sb=no

  if printf '%s' "$v6" | grep -q '^2a09' || printf '%s' "$v4" | grep -q '^104\.28\.'; then
    s1outtag=direct; s2outtag=direct; x1outtag=direct; x2outtag=direct
    xip='"::/0", "0.0.0.0/0"'; sip='"::/0", "0.0.0.0/0"'
    echo
    log_info "检测到当前系统全局已处于 WARP 网络环境，自动跳过重复套用 WARP 出站"
  elif [ "${wap:-}" != "yes" ]; then
    s1outtag=direct; s2outtag=direct; x1outtag=direct; x2outtag=direct
    xip='"::/0", "0.0.0.0/0"'; sip='"::/0", "0.0.0.0/0"'
  else
    case "$warp" in
      ""|sx|xs) s1outtag=warp-out; s2outtag=warp-out; x1outtag=warp-out; x2outtag=warp-out; xip='"::/0", "0.0.0.0/0"'; sip='"::/0", "0.0.0.0/0"' ;;
      s )       s1outtag=warp-out; s2outtag=warp-out; x1outtag=direct;   x2outtag=direct;   xip='"::/0", "0.0.0.0/0"'; sip='"::/0", "0.0.0.0/0"' ;;
      s4)       s1outtag=warp-out; s2outtag=direct;   x1outtag=direct;   x2outtag=direct;   xip='"::/0", "0.0.0.0/0"'; sip='"0.0.0.0/0"' ;;
      s6)       s1outtag=warp-out; s2outtag=direct;   x1outtag=direct;   x2outtag=direct;   xip='"::/0", "0.0.0.0/0"'; sip='"::/0"' ;;
      x )       s1outtag=direct;   s2outtag=direct;   x1outtag=warp-out; x2outtag=warp-out; xip='"::/0", "0.0.0.0/0"'; sip='"::/0", "0.0.0.0/0"' ;;
      x4)       s1outtag=direct;   s2outtag=direct;   x1outtag=warp-out; x2outtag=direct;   xip='"0.0.0.0/0"';         sip='"::/0", "0.0.0.0/0"' ;;
      x6)       s1outtag=direct;   s2outtag=direct;   x1outtag=warp-out; x2outtag=direct;   xip='"::/0"';              sip='"::/0", "0.0.0.0/0"' ;;
      s4x4|x4s4) s1outtag=warp-out; s2outtag=direct;  x1outtag=warp-out; x2outtag=direct;   xip='"0.0.0.0/0"';         sip='"0.0.0.0/0"' ;;
      s4x6|x6s4) s1outtag=warp-out; s2outtag=direct;  x1outtag=warp-out; x2outtag=direct;   xip='"::/0"';              sip='"0.0.0.0/0"' ;;
      s6x4|x4s6) s1outtag=warp-out; s2outtag=direct;  x1outtag=warp-out; x2outtag=direct;   xip='"0.0.0.0/0"';         sip='"::/0"' ;;
      s6x6|x6s6) s1outtag=warp-out; s2outtag=direct;  x1outtag=warp-out; x2outtag=direct;   xip='"::/0"';              sip='"::/0"' ;;
      sx4|x4s)  s1outtag=warp-out; s2outtag=warp-out; x1outtag=warp-out; x2outtag=direct;   xip='"0.0.0.0/0"';         sip='"::/0", "0.0.0.0/0"' ;;
      sx6|x6s)  s1outtag=warp-out; s2outtag=warp-out; x1outtag=warp-out; x2outtag=direct;   xip='"::/0"';              sip='"::/0", "0.0.0.0/0"' ;;
      xs4|s4x)  s1outtag=warp-out; s2outtag=direct;   x1outtag=warp-out; x2outtag=warp-out; xip='"::/0", "0.0.0.0/0"'; sip='"0.0.0.0/0"' ;;
      xs6|s6x)  s1outtag=warp-out; s2outtag=direct;   x1outtag=warp-out; x2outtag=warp-out; xip='"::/0", "0.0.0.0/0"'; sip='"::/0"' ;;
      *)
        log_warn "未识别的 warp 组合参数 '${warp}'，回退为直连出站"
        s1outtag=direct; s2outtag=direct; x1outtag=direct; x2outtag=direct
        xip='"::/0", "0.0.0.0/0"'; sip='"::/0", "0.0.0.0/0"'
        ;;
    esac
  fi

  if [ "$x1outtag" = "warp-out" ] || [ "$x2outtag" = "warp-out" ]; then
    use_warp_xr=yes
  fi
  if [ "$s1outtag" = "warp-out" ] || [ "$s2outtag" = "warp-out" ]; then
    use_warp_sb=yes
  fi
  if [ "$use_warp_xr" = "yes" ] || [ "$use_warp_sb" = "yes" ]; then
    ensure_warp_credentials
  fi

  case "$warp" in
    *x4*) wxryx='ForceIPv4' ;;
    *x6*) wxryx='ForceIPv6' ;;
    *)    wxryx='ForceIPv6v4' ;;
  esac

  local v4_ok=false v6_ok=false
  [ -n "$v4" ] && v4_ok=true
  [ -n "$v6" ] && v6_ok=true

  if [ "$use_warp_sb" != "yes" ]; then
    if [ "$v4_ok" = true ] && [ "$v6_ok" = true ]; then
      sbyx='prefer_ipv4'
    elif [ "$v4_ok" = true ]; then
      sbyx='ipv4_only'
    elif [ "$v6_ok" = true ]; then
      sbyx='ipv6_only'
    else
      sbyx='prefer_ipv4'
    fi
  else
    if [ "$v4_ok" = true ] && [ "$v6_ok" = true ]; then
      case "$warp" in *s4*) sbyx='prefer_ipv4' ;; *) sbyx='prefer_ipv6' ;; esac
    elif [ "$v4_ok" = true ] && [ "$v6_ok" != true ]; then
      case "$warp" in *s4*|x) sbyx='ipv4_only' ;; *) sbyx='prefer_ipv6' ;; esac
    elif [ "$v4_ok" != true ] && [ "$v6_ok" = true ]; then
      case "$warp" in *s6*|x) sbyx='ipv6_only' ;; *) sbyx='prefer_ipv4' ;; esac
    else
      sbyx='prefer_ipv4'
    fi
  fi

  if [ "$v4_ok" = true ] && [ "$v6_ok" = true ]; then
    case "$warp" in *x4*) xryx='ForceIPv4v6' ;; *) xryx='ForceIPv6v4' ;; esac
  elif [ "$v4_ok" = true ] && [ "$v6_ok" != true ]; then
    case "$warp" in *x4*) xryx='ForceIPv4' ;; *x*) xryx='ForceIPv6v4' ;; *) xryx='ForceIPv4v6' ;; esac
  elif [ "$v4_ok" != true ] && [ "$v6_ok" = true ]; then
    case "$warp" in *x6*) xryx='ForceIPv6' ;; *x*) xryx='ForceIPv4v6' ;; *) xryx='ForceIPv6v4' ;; esac
  else
    xryx='ForceIPv4v6'
  fi

  if [ "$v6_ok" = true ]; then
    sendip="2606:4700:d0::a29f:c001"
    xendip="[2606:4700:d0::a29f:c001]"
  else
    sendip="162.159.192.1"
    xendip="162.159.192.1"
  fi
}

# ==============================================================================
# 三大内核下载、UUID 与证书处理
# ==============================================================================

upxray() {
  local url="${XRAY_RELEASE_BASE}/xray-${cpu}"
  log_info "正在下载并校验 Xray 内核 (${cpu})……"
  download_binary "$url" "${AGSBX_DIR}/xray" "version" || die "Xray 内核下载或校验失败，已保留原状态"
  local ve
  ver="$("${AGSBX_DIR}/xray" version 2>/dev/null | awk '/^Xray/{print $2}')"
  log_info "已安装 Xray 正式版内核：${ver}"
}

upsingbox() {
  local url="${SINGBOX_RELEASE_BASE}/sing-box-${cpu}"
  log_info "正在下载并校验 Sing-box 内核 (${cpu})……"
  download_binary "$url" "${AGSBX_DIR}/sing-box" "version" || die "Sing-box 内核下载或校验失败，已保留原状态"
  local ve
  ver="$("${AGSBX_DIR}/sing-box" version 2>/dev/null | awk '/version/{print $NF}')"
  log_info "已安装 Sing-box 正式版内核：${ver}"
}

upcloudflared() {
  local url="${CLOUDFLARED_RELEASE_BASE}/cloudflared-linux-${cpu}"
  log_info "正在下载并校验 Cloudflared-argo 最新正式版内核 (${cpu})……"
  download_binary "$url" "${AGSBX_DIR}/cloudflared" "version" || die "Cloudflared 内核下载或校验失败，已保留原状态"
  local ve
  ver="$("${AGSBX_DIR}/cloudflared" version 2>/dev/null | awk '{print $3}')"
  log_info "已安装 Cloudflared 正式版内核：${ver}"
}

insuuid() {
  if [ -z "$uuid" ] && [ ! -s "${AGSBX_DIR}/uuid" ]; then
    if [ -x "${AGSBX_DIR}/sing-box" ]; then
      uuid="$("${AGSBX_DIR}/sing-box" generate uuid)"
    elif [ -x "${AGSBX_DIR}/xray" ]; then
      uuid="$("${AGSBX_DIR}/xray" uuid)"
    elif [ -r /proc/sys/kernel/random/uuid ]; then
      uuid="$(cat /proc/sys/kernel/random/uuid)"
    else
      die "无法自动生成 UUID"
    fi
    printf '%s\n' "$uuid" > "${AGSBX_DIR}/uuid"
  elif [ -n "$uuid" ]; then
    printf '%s\n' "$uuid" > "${AGSBX_DIR}/uuid"
  fi
  uuid="$(tr -d '\r\n' < "${AGSBX_DIR}/uuid")"
  chmod 600 "${AGSBX_DIR}/uuid"
  log_info "UUID 密码：${uuid}"
}

# 查找可用 ACME 证书目录（修复原版硬编码 /root/ygkkkca 导致非 root 不可用的问题）
find_acme_ca_dir() {
  local d
  for d in "${AGSBX_CA_DIR:-}" "${HOME}/ygkkkca" "/root/ygkkkca"; do
    [ -n "$d" ] || continue
    if [ -s "${d}/private.key" ] && [ -s "${d}/cert.crt" ]; then
      printf '%s' "$d"
      return 0
    fi
  done
  return 1
}

ensure_tls_certificates() {
  # 生成符合现代 Go/Rust/Apple 标准、带 SAN (subjectAltName) 的 10 年期自签证书
  if [ ! -s "${AGSBX_DIR}/SHA256.txt" ] || [ ! -s "${AGSBX_DIR}/cert.crt" ] || [ ! -s "${AGSBX_DIR}/private.key" ]; then
    command -v openssl >/dev/null 2>&1 || die "缺少 openssl，无法生成本地自签名 TLS 证书"
    openssl ecparam -genkey -name prime256v1 -out "${AGSBX_DIR}/private.key" >/dev/null 2>&1
    openssl req -new -x509 -days 3650 -key "${AGSBX_DIR}/private.key" -out "${AGSBX_DIR}/cert.crt" \
      -subj "/CN=www.bing.com" \
      -addext "subjectAltName=DNS:www.bing.com,DNS:bing.com" >/dev/null 2>&1 \
      || openssl req -new -x509 -days 3650 -key "${AGSBX_DIR}/private.key" -out "${AGSBX_DIR}/cert.crt" -subj "/CN=www.bing.com" >/dev/null 2>&1
    chmod 600 "${AGSBX_DIR}/private.key" "${AGSBX_DIR}/cert.crt"
    local sha
    sha="$(openssl x509 -in "${AGSBX_DIR}/cert.crt" -outform DER | sha256sum | awk '{print $1}')"
    printf '%s\n' "$sha" > "${AGSBX_DIR}/SHA256.txt"
  fi

  local ca_dir=""
  ca_dir="$(find_acme_ca_dir || true)"
  if [ -n "$alns" ] && [ -z "$ca_dir" ]; then
    if [ -t 0 ]; then
      log_info "检测到开启 alns 且本地尚无证书，准备调用 acme-yg 脚本申请证书……"
      bash <(curl -fsSL --proto '=https' --tlsv1.2 https://raw.githubusercontent.com/yonggekkk/acme-yg/main/acme.sh) || true
      ca_dir="$(find_acme_ca_dir || true)"
    else
      log_warn "当前为非交互终端且未找到已有域名/IP证书（~/ygkkkca 或 /root/ygkkkca），自动回退为自签证书"
    fi
  fi

  echo
  if [ -n "$alns" ] && [ -n "$ca_dir" ]; then
    certificateHTA="${ca_dir}/cert.crt"
    keyHTA="${ca_dir}/private.key"
    printf '%s\n' "$ca_dir" > "${AGSBX_DIR}/ca_dir.log"
    log_info "HY2 / TUIC / Naive / AnyTLS / Xhttp-tls 将使用域名/IP 正式证书：${ca_dir}"
  else
    certificateHTA="${AGSBX_DIR}/cert.crt"
    keyHTA="${AGSBX_DIR}/private.key"
    rm -f "${AGSBX_DIR}/ca_dir.log"
    log_info "HY2 / TUIC / AnyTLS / Xhttp-tls 将使用带 SAN 指纹绑定的自签名证书"
  fi
}

# ==============================================================================
# Xray 与 Sing-box 配置构建与预校验
# ==============================================================================

installxray() {
  echo
  log_info "========= 启用 Xray 内核 ========="
  mkdir -p "${AGSBX_DIR}/xrk"
  chmod 700 "${AGSBX_DIR}/xrk"
  [ -x "${AGSBX_DIR}/xray" ] || upxray

  cat > "${AGSBX_DIR}/xr.json" <<EOF
{
  "log": {
    "loglevel": "warning"
  },
  "inbounds": [
EOF
  insuuid

  local j_uuid j_reym
  j_uuid="$(json_escape "$uuid")"

  if [ "${xhp:-}" = yes ] || [ "${vlp:-}" = yes ]; then
    [ -n "$ym_vl_re" ] || ym_vl_re="apple.com"
    printf '%s\n' "$ym_vl_re" > "${AGSBX_DIR}/ym_vl_re"
    log_info "Reality 握手域名：${ym_vl_re}"
    if [ ! -s "${AGSBX_DIR}/xrk/private_key" ] || [ ! -s "${AGSBX_DIR}/xrk/public_key" ]; then
      local key_pair private_key public_key short_id
      key_pair="$("${AGSBX_DIR}/xray" x25519)"
      # 兼容新旧版本 Xray x25519 输出格式（PrivateKey / Private key 与 Password / Public key）
      private_key="$(printf '%s\n' "$key_pair" | awk -F':' '/PrivateKey|Private key/ {print $2}' | tr -d ' \t\r\n')"
      public_key="$(printf '%s\n' "$key_pair" | awk -F':' '/Password|PublicKey|Public key/ {print $2}' | tr -d ' \t\r\n')"
      short_id="$(rand_hex 4)"
      printf '%s\n' "$private_key" > "${AGSBX_DIR}/xrk/private_key"
      printf '%s\n' "$public_key"  > "${AGSBX_DIR}/xrk/public_key"
      printf '%s\n' "$short_id"    > "${AGSBX_DIR}/xrk/short_id"
      chmod 600 "${AGSBX_DIR}/xrk/private_key" "${AGSBX_DIR}/xrk/public_key" "${AGSBX_DIR}/xrk/short_id"
    fi
    private_key_x="$(tr -d ' \r\n' < "${AGSBX_DIR}/xrk/private_key")"
    public_key_x="$(tr -d ' \r\n' < "${AGSBX_DIR}/xrk/public_key")"
    short_id_x="$(tr -d ' \r\n' < "${AGSBX_DIR}/xrk/short_id")"
  fi
  j_reym="$(json_escape "${ym_vl_re:-apple.com}")"

  if [ "${xhp:-}" = yes ] || [ "${vxp:-}" = yes ] || [ "${vwp:-}" = yes ] || [ "${vlp:-}" = yes ]; then
    if [ ! -s "${AGSBX_DIR}/xrk/dekey" ] || [ ! -s "${AGSBX_DIR}/xrk/enkey" ]; then
      local vlkey dekey enkey
      vlkey="$("${AGSBX_DIR}/xray" vlessenc)"
      dekey="$(printf '%s\n' "$vlkey" | awk -F'"' '/"decryption":/{val=$4; if (++c==2) {print val; exit}} END{if (c==1) print val}')"
      enkey="$(printf '%s\n' "$vlkey" | awk -F'"' '/"encryption":/{val=$4; if (++c==2) {print val; exit}} END{if (c==1) print val}')"
      [ -n "$dekey" ] && [ -n "$enkey" ] || die "Xray vlessenc 密钥生成失败，请升级 Xray 内核"
      printf '%s\n' "$dekey" > "${AGSBX_DIR}/xrk/dekey"
      printf '%s\n' "$enkey" > "${AGSBX_DIR}/xrk/enkey"
      chmod 600 "${AGSBX_DIR}/xrk/dekey" "${AGSBX_DIR}/xrk/enkey"
    fi
    dekey="$(tr -d '\r\n' < "${AGSBX_DIR}/xrk/dekey")"
    enkey="$(tr -d '\r\n' < "${AGSBX_DIR}/xrk/enkey")"
  fi

  local j_cert j_key
  j_cert="$(json_escape "$certificateHTA")"
  j_key="$(json_escape "$keyHTA")"

  if [ "${xhp:-}" = yes ]; then
    port_xh="$(resolve_port "$port_xh" "${AGSBX_DIR}/port_xh")"
    log_info "Vless-xhttp-reality-enc 端口：${port_xh}"
    cat >> "${AGSBX_DIR}/xr.json" <<EOF
    {
      "tag": "xhttp-reality",
      "listen": "::",
      "port": ${port_xh},
      "protocol": "vless",
      "settings": {
        "clients": [{ "id": "${j_uuid}", "flow": "xtls-rprx-vision" }],
        "decryption": "$(json_escape "$dekey")"
      },
      "streamSettings": {
        "network": "xhttp",
        "security": "reality",
        "realitySettings": {
          "fingerprint": "chrome",
          "target": "${j_reym}:443",
          "serverNames": ["${j_reym}"],
          "privateKey": "$(json_escape "$private_key_x")",
          "shortIds": ["$(json_escape "$short_id_x")"]
        },
        "xhttpSettings": {
          "host": "",
          "path": "/${j_uuid}-xh",
          "mode": "auto"
        }
      },
      "sniffing": {
        "enabled": true,
        "destOverride": ["http", "tls", "quic"],
        "metadataOnly": false
      }
    },
EOF
  fi

  if [ "${vxp:-}" = yes ]; then
    port_vx="$(resolve_port "$port_vx" "${AGSBX_DIR}/port_vx")"
    log_info "Vless-xhttp-enc 端口：${port_vx}"
    if [ -n "$cdnym" ]; then
      printf '%s\n' "$cdnym" > "${AGSBX_DIR}/cdnym"
      log_info "80 系 CDN / 回源 CDN Host 域名：${cdnym}"
    fi
    cat >> "${AGSBX_DIR}/xr.json" <<EOF
    {
      "tag": "vless-xhttp",
      "listen": "::",
      "port": ${port_vx},
      "protocol": "vless",
      "settings": {
        "clients": [{ "id": "${j_uuid}", "flow": "xtls-rprx-vision" }],
        "decryption": "$(json_escape "$dekey")"
      },
      "streamSettings": {
        "network": "xhttp",
        "xhttpSettings": {
          "host": "",
          "path": "/${j_uuid}-vx",
          "mode": "auto"
        }
      },
      "sniffing": {
        "enabled": true,
        "destOverride": ["http", "tls", "quic"],
        "metadataOnly": false
      }
    },
EOF
  fi

  if [ "${xupt_on:-}" = yes ]; then
    port_xu="$(resolve_port "$port_xu" "${AGSBX_DIR}/port_xu")"
    log_info "Vless-xhttp-tls-UDP 端口：${port_xu}"
    cat >> "${AGSBX_DIR}/xr.json" <<EOF
    {
      "tag": "xhttp-h3",
      "listen": "::",
      "port": ${port_xu},
      "protocol": "vless",
      "settings": {
        "clients": [{ "id": "${j_uuid}", "flow": "" }],
        "decryption": "none"
      },
      "streamSettings": {
        "network": "xhttp",
        "security": "tls",
        "xhttpSettings": {
          "mode": "auto",
          "path": "/${j_uuid}-xu"
        },
        "tlsSettings": {
          "alpn": ["h3"],
          "certificates": [{ "certificateFile": "${j_cert}", "keyFile": "${j_key}" }]
        }
      },
      "sniffing": {
        "enabled": true,
        "destOverride": ["http", "tls", "quic"],
        "metadataOnly": false
      }
    },
EOF
  fi

  if [ "${xcpt_on:-}" = yes ]; then
    port_xc="$(resolve_port "$port_xc" "${AGSBX_DIR}/port_xc")"
    log_info "Vless-xhttp-tls-TCP/UDP 端口：${port_xc}"
    cat >> "${AGSBX_DIR}/xr.json" <<EOF
    {
      "tag": "xhttp-h23",
      "listen": "::",
      "port": ${port_xc},
      "protocol": "vless",
      "settings": {
        "clients": [{ "id": "${j_uuid}", "flow": "" }],
        "decryption": "none"
      },
      "streamSettings": {
        "network": "xhttp",
        "security": "tls",
        "xhttpSettings": {
          "mode": "auto",
          "path": "/${j_uuid}-xc"
        },
        "tlsSettings": {
          "alpn": ["h2", "http/1.1"],
          "certificates": [{ "certificateFile": "${j_cert}", "keyFile": "${j_key}" }]
        }
      },
      "sniffing": {
        "enabled": true,
        "destOverride": ["http", "tls", "quic"],
        "metadataOnly": false
      }
    },
EOF
  fi

  if [ "${vwp:-}" = yes ]; then
    port_vw="$(resolve_port "$port_vw" "${AGSBX_DIR}/port_vw")"
    log_info "Vless-ws-enc 端口：${port_vw}"
    if [ -n "$cdnym" ]; then
      printf '%s\n' "$cdnym" > "${AGSBX_DIR}/cdnym"
      log_info "80 系 CDN / 回源 CDN Host 域名：${cdnym}"
    fi
    cat >> "${AGSBX_DIR}/xr.json" <<EOF
    {
      "tag": "vless-ws",
      "listen": "::",
      "port": ${port_vw},
      "protocol": "vless",
      "settings": {
        "clients": [{ "id": "${j_uuid}", "flow": "xtls-rprx-vision" }],
        "decryption": "$(json_escape "$dekey")"
      },
      "streamSettings": {
        "network": "ws",
        "wsSettings": {
          "path": "/${j_uuid}-vw"
        }
      },
      "sniffing": {
        "enabled": true,
        "destOverride": ["http", "tls", "quic"],
        "metadataOnly": false
      }
    },
EOF
  fi

  if [ "${vlp:-}" = yes ]; then
    port_vl_re="$(resolve_port "$port_vl_re" "${AGSBX_DIR}/port_vl_re")"
    log_info "Vless-tcp-reality-enc 端口：${port_vl_re}"
    cat >> "${AGSBX_DIR}/xr.json" <<EOF
    {
      "tag": "reality-vision",
      "listen": "::",
      "port": ${port_vl_re},
      "protocol": "vless",
      "settings": {
        "clients": [{ "id": "${j_uuid}", "flow": "xtls-rprx-vision" }],
        "decryption": "$(json_escape "$dekey")"
      },
      "streamSettings": {
        "network": "tcp",
        "security": "reality",
        "realitySettings": {
          "fingerprint": "chrome",
          "dest": "${j_reym}:443",
          "serverNames": ["${j_reym}"],
          "privateKey": "$(json_escape "$private_key_x")",
          "shortIds": ["$(json_escape "$short_id_x")"]
        }
      },
      "sniffing": {
        "enabled": true,
        "destOverride": ["http", "tls", "quic"],
        "metadataOnly": false
      }
    },
EOF
  fi
}

installsb() {
  echo
  log_info "========= 启用 Sing-box 内核 ========="
  [ -x "${AGSBX_DIR}/sing-box" ] || upsingbox

  local sb_inbound_count=0
  cat > "${AGSBX_DIR}/sb.json" <<EOF
{
  "log": {
    "disabled": false,
    "level": "warn",
    "timestamp": true
  },
  "inbounds": [
EOF
  insuuid

  local j_uuid j_cert j_key ca_di
  j_uuid="$(json_escape "$uuid")"
  j_cert="$(json_escape "$certificateHTA")"
  j_key="$(json_escape "$keyHTA")"
  ca_dir="$(find_acme_ca_dir || true)"

  if [ "${nvp:-}" = yes ]; then
    if [ -n "$ca_dir" ]; then
      port_nv="$(resolve_port "$port_nv" "${AGSBX_DIR}/port_nv")"
      log_info "Naiveproxy 端口：${port_nv}"
      sb_inbound_count=$(( sb_inbound_count + 1 ))
      cat >> "${AGSBX_DIR}/sb.json" <<EOF
    {
      "type": "naive",
      "tag": "naive-sb",
      "listen": "::",
      "listen_port": ${port_nv},
      "users": [{ "username": "${j_uuid}", "password": "${j_uuid}" }],
      "tls": {
        "enabled": true,
        "certificate_path": "$(json_escape "${ca_dir}/cert.crt")",
        "key_path": "$(json_escape "${ca_dir}/private.key")"
      }
    },
EOF
    else
      log_warn "Naiveproxy 必须配合有效域名/IP 证书（ygkkkca）使用！未检测到证书，已跳过 Naiveproxy 入站"
    fi
  fi

  if [ "${tup:-}" = yes ]; then
    port_tu="$(resolve_port "$port_tu" "${AGSBX_DIR}/port_tu")"
    log_info "Tuic 端口：${port_tu}"
    sb_inbound_count=$(( sb_inbound_count + 1 ))
    cat >> "${AGSBX_DIR}/sb.json" <<EOF
    {
      "type": "tuic",
      "tag": "tuic5-sb",
      "listen": "::",
      "listen_port": ${port_tu},
      "users": [{ "uuid": "${j_uuid}", "password": "${j_uuid}" }],
      "congestion_control": "bbr",
      "tls": {
        "enabled": true,
        "alpn": ["h3"],
        "certificate_path": "${j_cert}",
        "key_path": "${j_key}"
      }
    },
EOF
  fi

  if [ "${anp:-}" = yes ]; then
    port_an="$(resolve_port "$port_an" "${AGSBX_DIR}/port_an")"
    log_info "AnyTLS 端口：${port_an}"
    sb_inbound_count=$(( sb_inbound_count + 1 ))
    cat >> "${AGSBX_DIR}/sb.json" <<EOF
    {
      "type": "anytls",
      "tag": "anytls-sb",
      "listen": "::",
      "listen_port": ${port_an},
      "users": [{ "password": "${j_uuid}" }],
      "padding_scheme": [],
      "tls": {
        "enabled": true,
        "certificate_path": "${j_cert}",
        "key_path": "${j_key}"
      }
    },
EOF
  fi

  if [ "${arp:-}" = yes ]; then
    [ -n "$ym_vl_re" ] || ym_vl_re="apple.com"
    printf '%s\n' "$ym_vl_re" > "${AGSBX_DIR}/ym_vl_re"
    log_info "Reality 握手域名：${ym_vl_re}"
    mkdir -p "${AGSBX_DIR}/sbk"
    chmod 700 "${AGSBX_DIR}/sbk"
    if [ ! -s "${AGSBX_DIR}/sbk/private_key" ] || [ ! -s "${AGSBX_DIR}/sbk/public_key" ]; then
      local key_pair private_key public_key short_id
      key_pair="$("${AGSBX_DIR}/sing-box" generate reality-keypair)"
      private_key="$(printf '%s\n' "$key_pair" | awk -F': *' '/PrivateKey/ {print $2}' | tr -d ' "\t\r\n')"
      public_key="$(printf '%s\n' "$key_pair" | awk -F': *' '/PublicKey/ {print $2}' | tr -d ' "\t\r\n')"
      short_id="$(rand_hex 4)"
      printf '%s\n' "$private_key" > "${AGSBX_DIR}/sbk/private_key"
      printf '%s\n' "$public_key"  > "${AGSBX_DIR}/sbk/public_key"
      printf '%s\n' "$short_id"    > "${AGSBX_DIR}/sbk/short_id"
      chmod 600 "${AGSBX_DIR}/sbk/private_key" "${AGSBX_DIR}/sbk/public_key" "${AGSBX_DIR}/sbk/short_id"
    fi
    private_key_s="$(tr -d ' \r\n' < "${AGSBX_DIR}/sbk/private_key")"
    public_key_s="$(tr -d ' \r\n' < "${AGSBX_DIR}/sbk/public_key")"
    short_id_s="$(tr -d ' \r\n' < "${AGSBX_DIR}/sbk/short_id")"
    port_ar="$(resolve_port "$port_ar" "${AGSBX_DIR}/port_ar")"
    log_info "Any-Reality 端口：${port_ar}"
    sb_inbound_count=$(( sb_inbound_count + 1 ))
    cat >> "${AGSBX_DIR}/sb.json" <<EOF
    {
      "type": "anytls",
      "tag": "anyreality-sb",
      "listen": "::",
      "listen_port": ${port_ar},
      "users": [{ "password": "${j_uuid}" }],
      "padding_scheme": [],
      "tls": {
        "enabled": true,
        "server_name": "$(json_escape "$ym_vl_re")",
        "reality": {
          "enabled": true,
          "handshake": {
            "server": "$(json_escape "$ym_vl_re")",
            "server_port": 443
          },
          "private_key": "$(json_escape "$private_key_s")",
          "short_id": ["$(json_escape "$short_id_s")"]
        }
      }
    },
EOF
  fi

  if [ "${ssp:-}" = yes ]; then
    if [ ! -s "${AGSBX_DIR}/sskey" ]; then
      sskey="$("${AGSBX_DIR}/sing-box" generate rand 16 --base64 | tr -d '\r\n')"
      printf '%s\n' "$sskey" > "${AGSBX_DIR}/sskey"
      chmod 600 "${AGSBX_DIR}/sskey"
    fi
    sskey="$(tr -d '\r\n' < "${AGSBX_DIR}/sskey")"
    port_ss="$(resolve_port "$port_ss" "${AGSBX_DIR}/port_ss")"
    log_info "Shadowsocks-2022 端口：${port_ss}"
    sb_inbound_count=$(( sb_inbound_count + 1 ))
    cat >> "${AGSBX_DIR}/sb.json" <<EOF
    {
      "type": "shadowsocks",
      "tag": "ss-2022",
      "listen": "::",
      "listen_port": ${port_ss},
      "method": "2022-blake3-aes-128-gcm",
      "password": "$(json_escape "$sskey")"
    },
EOF
  fi

  if [ "${snp:-}" = yes ]; then
    port_sn="$(resolve_port "$port_sn" "${AGSBX_DIR}/port_sn")"
    log_info "Snell-V6 端口：${port_sn}"
    sb_inbound_count=$(( sb_inbound_count + 1 ))
    cat >> "${AGSBX_DIR}/sb.json" <<EOF
    {
      "type": "snell",
      "tag": "snellv",
      "listen": "::",
      "listen_port": ${port_sn},
      "version": 6,
      "psk": "${j_uuid}",
      "mode": "default"
    },
EOF
  fi

  if [ "${hyp:-}" = yes ]; then
    port_hy2="$(resolve_port "$port_hy2" "${AGSBX_DIR}/port_hy2")"
    log_info "Hysteria2 端口：${port_hy2}"
    sb_inbound_count=$(( sb_inbound_count + 1 ))
    cat >> "${AGSBX_DIR}/sb.json" <<EOF
    {
      "type": "hysteria2",
      "tag": "hy2-sb",
      "listen": "::",
      "listen_port": ${port_hy2},
      "users": [{ "password": "${j_uuid}" }],
      "ignore_client_bandwidth": false,
      "tls": {
        "enabled": true,
        "alpn": ["h3"],
        "certificate_path": "${j_cert}",
        "key_path": "${j_key}"
      }
    },
EOF
  fi

  if [ "${vmp:-}" = yes ]; then
    port_vm_ws="$(resolve_port "$port_vm_ws" "${AGSBX_DIR}/port_vm_ws")"
    log_info "Vmess-ws 端口：${port_vm_ws}"
    if [ -n "$cdnym" ]; then
      printf '%s\n' "$cdnym" > "${AGSBX_DIR}/cdnym"
      log_info "80 系 CDN / 回源 CDN Host 域名：${cdnym}"
    fi
    sb_inbound_count=$(( sb_inbound_count + 1 ))
    cat >> "${AGSBX_DIR}/sb.json" <<EOF
    {
      "type": "vmess",
      "tag": "vmess-sb",
      "listen": "::",
      "listen_port": ${port_vm_ws},
      "users": [{ "uuid": "${j_uuid}", "alterId": 0 }],
      "transport": {
        "type": "ws",
        "path": "/${j_uuid}-vm",
        "max_early_data": 2048,
        "early_data_header_name": "Sec-WebSocket-Protocol"
      }
    },
EOF
  fi

  if [ "${sop:-}" = yes ]; then
    port_so="$(resolve_port "$port_so" "${AGSBX_DIR}/port_so")"
    log_info "Socks5 端口：${port_so}"
    sb_inbound_count=$(( sb_inbound_count + 1 ))
    cat >> "${AGSBX_DIR}/sb.json" <<EOF
    {
      "tag": "socks5-sb",
      "type": "socks",
      "listen": "::",
      "listen_port": ${port_so},
      "users": [{ "username": "${j_uuid}", "password": "${j_uuid}" }]
    },
EOF
  fi

  if [ "$sb_inbound_count" -eq 0 ]; then
    rm -f "${AGSBX_DIR}/sb.json"
    log_warn "Sing-box 未生成任何有效入站（如仅启用了缺少证书的 Naiveproxy），已跳过启动 Sing-box"
  fi
}

# 启动与服务注册（修复原版硬编码 /root/agsbx 与非 root 误用 systemctl 的严重 Bug）
start_xray_service() {
  [ -s "${AGSBX_DIR}/xr.json" ] || return 0
  "${AGSBX_DIR}/xray" run -test -c "${AGSBX_DIR}/xr.json" >/dev/null 2>&1 \
    || die "Xray 配置文件校验未通过 (${AGSBX_DIR}/xr.json)，请检查参数设置！"

  if has_systemd; then
    cat > /etc/systemd/system/xr.service <<EOF
[Unit]
Description=ArgoSBX Xray Service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
NoNewPrivileges=yes
TimeoutStartSec=0
ExecStart=${AGSBX_DIR}/xray run -c ${AGSBX_DIR}/xr.json
Restart=on-failure
RestartSec=5s
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF
    chmod 644 /etc/systemd/system/xr.service
    systemctl daemon-reload >/dev/null 2>&1
    systemctl enable xr >/dev/null 2>&1
    systemctl restart xr >/dev/null 2>&1
  elif has_openrc; then
    cat > /etc/init.d/xray <<EOF
#!/sbin/openrc-run
description="ArgoSBX Xray Service"
command="${AGSBX_DIR}/xray"
command_args="run -c ${AGSBX_DIR}/xr.json"
pidfile="/run/xray.pid"
command_background="yes"
depend() {
  need net
}
EOF
    chmod 755 /etc/init.d/xray
    rc-update add xray default >/dev/null 2>&1
    rc-service xray restart >/dev/null 2>&1
  else
    stop_binary "${AGSBX_DIR}/xray" "${AGSBX_DIR}/xray.pid"
    nohup "${AGSBX_DIR}/xray" run -c "${AGSBX_DIR}/xr.json" >/dev/null 2>&1 &
    printf '%s\n' "$!" > "${AGSBX_DIR}/xray.pid"
  fi
}

start_sb_service() {
  [ -s "${AGSBX_DIR}/sb.json" ] || return 0
  "${AGSBX_DIR}/sing-box" check -c "${AGSBX_DIR}/sb.json" >/dev/null 2>&1 \
    || die "Sing-box 配置文件校验未通过 (${AGSBX_DIR}/sb.json)，请检查参数设置！"

  if has_systemd; then
    cat > /etc/systemd/system/sb.service <<EOF
[Unit]
Description=ArgoSBX Sing-box Service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
NoNewPrivileges=yes
TimeoutStartSec=0
ExecStart=${AGSBX_DIR}/sing-box run -c ${AGSBX_DIR}/sb.json
Restart=on-failure
RestartSec=5s
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF
    chmod 644 /etc/systemd/system/sb.service
    systemctl daemon-reload >/dev/null 2>&1
    systemctl enable sb >/dev/null 2>&1
    systemctl restart sb >/dev/null 2>&1
  elif has_openrc; then
    cat > /etc/init.d/sing-box <<EOF
#!/sbin/openrc-run
description="ArgoSBX Sing-box Service"
command="${AGSBX_DIR}/sing-box"
command_args="run -c ${AGSBX_DIR}/sb.json"
pidfile="/run/sing-box.pid"
command_background="yes"
depend() {
  need net
}
EOF
    chmod 755 /etc/init.d/sing-box
    rc-update add sing-box default >/dev/null 2>&1
    rc-service sing-box restart >/dev/null 2>&1
  else
    stop_binary "${AGSBX_DIR}/sing-box" "${AGSBX_DIR}/sing-box.pid"
    nohup "${AGSBX_DIR}/sing-box" run -c "${AGSBX_DIR}/sb.json" >/dev/null 2>&1 &
    printf '%s\n' "$!" > "${AGSBX_DIR}/sing-box.pid"
  fi
}

xrsbout() {
  if [ -s "${AGSBX_DIR}/xr.json" ]; then
    sed -i '${s/,[[:space:]]*$//}' "${AGSBX_DIR}/xr.json"
    if [ "${use_warp_xr:-no}" = "yes" ]; then
      cat >> "${AGSBX_DIR}/xr.json" <<EOF
  ],
  "outbounds": [
    {
      "protocol": "freedom",
      "tag": "direct",
      "streamSettings": { "sockopt": { "domainStrategy": "${xryx}" } }
    },
    {
      "tag": "x-warp-out",
      "protocol": "wireguard",
      "settings": {
        "secretKey": "$(json_escape "$pvk")",
        "address": ["172.16.0.2/32", "$(json_escape "$wpv6")/128"],
        "peers": [
          {
            "publicKey": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
            "allowedIPs": ["0.0.0.0/0", "::/0"],
            "endpoint": "${xendip}:2408"
          }
        ],
        "noKernelTun": true,
        "reserved": ${res}
      }
    },
    {
      "tag": "warp-out",
      "protocol": "freedom",
      "streamSettings": {
        "sockopt": {
          "domainStrategy": "${wxryx}",
          "dialerProxy": "x-warp-out"
        }
      }
    }
  ],
  "routing": {
    "domainStrategy": "IPOnDemand",
    "rules": [
      { "type": "field", "ip": [ ${xip} ], "network": "tcp,udp", "outboundTag": "${x1outtag}" },
      { "type": "field", "network": "tcp,udp", "outboundTag": "${x2outtag}" }
    ]
  }
}
EOF
    else
      # 未启用 Xray WARP 时不挂载无用 WireGuard 出站，消除后台无效握手与报错
      cat >> "${AGSBX_DIR}/xr.json" <<EOF
  ],
  "outbounds": [
    {
      "protocol": "freedom",
      "tag": "direct",
      "streamSettings": { "sockopt": { "domainStrategy": "${xryx}" } }
    }
  ]
}
EOF
    fi
    chmod 600 "${AGSBX_DIR}/xr.json"
    start_xray_service
  fi

  if [ -s "${AGSBX_DIR}/sb.json" ]; then
    sed -i '${s/,[[:space:]]*$//}' "${AGSBX_DIR}/sb.json"
    if [ "${use_warp_sb:-no}" = "yes" ]; then
      cat >> "${AGSBX_DIR}/sb.json" <<EOF
  ],
  "outbounds": [
    { "type": "direct", "tag": "direct" }
  ],
  "endpoints": [
    {
      "type": "wireguard",
      "tag": "warp-out",
      "address": ["172.16.0.2/32", "$(json_escape "$wpv6")/128"],
      "private_key": "$(json_escape "$pvk")",
      "peers": [
        {
          "address": "${sendip}",
          "port": 2408,
          "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
          "allowed_ips": ["0.0.0.0/0", "::/0"],
          "reserved": ${res}
        }
      ]
    }
  ],
  "route": {
    "rules": [
      { "action": "sniff" },
      { "action": "resolve", "strategy": "${sbyx}" },
      { "ip_cidr": [ ${sip} ], "outbound": "${s1outtag}" }
    ],
    "final": "${s2outtag}"
  }
}
EOF
    else
      cat >> "${AGSBX_DIR}/sb.json" <<EOF
  ],
  "outbounds": [
    { "type": "direct", "tag": "direct" }
  ],
  "route": {
    "rules": [
      { "action": "sniff" },
      { "action": "resolve", "strategy": "${sbyx}" }
    ],
    "final": "direct"
  }
}
EOF
    fi
    chmod 600 "${AGSBX_DIR}/sb.json"
    start_sb_service
  fi
}

# ==============================================================================
# Cloudflared Argo 隧道管理（隐藏进程命令行 Token，支持临时/固定隧道与崩溃自愈）
# ==============================================================================

start_argo_service() {
  [ -s "${AGSBX_DIR}/run-argo.sh" ] || return 0
  if has_systemd; then
    cat > /etc/systemd/system/argo.service <<EOF
[Unit]
Description=ArgoSBX Cloudflared Tunnel Service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
NoNewPrivileges=yes
TimeoutStartSec=0
ExecStart=${AGSBX_DIR}/run-argo.sh
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
EOF
    chmod 644 /etc/systemd/system/argo.service
    systemctl daemon-reload >/dev/null 2>&1
    systemctl enable argo >/dev/null 2>&1
    systemctl restart argo >/dev/null 2>&1
  elif has_openrc; then
    cat > /etc/init.d/argo <<EOF
#!/sbin/openrc-run
description="ArgoSBX Cloudflared Tunnel Service"
command="${AGSBX_DIR}/run-argo.sh"
pidfile="/run/argo.pid"
command_background="yes"
depend() {
  need net
}
EOF
    chmod 755 /etc/init.d/argo
    rc-update add argo default >/dev/null 2>&1
    rc-service argo restart >/dev/null 2>&1
  else
    stop_binary "${AGSBX_DIR}/cloudflared" "${AGSBX_DIR}/argo.pid"
    nohup "${AGSBX_DIR}/run-argo.sh" >/dev/null 2>&1 &
    printf '%s\n' "$!" > "${AGSBX_DIR}/argo.pid"
  fi
}

extract_trycloudflare_domain() {
  [ -s "${AGSBX_DIR}/argo.log" ] || return 1
  grep -aoE 'https://[a-zA-Z0-9-]+\.trycloudflare\.com' "${AGSBX_DIR}/argo.log" 2>/dev/null \
    | grep -v 'api\.trycloudflare\.com' \
    | head -n1 \
    | sed 's|^https://||'
}

setup_argo_tunnel() {
  [ -n "$argo" ] && [ "${vmag:-}" = "yes" ] || return 0
  echo
  log_info "========= 启用 Cloudflared-argo 内核 ========="
  [ -x "${AGSBX_DIR}/cloudflared" ] || upcloudflared

  local cftupr argoport argoname
  cftupr="$([ -n "$agqc" ] && printf 'quic' || printf 'http2')"
  printf '%s\n' "$cftupr" > "${AGSBX_DIR}/cftupr.log"

  case "$argo" in
    vmpt) argoport="$(tr -d ' \r\n' < "${AGSBX_DIR}/port_vm_ws")"; printf 'Vmess\n'  > "${AGSBX_DIR}/vlvm" ;;
    vwpt) argoport="$(tr -d ' \r\n' < "${AGSBX_DIR}/port_vw")";    printf 'Vless\n'  > "${AGSBX_DIR}/vlvm" ;;
    vxpt) argoport="$(tr -d ' \r\n' < "${AGSBX_DIR}/port_vx")";    printf 'Vlessx\n' > "${AGSBX_DIR}/vlvm" ;;
  esac
  printf '%s\n' "$argoport" > "${AGSBX_DIR}/argoport.log"

  if [ -n "$ARGO_DOMAIN" ] && [ -n "$ARGO_AUTH" ]; then
    argoname="固定"
    printf '%s\n' "$ARGO_DOMAIN" > "${AGSBX_DIR}/sbargoym.log"
    # 通过 0600 环境变量文件传递 TUNNEL_TOKEN，防止 ps aux 泄露固定隧道密钥！
    printf 'TUNNEL_TOKEN=%q\n' "$ARGO_AUTH" > "${AGSBX_DIR}/argo.env"
    chmod 600 "${AGSBX_DIR}/argo.env" "${AGSBX_DIR}/sbargoym.log"
    cat > "${AGSBX_DIR}/run-argo.sh" <<EOF
#!/usr/bin/env bash
. "${AGSBX_DIR}/argo.env"
export TUNNEL_TOKEN
exec "${AGSBX_DIR}/cloudflared" tunnel --no-autoupdate --edge-ip-version auto --protocol "${cftupr}" run
EOF
  else
    if [ "$argo" = "vxpt" ]; then
      log_warn "Vless-xhttp-enc (vxpt) 官方建议配合 Argo 固定隧道使用；当前未提供 agn/agk，将尝试申请临时隧道"
    fi
    argoname="临时"
    rm -f "${AGSBX_DIR}/sbargoym.log" "${AGSBX_DIR}/argo.env" "${AGSBX_DIR}/argo.log"
    cat > "${AGSBX_DIR}/run-argo.sh" <<EOF
#!/usr/bin/env bash
exec "${AGSBX_DIR}/cloudflared" tunnel --url "http://127.0.0.1:${argoport}" --edge-ip-version auto --no-autoupdate --protocol "${cftupr}" > "${AGSBX_DIR}/argo.log" 2>&1
EOF
  fi
  chmod 700 "${AGSBX_DIR}/run-argo.sh"
  start_argo_service

  log_info "正在申请并连接 Argo ${argoname}隧道……"
  local argodomain="" waited=0
  if [ -n "$ARGO_DOMAIN" ] && [ -n "$ARGO_AUTH" ]; then
    sleep 3
    argodomain="$ARGO_DOMAIN"
  else
    # 轮询提取 trycloudflare.com 域名（修复原版固定 sleep 15 + NR==2 行号错位导致提取失败的问题）
    while [ "$waited" -lt 25 ]; do
      argodomain="$(extract_trycloudflare_domain || true)"
      [ -n "$argodomain" ] && break
      sleep 1
      waited=$(( waited + 1 ))
    done
  fi

  if [ -n "$argodomain" ]; then
    log_info "Argo ${argoname}隧道连接就绪：${argodomain}"
  else
    log_warn "Argo ${argoname}隧道暂未获取到域名（可能网络较慢），稍后可执行 agsbx list 重新刷新查看"
  fi
}

# ==============================================================================
# 本地快捷脚本安装（保持自身加固版本，绝不被原版未修复远程脚本覆盖！）
# ==============================================================================

install_self_cli() {
  mkdir -p "${BIN_DIR}"
  local src="${BASH_SOURCE[0]:-}"
  if [ -n "$src" ] && [ -f "$src" ] && [ -r "$src" ]; then
    if [ "$(readlink -f "$src" 2>/dev/null || printf '%s' "$src")" != "$(readlink -f "$SCRIPT_PATH" 2>/dev/null || printf '%s' "$SCRIPT_PATH")" ]; then
      cp -f "$src" "$SCRIPT_PATH"
    fi
    chmod 700 "$SCRIPT_PATH"
  elif [ -n "$AGSBX_SCRIPT_URL" ]; then
    http_get "$AGSBX_SCRIPT_URL" "" 20 > "${SCRIPT_PATH}.tmp" && mv -f "${SCRIPT_PATH}.tmp" "$SCRIPT_PATH" && chmod 700 "$SCRIPT_PATH" || rm -f "${SCRIPT_PATH}.tmp"
  fi
}

ins() {
  local need_xr=no need_sb=no
  if [ "${xhp:-}" = yes ] || [ "${vlp:-}" = yes ] || [ "${vxp:-}" = yes ] || [ "${vwp:-}" = yes ] || [ "${xupt_on:-}" = yes ] || [ "${xcpt_on:-}" = yes ]; then
    need_xr=yes
  fi
  if [ "${nvp:-}" = yes ] || [ "${tup:-}" = yes ] || [ "${anp:-}" = yes ] || [ "${arp:-}" = yes ] || [ "${ssp:-}" = yes ] || [ "${snp:-}" = yes ] || [ "${sop:-}" = yes ] || [ "${vmp:-}" = yes ] || [ "${hyp:-}" = yes ]; then
    need_sb=yes
  fi

  [ "$need_sb" = "yes" ] && installsb
  [ "$need_xr" = "yes" ] && installxray

  if [ ! -s "${AGSBX_DIR}/xr.json" ] && [ ! -s "${AGSBX_DIR}/sb.json" ]; then
    die "没有任何有效协议配置生成（例如仅勾选了缺少证书的 Naiveproxy），安装中止！"
  fi

  warpsx
  xrsbout
  setup_argo_tunnel

  # 按需开放本次绑定的协议端口（不动原有防火墙策略）
  [ -n "$oap" ] && open_service_ports

  sleep 2
  echo
  if is_bin_running "${AGSBX_DIR}/sing-box" || is_bin_running "${AGSBX_DIR}/xray"; then
    install_self_cli
    install_bashrc_hook
    update_crontab_entries "install"
    log_info "Argosbx 脚本核心进程启动成功，部署完成！"
  else
    die "Argosbx 内核进程未能正常保持运行，请检查端口占用或系统日志！"
  fi

  # 修复原版 cfip 只填 1 个优选域名时 cdnip2 为空导致 80 端口与 UDP-CDN 节点损坏的漏洞
  if [ -n "$cfip" ]; then
    set -- $cfip
    cdnip1="$1"
    cdnip2="${2:-$1}"
    valid_host "$cdnip1" || die "无效的优选 IP/域名 cfip：${cdnip1}"
    valid_host "$cdnip2" || die "无效的优选 IP/域名 cfip：${cdnip2}"
  else
    cdnip1="www.shopify.com"
    cdnip2="icook.tw"
  fi
  printf '%s\n' "$cdnip1" > "${AGSBX_DIR}/cdnip1"
  printf '%s\n' "$cdnip2" > "${AGSBX_DIR}/cdnip2"
}

# ==============================================================================
# 本地订阅服务管理（支持 systemd / OpenRC / nohup，修复 rm -rf 穿越与空变量删库漏洞）
# ==============================================================================

setup_subscription_server() {
  [ -n "$sub" ] || return 0
  local subtoken subport old_token=""
  if [ -z "$subid" ]; then
    subtoken="$(tr -d ' \r\n' < "${AGSBX_DIR}/uuid")"
  else
    subtoken="$subid"
  fi
  valid_token_id "$subtoken" || die "非法的订阅 Token 标识"

  if [ -s "${AGSBX_DIR}/subtoken.log" ]; then
    old_token="$(tr -d ' \r\n' < "${AGSBX_DIR}/subtoken.log")"
  fi
  # 严格校验 old_token 非空且为纯标识符后再清理旧目录，彻底杜绝 rm -rf "$HOME/websbx/" 误删漏洞
  if [ -n "$old_token" ] && [ "$old_token" != "$subtoken" ] && valid_token_id "$old_token"; then
    rm -rf "${WEBSBX_DIR:?}/${old_token:?}"
  fi
  printf '%s\n' "$subtoken" > "${AGSBX_DIR}/subtoken.log"
  chmod 600 "${AGSBX_DIR}/subtoken.log"

  subport="$(resolve_port "$subpt" "${AGSBX_DIR}/subport.log")"
  [ -n "$oap" ] && open_service_ports

  stop_websbx
  mkdir -p "${WEBSBX_DIR}/${subtoken}"
  # 目录设为 0711（禁止目录遍历猜解 Token），订阅文件由 cip() 以普通文件同步（避免指向 0700 目录的软链接引发 403）
  chmod 711 "${WEBSBX_DIR}" 2>/dev/null || true
  chmod 755 "${WEBSBX_DIR}/${subtoken}" 2>/dev/null || true
  for f in clmi.yaml sbox.json jhsub.txt; do
    if [ -f "${AGSBX_DIR}/${f}" ]; then
      cp -f "${AGSBX_DIR}/${f}" "${WEBSBX_DIR}/${subtoken}/${f}"
    else
      : > "${WEBSBX_DIR}/${subtoken}/${f}"
    fi
    chmod 644 "${WEBSBX_DIR}/${subtoken}/${f}" 2>/dev/null || true
  done

  local httpd_bin=""
  if command -v busybox-extras >/dev/null 2>&1; then
    httpd_bin="busybox-extras httpd"
  elif command -v busybox >/dev/null 2>&1 && busybox httpd --help >/dev/null 2>&1; then
    httpd_bin="busybox httpd"
  else
    log_warn "未检测到支持 httpd 模块的 busybox，无法启动本地 HTTP 订阅服务（订阅文件仍保存在 ${AGSBX_DIR}）"
    return 0
  fi

  cat > "${AGSBX_DIR}/run-websbx.sh" <<EOF
#!/usr/bin/env bash
exec ${httpd_bin} -f -p "${subport}" -h "${WEBSBX_DIR}"
EOF
  chmod 700 "${AGSBX_DIR}/run-websbx.sh"

  if has_systemd; then
    cat > /etc/systemd/system/agsbx-sub.service <<EOF
[Unit]
Description=ArgoSBX Subscription HTTP Service
After=network-online.target

[Service]
Type=simple
NoNewPrivileges=yes
ExecStart=${AGSBX_DIR}/run-websbx.sh
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
EOF
    chmod 644 /etc/systemd/system/agsbx-sub.service
    systemctl daemon-reload >/dev/null 2>&1
    systemctl enable agsbx-sub >/dev/null 2>&1
    systemctl restart agsbx-sub >/dev/null 2>&1
  elif has_openrc; then
    cat > /etc/init.d/agsbx-sub <<EOF
#!/sbin/openrc-run
description="ArgoSBX Subscription HTTP Service"
command="${AGSBX_DIR}/run-websbx.sh"
pidfile="/run/agsbx-sub.pid"
command_background="yes"
depend() {
  need net
}
EOF
    chmod 755 /etc/init.d/agsbx-sub
    rc-update add agsbx-sub default >/dev/null 2>&1
    rc-service agsbx-sub restart >/dev/null 2>&1
  else
    nohup "${AGSBX_DIR}/run-websbx.sh" >/dev/null 2>&1 &
    printf '%s\n' "$!" > "${AGSBX_DIR}/websbx.pid"
    update_crontab_entries "install"
  fi
  sleep 1
  log_info "本地订阅 HTTP 服务已启动（端口：${subport}）"
}

is_websbx_running() {
  local subport="$1"
  [ -n "$subport" ] || return 1
  if has_systemd && systemctl is-active --quiet agsbx-sub 2>/dev/null; then
    return 0
  fi
  if command -v pgrep >/dev/null 2>&1 && pgrep -f "httpd.*-p ${subport}.*-h ${WEBSBX_DIR}" >/dev/null 2>&1; then
    return 0
  fi
  is_port_in_use "$subport"
}

# ==============================================================================
# 状态检查与节点订阅导出（修复 IPv6 方括号导致 Sing-box / Clash YAML 崩溃及空数组非法 JSON 问题）
# ==============================================================================

argosbxstatus() {
  echo "========= 当前三大内核运行状态 ========="
  if is_bin_running "${AGSBX_DIR}/sing-box"; then
    echo "Sing-box (版本 V$("${AGSBX_DIR}/sing-box" version 2>/dev/null | awk '/version/{print $NF}'))：运行中"
  else
    echo "Sing-box：未启用"
  fi
  if is_bin_running "${AGSBX_DIR}/xray"; then
    echo "Xray (版本 V$("${AGSBX_DIR}/xray" version 2>/dev/null | awk '/^Xray/{print $2}'))：运行中"
  else
    echo "Xray：未启用"
  fi
  if is_bin_running "${AGSBX_DIR}/cloudflared"; then
    echo "Argo (版本 V$("${AGSBX_DIR}/cloudflared" version 2>/dev/null | awk '{print $3}'))：运行中"
  else
    echo "Argo：未启用"
  fi
}

cip() {
  v4v6
  local vps_ipv4 vps_ipv6 location w4="" w6="" serip_raw=""
  if [ -z "$v4" ] && [ -n "$v6" ]; then
    vps_ipv4="无IPV4"
    vps_ipv6="$v6"
    location="$v6dq"
  elif [ -n "$v4" ] && [ -n "$v6" ]; then
    vps_ipv4="$v4"
    vps_ipv6="$v6"
    location="$v4dq"
  else
    vps_ipv4="${v4:-未知}"
    vps_ipv6="无IPV6"
    location="$v4dq"
  fi
  printf '%s' "$v6" | grep -q '^2a09' && w6="【WARP】"
  printf '%s' "$v4" | grep -q '^104\.28\.' && w4="【WARP】"

  echo
  argosbxstatus
  echo
  echo "========= 当前服务器本地 IP 情况 ========="
  echo "本地 IPv4 地址：${vps_ipv4} ${w4}"
  echo "本地 IPv6 地址：${vps_ipv6} ${w6}"
  echo "服务器地区：${location:-未知}"
  echo

  if [ "$ippz" = "4" ] && [ -n "$v4" ]; then
    serip_raw="$v4"
  elif [ "$ippz" = "6" ] && [ -n "$v6" ]; then
    serip_raw="$v6"
  elif [ -n "$v4" ]; then
    serip_raw="$v4"
  elif [ -n "$v6" ]; then
    serip_raw="$v6"
  elif [ -s "${AGSBX_DIR}/server_ip_raw.log" ]; then
    serip_raw="$(tr -d '[] \r\n' < "${AGSBX_DIR}/server_ip_raw.log")"
  else
    serip_raw="127.0.0.1"
  fi
  printf '%s\n' "$serip_raw" > "${AGSBX_DIR}/server_ip_raw.log"

  # 严格区分裸 IP（用于 JSON / YAML 的 server 字段）与带方括号 IP（用于 URI 链接）
  local server_ip_raw="$serip_raw" server_ip_url="$serip_raw"
  if [[ "$serip_raw" == *:* ]]; then
    server_ip_url="[${serip_raw}]"
  fi
  printf '%s\n' "$server_ip_url" > "${AGSBX_DIR}/server_ip.log"

  : > "${AGSBX_DIR}/jhsub.txt"
  chmod 600 "${AGSBX_DIR}/jhsub.txt"

  uuid="$(cat "${AGSBX_DIR}/uuid" 2>/dev/null | tr -d '\r\n')"
  sxname="$(cat "${AGSBX_DIR}/name" 2>/dev/null | tr -d '\r\n' || true)"
  local xvvmcdnym cdnip1 cdnip2
  xvvmcdnym="$(cat "${AGSBX_DIR}/cdnym" 2>/dev/null | tr -d '\r\n' || true)"
  cdnip1="$(cat "${AGSBX_DIR}/cdnip1" 2>/dev/null | tr -d '\r\n')"
  cdnip2="$(cat "${AGSBX_DIR}/cdnip2" 2>/dev/null | tr -d '\r\n')"
  [ -n "$cdnip1" ] || cdnip1="www.shopify.com"
  [ -n "$cdnip2" ] || cdnip2="$cdnip1"

  local sni add_raw add_url jhins msins is_self_signed=1 ca_dir=""
  if [ -s "${AGSBX_DIR}/ca_dir.log" ]; then
    ca_dir="$(tr -d '\r\n' < "${AGSBX_DIR}/ca_dir.log")"
  fi
  if [ -n "$ca_dir" ] && [ -s "${ca_dir}/ca.log" ] && { grep -q "${ca_dir}/private.key" "${AGSBX_DIR}/sb.json" 2>/dev/null || grep -q "${ca_dir}/private.key" "${AGSBX_DIR}/xr.json" 2>/dev/null; }; then
    sni="$(tr -d ' \r\n' < "${ca_dir}/ca.log")"
    add_raw="$sni"
    add_url="$sni"
    [[ "$add_raw" == *:* ]] && add_url="[${add_raw}]"
    jhins=0
    msins=false
    is_self_signed=0
  else
    sni="www.bing.com"
    add_raw="$server_ip_raw"
    add_url="$server_ip_url"
    jhins=1
    msins=true
    is_self_signed=1
  fi

  local sha=""
  [ -s "${AGSBX_DIR}/SHA256.txt" ] && sha="$(tr -d ' \r\n' < "${AGSBX_DIR}/SHA256.txt")"

  echo "*********************************************************"
  echo "Argosbx 脚本输出节点配置如下："
  echo
  case "$server_ip_raw" in
    104.28.*|2a09:*)
      log_warn "检测到探测出的出口 IP 为 WARP 地址 (${server_ip_raw})，请手动将分享链接中的服务端地址替换为 VPS 真实公网 IP！"
      ;;
  esac

  ym_vl_re="$(cat "${AGSBX_DIR}/ym_vl_re" 2>/dev/null | tr -d ' \r\n')"
  [ -n "$ym_vl_re" ] || ym_vl_re="apple.com"
  private_key_x="$(cat "${AGSBX_DIR}/xrk/private_key" 2>/dev/null | tr -d ' \r\n' || true)"
  public_key_x="$(cat "${AGSBX_DIR}/xrk/public_key" 2>/dev/null | tr -d ' \r\n' || true)"
  short_id_x="$(cat "${AGSBX_DIR}/xrk/short_id" 2>/dev/null | tr -d ' \r\n' || true)"
  enkey="$(cat "${AGSBX_DIR}/xrk/enkey" 2>/dev/null | tr -d '\r\n' || true)"
  private_key_s="$(cat "${AGSBX_DIR}/sbk/private_key" 2>/dev/null | tr -d ' \r\n' || true)"
  public_key_s="$(cat "${AGSBX_DIR}/sbk/public_key" 2>/dev/null | tr -d ' \r\n' || true)"
  short_id_s="$(cat "${AGSBX_DIR}/sbk/short_id" 2>/dev/null | tr -d ' \r\n' || true)"
  sskey="$(cat "${AGSBX_DIR}/sskey" 2>/dev/null | tr -d '\r\n' || true)"

  local sb_nodes=() sb_tags=() cl_nodes=() cl_tags=()
  local tag remark enc_remark

  # 1. Xray: xhttp-reality
  if grep -q '"xhttp-reality"' "${AGSBX_DIR}/xr.json" 2>/dev/null; then
    echo "💣【 Vless-xhttp-reality-enc 】支持抗量子 ENC 加密，节点信息如下："
    port_xh="$(tr -d ' \r\n' < "${AGSBX_DIR}/port_xh")"
    remark="${sxname}vless-xhttp-reality-enc-${hostname}"
    enc_remark="$(urlencode "$remark")"
    local vl_xh_link="vless://${uuid}@${server_ip_url}:${port_xh}?encryption=$(urlencode "$enkey")&flow=xtls-rprx-vision&security=reality&sni=${ym_vl_re}&fp=chrome&pbk=${public_key_x}&sid=${short_id_x}&type=xhttp&path=%2F${uuid}-xh&mode=auto#${enc_remark}"
    printf '%s\n' "$vl_xh_link" >> "${AGSBX_DIR}/jhsub.txt"
    printf '%s\n\n' "$vl_xh_link"
    cl_nodes+=("$(cat <<EOF
- name: $(yaml_quote "$remark")
  type: vless
  server: $(yaml_quote "$server_ip_raw")
  port: ${port_xh}
  uuid: $(yaml_quote "$uuid")
  udp: true
  network: xhttp
  tls: true
  servername: $(yaml_quote "$ym_vl_re")
  client-fingerprint: chrome
  flow: xtls-rprx-vision
  encryption: $(yaml_quote "$enkey")
  reality-opts:
    public-key: $(yaml_quote "$public_key_x")
    short-id: $(yaml_quote "$short_id_x")
    support-x25519mlkem768: true
  xhttp-opts:
    path: $(yaml_quote "/${uuid}-xh")
    mode: auto
EOF
)")
    cl_tags+=("    - $(yaml_quote "$remark")")
  fi

  # 2. Xray: vless-xhttp
  if grep -q '"vless-xhttp"' "${AGSBX_DIR}/xr.json" 2>/dev/null; then
    echo "💣【 Vless-xhttp-enc 】支持抗量子 ENC 加密，节点信息如下："
    port_vx="$(tr -d ' \r\n' < "${AGSBX_DIR}/port_vx")"
    remark="${sxname}vless-xhttp-enc-${hostname}"
    enc_remark="$(urlencode "$remark")"
    local vl_vx_link="vless://${uuid}@${server_ip_url}:${port_vx}?encryption=$(urlencode "$enkey")&flow=xtls-rprx-vision&type=xhttp&path=%2F${uuid}-vx&mode=auto#${enc_remark}"
    printf '%s\n' "$vl_vx_link" >> "${AGSBX_DIR}/jhsub.txt"
    printf '%s\n\n' "$vl_vx_link"
    cl_nodes+=("$(cat <<EOF
- name: $(yaml_quote "$remark")
  type: vless
  server: $(yaml_quote "$server_ip_raw")
  port: ${port_vx}
  uuid: $(yaml_quote "$uuid")
  udp: true
  network: xhttp
  tls: false
  flow: xtls-rprx-vision
  encryption: $(yaml_quote "$enkey")
  xhttp-opts:
    path: $(yaml_quote "/${uuid}-vx")
    mode: auto
EOF
)")
    cl_tags+=("    - $(yaml_quote "$remark")")
    if [ -n "$xvvmcdnym" ]; then
      echo "💣【 Vless-xhttp-enc-cdn 】节点信息如下："
      local vl_vx_cdn_link="vless://${uuid}@${cdnip1}:${port_vx}?encryption=$(urlencode "$enkey")&flow=xtls-rprx-vision&type=xhttp&host=${xvvmcdnym}&path=%2F${uuid}-vx&mode=auto#$(urlencode "${sxname}vl-xhttp-enc-cdn-${hostname}")"
      printf '%s\n' "$vl_vx_cdn_link" >> "${AGSBX_DIR}/jhsub.txt"
      printf '%s\n\n' "$vl_vx_cdn_link"
    fi
  fi

  # 3. Xray: vless-ws
  if grep -q '"vless-ws"' "${AGSBX_DIR}/xr.json" 2>/dev/null; then
    echo "💣【 Vless-ws-enc 】支持抗量子 ENC 加密，节点信息如下："
    port_vw="$(tr -d ' \r\n' < "${AGSBX_DIR}/port_vw")"
    remark="${sxname}vless-ws-enc-${hostname}"
    local vl_vw_link="vless://${uuid}@${server_ip_url}:${port_vw}?encryption=$(urlencode "$enkey")&flow=xtls-rprx-vision&type=ws&path=%2F${uuid}-vw#$(urlencode "$remark")"
    printf '%s\n' "$vl_vw_link" >> "${AGSBX_DIR}/jhsub.txt"
    printf '%s\n\n' "$vl_vw_link"
    cl_nodes+=("$(cat <<EOF
- name: $(yaml_quote "$remark")
  type: vless
  server: $(yaml_quote "$server_ip_raw")
  port: ${port_vw}
  uuid: $(yaml_quote "$uuid")
  udp: true
  tls: false
  network: ws
  flow: xtls-rprx-vision
  encryption: $(yaml_quote "$enkey")
  ws-opts:
    path: $(yaml_quote "/${uuid}-vw")
EOF
)")
    cl_tags+=("    - $(yaml_quote "$remark")")
    if [ -n "$xvvmcdnym" ]; then
      echo "💣【 Vless-ws-enc-cdn 】节点信息如下："
      local vl_vw_cdn_link="vless://${uuid}@${cdnip1}:${port_vw}?encryption=$(urlencode "$enkey")&flow=xtls-rprx-vision&type=ws&host=${xvvmcdnym}&path=%2F${uuid}-vw#$(urlencode "${sxname}vl-ws-enc-cdn-${hostname}")"
      printf '%s\n' "$vl_vw_cdn_link" >> "${AGSBX_DIR}/jhsub.txt"
      printf '%s\n\n' "$vl_vw_cdn_link"
    fi
  fi

  # 4. Xray: xhttp-h23 (TCP/UDP)
  if grep -q '"xhttp-h23"' "${AGSBX_DIR}/xr.json" 2>/dev/null; then
    port_xc="$(tr -d ' \r\n' < "${AGSBX_DIR}/port_xc")"
    if [ "$is_self_signed" -eq 1 ]; then
      echo "💣【 Vless-xhttp-tls-TCP 】节点信息如下："
      remark="${sxname}Xhttp-TCP-${hostname}"
      local vl_xc_self="vless://${uuid}@${add_url}:${port_xc}?encryption=none&security=tls&sni=${sni}&insecure=0&allowInsecure=0&hpkp=${sha}&pcs=${sha}&type=xhttp&path=%2F${uuid}-xc&mode=auto#$(urlencode "$remark")"
      printf '%s\n' "$vl_xc_self" >> "${AGSBX_DIR}/jhsub.txt"
      printf '%s\n\n' "$vl_xc_self"
      cl_nodes+=("$(cat <<EOF
- name: $(yaml_quote "$remark")
  type: vless
  server: $(yaml_quote "$add_raw")
  port: ${port_xc}
  uuid: $(yaml_quote "$uuid")
  udp: true
  tls: true
  network: xhttp
  servername: $(yaml_quote "$sni")
  client-fingerprint: chrome
  skip-cert-verify: ${msins}
  xhttp-opts:
    path: $(yaml_quote "/${uuid}-xc")
    mode: auto
EOF
)")
      cl_tags+=("    - $(yaml_quote "$remark")")
    elif [ "$sni" != "$server_ip_raw" ] && [[ "$port_xc" =~ ^(443|2053|2083|2087|2096|8443)$ ]]; then
      local r_tcp="${sxname}Xhttp-CDN-TCP-${hostname}" r_udp="${sxname}Xhttp-CDN-UDP-${hostname}"
      echo "💣【 Vless-xhttp-tls-CDN-TCP 】节点信息如下："
      local vl_xc2_link="vless://${uuid}@${cdnip1}:${port_xc}?encryption=none&security=tls&sni=${sni}&insecure=0&allowInsecure=0&type=xhttp&path=%2F${uuid}-xc&mode=auto#$(urlencode "$r_tcp")"
      printf '%s\n' "$vl_xc2_link" >> "${AGSBX_DIR}/jhsub.txt"
      printf '%s\n\n' "$vl_xc2_link"
      echo "💣【 Vless-xhttp-tls-CDN-UDP 】节点信息如下："
      local vl_xc3_link="vless://${uuid}@${cdnip2}:${port_xc}?encryption=none&security=tls&sni=${sni}&alpn=h3&insecure=0&allowInsecure=0&type=xhttp&path=%2F${uuid}-xc&mode=auto#$(urlencode "$r_udp")"
      printf '%s\n' "$vl_xc3_link" >> "${AGSBX_DIR}/jhsub.txt"
      printf '%s\n\n' "$vl_xc3_link"
      cl_nodes+=("$(cat <<EOF
- name: $(yaml_quote "$r_tcp")
  type: vless
  server: $(yaml_quote "$cdnip1")
  port: ${port_xc}
  uuid: $(yaml_quote "$uuid")
  udp: true
  tls: true
  network: xhttp
  servername: $(yaml_quote "$sni")
  client-fingerprint: chrome
  skip-cert-verify: ${msins}
  xhttp-opts:
    path: $(yaml_quote "/${uuid}-xc")
    mode: auto
- name: $(yaml_quote "$r_udp")
  type: vless
  server: $(yaml_quote "$cdnip2")
  port: ${port_xc}
  uuid: $(yaml_quote "$uuid")
  udp: true
  tls: true
  network: xhttp
  alpn: [h3]
  servername: $(yaml_quote "$sni")
  client-fingerprint: chrome
  skip-cert-verify: ${msins}
  xhttp-opts:
    path: $(yaml_quote "/${uuid}-xc")
    mode: auto
EOF
)")
      cl_tags+=("    - $(yaml_quote "$r_tcp")" "    - $(yaml_quote "$r_udp")")
    else
      echo "💣【 Vless-xhttp-tls-TCP 】节点信息如下："
      remark="${sxname}Xhttp-TCP-${hostname}"
      local vl_xc1_link="vless://${uuid}@${add_url}:${port_xc}?encryption=none&security=tls&sni=${sni}&insecure=0&allowInsecure=0&type=xhttp&path=%2F${uuid}-xc&mode=auto#$(urlencode "$remark")"
      printf '%s\n' "$vl_xc1_link" >> "${AGSBX_DIR}/jhsub.txt"
      printf '%s\n\n' "$vl_xc1_link"
      cl_nodes+=("$(cat <<EOF
- name: $(yaml_quote "$remark")
  type: vless
  server: $(yaml_quote "$add_raw")
  port: ${port_xc}
  uuid: $(yaml_quote "$uuid")
  udp: true
  tls: true
  network: xhttp
  servername: $(yaml_quote "$sni")
  client-fingerprint: chrome
  skip-cert-verify: ${msins}
  xhttp-opts:
    path: $(yaml_quote "/${uuid}-xc")
    mode: auto
EOF
)")
      cl_tags+=("    - $(yaml_quote "$remark")")
    fi
  fi

  # 5. Xray: xhttp-h3 (UDP) — 修复原版在使用正式证书时残留空 &hpkp=&pcs= 导致连接失败的 Bug
  if grep -q '"xhttp-h3"' "${AGSBX_DIR}/xr.json" 2>/dev/null; then
    echo "💣【 Vless-xhttp-tls-UDP 】节点信息如下："
    port_xu="$(tr -d ' \r\n' < "${AGSBX_DIR}/port_xu")"
    remark="${sxname}Xhttp-UDP-${hostname}"
    local xu_pin=""
    [ "$is_self_signed" -eq 1 ] && [ -n "$sha" ] && xu_pin="&hpkp=${sha}&pcs=${sha}"
    local vl_xu_link="vless://${uuid}@${add_url}:${port_xu}?encryption=none&security=tls&sni=${sni}&alpn=h3&insecure=0&allowInsecure=0${xu_pin}&type=xhttp&path=%2F${uuid}-xu&mode=auto#$(urlencode "$remark")"
    printf '%s\n' "$vl_xu_link" >> "${AGSBX_DIR}/jhsub.txt"
    printf '%s\n\n' "$vl_xu_link"
    cl_nodes+=("$(cat <<EOF
- name: $(yaml_quote "$remark")
  type: vless
  server: $(yaml_quote "$add_raw")
  port: ${port_xu}
  uuid: $(yaml_quote "$uuid")
  udp: true
  tls: true
  network: xhttp
  alpn: [h3]
  servername: $(yaml_quote "$sni")
  client-fingerprint: chrome
  skip-cert-verify: ${msins}
  xhttp-opts:
    path: $(yaml_quote "/${uuid}-xu")
    mode: auto
EOF
)")
    cl_tags+=("    - $(yaml_quote "$remark")")
  fi

  # 6. Xray: reality-vision
  if grep -q '"reality-vision"' "${AGSBX_DIR}/xr.json" 2>/dev/null; then
    echo "💣【 Vless-tcp-reality-enc 】节点信息如下："
    port_vl_re="$(tr -d ' \r\n' < "${AGSBX_DIR}/port_vl_re")"
    remark="${sxname}vless-reality-enc-${hostname}"
    local vl_link="vless://${uuid}@${server_ip_url}:${port_vl_re}?encryption=$(urlencode "$enkey")&flow=xtls-rprx-vision&security=reality&sni=${ym_vl_re}&fp=chrome&pbk=${public_key_x}&sid=${short_id_x}&type=tcp&headerType=none#$(urlencode "$remark")"
    printf '%s\n' "$vl_link" >> "${AGSBX_DIR}/jhsub.txt"
    printf '%s\n\n' "$vl_link"
    cl_nodes+=("$(cat <<EOF
- name: $(yaml_quote "$remark")
  type: vless
  server: $(yaml_quote "$server_ip_raw")
  port: ${port_vl_re}
  uuid: $(yaml_quote "$uuid")
  network: tcp
  udp: true
  tls: true
  flow: xtls-rprx-vision
  encryption: $(yaml_quote "$enkey")
  servername: $(yaml_quote "$ym_vl_re")
  reality-opts:
    public-key: $(yaml_quote "$public_key_x")
    short-id: $(yaml_quote "$short_id_x")
    support-x25519mlkem768: true
  client-fingerprint: chrome
EOF
)")
    cl_tags+=("    - $(yaml_quote "$remark")")
  fi

  # 7. Sing-box: Shadowsocks-2022
  if grep -q '"ss-2022"' "${AGSBX_DIR}/sb.json" 2>/dev/null; then
    echo "💣【 Shadowsocks-2022 】节点信息如下："
    port_ss="$(tr -d ' \r\n' < "${AGSBX_DIR}/port_ss")"
    remark="${sxname}Shadowsocks-2022-${hostname}"
    local ss_link="ss://$(b64_oneline "2022-blake3-aes-128-gcm:${sskey}@${server_ip_url}:${port_ss}")#$(urlencode "$remark")"
    printf '%s\n' "$ss_link" >> "${AGSBX_DIR}/jhsub.txt"
    printf '%s\n\n' "$ss_link"
    sb_nodes+=("$(cat <<EOF
    {
      "type": "shadowsocks",
      "tag": "$(json_escape "$remark")",
      "server": "$(json_escape "$server_ip_raw")",
      "server_port": ${port_ss},
      "method": "2022-blake3-aes-128-gcm",
      "password": "$(json_escape "$sskey")",
      "udp_over_tcp": { "enabled": true, "version": 2 }
    }
EOF
)")
    sb_tags+=("\"$(json_escape "$remark")\"")
    cl_nodes+=("$(cat <<EOF
- name: $(yaml_quote "$remark")
  type: ss
  server: $(yaml_quote "$server_ip_raw")
  port: ${port_ss}
  cipher: 2022-blake3-aes-128-gcm
  password: $(yaml_quote "$sskey")
  udp: true
  udp-over-tcp: true
  udp-over-tcp-version: 2
EOF
)")
    cl_tags+=("    - $(yaml_quote "$remark")")
  fi

  # 8. Sing-box: Snell-V6
  if grep -q '"snellv"' "${AGSBX_DIR}/sb.json" 2>/dev/null; then
    echo "💣【 Snell-V6 】节点信息如下："
    port_sn="$(tr -d ' \r\n' < "${AGSBX_DIR}/port_sn")"
    remark="${sxname}Snell-V6-${hostname}"
    local sn1_link="snell://${uuid}@${server_ip_url}:${port_sn}?version=6&reuse=true&mode=default#$(urlencode "$remark")"
    local sn2_link="snell://$(b64_oneline "chacha20-ietf-poly1305:${uuid}@${server_ip_url}:${port_sn}")?tfo=1&version=6&reuse=1&mode=default&udp=1#$(urlencode "$remark")"
    printf '%s\n%s\n' "$sn1_link" "$sn2_link" >> "${AGSBX_DIR}/jhsub.txt"
    echo "客户端地址：${server_ip_raw}  | 端口：${port_sn}  | 密钥：${uuid}  | 版本：6"
    echo "Throne 单节点分享：${sn1_link}"
    echo "Shadowrocket 单节点分享：${sn2_link}"
    echo
    sb_nodes+=("$(cat <<EOF
    {
      "type": "snell",
      "tag": "$(json_escape "$remark")",
      "server": "$(json_escape "$server_ip_raw")",
      "server_port": ${port_sn},
      "version": 6,
      "psk": "$(json_escape "$uuid")",
      "mode": "default",
      "reuse": true
    }
EOF
)")
    sb_tags+=("\"$(json_escape "$remark")\"")
    cl_nodes+=("$(cat <<EOF
- name: $(yaml_quote "$remark")
  type: snell
  server: $(yaml_quote "$server_ip_raw")
  port: ${port_sn}
  psk: $(yaml_quote "$uuid")
  version: 6
  mode: default
  udp: true
  reuse: true
EOF
)")
    cl_tags+=("    - $(yaml_quote "$remark")")
  fi

  # 9. Sing-box: VMess-WS（修复原版 IPv6 在 JSON add 字段带方括号导致导入失败的 Bug）
  if grep -q '"vmess-sb"' "${AGSBX_DIR}/sb.json" 2>/dev/null; then
    echo "💣【 Vmess-ws 】节点信息如下："
    port_vm_ws="$(tr -d ' \r\n' < "${AGSBX_DIR}/port_vm_ws")"
    remark="${sxname}vmess-ws-${hostname}"
    local vm_json="{ \"v\": \"2\", \"ps\": \"$(json_escape "$remark")\", \"add\": \"$(json_escape "$server_ip_raw")\", \"port\": \"${port_vm_ws}\", \"id\": \"$(json_escape "$uuid")\", \"aid\": \"0\", \"scy\": \"auto\", \"net\": \"ws\", \"type\": \"none\", \"host\": \"www.bing.com\", \"path\": \"/$(json_escape "$uuid")-vm\", \"tls\": \"\" }"
    local vm_link="vmess://$(b64_oneline "$vm_json")"
    printf '%s\n' "$vm_link" >> "${AGSBX_DIR}/jhsub.txt"
    printf '%s\n\n' "$vm_link"
    sb_nodes+=("$(cat <<EOF
    {
      "type": "vmess",
      "tag": "$(json_escape "$remark")",
      "server": "$(json_escape "$server_ip_raw")",
      "server_port": ${port_vm_ws},
      "uuid": "$(json_escape "$uuid")",
      "security": "auto",
      "transport": {
        "type": "ws",
        "path": "/$(json_escape "$uuid")-vm",
        "headers": { "Host": ["www.bing.com"] }
      }
    }
EOF
)")
    sb_tags+=("\"$(json_escape "$remark")\"")
    cl_nodes+=("$(cat <<EOF
- name: $(yaml_quote "$remark")
  type: vmess
  server: $(yaml_quote "$server_ip_raw")
  port: ${port_vm_ws}
  uuid: $(yaml_quote "$uuid")
  alterId: 0
  cipher: auto
  udp: true
  tls: false
  network: ws
  servername: www.bing.com
  ws-opts:
    path: $(yaml_quote "/${uuid}-vm")
    headers:
      Host: www.bing.com
EOF
)")
    cl_tags+=("    - $(yaml_quote "$remark")")
    if [ -n "$xvvmcdnym" ]; then
      echo "💣【 Vmess-ws-cdn 】节点信息如下："
      local vm_cdn_json="{ \"v\": \"2\", \"ps\": \"$(json_escape "${sxname}vm-ws-cdn-${hostname}")\", \"add\": \"$(json_escape "$cdnip1")\", \"port\": \"${port_vm_ws}\", \"id\": \"$(json_escape "$uuid")\", \"aid\": \"0\", \"scy\": \"auto\", \"net\": \"ws\", \"type\": \"none\", \"host\": \"$(json_escape "$xvvmcdnym")\", \"path\": \"/$(json_escape "$uuid")-vm\", \"tls\": \"\" }"
      local vm_cdn_link="vmess://$(b64_oneline "$vm_cdn_json")"
      printf '%s\n' "$vm_cdn_link" >> "${AGSBX_DIR}/jhsub.txt"
      printf '%s\n\n' "$vm_cdn_link"
    fi
  fi

  # 10. Sing-box: Naiveproxy
  if grep -q '"naive-sb"' "${AGSBX_DIR}/sb.json" 2>/dev/null; then
    local nv_ca_dir nv_host nv_url
    nv_ca_dir="$(find_acme_ca_dir || true)"
    nv_host="$( [ -n "$nv_ca_dir" ] && tr -d ' \r\n' < "${nv_ca_dir}/ca.log" 2>/dev/null || printf '%s' "$sni" )"
    nv_url="$nv_host"
    [[ "$nv_host" == *:* ]] && nv_url="[${nv_host}]"
    echo "💣【 Naiveproxy 】节点信息如下："
    port_nv="$(tr -d ' \r\n' < "${AGSBX_DIR}/port_nv")"
    local r_nvh2="${sxname}naive-h2-${hostname}" r_nvh3="${sxname}naive-h3-${hostname}"
    local nv1_link="naive+https://${uuid}:${uuid}@${nv_url}:${port_nv}?security=tls&sni=${nv_host}&insecure=0&allowInsecure=0#$(urlencode "$r_nvh2")"
    local nv2_link="naive+quic://${uuid}:${uuid}@${nv_url}:${port_nv}?congestion_control=bbr&security=tls&sni=${nv_host}&insecure=0&allowInsecure=0#$(urlencode "$r_nvh3")"
    local nv3_link="http2://${uuid}:${uuid}@${nv_url}:${port_nv}?security=tls&sni=${nv_host}&insecure=0&allowInsecure=0&padding=1&tfo=1#$(urlencode "$r_nvh2")"
    local nv4_link="http3://${uuid}:${uuid}@${nv_url}:${port_nv}?security=tls&sni=${nv_host}&insecure=0&allowInsecure=0&padding=1&tfo=1#$(urlencode "$r_nvh3")"
    printf '%s\n%s\n%s\n%s\n' "$nv1_link" "$nv2_link" "$nv3_link" "$nv4_link" >> "${AGSBX_DIR}/jhsub.txt"
    echo "V2rayN / Karing / Throne 分享："
    printf '%s\n%s\n\n' "$nv1_link" "$nv2_link"
    echo "Shadowrocket 分享："
    printf '%s\n%s\n\n' "$nv3_link" "$nv4_link"
    sb_nodes+=("$(cat <<EOF
    {
      "type": "naive",
      "tag": "$(json_escape "$r_nvh3")",
      "server": "$(json_escape "$nv_host")",
      "server_port": ${port_nv},
      "username": "$(json_escape "$uuid")",
      "password": "$(json_escape "$uuid")",
      "udp_over_tcp": false,
      "quic": true,
      "quic_congestion_control": "bbr",
      "tls": { "enabled": true, "insecure": false, "server_name": "$(json_escape "$nv_host")" }
    },
    {
      "type": "naive",
      "tag": "$(json_escape "$r_nvh2")",
      "server": "$(json_escape "$nv_host")",
      "server_port": ${port_nv},
      "username": "$(json_escape "$uuid")",
      "password": "$(json_escape "$uuid")",
      "udp_over_tcp": true,
      "quic": false,
      "tls": { "enabled": true, "insecure": false, "server_name": "$(json_escape "$nv_host")" }
    }
EOF
)")
    sb_tags+=("\"$(json_escape "$r_nvh3")\"" "\"$(json_escape "$r_nvh2")\"")
  fi

  # 11. Sing-box: AnyTLS
  if grep -q '"anytls-sb"' "${AGSBX_DIR}/sb.json" 2>/dev/null; then
    echo "💣【 AnyTLS 】节点信息如下："
    port_an="$(tr -d ' \r\n' < "${AGSBX_DIR}/port_an")"
    remark="${sxname}anytls-${hostname}"
    local an_link="anytls://${uuid}@${add_url}:${port_an}?sni=${sni}&insecure=${jhins}&allowInsecure=${jhins}#$(urlencode "$remark")"
    printf '%s\n' "$an_link" >> "${AGSBX_DIR}/jhsub.txt"
    printf '%s\n\n' "$an_link"
    sb_nodes+=("$(cat <<EOF
    {
      "type": "anytls",
      "tag": "$(json_escape "$remark")",
      "server": "$(json_escape "$add_raw")",
      "server_port": ${port_an},
      "password": "$(json_escape "$uuid")",
      "idle_session_check_interval": "30s",
      "idle_session_timeout": "30s",
      "min_idle_session": 5,
      "tls": { "enabled": true, "insecure": ${msins}, "server_name": "$(json_escape "$sni")" }
    }
EOF
)")
    sb_tags+=("\"$(json_escape "$remark")\"")
    cl_nodes+=("$(cat <<EOF
- name: $(yaml_quote "$remark")
  type: anytls
  server: $(yaml_quote "$add_raw")
  port: ${port_an}
  password: $(yaml_quote "$uuid")
  client-fingerprint: chrome
  udp: true
  idle-session-check-interval: 30
  idle-session-timeout: 30
  sni: $(yaml_quote "$sni")
  skip-cert-verify: ${msins}
EOF
)")
    cl_tags+=("    - $(yaml_quote "$remark")")
  fi

  # 12. Sing-box: Any-Reality
  if grep -q '"anyreality-sb"' "${AGSBX_DIR}/sb.json" 2>/dev/null; then
    echo "💣【 Any-Reality 】节点信息如下："
    port_ar="$(tr -d ' \r\n' < "${AGSBX_DIR}/port_ar")"
    remark="${sxname}any-reality-${hostname}"
    local ar_link="anytls://${uuid}@${server_ip_url}:${port_ar}?security=reality&sni=${ym_vl_re}&fp=chrome&pbk=${public_key_s}&sid=${short_id_s}&type=tcp&headerType=none#$(urlencode "$remark")"
    printf '%s\n' "$ar_link" >> "${AGSBX_DIR}/jhsub.txt"
    printf '%s\n\n' "$ar_link"
    sb_nodes+=("$(cat <<EOF
    {
      "type": "anytls",
      "tag": "$(json_escape "$remark")",
      "server": "$(json_escape "$server_ip_raw")",
      "server_port": ${port_ar},
      "password": "$(json_escape "$uuid")",
      "idle_session_check_interval": "30s",
      "idle_session_timeout": "30s",
      "min_idle_session": 5,
      "tls": {
        "enabled": true,
        "server_name": "$(json_escape "$ym_vl_re")",
        "utls": { "enabled": true, "fingerprint": "chrome" },
        "reality": {
          "enabled": true,
          "public_key": "$(json_escape "$public_key_s")",
          "short_id": "$(json_escape "$short_id_s")"
        }
      }
    }
EOF
)")
    sb_tags+=("\"$(json_escape "$remark")\"")
    cl_nodes+=("$(cat <<EOF
- name: $(yaml_quote "$remark")
  type: anytls
  server: $(yaml_quote "$server_ip_raw")
  port: ${port_ar}
  password: $(yaml_quote "$uuid")
  client-fingerprint: chrome
  udp: true
  idle-session-check-interval: 30
  idle-session-timeout: 30
  sni: $(yaml_quote "$ym_vl_re")
  reality-opts:
    public-key: $(yaml_quote "$public_key_s")
    short-id: $(yaml_quote "$short_id_s")
EOF
)")
    cl_tags+=("    - $(yaml_quote "$remark")")
  fi

  # 13. Sing-box: Hysteria2（修复原版空 ports: 字段导致 Clash 解析异常及非 root 无法读取跳跃端口的问题）
  if grep -q '"hy2-sb"' "${AGSBX_DIR}/sb.json" 2>/dev/null; then
    echo "💣【 Hysteria2 】节点信息如下："
    port_hy2="$(tr -d ' \r\n' < "${AGSBX_DIR}/port_hy2")"
    remark="${sxname}hy2-${hostname}"
    local shamy="" hy2_ports="" cmhy2pt="" hyps="" sb_ports_line="" cl_ports_line=""
    [ "$is_self_signed" -eq 1 ] && [ -n "$sha" ] && shamy="&pinSHA256=${sha}&insecure=1&allowInsecure=1"
    if [ -s "${AGSBX_DIR}/hyjpt.log" ]; then
      hy2_ports="$(tr -d ' \r\n' < "${AGSBX_DIR}/hyjpt.log")"
    elif is_root && command -v iptables >/dev/null 2>&1; then
      hy2_ports="$(iptables -t nat -nL AGSBX_HY2 2>/dev/null | grep -oE 'dpts?:[0-9:]+' | sed 's/^dpts\?://' | paste -sd, - || true)"
    fi
    if [ -n "$hy2_ports" ]; then
      echo "Hysteria2 跳跃端口已开启：${hy2_ports}"
      cmhy2pt="${hy2_ports//:/-}"
      hyps="&mport=${cmhy2pt}"
      local sb_arr="" item
      IFS=',' read -ra _hy_items <<< "$hy2_ports"
      for item in "${_hy_items[@]}"; do
        case "$item" in *:*) sb_arr="${sb_arr:+$sb_arr, }\"${item}\"" ;; *) sb_arr="${sb_arr:+$sb_arr, }\"${item}:${item}\"" ;; esac
      done
      [ -n "$sb_arr" ] && sb_ports_line="\"server_ports\": [ ${sb_arr} ],"
      cl_ports_line=$'\n'"  ports: $(yaml_quote "$cmhy2pt")"
    fi
    local hy2_link="hysteria2://${uuid}@${add_url}:${port_hy2}?security=tls&alpn=h3${hyps}&sni=${sni}${shamy}#$(urlencode "$remark")"
    printf '%s\n' "$hy2_link" >> "${AGSBX_DIR}/jhsub.txt"
    printf '%s\n\n' "$hy2_link"
    sb_nodes+=("$(cat <<EOF
    {
      "type": "hysteria2",
      "tag": "$(json_escape "$remark")",
      "server": "$(json_escape "$add_raw")",
      "server_port": ${port_hy2},
      ${sb_ports_line}
      "password": "$(json_escape "$uuid")",
      "tls": {
        "enabled": true,
        "server_name": "$(json_escape "$sni")",
        "insecure": ${msins},
        "alpn": ["h3"]
      }
    }
EOF
)")
    sb_tags+=("\"$(json_escape "$remark")\"")
    cl_nodes+=("$(cat <<EOF
- name: $(yaml_quote "$remark")
  type: hysteria2
  server: $(yaml_quote "$add_raw")
  port: ${port_hy2}${cl_ports_line}
  password: $(yaml_quote "$uuid")
  alpn: [h3]
  sni: $(yaml_quote "$sni")
  skip-cert-verify: ${msins}
  fast-open: true
EOF
)")
    cl_tags+=("    - $(yaml_quote "$remark")")
  fi

  # 14. Sing-box: TUIC（修复原版 Clash 配置 disable-sni: true 导致正式证书握手失败的 Bug）
  if grep -q '"tuic5-sb"' "${AGSBX_DIR}/sb.json" 2>/dev/null; then
    echo "💣【 Tuic 】节点信息如下："
    port_tu="$(tr -d ' \r\n' < "${AGSBX_DIR}/port_tu")"
    remark="${sxname}tuic5-${hostname}"
    local tuic5_link="tuic://${uuid}:${uuid}@${add_url}:${port_tu}?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=${sni}&insecure=${jhins}&allowInsecure=${jhins}&allow_insecure=${jhins}#$(urlencode "$remark")"
    printf '%s\n' "$tuic5_link" >> "${AGSBX_DIR}/jhsub.txt"
    printf '%s\n\n' "$tuic5_link"
    sb_nodes+=("$(cat <<EOF
    {
      "type": "tuic",
      "tag": "$(json_escape "$remark")",
      "server": "$(json_escape "$add_raw")",
      "server_port": ${port_tu},
      "uuid": "$(json_escape "$uuid")",
      "password": "$(json_escape "$uuid")",
      "congestion_control": "bbr",
      "udp_relay_mode": "native",
      "udp_over_stream": false,
      "zero_rtt_handshake": false,
      "heartbeat": "10s",
      "tls": {
        "enabled": true,
        "server_name": "$(json_escape "$sni")",
        "insecure": ${msins},
        "alpn": ["h3"]
      }
    }
EOF
)")
    sb_tags+=("\"$(json_escape "$remark")\"")
    cl_nodes+=("$(cat <<EOF
- name: $(yaml_quote "$remark")
  server: $(yaml_quote "$add_raw")
  port: ${port_tu}
  type: tuic
  uuid: $(yaml_quote "$uuid")
  password: $(yaml_quote "$uuid")
  alpn: [h3]
  disable-sni: false
  reduce-rtt: true
  udp-relay-mode: native
  congestion-controller: bb
  sni: $(yaml_quote "$sni")
  skip-cert-verify: ${msins}
EOF
)")
    cl_tags+=("    - $(yaml_quote "$remark")")
  fi

  # 15. Sing-box: Socks5
  if grep -q '"socks5-sb"' "${AGSBX_DIR}/sb.json" 2>/dev/null; then
    echo "💣【 Socks5 】客户端信息如下："
    port_so="$(tr -d ' \r\n' < "${AGSBX_DIR}/port_so")"
    echo "客户端地址：${server_ip_raw}  | 端口：${port_so}  | 用户名：${uuid}  | 密码：${uuid}"
    echo
  fi

  # 16. Argo 隧道节点导出
  local argodomain="" argoshow=""
  [ -s "${AGSBX_DIR}/sbargoym.log" ] && argodomain="$(tr -d ' \r\n' < "${AGSBX_DIR}/sbargoym.log")"
  [ -z "$argodomain" ] && argodomain="$(extract_trycloudflare_domain || true)"

  if [ -n "$argodomain" ] && [ -s "${AGSBX_DIR}/vlvm" ]; then
    local vlvm tu="(TCP)" vlvmvx="" argo_link_443="" argo_link_80="" r443 r80
    vlvm="$(tr -d ' \r\n' < "${AGSBX_DIR}/vlvm")"
    grep -q "quic" "${AGSBX_DIR}/cftupr.log" 2>/dev/null && tu="(UDP)"

    if [ "$vlvm" = "Vmess" ]; then
      vlvmvx="Vmess-ws"
      r443="${sxname}vmess-ws-tls-argo${tu}-${hostname}-443"
      r80="${sxname}vmess-ws-argo${tu}-${hostname}-80"
      argo_link_443="vmess://$(b64_oneline "{ \"v\": \"2\", \"ps\": \"$(json_escape "$r443")\", \"add\": \"$(json_escape "$cdnip1")\", \"port\": \"443\", \"id\": \"$(json_escape "$uuid")\", \"aid\": \"0\", \"scy\": \"auto\", \"net\": \"ws\", \"type\": \"none\", \"host\": \"$(json_escape "$argodomain")\", \"path\": \"/$(json_escape "$uuid")-vm\", \"tls\": \"tls\", \"sni\": \"$(json_escape "$argodomain")\", \"alpn\": \"\", \"fp\": \"chrome\" }")"
      argo_link_80="vmess://$(b64_oneline "{ \"v\": \"2\", \"ps\": \"$(json_escape "$r80")\", \"add\": \"$(json_escape "$cdnip2")\", \"port\": \"80\", \"id\": \"$(json_escape "$uuid")\", \"aid\": \"0\", \"scy\": \"auto\", \"net\": \"ws\", \"type\": \"none\", \"host\": \"$(json_escape "$argodomain")\", \"path\": \"/$(json_escape "$uuid")-vm\", \"tls\": \"\" }")"
      printf '%s\n%s\n' "$argo_link_443" "$argo_link_80" >> "${AGSBX_DIR}/jhsub.txt"
      sb_nodes+=("$(cat <<EOF
    {
      "type": "vmess",
      "tag": "$(json_escape "$r443")",
      "server": "$(json_escape "$cdnip1")",
      "server_port": 443,
      "uuid": "$(json_escape "$uuid")",
      "security": "auto",
      "tls": { "enabled": true, "server_name": "$(json_escape "$argodomain")", "insecure": false, "utls": { "enabled": true, "fingerprint": "chrome" } },
      "transport": { "type": "ws", "path": "/$(json_escape "$uuid")-vm", "headers": { "Host": ["$(json_escape "$argodomain")"] } }
    },
    {
      "type": "vmess",
      "tag": "$(json_escape "$r80")",
      "server": "$(json_escape "$cdnip2")",
      "server_port": 80,
      "uuid": "$(json_escape "$uuid")",
      "security": "auto",
      "transport": { "type": "ws", "path": "/$(json_escape "$uuid")-vm", "headers": { "Host": ["$(json_escape "$argodomain")"] } }
    }
EOF
)")
      sb_tags+=("\"$(json_escape "$r443")\"" "\"$(json_escape "$r80")\"")
      cl_nodes+=("$(cat <<EOF
- name: $(yaml_quote "$r443")
  type: vmess
  server: $(yaml_quote "$cdnip1")
  port: 443
  uuid: $(yaml_quote "$uuid")
  alterId: 0
  cipher: auto
  udp: true
  tls: true
  network: ws
  servername: $(yaml_quote "$argodomain")
  ws-opts:
    path: $(yaml_quote "/${uuid}-vm")
    headers:
      Host: $(yaml_quote "$argodomain")
- name: $(yaml_quote "$r80")
  type: vmess
  server: $(yaml_quote "$cdnip2")
  port: 80
  uuid: $(yaml_quote "$uuid")
  alterId: 0
  cipher: auto
  udp: true
  tls: false
  network: ws
  ws-opts:
    path: $(yaml_quote "/${uuid}-vm")
    headers:
      Host: $(yaml_quote "$argodomain")
EOF
)")
      cl_tags+=("    - $(yaml_quote "$r443")" "    - $(yaml_quote "$r80")")
    elif [ "$vlvm" = "Vless" ]; then
      vlvmvx="Vless-ws"
      r443="${sxname}vless-ws-tls-argo${tu}-enc-vision-${hostname}-443"
      r80="${sxname}vless-ws-argo${tu}-enc-vision-${hostname}-80"
      argo_link_443="vless://${uuid}@${cdnip1}:443?encryption=$(urlencode "$enkey")&flow=xtls-rprx-vision&type=ws&host=${argodomain}&path=%2F${uuid}-vw&security=tls&sni=${argodomain}&fp=chrome&insecure=0&allowInsecure=0#$(urlencode "$r443")"
      argo_link_80="vless://${uuid}@${cdnip2}:80?encryption=$(urlencode "$enkey")&flow=xtls-rprx-vision&type=ws&host=${argodomain}&path=%2F${uuid}-vw&security=none#$(urlencode "$r80")"
      printf '%s\n%s\n' "$argo_link_443" "$argo_link_80" >> "${AGSBX_DIR}/jhsub.txt"
      cl_nodes+=("$(cat <<EOF
- name: $(yaml_quote "$r443")
  type: vless
  server: $(yaml_quote "$cdnip1")
  port: 443
  uuid: $(yaml_quote "$uuid")
  encryption: $(yaml_quote "$enkey")
  flow: xtls-rprx-vision
  udp: true
  tls: true
  servername: $(yaml_quote "$argodomain")
  skip-cert-verify: false
  network: ws
  ws-opts:
    path: $(yaml_quote "/${uuid}-vw")
    headers:
      Host: $(yaml_quote "$argodomain")
- name: $(yaml_quote "$r80")
  type: vless
  server: $(yaml_quote "$cdnip2")
  port: 80
  uuid: $(yaml_quote "$uuid")
  encryption: $(yaml_quote "$enkey")
  flow: xtls-rprx-vision
  udp: true
  tls: false
  network: ws
  ws-opts:
    path: $(yaml_quote "/${uuid}-vw")
    headers:
      Host: $(yaml_quote "$argodomain")
EOF
)")
      cl_tags+=("    - $(yaml_quote "$r443")" "    - $(yaml_quote "$r80")")
    elif [ "$vlvm" = "Vlessx" ]; then
      vlvmvx="Vless-xhttp"
      r443="${sxname}vless-xhttp-tls-argo${tu}-enc-vision-${hostname}-443"
      r80="${sxname}vless-xhttp-argo${tu}-enc-vision-${hostname}-80"
      argo_link_443="vless://${uuid}@${cdnip1}:443?encryption=$(urlencode "$enkey")&flow=xtls-rprx-vision&type=xhttp&host=${argodomain}&path=%2F${uuid}-vx&security=tls&sni=${argodomain}&mode=auto&fp=chrome&insecure=0&allowInsecure=0#$(urlencode "$r443")"
      argo_link_80="vless://${uuid}@${cdnip2}:80?encryption=$(urlencode "$enkey")&flow=xtls-rprx-vision&type=xhttp&host=${argodomain}&mode=auto&path=%2F${uuid}-vx&security=none#$(urlencode "$r80")"
      printf '%s\n%s\n' "$argo_link_443" "$argo_link_80" >> "${AGSBX_DIR}/jhsub.txt"
      cl_nodes+=("$(cat <<EOF
- name: $(yaml_quote "$r443")
  type: vless
  server: $(yaml_quote "$cdnip1")
  port: 443
  uuid: $(yaml_quote "$uuid")
  encryption: $(yaml_quote "$enkey")
  flow: xtls-rprx-vision
  udp: true
  tls: true
  servername: $(yaml_quote "$argodomain")
  skip-cert-verify: false
  network: xhttp
  xhttp-opts:
    path: $(yaml_quote "/${uuid}-vx")
    host: $(yaml_quote "$argodomain")
    mode: auto
- name: $(yaml_quote "$r80")
  type: vless
  server: $(yaml_quote "$cdnip2")
  port: 80
  uuid: $(yaml_quote "$uuid")
  encryption: $(yaml_quote "$enkey")
  flow: xtls-rprx-vision
  udp: true
  tls: false
  network: xhttp
  xhttp-opts:
    path: $(yaml_quote "/${uuid}-vx")
    host: $(yaml_quote "$argodomain")
    mode: auto
EOF
)")
      cl_tags+=("    - $(yaml_quote "$r443")" "    - $(yaml_quote "$r80")")
    fi

    local tn_mode="Argo 临时隧道"
    [ -s "${AGSBX_DIR}/argo.env" ] && tn_mode="Argo 固定隧道（Token 已加密保存于 argo.env）"
    argoshow="Argo 隧道正在转发 ${vlvmvx} 协议端口：$(tr -d ' \r\n' < "${AGSBX_DIR}/argoport.log" 2>/dev/null)
Argo 域名：${argodomain}（${tn_mode}）

1、💣 443 端口 ${vlvmvx}-tls-argo 节点（可更换任意优选 IP 与 443 系端口）：
${argo_link_443}

2、💣 80 端口 ${vlvmvx}-argo 节点（可更换任意优选 IP 与 80 系端口）：
${argo_link_80}"
  fi

  # 组装始终合法的 Sing-box 订阅 JSON（修复原版仅启用 Xray 协议时悬空逗号破坏 JSON 的漏洞）
  local sb_nodes_block="" sb_selector_tags="" sb_urltest_block="" i
  if [ "${#sb_nodes[@]}" -gt 0 ]; then
    for (( i = 0; i < ${#sb_nodes[@]}; i++ )); do
      sb_nodes_block+="${sb_nodes[$i]},
"
    done
    local joined_sb_tags=""
    for (( i = 0; i < ${#sb_tags[@]}; i++ )); do
      [ "$i" -gt 0 ] && joined_sb_tags+=", "
      joined_sb_tags+="${sb_tags[$i]}"
    done
    sb_selector_tags="\"auto\", ${joined_sb_tags}"
    sb_urltest_block="$(cat <<EOF
    {
      "type": "urltest",
      "tag": "auto",
      "outbounds": [ ${joined_sb_tags} ],
      "url": "https://www.gstatic.com/generate_204",
      "interval": "10m",
      "tolerance": 30,
      "idle_timeout": "30m"
    },
EOF
)"
  else
    sb_selector_tags="\"direct\""
  fi

  cat > "${AGSBX_DIR}/sbox.json" <<EOF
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
${sb_nodes_block}    {
      "type": "selector",
      "tag": "proxy",
      "outbounds": [ ${sb_selector_tags} ]
    },
${sb_urltest_block}    {
      "type": "direct",
      "tag": "direct"
    }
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

  # 组装始终合法的 Clash/Mihomo 订阅 YAML（修复原版无 Clash 节点时 proxies 为空崩溃问题）
  local cl_proxies_block="[]" cl_group_refs="    - DIRECT"
  if [ "${#cl_nodes[@]}" -gt 0 ]; then
    cl_proxies_block="$(printf '\n%s' "${cl_nodes[@]}")"
    cl_group_refs="$(printf '%s\n' "${cl_tags[@]}")"
  fi

  cat > "${AGSBX_DIR}/clmi.yaml" <<EOF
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

proxies:${cl_proxies_block}

proxy-groups:
  - name: 负载均衡
    type: load-balance
    url: https://www.gstatic.com/generate_204
    interval: 300
    strategy: round-robin
    proxies:
${cl_group_refs}
  - name: 自动选择
    type: url-test
    url: https://www.gstatic.com/generate_204
    interval: 300
    tolerance: 50
    proxies:
${cl_group_refs}
  - name: 🌍选择代理节点
    type: select
    proxies:
      - 负载均衡
      - 自动选择
      - DIRECT
${cl_group_refs}

rules:
  - GEOIP,LAN,DIRECT
  - GEOSITE,CN,DIRECT
  - GEOIP,CN,DIRECT
  - MATCH,🌍选择代理节点
EOF
  chmod 600 "${AGSBX_DIR}/sbox.json" "${AGSBX_DIR}/clmi.yaml" "${AGSBX_DIR}/jhsub.txt"

  # 若启用了本地 HTTP 订阅目录，将最新生成的订阅文件同步到隔离目录（0644），保护主目录维持 0700
  if [ -s "${AGSBX_DIR}/subtoken.log" ]; then
    local sync_token
    sync_token="$(tr -d ' \r\n' < "${AGSBX_DIR}/subtoken.log")"
    if valid_token_id "$sync_token" && [ -d "${WEBSBX_DIR}/${sync_token}" ]; then
      for f in clmi.yaml sbox.json jhsub.txt; do
        cp -f "${AGSBX_DIR}/${f}" "${WEBSBX_DIR}/${sync_token}/${f}"
        chmod 644 "${WEBSBX_DIR}/${sync_token}/${f}" 2>/dev/null || true
      done
    fi
  fi

  if [ -n "$argoshow" ]; then
    echo "---------------------------------------------------------"
    printf '%s\n\n' "$argoshow"
  fi

  if [ -s "${AGSBX_DIR}/subport.log" ] && [ -s "${AGSBX_DIR}/subtoken.log" ]; then
    local showsubport showsubtoken suburl
    showsubport="$(tr -d ' \r\n' < "${AGSBX_DIR}/subport.log")"
    showsubtoken="$(tr -d ' \r\n' < "${AGSBX_DIR}/subtoken.log")"
    if is_websbx_running "$showsubport"; then
      suburl="${server_ip_url}:${showsubport}/${showsubtoken}"
      echo "**********************************************************"
      echo "Clash / Mihomo 订阅地址：http://${suburl}/clmi.yaml"
      [ "${#sb_nodes[@]}" -gt 0 ] && echo "Sing-box 订阅地址：http://${suburl}/sbox.json"
      echo "聚合单节点订阅地址：http://${suburl}/jhsub.txt"
      echo "**********************************************************"
      echo
    fi
  fi

  echo "---------------------------------------------------------"
  echo "聚合节点文件保存位置：${AGSBX_DIR}/jhsub.txt（可执行 cat \"${AGSBX_DIR}/jhsub.txt\" 查看）"
  echo "========================================================="
  showmode
}

# ==============================================================================
# 清理、重启与升级子命令处理（修复原版 res 无法唤醒已停止服务与非 root 报错问题）
# ==============================================================================

cleandel() {
  if has_systemd; then
    for svc in xr sb argo agsbx-sub; do
      systemctl stop "$svc" >/dev/null 2>&1 || true
      systemctl disable "$svc" >/dev/null 2>&1 || true
    done
    rm -f /etc/systemd/system/xr.service /etc/systemd/system/sb.service /etc/systemd/system/argo.service /etc/systemd/system/agsbx-sub.service
    systemctl daemon-reload >/dev/null 2>&1 || true
  elif has_openrc; then
    for svc in sing-box xray argo agsbx-sub; do
      rc-service "$svc" stop >/dev/null 2>&1 || true
      rc-update del "$svc" default >/dev/null 2>&1 || true
    done
    rm -f /etc/init.d/sing-box /etc/init.d/xray /etc/init.d/argo /etc/init.d/agsbx-sub \
          /etc/local.d/alpineargosbx.start /etc/local.d/alpinesubsbx.start
  fi

  stop_binary "${AGSBX_DIR}/sing-box" "${AGSBX_DIR}/sing-box.pid"
  stop_binary "${AGSBX_DIR}/xray" "${AGSBX_DIR}/xray.pid"
  stop_binary "${AGSBX_DIR}/cloudflared" "${AGSBX_DIR}/argo.pid"
  stop_websbx

  remove_bashrc_hook
  update_crontab_entries "clean"
  clean_firewall_rules
  save_firewall_rules

  # 若安装时曾备份过 resolv.conf，卸载时自动恢复
  if [ "$ACTION" = "del" ] && is_root && [ -f /etc/resolv.conf.agsbx.bak ]; then
    cp -f /etc/resolv.conf.agsbx.bak /etc/resolv.conf 2>/dev/null || true
    rm -f /etc/resolv.conf.agsbx.bak
  fi
}

restart_all_configured() {
  local quiet="${1:-no}"
  if [ -s "${AGSBX_DIR}/xr.json" ]; then
    [ "$quiet" = "yes" ] && is_bin_running "${AGSBX_DIR}/xray" || start_xray_service
  fi
  if [ -s "${AGSBX_DIR}/sb.json" ]; then
    [ "$quiet" = "yes" ] && is_bin_running "${AGSBX_DIR}/sing-box" || start_sb_service
  fi
  if [ -s "${AGSBX_DIR}/run-argo.sh" ]; then
    [ "$quiet" = "yes" ] && is_bin_running "${AGSBX_DIR}/cloudflared" || start_argo_service
  fi
  if [ -s "${AGSBX_DIR}/run-websbx.sh" ] && [ -s "${AGSBX_DIR}/subport.log" ]; then
    local sp
    sp="$(tr -d ' \r\n' < "${AGSBX_DIR}/subport.log")"
    if [ "$quiet" != "yes" ] || ! is_websbx_running "$sp"; then
      if has_systemd; then
        systemctl restart agsbx-sub >/dev/null 2>&1 || true
      elif has_openrc; then
        rc-service agsbx-sub restart >/dev/null 2>&1 || true
      else
        stop_websbx
        nohup "${AGSBX_DIR}/run-websbx.sh" >/dev/null 2>&1 &
        printf '%s\n' "$!" > "${AGSBX_DIR}/websbx.pid"
      fi
    fi
  fi
}

case "$ACTION" in
  del)
    cleandel
    rm -rf "${SCRIPT_PATH}" "${AGSBX_DIR}" "${WEBSBX_DIR}"
    log_info "卸载完成（仅清理 Argosbx 自身服务与防火墙规则，不影响系统原有配置）"
    showmode
    exit 0
    ;;
  rep)
    cleandel
    rm -f "${AGSBX_DIR}/sb.json" "${AGSBX_DIR}/xr.json" \
          "${AGSBX_DIR}/sbargoym.log" "${AGSBX_DIR}/sbargotoken.log" "${AGSBX_DIR}/argo.env" \
          "${AGSBX_DIR}/argo.log" "${AGSBX_DIR}/argoport.log" "${AGSBX_DIR}/run-argo.sh" \
          "${AGSBX_DIR}/run-websbx.sh" "${AGSBX_DIR}/cdnym" "${AGSBX_DIR}/name" "${AGSBX_DIR}/hyjpt.log"
    log_info "Argosbx 协议重置清理完成，开始按新参数重新部署……"
    echo
    ;;
  list)
    cip
    exit 0
    ;;
  status)
    argosbxstatus
    exit 0
    ;;
  auto-recover)
    restart_all_configured "yes"
    exit 0
    ;;
  upx)
    has_systemd && systemctl stop xr >/dev/null 2>&1 || true
    has_openrc  && rc-service xray stop >/dev/null 2>&1 || true
    stop_binary "${AGSBX_DIR}/xray" "${AGSBX_DIR}/xray.pid"
    upxray
    start_xray_service
    log_info "Xray 内核更新并重启完成！"
    sleep 2
    cip
    exit 0
    ;;
  ups)
    has_systemd && systemctl stop sb >/dev/null 2>&1 || true
    has_openrc  && rc-service sing-box stop >/dev/null 2>&1 || true
    stop_binary "${AGSBX_DIR}/sing-box" "${AGSBX_DIR}/sing-box.pid"
    upsingbox
    start_sb_service
    log_info "Sing-box 内核更新并重启完成！"
    sleep 2
    cip
    exit 0
    ;;
  upa)
    has_systemd && systemctl stop argo >/dev/null 2>&1 || true
    has_openrc  && rc-service argo stop >/dev/null 2>&1 || true
    stop_binary "${AGSBX_DIR}/cloudflared" "${AGSBX_DIR}/argo.pid"
    upcloudflared
    start_argo_service
    log_info "Cloudflared-argo 内核更新并重启完成！"
    sleep 3
    cip
    exit 0
    ;;
  res)
    restart_all_configured "no"
    sleep 3
    log_info "所有已配置内核服务重启完成！"
    cip
    exit 0
    ;;
esac

# ==============================================================================
# 主安装流程入口
# ==============================================================================

if ! is_bin_running "${AGSBX_DIR}/sing-box" && ! is_bin_running "${AGSBX_DIR}/xray" && { [ "$ACTION" = "rep" ] || any_proto_selected; }; then
  stop_binary "${AGSBX_DIR}/sing-box" "${AGSBX_DIR}/sing-box.pid"
  stop_binary "${AGSBX_DIR}/xray" "${AGSBX_DIR}/xray.pid"
  stop_binary "${AGSBX_DIR}/cloudflared" "${AGSBX_DIR}/argo.pid"

  # 修复原版盲目覆盖 /etc/resolv.conf 导致纯 IPv4 机器偶发超时后全机断网的灾难性 Bug：
  # 仅当确认为纯 IPv6 机器且无法解析/访问 GitHub IPv4 资源时，才在备份后追加 NAT64/DNS64
  if is_root && [ -w /etc/resolv.conf ]; then
    if [ -z "$(detect_public_ip 4 || true)" ] && [ -n "$(detect_public_ip 6 || true)" ]; then
      if ! http_get "https://github.com" "" 5 >/dev/null 2>&1; then
        [ -f /etc/resolv.conf.agsbx.bak ] || cp -f /etc/resolv.conf /etc/resolv.conf.agsbx.bak 2>/dev/null || true
        if ! grep -q '2a00:1098:2b::1' /etc/resolv.conf 2>/dev/null; then
          log_info "检测到纯 IPv6 环境且无法直连 GitHub，已备份 /etc/resolv.conf 并追加 DNS64 解析服务器"
          printf '\nnameserver 2a00:1098:2b::1\nnameserver 2a00:1098:2c::1\n' >> /etc/resolv.conf
        fi
      fi
    fi
  fi

  log_info "VPS 系统：${op}"
  log_info "CPU 架构：${cpu}"
  log_info "开始部署 Argosbx 安全加固版……"

  ensure_tls_certificates
  ins

  if [ -n "$hyjpt" ] && [ "${hyp:-}" = "yes" ] && [ -s "${AGSBX_DIR}/port_hy2" ]; then
    apply_hy2_porthop "$hyjpt" "$(tr -d ' \r\n' < "${AGSBX_DIR}/port_hy2")"
  fi

  [ -n "$sub" ] && setup_subscription_serve
  cip
else
  log_info "Argosbx 脚本已安装且正在运行（如需重置协议请追加 rep 参数）"
  echo
  argosbxstatus
  echo
  showmode
fi
