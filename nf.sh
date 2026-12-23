#!/usr/bin/env bash
# nf — nftables 内核级端口转发管理（TUI）
#
# 表名: ip nf      配置: /etc/nf/rules/rule-*.conf
# 仅做 L4 (TCP/UDP) 转发；不含加密伪装、流量统计、限速。
set -uo pipefail

SCRIPT_VERSION="v2.3.0"
CONF_DIR="/etc/nf"
RULES_DIR="$CONF_DIR/rules"
NFT_FILE="$CONF_DIR/nf.nft"
HEALTH_FILE="$CONF_DIR/health.conf"
SETTINGS_FILE="$CONF_DIR/settings.conf"
HEALTH_SCRIPT="/usr/local/bin/nf-health.sh"
TABLE="nf"
MARK_BASE=$((0x6e6600))
MAX_RULES=255
INIT_SYSTEM="systemd"

# 颜色
R='\033[0;31m'; G='\033[0;32m'; Y='\033[1;33m'; B='\033[0;34m'; C='\033[0;36m'; GRAY='\033[0;90m'; NC='\033[0m'
# 兼容 xwPF 风格的变量名
GREEN="$G"; BLUE="$B"; YELLOW="$Y"; RED="$R"

msg_ok()   { echo -e "${G}✓${NC} $*"; }
msg_err()  { echo -e "${R}✗${NC} $*" >&2; }
msg_warn() { echo -e "${Y}!${NC} $*"; }
msg_line() { echo -e "${C}────────────────────────────────────────────────────────────${NC}"; }
pause()    { read -r -p "按回车继续..." _ || true; }
rd()       { read -r -p "$1" "$2" || { echo; exit 0; }; }

need_root() { [ "$(id -u)" -eq 0 ] || { msg_err "需要 root 权限"; exit 1; }; }

# 检测 init 系统：systemd / openrc / none
detect_init() {
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    INIT_SYSTEM="systemd"
  elif command -v rc-update >/dev/null 2>&1 || [ -x /sbin/openrc-run ]; then
    INIT_SYSTEM="openrc"
  else
    INIT_SYSTEM="none"
  fi
}

require_nft() {
  command -v nft >/dev/null 2>&1 || { msg_err "未找到 nft。Debian/Ubuntu: apt install -y nftables"; exit 1; }
}

# ─────────────────────────── 校验 ───────────────────────────
valid_port() {
  local p="$1"
  [[ "$p" =~ ^[0-9]+$ ]] || return 1
  case "$p" in 0*) return 1 ;; esac
  [ "$p" -ge 1 ] && [ "$p" -le 65535 ]
}
valid_ipv4() {
  [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
  local IFS=. o
  for o in $1; do
    case "$o" in 0[0-9]*) return 1 ;; esac
    [ "$o" -le 255 ] || return 1
  done
  return 0
}
valid_iface() { [ -d "/sys/class/net/$1" ]; }
valid_iface_name() { [[ "$1" =~ ^[A-Za-z0-9_.@:-]+$ ]]; }
valid_ipv6() {
  local a="$1" seg n
  [[ "$a" == *:* ]] || return 1
  [[ "$a" =~ ^[0-9A-Fa-f:]+$ ]] || return 1
  case "$a" in *::*::*|*:::) return 1 ;; esac
  case "$a" in
    *::) ;;
    *:) return 1 ;;
    ::*) ;;
    :*) return 1 ;;
  esac
  if [[ "$a" == *"::"* ]]; then
    n=0
    local left="${a%%::*}" right="${a#*::}"
    if [ -n "$left" ]; then n=$((n + $(printf '%s' "$left" | awk -F: '{print NF}'))); fi
    if [ -n "$right" ]; then n=$((n + $(printf '%s' "$right" | awk -F: '{print NF}'))); fi
    [ "$n" -le 7 ] || return 1
  else
    n=$(printf '%s' "$a" | awk -F: '{print NF}')
    [ "$n" -eq 8 ] || return 1
  fi
  for seg in $(printf '%s' "$a" | tr ':' ' '); do
    [[ "$seg" =~ ^[0-9A-Fa-f]{1,4}$ ]] || return 1
  done
  return 0
}
valid_host() {
  local h="$1"
  [ -n "$h" ] || return 1
  valid_ipv4 "$h" && return 0
  valid_ipv6 "$h" && return 0
  # 纯数字/带点纯数字（如 515、1.2.3）不是合法域名，按写错的 IP 处理
  [[ "$h" =~ ^[0-9.]+$ ]] && return 1
  [[ "$h" =~ ^[A-Za-z0-9_]([A-Za-z0-9_.-]*[A-Za-z0-9_])?\.?$ ]]
}
# 目标 token "host:port" / "[v6]:port" 拆成 host|port（host 不带方括号）
split_target() {
  local t="$1" h p
  if [[ "$t" == '['*']'* ]]; then
    h="${t#[}"; h="${h%%]*}"
    p="${t#*]}"; p="${p#:}"
  else
    h="${t%:*}"; p="${t##*:}"
  fi
  printf '%s|%s\n' "$h" "$p"
}
format_target() {
  # host port -> REMOTE token
  if valid_ipv6 "$1"; then printf '[%s]:%s\n' "$1" "$2"; else printf '%s:%s\n' "$1" "$2"; fi
}
valid_rule_id() {
  local v="$1"
  [[ "$v" =~ ^[0-9]+$ ]] || return 1
  [ "${#v}" -le 3 ] || return 1
  local n=$((10#$v))
  [ "$n" -ge 1 ] && [ "$n" -le 255 ]
}
valid_target() {
  # host:port 或 [v6]:port — host 允许 IPv4/IPv6/域名，port 必须合法
  local t="$1" h p
  [[ "$t" == *:* ]] || return 1
  IFS='|' read -r h p < <(split_target "$t")
  [ -n "$h" ] && valid_port "$p" && valid_host "$h"
}
resolve_ipv4() {
  # 输出 IPv4 地址；已是 IP 则原样返回；只接受 IPv4（getent hosts 可能先给 IPv6）
  local h="$1" ip=""
  if valid_ipv4 "$h"; then echo "$h"; return 0; fi
  if command -v getent >/dev/null 2>&1; then
    ip=$(getent ahostsv4 "$h" 2>/dev/null | awk '{print $1}' | head -1)
    if [ -z "$ip" ]; then
      ip=$(getent hosts "$h" 2>/dev/null | awk '$1 ~ /^([0-9]{1,3}\.){3}[0-9]{1,3}$/ {print $1}' | head -1)
    fi
  fi
  if [ -z "$ip" ] && command -v nslookup >/dev/null 2>&1; then
    # 只取 Name: 之后的 Address 行，避免把 DNS 服务器地址当结果
    ip=$(nslookup "$h" 2>/dev/null | awk '
      /^Name:/ { seen=1; next }
      seen && /^Address/ { sub(/^Address[^:]*:[ \t]*/, ""); sub(/:.*/, ""); print; exit }
    ')
  fi
  valid_ipv4 "$ip" || return 1
  echo "$ip"
}

resolve_ipv6() {
  # 输出 IPv6 地址；已是 IPv6 则原样返回
  local h="$1" ip=""
  if valid_ipv6 "$h"; then echo "$h"; return 0; fi
  if command -v getent >/dev/null 2>&1; then
    ip=$(getent ahostsv6 "$h" 2>/dev/null | awk '{print $1}' | head -1)
  fi
  valid_ipv6 "$ip" || return 1
  echo "$ip"
}

# 内部加速项（默认开，无需用户配置）：
#   OFFLOAD=flowtable 快路径  AUTO_SNAT=渲染时解析出口源 IP 写 snat 替代 masquerade
OFFLOAD_STATUS=""      # 本轮渲染实际启用情况
load_settings() {
  OFFLOAD="true"; AUTO_SNAT="true"
  [ -f "$SETTINGS_FILE" ] || return 0
  local line k v
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    case "$line" in ''|'#'*) continue ;; esac
    [[ "$line" == *"="* ]] || continue
    k="${line%%=*}"; v="${line#*=}"
    case "$v" in \'*\') v="${v#\'}"; v="${v%\'}" ;; esac
    case "$k" in
      OFFLOAD) case "$v" in true|false) OFFLOAD="$v" ;; esac ;;
      AUTO_SNAT) case "$v" in true|false) AUTO_SNAT="$v" ;; esac ;;
    esac
  done < "$SETTINGS_FILE"
}
settings_save() {
  mkdir -p "$CONF_DIR"
  printf "OFFLOAD='%s'\nAUTO_SNAT='%s'\n" "${OFFLOAD:-true}" "${AUTO_SNAT:-true}" > "$SETTINGS_FILE"
}

ip_route_src() {
  # 到目标 IP 的出口源地址；指定了出口网卡就只按该网卡查，查不到返回空（调用方回退 masquerade）
  # $3 = 4 或 6（默认 4）
  local ip="$1" oif="${2:-}" fam="${3:-4}" out="" cmd=ip
  [ "$fam" = "6" ] && cmd="ip -6"
  if [ -n "$oif" ]; then
    out=$($cmd route get "$ip" oif "$oif" 2>/dev/null || true)
  else
    out=$($cmd route get "$ip" 2>/dev/null || true)
  fi
  printf '%s\n' "$out" | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}'
}

# ─────────────────────────── 规则读写 ───────────────────────────
reset_rule_vars() {
  RULE_ID=""; RULE_NAME=""; PROTOCOL="both"; LISTEN_IP=""; LISTEN_PORT=""
  IN_IFACE=""; REMOTE=""; WEIGHTS=""; BALANCE="off"; FAILOVER="false"
  OUT_IP=""; OUT_IFACE=""; ENABLED="true"; NOTE=""; CREATED_TIME=""
  REMOTE_IP=""; REMOTE_PORT=""
}

load_rule_from_file() {
  # 纯解析不执行：逐行读 KEY='VALUE'，只接受白名单字段；防止导入/手改的规则文件被当 shell 执行
  local f="$1" line k v
  [ -f "$f" ] || return 1
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    case "$line" in ''|'#'*) continue ;; esac
    [[ "$line" == *"="* ]] || continue
    k="${line%%=*}"; v="${line#*=}"
    k="$(printf '%s' "$k" | tr -d ' \t')"
    case "$k" in
      RULE_ID|RULE_NAME|PROTOCOL|LISTEN_IP|LISTEN_PORT|IN_IFACE|REMOTE|WEIGHTS|BALANCE|FAILOVER|OUT_IP|OUT_IFACE|ENABLED|NOTE|CREATED_TIME) ;;
      *) continue ;;
    esac
    case "$v" in
      \'*\') v="${v#\'}"; v="${v%\'}" ;;
    esac
    printf -v "$k" '%s' "$v"
  done < "$f"
  return 0
}

load_rule() {
  reset_rule_vars
  local f="$1" fn
  [ -f "$f" ] || return 1
  load_rule_from_file "$f" || return 1
  # 以文件名为准（导入/手改导致 RULE_ID 与文件名不一致时，健康状态和 mark 才对得上）
  fn="${f##*/rule-}"; fn="${fn%.conf}"
  if valid_rule_id "$fn"; then RULE_ID="$fn"; fi
  return 0
}

rule_file() { echo "$RULES_DIR/rule-$1.conf"; }

target_count() {
  # REMOTE 里目标个数（空则 0）
  local n=0 t
  for t in $(printf '%s' "${REMOTE:-}" | tr ',' ' '); do [ -n "$t" ] && n=$((n + 1)); done
  echo "$n"
}

list_rule_ids() {
  local f
  for f in "$RULES_DIR"/rule-*.conf; do
    [ -f "$f" ] || continue
    local b="${f##*/rule-}"; echo "${b%.conf}"
  done | sort -n
}

save_current_rule() {
  local f; f=$(rule_file "$RULE_ID")
  mkdir -p "$RULES_DIR"
  chmod 700 "$CONF_DIR" "$RULES_DIR" 2>/dev/null || true
  cat > "$f" <<EOF
RULE_ID='$RULE_ID'
RULE_NAME='$(printf '%s' "$RULE_NAME" | tr -d "'\\r\\n")'
PROTOCOL='$PROTOCOL'
LISTEN_IP='$LISTEN_IP'
LISTEN_PORT='$LISTEN_PORT'
IN_IFACE='$IN_IFACE'
REMOTE='$REMOTE'
WEIGHTS='$WEIGHTS'
BALANCE='$BALANCE'
FAILOVER='$FAILOVER'
OUT_IP='$OUT_IP'
OUT_IFACE='$OUT_IFACE'
ENABLED='$ENABLED'
NOTE='$(printf '%s' "$NOTE" | tr -d "'\\r\\n")'
CREATED_TIME='$CREATED_TIME'
EOF
  chmod 600 "$f" 2>/dev/null || true
}

next_rule_id() {
  # 按数值判断占用（rule-01.conf 与 rule-1.conf 视为同一 ID）
  local id used=" " nid
  for nid in $(list_rule_ids); do
    [[ "$nid" =~ ^[0-9]+$ ]] || continue
    used+="$((10#$nid)) "
  done
  for ((id = 1; id <= MAX_RULES; id++)); do
    case "$used" in *" $id "*) continue ;; esac
    echo "$id"; return 0
  done
  echo $((MAX_RULES + 1))
}


renumber_rules() {
  # 按 LISTEN_PORT 升序重排规则，并把 RULE_ID 连续编号为 1..N
  local tmpd f id port n=0 src dst
  tmpd=$(mktemp -d) || return 1
  while read -r id port; do
    src="$RULES_DIR/rule-$id.conf"
    [ -f "$src" ] || continue
    n=$((n + 1))
    dst="$tmpd/rule-$n.conf"
    sed "s/^RULE_ID=.*/RULE_ID='$n'/" "$src" > "$dst"
    chmod 600 "$dst" 2>/dev/null || true
  done < <(for f in "$RULES_DIR"/rule-*.conf; do
      [ -f "$f" ] || continue
      id="${f##*/rule-}"; id="${id%.conf}"
      port=$(grep -m1 '^LISTEN_PORT=' "$f" | cut -d"'" -f2)
      [[ "$port" =~ ^[0-9]+$ ]] || port=0
      echo "$id $port"
    done | sort -k2,2n -k1,1n)
  if [ "$n" -gt 0 ]; then
    rm -f "$RULES_DIR"/rule-*.conf
    cp "$tmpd"/rule-*.conf "$RULES_DIR"/ 2>/dev/null || true
  fi
  rm -rf "$tmpd"
  : > "$HEALTH_FILE" 2>/dev/null || true
  return 0
}

# ─────────────────────────── nft 规则集生成 ───────────────────────────
declare -A HEALTH_STATUS=()

load_health() {
  HEALTH_STATUS=()
  [ -f "$HEALTH_FILE" ] || return 0
  local id target status _
  while IFS='|' read -r id target status _; do
    case "$id" in ''|\#*) continue ;; esac
    HEALTH_STATUS["${id}|${target}"]="$status"
  done < "$HEALTH_FILE"
}

# 解析 REMOTE / WEIGHTS 为并列数组
# 参数: 规则变量(全局)
# 输出: T_HOSTS[@] T_PORTS[@] T_WEIGHTS[@]  T_COUNT
parse_targets() {
  T_HOSTS=(); T_PORTS=(); T_WEIGHTS=()
  local -a hosts weights
  IFS=',' read -ra hosts <<< "$REMOTE"
  if [ -n "$WEIGHTS" ]; then IFS=',' read -ra weights <<< "$WEIGHTS"; else weights=(); fi
  local i=0 h w th tp
  for h in "${hosts[@]}"; do
    h="$(printf '%s' "$h" | tr -d ' ')"
    [ -n "$h" ] || continue
    IFS='|' read -r th tp < <(split_target "$h")
    T_HOSTS+=("$th"); T_PORTS+=("$tp")
    w="${weights[$i]:-}"
    w="$(printf '%s' "$w" | tr -d ' ')"
    [ -n "$w" ] || w=1
    T_WEIGHTS+=("$w")
    i=$((i + 1))
  done
  T_COUNT=$i
}

# 生成一条规则的 prerouting / postrouting / forward 语段
# 输出到全局变量 RENDER_PRE / RENDER_POST / RENDER_FWD（每项多行）
build_rule_nft() {
  local id="$1"
  RENDER_PRE=""; RENDER_POST=""; RENDER_FWD=""; RULE_FAMILY="ip"
  [ "$ENABLED" = "true" ] || return 0

  # 渲染层校验（防止手改/导入后的坏数据）
  if ! valid_rule_id "$id"; then RENDER_ERR="规则 ID 非法: $id"; return 1; fi
  case "$PROTOCOL" in tcp|udp|both) ;; *) RENDER_ERR="协议非法: $PROTOCOL"; return 1 ;; esac
  case "$BALANCE" in ''|off|roundrobin|iphash) ;; *) RENDER_ERR="均衡模式非法: $BALANCE"; return 1 ;; esac
  case "$FAILOVER" in true|false) ;; *) RENDER_ERR="故障转移标记非法: $FAILOVER"; return 1 ;; esac
  valid_port "$LISTEN_PORT" || { RENDER_ERR="端口非法: $LISTEN_PORT"; return 1; }
  if [ -n "$LISTEN_IP" ] && ! valid_ipv4 "$LISTEN_IP" && ! valid_ipv6 "$LISTEN_IP"; then
    RENDER_ERR="入口 IP 非法: $LISTEN_IP"; return 1
  fi
  if [ -n "$IN_IFACE" ] && ! valid_iface_name "$IN_IFACE"; then RENDER_ERR="入口网卡名非法: $IN_IFACE"; return 1; fi
  if [ -n "$OUT_IFACE" ] && ! valid_iface_name "$OUT_IFACE"; then RENDER_ERR="出口网卡名非法: $OUT_IFACE"; return 1; fi
  if [ -n "$OUT_IP" ] && ! valid_ipv4 "$OUT_IP" && ! valid_ipv6 "$OUT_IP"; then RENDER_ERR="出口 IP 非法: $OUT_IP"; return 1; fi

  local mark
  mark="$(printf '0x%x' $((MARK_BASE + 10#$id)))"
  RENDER_MARK="$mark"

  parse_targets
  [ "$T_COUNT" -gt 0 ] || { RENDER_ERR="没有目标"; return 1; }

  # 故障转移过滤（健康状态 key 与健康脚本一致：用 REMOTE 里的 token 形式，v6 带方括号）
  local -a f_hosts=() f_ports=() f_weights=()
  local i
  for ((i = 0; i < T_COUNT; i++)); do
    local tgt
    tgt=$(format_target "${T_HOSTS[$i]}" "${T_PORTS[$i]}")
    if [ "$FAILOVER" = "true" ] && [ "${HEALTH_STATUS["${id}|${tgt}"]:-healthy}" = "failed" ]; then
      continue
    fi
    f_hosts+=("${T_HOSTS[$i]}"); f_ports+=("${T_PORTS[$i]}"); f_weights+=("${T_WEIGHTS[$i]}")
  done
  # 全挂了：保留全部目标，避免黑洞
  if [ "${#f_hosts[@]}" -eq 0 ]; then
    f_hosts=("${T_HOSTS[@]}"); f_ports=("${T_PORTS[@]}"); f_weights=("${T_WEIGHTS[@]}")
  fi
  local n="${#f_hosts[@]}"

  # 目标地址校验 + 解析（IPv4/IPv6；域名先 A 后 AAAA）
  local -a ips=()
  local fam="" f
  for ((i = 0; i < n; i++)); do
    if ! valid_port "${f_ports[$i]}"; then RENDER_ERR="目标端口非法: ${f_ports[$i]}"; return 1; fi
    if ! valid_host "${f_hosts[$i]}"; then RENDER_ERR="目标主机非法: ${f_hosts[$i]}"; return 1; fi
    local rip="" fcur
    if valid_ipv4 "${f_hosts[$i]}"; then
      rip="${f_hosts[$i]}"; fcur=4
    elif valid_ipv6 "${f_hosts[$i]}"; then
      rip="${f_hosts[$i]}"; fcur=6
    else
      if rip=$(resolve_ipv4 "${f_hosts[$i]}" 2>/dev/null); then fcur=4
      elif rip=$(resolve_ipv6 "${f_hosts[$i]}" 2>/dev/null); then fcur=6
      else RENDER_ERR="无法解析目标 ${f_hosts[$i]}"; return 1; fi
    fi
    if [ -z "$fam" ]; then fam="$fcur"
    elif [ "$fam" != "$fcur" ]; then RENDER_ERR="v4/v6 目标不能混用"; return 1
    fi
    ips+=("$rip")
  done
  if [ "$fam" = "6" ]; then RULE_FAMILY="ip6"; else RULE_FAMILY="ip"; fi
  local dprefix="ip daddr"; local jhash_src="ip saddr"; local local_set="@local4"; local local_ok="true"; local rs_fam="4"
  if [ "$RULE_FAMILY" = "ip6" ]; then
    dprefix="ip6 daddr"; jhash_src="ip6 saddr"; local_set="@local6"; local_ok="${USE_LOCAL_SET6:-false}"; rs_fam="6"
  else
    local_ok="${USE_LOCAL_SET4:-false}"
  fi

  # 入口 IP / 出口 IP 族必须和目标一致
  if [ -n "$LISTEN_IP" ]; then
    if [ "$RULE_FAMILY" = "ip6" ] && ! valid_ipv6 "$LISTEN_IP"; then RENDER_ERR="入口 IP 与目标族不一致: $LISTEN_IP"; return 1; fi
    if [ "$RULE_FAMILY" = "ip" ] && ! valid_ipv4 "$LISTEN_IP"; then RENDER_ERR="入口 IP 与目标族不一致: $LISTEN_IP"; return 1; fi
  fi
  if [ -n "$OUT_IP" ]; then
    if [ "$RULE_FAMILY" = "ip6" ] && ! valid_ipv6 "$OUT_IP"; then RENDER_ERR="出口 IP 与目标族不一致: $OUT_IP"; return 1; fi
    if [ "$RULE_FAMILY" = "ip" ] && ! valid_ipv4 "$OUT_IP"; then RENDER_ERR="出口 IP 与目标族不一致: $OUT_IP"; return 1; fi
  fi

  # 匹配段
  local match=""
  [ -n "$IN_IFACE" ] && match+="iifname \"$IN_IFACE\" "
  if [ -n "$LISTEN_IP" ]; then
    match+="$dprefix $LISTEN_IP "
  elif [ "$local_ok" = "true" ]; then
    match+="$dprefix $local_set "
  else
    match+="fib daddr type local "
  fi
  case "$PROTOCOL" in
    tcp) match+="tcp dport $LISTEN_PORT " ;;
    udp) match+="udp dport $LISTEN_PORT " ;;
    *)   match+="meta l4proto { tcp, udp } th dport $LISTEN_PORT " ;;
  esac

  # dnat 目标表达式
  local dnat
  if [ "$n" -eq 1 ]; then
    if [ "$RULE_FAMILY" = "ip6" ]; then
      dnat="dnat to [${ips[0]}]:${f_ports[0]}"
    else
      dnat="dnat to ${ips[0]}:${f_ports[0]}"
    fi
  else
    local total=0 entries="" w j k
    for ((i = 0; i < n; i++)); do
      w="${f_weights[$i]}"
      if ! [[ "$w" =~ ^[0-9]+$ ]] || [ "$w" -lt 1 ] || [ "$w" -gt 16 ]; then
        RENDER_ERR="权重必须是 1-16 的整数: $w"; return 1
      fi
      if [ $((total + w)) -gt 64 ]; then RENDER_ERR="权重展开后超过 64 项"; return 1; fi
      for ((j = 0; j < w; j++)); do
        entries+=" $total : ${ips[$i]} . ${f_ports[$i]},"
        total=$((total + 1))
      done
    done
    entries="${entries%,}"
    if [ "$BALANCE" = "iphash" ]; then
      dnat="dnat to jhash $jhash_src mod $total map {$entries }"
    else
      dnat="dnat to numgen inc mod $total map {$entries }"
    fi
  fi

  RENDER_PRE="        ${match}ct mark set $mark counter $dnat comment \"nf:${id}\""

  # 回程 snat / masquerade
  local oif=""
  [ -n "$OUT_IFACE" ] && oif="oifname \"$OUT_IFACE\" "
  if [ -n "$OUT_IP" ]; then
    RENDER_POST="        ct mark $mark ${oif}snat to $OUT_IP"
  elif [ "${AUTO_SNAT:-false}" = "true" ]; then
    # 渲染时解析出口源 IP，写死 snat，省掉 masquerade 每包选源的路由查找
    local srcs="" s k uniq_src="" uniq_cnt=0
    for ((k = 0; k < n; k++)); do
      s=$(ip_route_src "${ips[$k]}" "$OUT_IFACE" "$rs_fam")
      if [ -n "$s" ]; then srcs+="$s"$'\n'; fi
    done
    uniq_src=$(printf '%s' "$srcs" | sort -u | grep -v '^$' || true)
    uniq_cnt=$(printf '%s' "$uniq_src" | grep -c . || true)
    if [ "$uniq_cnt" -eq 1 ]; then
      RENDER_POST="        ct mark $mark ${oif}snat to $uniq_src"
    else
      RENDER_POST="        ct mark $mark ${oif}masquerade"
    fi
  else
    RENDER_POST="        ct mark $mark ${oif}masquerade"
  fi

  RENDER_FWD="        ct mark $mark counter accept"
  return 0
}

generate_nft_body() {
  local ids id
  ids=$(list_rule_ids)
  local pre4="" post4="" fwd4="" marks4="" pre6="" post6="" fwd6="" marks6=""
  RENDER_WARNINGS=""
  V6_USED=0
  load_health
  load_settings

  # 本机地址列表 → set local4 / local6（替代每包 fib 查找）
  local local4 local6
  local4=$(ip -4 -o addr show 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | sort -u | tr '\n' ' ' | sed 's/ $//')
  local6=$(ip -6 -o addr show 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | sort -u | tr '\n' ' ' | sed 's/ $//')
  USE_LOCAL_SET4="false"; [ -n "$local4" ] && USE_LOCAL_SET4="true"
  USE_LOCAL_SET6="false"; [ -n "$local6" ] && USE_LOCAL_SET6="true"

  # flowtable 设备集合
  local flow_explicit="" need_all=0 ft_devices="" ft_count=0
  local -A seen_ids=()
  for id in $ids; do
    if ! valid_rule_id "$id"; then
      RENDER_WARNINGS+="文件 rule-${id}.conf: 编号非法，已跳过"$'\n'
      continue
    fi
    local nid=$((10#$id))
    if [ -n "${seen_ids[$nid]:-}" ]; then
      RENDER_WARNINGS+="规则 $id: 与规则 ${seen_ids[$nid]} 编号重复，已跳过"$'\n'
      continue
    fi
    seen_ids[$nid]="$id"
    load_rule "$(rule_file "$id")" || { RENDER_WARNINGS+="规则 $id: 文件读取失败，已跳过"$'\n'; continue; }
    [ "$ENABLED" = "true" ] || continue
    if [ -n "$IN_IFACE" ] && valid_iface_name "$IN_IFACE"; then flow_explicit+="$IN_IFACE"$'\n'; fi
    if [ -n "$OUT_IFACE" ] && valid_iface_name "$OUT_IFACE"; then flow_explicit+="$OUT_IFACE"$'\n'; fi
    if [ -z "$IN_IFACE" ] || [ -z "$OUT_IFACE" ]; then need_all=1; fi
    RENDER_ERR=""
    if ! build_rule_nft "$id"; then
      RENDER_WARNINGS+="规则 $id: ${RENDER_ERR:-生成失败}，已跳过"$'\n'
      continue
    fi
    if [ "$RULE_FAMILY" = "ip6" ]; then
      V6_USED=1
      [ -n "$RENDER_PRE" ] && pre6+="$RENDER_PRE"$'\n'
      [ -n "$RENDER_POST" ] && post6+="$RENDER_POST"$'\n'
      if [ -n "$RENDER_FWD" ]; then fwd6+="$RENDER_FWD"$'\n'; marks6+="$RENDER_MARK"$'\n'; fi
    else
      [ -n "$RENDER_PRE" ] && pre4+="$RENDER_PRE"$'\n'
      [ -n "$RENDER_POST" ] && post4+="$RENDER_POST"$'\n'
      if [ -n "$RENDER_FWD" ]; then fwd4+="$RENDER_FWD"$'\n'; marks4+="$RENDER_MARK"$'\n'; fi
    fi
  done

  # 组装 flowtable 设备：显式引用的网卡 + (有规则未限定网卡时) 所有非 lo 网卡
  if [ "${OFFLOAD:-false}" = "true" ] && [ "${NOFT:-0}" != "1" ] && [ -n "$ids" ]; then
    local cand="$flow_explicit"
    if [ "$need_all" -eq 1 ]; then
      cand+="$(ls /sys/class/net 2>/dev/null | grep -vE '^(lo|ifb.*)$' || true)"$'\n'
    fi
    ft_devices=$(printf '%s' "$cand" | grep -v '^$' | sort -u | while read -r d; do [ -d "/sys/class/net/$d" ] && echo "$d"; done | tr '\n' ',' | sed 's/,$//; s/,/, /g')
    ft_count=$(printf '%s' "$ft_devices" | tr ',' '\n' | grep -c . || true)
    if [ "$ft_count" -ge 1 ]; then
      :
    else
      :
      ft_devices=""
    fi
  fi

  {
    printf '%s\n' "#!/usr/sbin/nft -f" \
      "# nf $SCRIPT_VERSION — 自动生成，请勿手改（改 /etc/nf/rules/ 后执行 nf render）" \
      "table ip $TABLE" \
      "delete table ip $TABLE" \
      "table ip $TABLE {"
    if [ "$USE_LOCAL_SET4" = "true" ]; then
      printf '    set local4 {\n        type ipv4_addr;\n        elements = { %s }\n    }\n' "$(printf '%s' "$local4" | sed 's/ /, /g')"
    fi
    if [ -n "$ft_devices" ] && [ -n "$pre4$post4$fwd4" ]; then
      printf '    flowtable ft {\n        hook ingress priority filter;\n        devices = { %s }\n    }\n' "$ft_devices"
      local flow_adds="" _m
      while read -r _m; do [ -n "$_m" ] && flow_adds+="        ct mark $_m ct state established,related flow add @ft"$'\n'; done <<< "$marks4"
      fwd4="$flow_adds$fwd4"
    fi
    printf '%s\n' \
      "    chain prerouting {" \
      "        type nat hook prerouting priority dstnat; policy accept;" \
      "${pre4}    }" \
      "    chain postrouting {" \
      "        type nat hook postrouting priority srcnat; policy accept;" \
      "${post4}    }" \
      "    chain forward {" \
      "        type filter hook forward priority filter; policy accept;" \
      "${fwd4}    }" \
      "}"

    # IPv6：删除旧表；有 v6 规则时重建
    printf '%s\n' "table ip6 $TABLE" "delete table ip6 $TABLE"
    if [ "$V6_USED" = "1" ]; then
      printf '%s\n' "table ip6 $TABLE {"
      if [ "$USE_LOCAL_SET6" = "true" ]; then
        printf '    set local6 {\n        type ipv6_addr;\n        elements = { %s }\n    }\n' "$(printf '%s' "$local6" | sed 's/ /, /g')"
      fi
      if [ -n "$ft_devices" ]; then
        printf '    flowtable ft {\n        hook ingress priority filter;\n        devices = { %s }\n    }\n' "$ft_devices"
        local flow_adds6="" _m6
        while read -r _m6; do [ -n "$_m6" ] && flow_adds6+="        ct mark $_m6 ct state established,related flow add @ft"$'\n'; done <<< "$marks6"
        fwd6="$flow_adds6$fwd6"
      fi
      printf '%s\n' \
        "    chain prerouting {" \
        "        type nat hook prerouting priority dstnat; policy accept;" \
        "${pre6}    }" \
        "    chain postrouting {" \
        "        type nat hook postrouting priority srcnat; policy accept;" \
        "${post6}    }" \
        "    chain forward {" \
        "        type filter hook forward priority filter; policy accept;" \
        "${fwd6}    }" \
        "}"
    fi
  }
}

apply_nft() {
  local quiet="${1:-}"
  require_nft
  mkdir -p "$CONF_DIR"
  # 并发锁（手动 render / 健康检查 / 菜单可能撞在一起）
  local lockfile=/run/nf-apply.lock
  local have_lock=0
  if command -v flock >/dev/null 2>&1; then
    # 先确认锁文件可写（不要把 exec 的 2>/dev/null 挂到整个 shell 上，会把后续报错吞掉）
    if { true >>"$lockfile"; } 2>/dev/null; then
      exec 9>"$lockfile"
      if flock -w 20 9 2>/dev/null; then have_lock=1; fi
    fi
  fi

  local tmp rc=0
  tmp=$(mktemp "${NFT_FILE}.XXXXXX" 2>/dev/null) || { tmp="${NFT_FILE}.$$.tmp"; }

  NOFT="${NOFT_INHERIT:-0}"
  if ! generate_nft_body > "$tmp"; then
    [ -z "$quiet" ] && msg_err "生成规则失败"
    rm -f "$tmp"; rc=1
  fi

  if [ "$rc" -eq 0 ]; then
    local err
    if ! err=$(nft -c -f "$tmp" 2>&1); then
      # 只有错误确实是 flowtable 表达式不被支持时才回退重试，且不写死设置、不粘住
      if [ "$NOFT" != "1" ] && grep -q 'flowtable' "$tmp" && printf '%s' "$err" | grep -qiE 'flowtable|No such file|Operation not supported|not supported|syntax error'; then
        NOFT=1
        [ -z "$quiet" ] && msg_warn "内核不支持 flowtable，本次自动回退（下次仍会尝试）"
        generate_nft_body > "$tmp" 2>/dev/null
        if ! err=$(nft -c -f "$tmp" 2>&1); then
          [ -z "$quiet" ] && nft_check_error "$err"
          rm -f "$tmp"; rc=1
        fi
      else
        [ -z "$quiet" ] && nft_check_error "$err"
        rm -f "$tmp"; rc=1
      fi
    fi
  fi

  if [ "$rc" -eq 0 ]; then
    local err
    if ! err=$(nft -f "$tmp" 2>&1); then
      [ -z "$quiet" ] && { msg_err "nft 加载失败，内核状态保持原样："; echo "$err" >&2; }
      rm -f "$tmp"; rc=1
    fi
  fi
  NOFT="${NOFT_INHERIT:-0}"

  if [ "$rc" -eq 0 ]; then
    mv -f "$tmp" "$NFT_FILE"
    if [ -z "$quiet" ]; then
      if [ -n "${RENDER_WARNINGS:-}" ]; then
        printf '%s\n' "$RENDER_WARNINGS" | while IFS= read -r _w; do [ -n "$_w" ] && msg_warn "$_w"; done
      fi
      msg_ok "nft 规则已加载（表 ip $TABLE）"
    fi
    # 有规则启用了故障转移就刷新健康检查模块（升级也同步）
    local _fid _need_fo=0
    for _fid in $(list_rule_ids); do
      load_rule "$(rule_file "$_fid")" || continue
      if [ "$ENABLED" = "true" ] && [ "$FAILOVER" = "true" ] && [ "$(target_count)" -gt 1 ]; then _need_fo=1; break; fi
    done
    if [ "$_need_fo" = "1" ]; then
      ensure_health_module "$quiet"
    fi
  fi

  if [ "$rc" -eq 0 ]; then
    ensure_forward_accept "$quiet"
    [ "${V6_USED:-0}" = "1" ] && ensure_v6_forward "$quiet"
  fi

  if [ "$have_lock" = "1" ]; then
    flock -u 9 2>/dev/null || true
    exec 9>&-
  fi
  return $rc
}

table_exists() { nft list table ip "$TABLE" >/dev/null 2>&1; }

ensure_v6_forward() {
  # 有 IPv6 转发规则时确保内核开了 IPv6 forwarding（不改安装期的全局设置，只在用得到时开）
  local quiet="${1:-}"
  local cur
  cur=$(cat /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null || sysctl -n net.ipv6.conf.all.forwarding 2>/dev/null || echo "")
  [ "$cur" = "1" ] && return 0
  sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null 2>&1 || echo 1 > /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null || true
  cur=$(cat /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null || echo "")
  if [ "$cur" = "1" ]; then
    [ -z "$quiet" ] && msg_warn "已开启 IPv6 转发（net.ipv6.conf.all.forwarding=1）"
  else
    [ -z "$quiet" ] && msg_warn "IPv6 转发未开启且自动开启失败，请手动 sysctl -w net.ipv6.conf.all.forwarding=1"
  fi
  return 0
}

nft_check_error() {
  # 统一打印 nft -c 校验失败信息 + 常见原因提示
  local err="$1"
  msg_err "nft 语法检查失败，未应用："
  printf '%s\n' "$err" >&2
  if printf '%s' "$err" | grep -qi 'No such file'; then
    echo "  提示: 可能是内核缺 numgen/jhash 表达式（多目标负载均衡需要），或规则引用了不存在的网卡" >&2
  elif printf '%s' "$err" | grep -qi 'syntax error'; then
    echo "  提示: nft 版本过旧或某条表达式不支持，可对比 nft --version" >&2
  fi
}

ensure_forward_accept() {
  # Docker 等会把 FORWARD 默认策略设成 DROP：那张表比我们的 accept 优先，转发会被直接丢掉。
  # 这种情况下补一条 iptables 放行（只匹配本工具 ct mark 0x6e66xx 的流），别的表不认 nft 的 accept。
  local quiet="${1:-}"
  command -v iptables >/dev/null 2>&1 || return 0
  local pol
  pol=$(iptables -S FORWARD 2>/dev/null | head -1 || true)
  case "$pol" in *DROP*) ;; *) return 0 ;; esac
  if iptables -C FORWARD -m connmark --mark 0x6e6600/0xffffff00 -j ACCEPT 2>/dev/null; then
    return 0
  fi
  if iptables -I FORWARD 1 -m connmark --mark 0x6e6600/0xffffff00 -j ACCEPT 2>/dev/null; then
    [ -z "$quiet" ] && msg_warn "本机 FORWARD 默认策略是 DROP，已插入 iptables 放行规则（匹配 ct mark 0x6e66xx）"
  else
    [ -z "$quiet" ] && msg_warn "FORWARD 默认策略是 DROP，但 iptables 放行规则插入失败（可能缺 xt_connmark），转发可能不通"
  fi
  return 0
}

# ─────────────────────────── 规则向导 ───────────────────────────
ask_protocol() {
  local cur="${1:-both}" d
  case "$cur" in tcp) d=2;; udp) d=3;; *) d=1;; esac
  echo ""
  echo -e "${YELLOW}=== 转发协议 ===${NC}"
  echo -e "${GREEN}[1]${NC} TCP+UDP"
  echo -e "${GREEN}[2]${NC} TCP"
  echo -e "${GREEN}[3]${NC} UDP"
  local i
  while true; do
    rd "请输入选择(回车默认${d}) [1-3]: " i
    i="${i:-$d}"
    case "$i" in
      1) PROTOCOL="both"; return 0 ;;
      2) PROTOCOL="tcp";  return 0 ;;
      3) PROTOCOL="udp";  return 0 ;;
      *) echo -e "${RED}无效选择，请输入 1-3${NC}" ;;
    esac
  done
}

ask_targets() {
  # 目标 IP（可多个，逗号分隔）与端口分开输入；回车沿用作默认/返回
  echo ""
  echo -e "${YELLOW}=== 转发目标 ===${NC}"
  local def_ip="${REMOTE_IP:-}" def_port="${REMOTE_PORT:-}"
  if [ -z "$def_ip" ] && [ -n "$REMOTE" ]; then
    local _t0
    for _t0 in $(printf '%s' "$REMOTE" | tr ',' ' '); do
      IFS='|' read -r _h0 _p0 < <(split_target "$_t0")
      [ -n "$def_ip" ] && def_ip+=","
      def_ip+="$_h0"
      [ -n "$def_port" ] || def_port="$_p0"
    done
  fi
  local t
  while true; do
    rd "转发目标 IP 或域名(多IP逗号分隔)${def_ip:+，回车默认 $def_ip}: " t
    [ -n "$t" ] || t="$def_ip"
    t="$(echo "$t" | tr -d ' ')"
    if [ -z "$t" ]; then echo "已返回"; return 1; fi
    local ok=1 x xc norm="" has4=0 has6=0
    IFS=',' read -ra arr_ip <<< "$t"
    for x in "${arr_ip[@]}"; do
      xc="${x//[/}"; xc="${xc//]/}"
      if ! valid_host "$xc"; then
        echo -e "${RED}无效的IP地址或域名: $x${NC}"; ok=0
      else
        valid_ipv4 "$xc" && has4=1
        valid_ipv6 "$xc" && has6=1
        if ! valid_ipv4 "$xc" && ! valid_ipv6 "$xc"; then
          if ! resolve_ipv4 "$xc" >/dev/null 2>&1 && ! resolve_ipv6 "$xc" >/dev/null 2>&1; then
            echo -e "${RED}无法解析域名: $x${NC}"; ok=0
          fi
        fi
        [ -n "$norm" ] && norm+=","
        norm+="$xc"
      fi
    done
    if [ "$has4" = "1" ] && [ "$has6" = "1" ]; then
      echo -e "${RED}IPv4 和 IPv6 目标不能混用${NC}"; ok=0
    fi
    [ "$ok" -eq 1 ] && { REMOTE_IP="$norm"; break; }
  done
  while true; do
    rd "转发目标端口${def_port:+，回车默认 $def_port}: " t
    [ -n "$t" ] || t="$def_port"
    if valid_port "$t"; then REMOTE_PORT="$t"; break; fi
    echo -e "${RED}无效端口号，请输入 1-65535${NC}"
  done
  # 组装 REMOTE 列表（IPv6 用 [addr]:port 形式）
  REMOTE=""
  IFS=',' read -ra arr_ip <<< "$REMOTE_IP"
  for x in "${arr_ip[@]}"; do
    local tok
    tok=$(format_target "$x" "$REMOTE_PORT")
    [ -n "$REMOTE" ] && REMOTE+=","
    REMOTE+="$tok"
  done
  local cnt="${#arr_ip[@]}" is_new="${1:-}"
  if [ "$cnt" -le 1 ]; then
    BALANCE="off"; WEIGHTS=""; FAILOVER="false"
  else
    if [ "$is_new" = "new" ]; then FAILOVER="true"; fi
    ask_balance "$cnt"
  fi
  return 0
}

ask_balance() {
  local cnt="$1" i w k
  echo ""
  echo -e "${YELLOW}=== 负载均衡 ===${NC}"
  echo "负载均衡方式:"
  echo -e "${GREEN}[1]${NC} 轮询"
  echo -e "${GREEN}[2]${NC} 源IP哈希"
  local d=1
  [ "${BALANCE:-}" = "iphash" ] && d=2
  while true; do
    rd "请输入选择(回车默认${d}) [1-2]: " i
    i="${i:-$d}"
    case "$i" in
      1) BALANCE="roundrobin"; break ;;
      2) BALANCE="iphash"; break ;;
      *) echo -e "${RED}无效选择，请输入 1-2${NC}" ;;
    esac
  done
  local def_w=""
  if [ -n "${WEIGHTS:-}" ]; then
    IFS=',' read -ra _dw <<< "$WEIGHTS"
    [ "${#_dw[@]}" -eq "$cnt" ] && def_w="$WEIGHTS"
  fi
  while true; do
    rd "权重(逗号分隔，回车默认${def_w:-全 1}): " w
    if [ -z "$w" ]; then
      w="$def_w"
      if [ -z "$w" ]; then
        for ((k = 0; k < cnt; k++)); do [ $k -eq 0 ] && w="1" || w+=",1"; done
      fi
    fi
    w="$(echo "$w" | tr -d ' ')"
    IFS=',' read -ra wa <<< "$w"
    if [ "${#wa[@]}" -ne "$cnt" ]; then echo -e "${RED}权重个数(${#wa[@]})与目标个数($cnt)不一致${NC}"; continue; fi
    local bad=0 x
    for x in "${wa[@]}"; do [[ "$x" =~ ^[0-9]+$ ]] && [ "$x" -ge 1 ] && [ "$x" -le 16 ] || bad=1; done
    if [ "$bad" -eq 0 ]; then WEIGHTS="$w"; break; fi
    echo -e "${RED}权重需为 1-16 的整数${NC}"
  done

  return 0
}


rules_snapshot() {
  SNAP_DIR=$(mktemp -d /tmp/nf-snap.XXXXXX) || return 1
  if [ -d "$RULES_DIR" ]; then cp -a "$RULES_DIR/." "$SNAP_DIR/" 2>/dev/null || true; fi
  return 0
}
rules_restore() {
  [ -n "${SNAP_DIR:-}" ] && [ -d "$SNAP_DIR" ] || return 1
  rm -f "$RULES_DIR"/rule-*.conf 2>/dev/null
  [ -n "${SNAP_DIR:-}" ] && [ -d "$SNAP_DIR" ] && cp -a "$SNAP_DIR/." "$RULES_DIR/" 2>/dev/null
  return 0
}
commit_or_rollback() {
  if apply_nft; then
    [ -n "${SNAP_DIR:-}" ] && rm -rf "$SNAP_DIR"
    SNAP_DIR=""
    return 0
  fi
  msg_err "nft 加载失败，回滚配置改动"
  rules_restore
  apply_nft --quiet || true
  [ -n "${SNAP_DIR:-}" ] && rm -rf "$SNAP_DIR"
  SNAP_DIR=""
  return 1
}

validate_rule_file() {
  # 校验一个规则文件（按白名单解析后逐字段检查）；echo 错误原因，返回非0表示非法
  local f="$1" fn err=""
  fn="${f##*/rule-}"; fn="${fn%.conf}"
  if ! valid_rule_id "$fn"; then echo "文件名 ID 非法: rule-$fn.conf"; return 1; fi
  (
    reset_rule_vars
    ENABLED=""
    load_rule_from_file "$f" || exit 1
    case "$ENABLED" in true|false) ;; *) echo "ENABLED 缺失或非法: $ENABLED"; exit 1 ;; esac
    case "$PROTOCOL" in tcp|udp|both) ;; *) echo "协议非法: $PROTOCOL"; exit 1 ;; esac
    case "${BALANCE:-off}" in off|roundrobin|iphash|'') ;; *) echo "均衡模式非法: $BALANCE"; exit 1 ;; esac
    case "${FAILOVER:-false}" in true|false) ;; *) echo "故障转移标记非法: $FAILOVER"; exit 1 ;; esac
    valid_port "$LISTEN_PORT" || { echo "端口非法: $LISTEN_PORT"; exit 1; }
    if [ -n "$LISTEN_IP" ] && ! valid_ipv4 "$LISTEN_IP" && ! valid_ipv6 "$LISTEN_IP"; then echo "入口 IP 非法"; exit 1; fi
    if [ -n "$IN_IFACE" ] && ! valid_iface_name "$IN_IFACE"; then echo "入口网卡名非法"; exit 1; fi
    if [ -n "$OUT_IP" ] && ! valid_ipv4 "$OUT_IP" && ! valid_ipv6 "$OUT_IP"; then echo "出口 IP 非法"; exit 1; fi
    if [ -n "$OUT_IFACE" ] && ! valid_iface_name "$OUT_IFACE"; then echo "出口网卡名非法"; exit 1; fi
    [ -n "$REMOTE" ] || { echo "目标为空"; exit 1; }
    IFS=',' read -ra _ts <<< "$REMOTE"
    local _h4=0 _h6=0 _th _tp
    for _t in "${_ts[@]}"; do
      _t="$(printf '%s' "$_t" | tr -d ' ')"
      [ -n "$_t" ] || { echo "目标列表有空项"; exit 1; }
      valid_target "$_t" || { echo "目标非法: $_t"; exit 1; }
      IFS='|' read -r _th _tp < <(split_target "$_t")
      valid_ipv4 "$_th" && _h4=1
      valid_ipv6 "$_th" && _h6=1
    done
    if [ "$_h4" = "1" ] && [ "$_h6" = "1" ]; then echo "v4/v6 目标不能混用"; exit 1; fi
    if [ -n "$WEIGHTS" ]; then
      IFS=',' read -ra _ws <<< "$WEIGHTS"
      [ "${#_ws[@]}" -eq "${#_ts[@]}" ] || { echo "权重个数(${#_ws[@]})与目标个数(${#_ts[@]})不一致"; exit 1; }
      for _w in "${_ws[@]}"; do
        _w="$(printf '%s' "$_w" | tr -d ' ')"
        [[ "$_w" =~ ^[1-9][0-9]*$ ]] && [ "$_w" -le 16 ] || { echo "权重非法: $_w"; exit 1; }
      done
    fi
    exit 0
  )
}

add_rule_wizard() {
  reset_rule_vars
  RULE_ID=$(next_rule_id)
  if [ "$RULE_ID" -gt "$MAX_RULES" ]; then msg_err "规则数超过上限 $MAX_RULES"; return 1; fi
  CREATED_TIME="$(date '+%Y-%m-%d %H:%M:%S')"

  echo -e "${YELLOW}=== 添加新转发配置 ===${NC}"
  echo ""
  local adv=""
  rd "是否设置高级项？[y/N]: " adv
  if [[ "$adv" =~ ^[Yy]$ ]]; then
    rd "入口 IP (留空=任意): " LISTEN_IP
    LISTEN_IP="$(echo "$LISTEN_IP" | tr -d ' ')"
    if [ -n "$LISTEN_IP" ] && ! valid_ipv4 "$LISTEN_IP" && ! valid_ipv6 "$LISTEN_IP"; then
      echo -e "${RED}IP 不合法，已按任意处理${NC}"; LISTEN_IP=""
    fi
    rd "入口网卡 (留空=全部): " IN_IFACE
    IN_IFACE="$(echo "$IN_IFACE" | tr -d ' ')"
    if [ -n "$IN_IFACE" ]; then
      if ! valid_iface_name "$IN_IFACE"; then
        echo -e "${RED}网卡名非法，已按全部处理${NC}"; IN_IFACE=""
      elif ! valid_iface "$IN_IFACE"; then
        echo -e "${YELLOW}! 本机当前没有 $IN_IFACE，仍按该网卡名写入${NC}"
      fi
    fi
    rd "出口 IP (留空=自动): " OUT_IP
    OUT_IP="$(echo "$OUT_IP" | tr -d ' ')"
    if [ -n "$OUT_IP" ] && ! valid_ipv4 "$OUT_IP" && ! valid_ipv6 "$OUT_IP"; then
      echo -e "${RED}IP 不合法，已按自动处理${NC}"; OUT_IP=""
    fi
    rd "出口网卡 (留空=按路由): " OUT_IFACE
    OUT_IFACE="$(echo "$OUT_IFACE" | tr -d ' ')"
    if [ -n "$OUT_IFACE" ]; then
      if ! valid_iface_name "$OUT_IFACE"; then
        echo -e "${RED}网卡名非法，已按按路由处理${NC}"; OUT_IFACE=""
      elif ! valid_iface "$OUT_IFACE"; then
        echo -e "${YELLOW}! 本机当前没有 $OUT_IFACE，仍按该网卡名写入${NC}"
      fi
    fi
    echo ""
  fi
  echo -e "${BLUE}回车使用随机端口${NC}"
  local p
  while true; do
    rd "请输入本地监听端口: " p
    if [ -z "$p" ]; then p=$((RANDOM % 64512 + 1024)); fi
    if valid_port "$p"; then LISTEN_PORT="$p"; echo -e "${GREEN}监听端口设置为: $LISTEN_PORT${NC}"; break; fi
    echo -e "${RED}无效端口号，请输入 1-65535 之间的数字${NC}"
  done
  echo ""

  ask_targets new || return 0
  # 高级项里填的入口/出口 IP 必须和目标的地址族一致（能当场判断的字面量直接修正）
  local _t0 _h0 _p0 _fam0=""
  for _t0 in $(printf '%s' "$REMOTE" | tr ',' ' '); do
    IFS='|' read -r _h0 _p0 < <(split_target "$_t0")
    if valid_ipv4 "$_h0"; then _fam0=4; break; fi
    if valid_ipv6 "$_h0"; then _fam0=6; break; fi
  done
  if [ "$_fam0" = "4" ]; then
    if [ -n "$LISTEN_IP" ] && valid_ipv6 "$LISTEN_IP"; then echo -e "${YELLOW}! 入口 IP 是 IPv6 但目标是 IPv4，已清空入口 IP${NC}"; LISTEN_IP=""; fi
    if [ -n "$OUT_IP" ] && valid_ipv6 "$OUT_IP"; then echo -e "${YELLOW}! 出口 IP 是 IPv6 但目标是 IPv4，已清空出口 IP${NC}"; OUT_IP=""; fi
  elif [ "$_fam0" = "6" ]; then
    if [ -n "$LISTEN_IP" ] && valid_ipv4 "$LISTEN_IP"; then echo -e "${YELLOW}! 入口 IP 是 IPv4 但目标是 IPv6，已清空入口 IP${NC}"; LISTEN_IP=""; fi
    if [ -n "$OUT_IP" ] && valid_ipv4 "$OUT_IP"; then echo -e "${YELLOW}! 出口 IP 是 IPv4 但目标是 IPv6，已清空出口 IP${NC}"; OUT_IP=""; fi
  fi
  # 同端口已存在规则：协议强制和已有规则统一，不再询问，直接并入负载均衡组
  local merge_id
  merge_id=$(find_mergeable_rule "$RULE_ID" "$LISTEN_PORT" "both" "$LISTEN_IP" "$REMOTE")
  if [ -n "$merge_id" ]; then
    echo ""
    merge_targets_into_rule "$merge_id" "$REMOTE"
    sleep 1
    return 0
  fi

  ask_protocol both

  echo ""
  echo -e "${YELLOW}正在测试连通性...${NC}"
  local _h _t _ip
  IFS='|' read -r _h _t < <(split_target "${REMOTE%%,*}")
  if valid_ipv4 "$_h" || valid_ipv6 "$_h"; then _ip="$_h"
  else _ip=$(resolve_ipv4 "$_h" 2>/dev/null || resolve_ipv6 "$_h" 2>/dev/null || echo "$_h"); fi
  if NF_H="$_ip" NF_P="$_t" bash -c '
    if timeout --foreground 1 true 2>/dev/null; then
      timeout --foreground 3 bash -c "exec 3<>\"/dev/tcp/\$NF_H/\$NF_P\""
    else
      timeout 3 bash -c "exec 3<>\"/dev/tcp/\$NF_H/\$NF_P\""
    fi
  ' 2>/dev/null; then
    echo -e "${GREEN}✓ 连接测试成功！${NC}"
  else
    echo -e "${YELLOW}! 连接测试失败${NC}"
  fi
  echo ""
  local n
  rd "规则名称(回车跳过): " n
  RULE_NAME="$n"

  rules_snapshot
  save_current_rule
  renumber_rules
  if commit_or_rollback; then
    echo -e "${GREEN}✓ 配置已保存并生效${NC}"
  fi
  sleep 1
}

# 端口冲突检查；echo 冲突描述（无冲突则空）
check_port_conflict() {
  local self="$1" port="$2" proto="$3" lip="$4"
  local cid cport cproto clip conflict=""
  for cid in $(list_rule_ids); do
    [ "$cid" = "$self" ] && continue
    load_rule "$(rule_file "$cid")" || continue
    [ "$ENABLED" = "true" ] || continue
    cport="$LISTEN_PORT"; cproto="$PROTOCOL"; clip="$LISTEN_IP"
    if [ "$cport" = "$port" ] && [ "$clip" = "$lip" ]; then
      if [ "$cproto" = "$proto" ] || [ "$cproto" = "both" ] || [ "$proto" = "both" ]; then
        conflict="规则 $cid（$cproto $port）"
        break
      fi
    fi
  done
  echo "$conflict"
}

# 目标列表的地址族：4 / 6 / 空（未知或混用）
remote_family() {
  local tok h p f4=0 f6=0
  for tok in $(printf '%s' "$1" | tr ',' ' '); do
    [ -n "$tok" ] || continue
    IFS='|' read -r h p < <(split_target "$tok")
    if valid_ipv4 "$h"; then f4=1
    elif valid_ipv6 "$h"; then f6=1
    elif resolve_ipv4 "$h" >/dev/null 2>&1; then f4=1
    elif resolve_ipv6 "$h" >/dev/null 2>&1; then f6=1
    fi
  done
  if [ "$f4" = "1" ] && [ "$f6" = "0" ]; then echo 4
  elif [ "$f6" = "1" ] && [ "$f4" = "0" ]; then echo 6
  fi
}

# 同端口冲突时找要合并进去的已有规则（按 ID 顺序第一条协议重叠的）；echo 规则 ID
find_mergeable_rule() {
  local self="$1" port="$2" proto="$3" lip="$4" nremote="${5:-}"
  local cid cport cproto clip cfam nfam
  nfam=$(remote_family "$nremote")
  for cid in $(list_rule_ids); do
    [ "$cid" = "$self" ] && continue
    load_rule "$(rule_file "$cid")" || continue
    [ "$ENABLED" = "true" ] || continue
    cport="$LISTEN_PORT"; cproto="$PROTOCOL"
    [ "$cport" = "$port" ] || continue
    if [ "$cproto" = "$proto" ] || [ "$cproto" = "both" ] || [ "$proto" = "both" ]; then
      # 目标族不同的不合并（v4 与 v6 各自独立成表）
      cfam=$(remote_family "$REMOTE")
      if [ -n "$cfam" ] && [ -n "$nfam" ] && [ "$cfam" != "$nfam" ]; then continue; fi
      echo "$cid"
      return 0
    fi
  done
}

# 把新目标并入已有规则，成为多目标负载均衡组（原版按端口组管理的行为）
merge_targets_into_rule() {
  local cid="$1" new_remote="$2"
  local n_lip="${LISTEN_IP:-}" n_in="${IN_IFACE:-}" n_outip="${OUT_IP:-}" n_outif="${OUT_IFACE:-}"
  rules_snapshot
  load_rule "$(rule_file "$cid")" || { [ -n "${SNAP_DIR:-}" ] && rm -rf "$SNAP_DIR"; SNAP_DIR=""; return 1; }
  # 高级项（入口 IP / 入口网卡 / 出口 IP / 出口网卡）整组统一，强制沿用已有规则的设置
  local diffs=""
  [ -n "$n_lip" ] && [ "$n_lip" != "${LISTEN_IP:-}" ] && diffs+="入口IP "
  [ -n "$n_in" ] && [ "$n_in" != "${IN_IFACE:-}" ] && diffs+="入口网卡 "
  [ -n "$n_outip" ] && [ "$n_outip" != "${OUT_IP:-}" ] && diffs+="出口IP "
  [ -n "$n_outif" ] && [ "$n_outif" != "${OUT_IFACE:-}" ] && diffs+="出口网卡 "
  if [ -n "$diffs" ]; then
    echo -e "${YELLOW}! 同端口高级项必须统一：${diffs}沿用规则 [$cid] 的设置${NC}"
  fi
  local -a old_t new_t
  IFS=',' read -ra old_t <<< "$REMOTE"
  IFS=',' read -ra new_t <<< "$new_remote"
  local t add=0 merged="$REMOTE" ow="$WEIGHTS" ow_cnt=0
  [ -n "$ow" ] && ow_cnt=$(printf '%s' "$ow" | awk -F, '{print NF}')
  for t in "${new_t[@]}"; do
    t="$(printf '%s' "$t" | tr -d ' ')"
    [ -n "$t" ] || continue
    case ",$merged," in *",$t,"*) continue ;; esac
    merged+=",$t"
    add=$((add + 1))
  done
  if [ "$add" -eq 0 ]; then
    echo -e "${YELLOW}目标已存在于规则 [$cid]，未重复添加${NC}"
    [ -n "${SNAP_DIR:-}" ] && rm -rf "$SNAP_DIR"; SNAP_DIR=""
    return 0
  fi
  REMOTE="$merged"
  if [ -n "$WEIGHTS" ]; then
    local total_old=$(( ${#old_t[@]} + add ))
    while [ "$ow_cnt" -lt "$total_old" ]; do ow+=",1"; ow_cnt=$((ow_cnt + 1)); done
    WEIGHTS="$ow"
  fi
  if [ "$BALANCE" = "off" ] || [ -z "$BALANCE" ]; then BALANCE="roundrobin"; fi
  FAILOVER="true"
  save_current_rule
  renumber_rules
  if commit_or_rollback; then
    local nc; nc=$(target_count)
    echo -e "${GREEN}✓ 端口 $LISTEN_PORT 已在规则 [$cid]，已合并为负载均衡组（$nc 个目标，$BALANCE）${NC}"
    return 0
  fi
  return 1
}

print_rule_vars() {
  echo "  ID: $RULE_ID    名称: $RULE_NAME    状态: $([ "$ENABLED" = true ] && echo 启用 || echo 停用)"
  echo "  协议: $PROTOCOL    入口: ${LISTEN_IP:-任意}:${LISTEN_PORT}    入口网卡: ${IN_IFACE:-全部}"
  echo "  目标: $REMOTE    均衡: $BALANCE    权重: ${WEIGHTS:-无}"
  echo "  出口: ${OUT_IP:-masquerade}    出口网卡: ${OUT_IFACE:-按路由}    故障转移: $FAILOVER"
  echo "  备注: ${NOTE:-无}    创建: ${CREATED_TIME:-}"
}

show_rule_detail() {
  load_rule "$(rule_file "$1")" || return 1
  print_rule_vars
}

rule_line() {
  local id="$1"
  load_rule "$(rule_file "$id")" || return 0
  local entry="${IN_IFACE:+$IN_IFACE }${LISTEN_IP:-任意}:${LISTEN_PORT}"
  local extra=""
  [ -n "$OUT_IFACE" ] && extra+=" | 出口网卡 $OUT_IFACE"
  if [ "$BALANCE" != "off" ] && [ -n "$BALANCE" ]; then
    if [ "$BALANCE" = "iphash" ]; then extra+=" | 源IP哈希"; else extra+=" | 轮询"; fi
    [ -n "$WEIGHTS" ] && extra+=" 权重 $WEIGHTS"
    [ "$FAILOVER" = "true" ] && [ "$(target_count)" -gt 1 ] && extra+=" | 故障转移"
  elif [ "$FAILOVER" = "true" ] && [ "$(target_count)" -gt 1 ]; then
    extra+=" | 故障转移"
  fi
  local name="${RULE_NAME:-未命名}"
  if [ "$ENABLED" = "true" ]; then
    echo -e "  • ${GREEN}[$id]${NC} ${GREEN}$name${NC}: $entry → $REMOTE$extra"
  else
    echo -e "  • ${GRAY}[$id] $name: $entry → $REMOTE$extra (已禁用)${NC}"
  fi
}

health_prune_stale() {
  # 只保留当前存在的规则 ID 的健康条目
  [ -f "$HEALTH_FILE" ] || return 0
  local ids=" " id
  for id in $(list_rule_ids); do ids+="$id "; done
  (
    if command -v flock >/dev/null 2>&1; then
      if { true >>"/run/nf-health.lock"; } 2>/dev/null; then
        exec 8>>"/run/nf-health.lock"
        flock -w 10 8 2>/dev/null || true
      fi
    fi
    while IFS= read -r _line; do
      hid="${_line%%|*}"
      case "$hid" in ''|'#'*) continue ;; esac
      case "$ids" in *" $hid "*) printf '%s\n' "$_line" ;; esac
    done < "$HEALTH_FILE" > "$HEALTH_FILE.tmp.$$"
    mv -f "$HEALTH_FILE.tmp.$$" "$HEALTH_FILE"
  )
}

health_cleanup_rule() {
  # 在健康脚本同一把锁下清理某规则的条目，避免读改写竞争把别的条目盖掉
  local id="$1"
  [ -f "$HEALTH_FILE" ] || return 0
  (
    if command -v flock >/dev/null 2>&1; then
      if { true >>"/run/nf-health.lock"; } 2>/dev/null; then
        exec 8>>"/run/nf-health.lock"
        flock -w 10 8 2>/dev/null || true
      fi
    fi
    grep -v "^${id}|" "$HEALTH_FILE" > "$HEALTH_FILE.tmp.$$" || true
    mv -f "$HEALTH_FILE.tmp.$$" "$HEALTH_FILE"
  )
}

pick_rule() {
  # 列出规则并让用户选一个；回车返回，echo 选中的 ID
  # 参数 noprint: 列表已经在屏幕上了（主菜单），不再重复打印
  local noprint="${1:-}" ids id
  ids=$(list_rule_ids)
  if [ -z "$ids" ]; then echo "暂无规则" >&2; return 1; fi
  if [ "$noprint" != "noprint" ]; then
    for id in $ids; do rule_line "$id"; done >&2
    echo "" >&2
  fi
  local sel
  read -r -p "请输入规则 ID (回车返回): " sel || return 1
  [ -n "$sel" ] || return 1
  if ! valid_rule_id "$sel" || [ ! -f "$(rule_file "$sel")" ]; then
    echo -e "${RED}规则 ID 不存在${NC}" >&2
    return 1
  fi
  echo "$sel"
}

toggle_rule() {
  load_rule "$(rule_file "$1")" || { msg_err "规则不存在"; return 1; }
  [ "$ENABLED" = "true" ] && ENABLED="false" || ENABLED="true"
  rules_snapshot
  save_current_rule
  commit_or_rollback
  pause
}

delete_rule() {
  local id="$1"
  [ -f "$(rule_file "$id")" ] || { msg_err "规则不存在"; return 1; }
  load_rule "$(rule_file "$id")"
  echo "将删除规则 [$id] ${RULE_NAME:-未命名} ${PROTOCOL} ${LISTEN_PORT} → ${REMOTE}"
  local a=""
  rd "确认？[y/N]: " a
  [[ "$a" =~ ^[Yy]$ ]] || return 0
  rules_snapshot
  rm -f "$(rule_file "$id")"
  renumber_rules
  if commit_or_rollback; then
    health_cleanup_rule "$id"
  fi
  pause
}

edit_rule_menu() {
  local id="$1"
  load_rule "$(rule_file "$id")" || { echo -e "${RED}规则不存在${NC}"; return 1; }

  echo -e "${YELLOW}=== 编辑规则 [$id] ${RULE_NAME:-未命名} ===${NC}"
  echo ""
  local v _old_cnt; _old_cnt=$(target_count)

  # 本地监听端口
  while true; do
    echo -ne "本地监听端口(回车默认${GREEN}${LISTEN_PORT}${NC}): "
    read -r v || v=""
    [ -n "$v" ] || v="$LISTEN_PORT"
    if valid_port "$v"; then LISTEN_PORT="$v"; break; fi
    echo -e "${RED}无效端口号${NC}"
  done

  # 入口网卡（输入 - 清空为全部）
  echo -ne "入口网卡(当前${GREEN}${IN_IFACE:-全部}${NC}，- 清空): "
  read -r v || v=""
  v="$(echo "$v" | tr -d ' ')"
  if [ "$v" = "-" ]; then
    IN_IFACE=""
  elif [ -n "$v" ]; then
    if valid_iface_name "$v"; then
      IN_IFACE="$v"
      valid_iface "$v" || echo -e "${YELLOW}! 本机当前没有 $v，仍按该网卡名写入${NC}"
    else
      echo -e "${RED}无效网卡名，保持原值${NC}"
    fi
  fi

  echo ""
  echo -e "${YELLOW}=== 转发目标 ===${NC}"

  # 目标 IP（可能多个，IPv6 带方括号或裸写都行）
  local cur_ips="" cur_port="" _t
  for _t in $(printf '%s' "$REMOTE" | tr ',' ' '); do
    local _h0 _p0
    IFS='|' read -r _h0 _p0 < <(split_target "$_t")
    [ -n "$cur_ips" ] && cur_ips+=","
    cur_ips+="$_h0"
    [ -n "$cur_port" ] || cur_port="$_p0"
  done
  while true; do
    echo -ne "转发目标 IP 或域名(多IP逗号分隔${cur_ips:+，回车默认 }${GREEN}${cur_ips}${NC}): "
    read -r v || v=""
    v="$(echo "$v" | tr -d ' ')"
    [ -n "$v" ] || v="$cur_ips"
    local ok=1 x xc norm=""
    IFS=',' read -ra arr_ip <<< "$v"
    local has4=0 has6=0
    for x in "${arr_ip[@]}"; do
      xc="${x//[/}"; xc="${xc//]/}"
      if ! valid_host "$xc"; then
        echo -e "${RED}无效的IP地址或域名: $x${NC}"; ok=0
      else
        valid_ipv4 "$xc" && has4=1
        valid_ipv6 "$xc" && has6=1
        if ! valid_ipv4 "$xc" && ! valid_ipv6 "$xc"; then
          if ! resolve_ipv4 "$xc" >/dev/null 2>&1 && ! resolve_ipv6 "$xc" >/dev/null 2>&1; then
            echo -e "${RED}无法解析域名: $x${NC}"; ok=0
          fi
        fi
        [ -n "$norm" ] && norm+=","
        norm+="$xc"
      fi
    done
    if [ "$has4" = "1" ] && [ "$has6" = "1" ]; then
      echo -e "${RED}IPv4 和 IPv6 目标不能混用${NC}"; ok=0
    fi
    [ "$ok" -eq 1 ] && { REMOTE_IP="$norm"; break; }
  done
  while true; do
    echo -ne "转发目标端口(回车默认${GREEN}${cur_port}${NC}): "
    read -r v || v=""
    [ -n "$v" ] || v="$cur_port"
    if valid_port "$v"; then REMOTE_PORT="$v"; break; fi
    echo -e "${RED}无效端口号${NC}"
  done
  REMOTE=""
  IFS=',' read -ra arr_ip <<< "$REMOTE_IP"
  for x in "${arr_ip[@]}"; do
    local tok
    tok=$(format_target "$x" "$REMOTE_PORT")
    [ -n "$REMOTE" ] && REMOTE+=","
    REMOTE+="$tok"
  done
  local cnt="${#arr_ip[@]}"
  if [ "$cnt" -le 1 ]; then
    BALANCE="off"; WEIGHTS=""; FAILOVER="false"
  else
    # 单目标改成多目标：故障转移默认打开（原本就是多目标且手动关掉的保持关）
    if [ "${_old_cnt:-1}" -le 1 ]; then FAILOVER="true"; fi
    ask_balance "$cnt"
  fi

  # 入口/出口 IP 与目标族不一致时清掉（字面量能当场判断的）
  local _t0 _h0 _p0 _fam0=""
  for _t0 in $(printf '%s' "$REMOTE" | tr ',' ' '); do
    IFS='|' read -r _h0 _p0 < <(split_target "$_t0")
    if valid_ipv4 "$_h0"; then _fam0=4; break; fi
    if valid_ipv6 "$_h0"; then _fam0=6; break; fi
  done
  if [ "$_fam0" = "4" ]; then
    if [ -n "$LISTEN_IP" ] && valid_ipv6 "$LISTEN_IP"; then echo -e "${YELLOW}! 入口 IP 与目标族不一致，已清空${NC}"; LISTEN_IP=""; fi
    if [ -n "$OUT_IP" ] && valid_ipv6 "$OUT_IP"; then echo -e "${YELLOW}! 出口 IP 与目标族不一致，已清空${NC}"; OUT_IP=""; fi
  elif [ "$_fam0" = "6" ]; then
    if [ -n "$LISTEN_IP" ] && valid_ipv4 "$LISTEN_IP"; then echo -e "${YELLOW}! 入口 IP 与目标族不一致，已清空${NC}"; LISTEN_IP=""; fi
    if [ -n "$OUT_IP" ] && valid_ipv4 "$OUT_IP"; then echo -e "${YELLOW}! 出口 IP 与目标族不一致，已清空${NC}"; OUT_IP=""; fi
  fi

  ask_protocol "$PROTOCOL"

  echo ""
  echo -ne "出口网卡(当前${GREEN}${OUT_IFACE:-按路由}${NC}，- 清空): "
  read -r v || v=""
  v="$(echo "$v" | tr -d ' ')"
  if [ "$v" = "-" ]; then
    OUT_IFACE=""
  elif [ -n "$v" ]; then
    if valid_iface_name "$v"; then
      OUT_IFACE="$v"
      valid_iface "$v" || echo -e "${YELLOW}! 本机当前没有 $v，仍按该网卡名写入${NC}"
    else
      echo -e "${RED}无效网卡名，保持原值${NC}"
    fi
  fi

  echo ""
  echo -ne "规则名称(回车不变，- 清空): "
  read -r v || v=""
  if [ "$v" = "-" ]; then RULE_NAME=""; elif [ -n "$v" ]; then RULE_NAME="$v"; fi

  local conflict _ow=""
  conflict=$(check_port_conflict "$RULE_ID" "$LISTEN_PORT" "$PROTOCOL" "$LISTEN_IP")
  if [ -n "$conflict" ]; then
    echo -e "${YELLOW}端口 $LISTEN_PORT 已被 $conflict 占用${NC}"
    rd "仍要保存为独立规则？[Y/n]: " _ow
    _ow="${_ow:-y}"
    [[ "$_ow" =~ ^[Nn]$ ]] && { echo "已取消"; return 0; }
  fi

  rules_snapshot
  save_current_rule
  renumber_rules
  if commit_or_rollback; then
    echo -e "${GREEN}✓ 配置已更新${NC}"
  fi
  sleep 1
}

# ─────────────────────────── 状态 / 1Panel ───────────────────────────
show_status() {
  msg_line
  echo -e "${B}运行状态${NC}"
  msg_line
  if table_exists; then
    msg_ok "nft 表 ip $TABLE 已加载"
  else
    msg_warn "nft 表 ip $TABLE 尚未加载（未安装或无启用规则）"
  fi
  echo ""
  echo "  ip_forward: $(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || sysctl -n net.ipv4.ip_forward 2>/dev/null || echo ?)"
  echo "  规则文件: $(list_rule_ids | wc -l) 条"
  if [ -f "$NFT_FILE" ]; then
    grep -q 'flowtable ft' "$NFT_FILE" && echo "  连接加速: 已启用（flowtable 快路径）" || echo "  连接加速: 未启用"
    grep -q 'set local4' "$NFT_FILE" && echo "  入口匹配: 本机 IP 列表（换 IP 后需重载规则）" || echo "  入口匹配: 每包路由查询"
  fi
  if [ -f "$HEALTH_FILE" ]; then
    echo "  故障转移状态:"; sed 's/^/    /' "$HEALTH_FILE"
  fi
  echo ""
  nft list table ip "$TABLE" 2>/dev/null | sed 's/^/  /'
  if nft list table ip6 "$TABLE" >/dev/null 2>&1; then
    echo ""
    echo "  ---- IPv6 (table ip6 $TABLE) ----"
    nft list table ip6 "$TABLE" 2>/dev/null | sed 's/^/  /'
  fi
  if [ "${1:-}" != "nopause" ] && [ -t 0 ]; then pause; fi
}

# ─────────────────────────── 导出 / 导入 ───────────────────────────
export_rules() {
  local base="${HOME:-/root}"
  local f="$base/nf-export-$(date '+%Y%m%d-%H%M%S').tar.gz"
  [ -d "$RULES_DIR" ] || { msg_err "无规则目录"; return 1; }
  if tar czf "$f" -C "$CONF_DIR" rules 2>/dev/null; then
    chmod 600 "$f"
    msg_ok "已导出: $f"
  else
    msg_err "导出失败: $f"
  fi
  pause
}

import_rules() {
  rd "导入压缩包路径: " p
  [ -f "$p" ] || { msg_err "文件不存在"; return 1; }
  local tmpd; tmpd=$(mktemp -d)
  tar --no-same-owner --no-same-permissions -xzf "$p" -C "$tmpd" 2>/dev/null || { msg_err "解压失败"; rm -rf "$tmpd"; return 1; }
  [ -d "$tmpd/rules" ] || { msg_err "压缩包缺少 rules/ 目录"; rm -rf "$tmpd"; return 1; }
  # 校验每个规则文件（白名单解析 + 字段校验），有非法就整体拒绝
  local f n=0 bad=0 err
  for f in "$tmpd"/rules/rule-*.conf; do
    [ -f "$f" ] || continue
    if [ -L "$f" ]; then msg_err "压缩包里含符号链接，已拒绝导入: $(basename "$f")"; rm -rf "$tmpd"; return 1; fi
    n=$((n + 1))
    if ! err=$(validate_rule_file "$f"); then
      msg_err "$(basename "$f"): ${err:-校验失败}"
      bad=$((bad + 1))
    fi
  done
  if [ "$n" -eq 0 ]; then msg_err "压缩包里没有规则文件"; rm -rf "$tmpd"; return 1; fi
  if [ "$bad" -gt 0 ]; then msg_err "有 $bad 个规则文件不合法，已取消导入（现有规则未动）"; rm -rf "$tmpd"; return 1; fi
  echo "校验通过: $n 个规则文件"
  local a=""
  rd "导入将覆盖 $RULES_DIR 现有规则，确认？[y/N]: " a
  [[ "$a" =~ ^[Yy]$ ]] || { rm -rf "$tmpd"; return 0; }
  rules_snapshot
  mkdir -p "$RULES_DIR"
  rm -f "$RULES_DIR"/rule-*.conf
  cp -f "$tmpd"/rules/rule-*.conf "$RULES_DIR"/ 2>/dev/null || true
  rm -rf "$tmpd"
  # 复制完整性校验：文件数对不上就别提交，直接还原
  local after=0
  for f in "$RULES_DIR"/rule-*.conf; do [ -f "$f" ] && after=$((after + 1)); done
  if [ "$after" -ne "$n" ]; then
    msg_err "复制后有 $after/$n 个规则文件，导入中止并恢复原配置"
    rules_restore
    apply_nft --quiet || true
    [ -n "${SNAP_DIR:-}" ] && rm -rf "$SNAP_DIR"; SNAP_DIR=""
    pause
    return 1
  fi
  if commit_or_rollback; then
    health_prune_stale
    renumber_rules
    msg_ok "导入完成，规则数: $(list_rule_ids | wc -l)"
  else
    msg_err "导入失败，已恢复原配置"
  fi
  pause
}

# ─────────────────────────── 故障转移模块 ───────────────────────────
ensure_health_module() {
  local hq="${1:-}"
  cat > "$HEALTH_SCRIPT.tmp.$$" <<'HEALTHEOF'
#!/usr/bin/env bash
# nf 健康检查（由 nf-health.timer 触发，默认每 5 秒）
set -uo pipefail
CONF_DIR="/etc/nf"
RULES_DIR="$CONF_DIR/rules"
HEALTH_FILE="$CONF_DIR/health.conf"
NFTBIN="/usr/local/bin/nf"
FAIL_THRESHOLD=2
SUCC_THRESHOLD=2
COOLDOWN=120

probe() {
  # GNU timeout 用 --foreground（不切进程组，避免 bash 打 Terminated 噪声）；
  # BusyBox timeout 不认 --foreground，退回普通 timeout 并在外层 bash 吞掉 stderr
  local host="$1" port="$2"
  NF_H="$host" NF_P="$port" bash -c '
    if timeout --foreground 1 true 2>/dev/null; then
      timeout --foreground 3 bash -c "exec 3<>\"/dev/tcp/\$NF_H/\$NF_P\""
    else
      timeout 3 bash -c "exec 3<>\"/dev/tcp/\$NF_H/\$NF_P\""
    fi
  ' 2>/dev/null
}

probe_udp() {
  # 纯 UDP 规则没有 TCP 握手，只能 nc -zu 粗测；没有 nc 时视为正常，不误摘除
  local host="$1" port="$2"
  command -v nc >/dev/null 2>&1 || return 0
  NF_H="$host" NF_P="$port" bash -c '
    if timeout --foreground 1 true 2>/dev/null; then
      timeout --foreground 3 nc -zu "$NF_H" "$NF_P"
    else
      timeout 3 nc -zu "$NF_H" "$NF_P"
    fi
  ' 2>/dev/null
}

load_rule_from_file() {
  # 纯解析不执行（白名单字段）
  local f="$1" line k v
  [ -f "$f" ] || return 1
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    case "$line" in ''|'#'*) continue ;; esac
    [[ "$line" == *"="* ]] || continue
    k="${line%%=*}"; v="${line#*=}"
    k="$(printf '%s' "$k" | tr -d ' \t')"
    case "$k" in
      ENABLED|FAILOVER|REMOTE|PROTOCOL) ;;
      *) continue ;;
    esac
    case "$v" in
      \'*\') v="${v#\'}"; v="${v%\'}" ;;
    esac
    printf -v "$k" '%s' "$v"
  done < "$f"
  return 0
}

# 读取既有状态: key=id|target  value=status|fail|succ|first_fail
if command -v flock >/dev/null 2>&1; then
  if { true >>"/run/nf-health.lock"; } 2>/dev/null; then
    exec 8>"/run/nf-health.lock"
    flock -w 10 8 2>/dev/null || true
  fi
fi

declare -A ST
if [ -f "$HEALTH_FILE" ]; then
  while IFS='|' read -r id target status fail succ firstfail; do
    case "$id" in ''|\#*) continue ;; esac
    ST["$id|$target"]="${status}|${fail}|${succ}|${firstfail}"
  done < "$HEALTH_FILE"
fi

declare -A NEW
now=$(date +%s)
changed=0

for f in "$RULES_DIR"/rule-*.conf; do
  [ -f "$f" ] || continue
  ENABLED="true"; FAILOVER="false"; REMOTE=""; PROTOCOL="both"
  load_rule_from_file "$f" || continue
  [ "$ENABLED" = "true" ] && [ "$FAILOVER" = "true" ] || continue
  RULE_ID="$(basename "$f" .conf)"; RULE_ID="${RULE_ID#rule-}"
  IFS=',' read -ra targets <<< "$REMOTE"
  # 单目标规则谈不上故障转移，不探活
  [ "${#targets[@]}" -le 1 ] && continue
  for t in "${targets[@]}"; do
    t="$(echo "$t" | tr -d ' ')"
    [ -n "$t" ] || continue
    if [[ "$t" == '['*']'* ]]; then
      host="${t#[}"; host="${host%%]*}"
      port="${t#*]}"; port="${port#:}"
    else
      host="${t%:*}"; port="${t##*:}"
    fi
    case "$host" in ''|*[!A-Za-z0-9_.:-]*) continue ;; esac
    [[ "$port" =~ ^[0-9]+$ ]] || continue
    key="${RULE_ID}|${t}"
    IFS='|' read -r status fail succ firstfail <<< "${ST[$key]:-healthy|0|0|0}"
    status="${status:-healthy}"; fail="${fail:-0}"; succ="${succ:-0}"; firstfail="${firstfail:-0}"
    ok=0
    if [ "${PROTOCOL:-both}" = "udp" ]; then
      probe_udp "$host" "$port" && ok=1
    else
      probe "$host" "$port" && ok=1
    fi
    if [ "$ok" -eq 1 ]; then
      succ=$((succ + 1)); fail=0
      if [ "$status" = "failed" ] && [ "$succ" -ge "$SUCC_THRESHOLD" ]; then
        if [ $((now - firstfail)) -ge "$COOLDOWN" ]; then
          status="healthy"; firstfail=0
        fi
      fi
    else
      fail=$((fail + 1)); succ=0
      if [ "$status" = "healthy" ] && [ "$fail" -ge "$FAIL_THRESHOLD" ]; then
        status="failed"; firstfail="$now"
      elif [ "$status" = "failed" ]; then
        firstfail="$now"
      fi
    fi
    new="${status}|${fail}|${succ}|${firstfail}"
    orig="${ST[$key]:-healthy|0|0|0}"
    [ "${orig%%|*}" != "$status" ] && changed=1
    NEW["$key"]="$new"
  done
done

tmp="$HEALTH_FILE.tmp.$$"
: > "$tmp"
for key in "${!NEW[@]}"; do
  IFS='|' read -r status fail succ firstfail <<< "${NEW[$key]}"
  echo "${key}|${status}|${fail}|${succ}|${firstfail}" >> "$tmp"
done
# 内容没变就不落盘（避免每 5 秒改 mtime/刷盘）
if [ -f "$HEALTH_FILE" ] && cmp -s "$tmp" "$HEALTH_FILE"; then
  rm -f "$tmp"
else
  mv -f "$tmp" "$HEALTH_FILE"
fi

if [ "$changed" -eq 1 ]; then
  "$NFTBIN" render --quiet || true
fi
HEALTHEOF
  chmod +x "$HEALTH_SCRIPT.tmp.$$"
  mv -f "$HEALTH_SCRIPT.tmp.$$" "$HEALTH_SCRIPT"
  detect_init

  case "$INIT_SYSTEM" in
    systemd)
      cat > /etc/systemd/system/nf-health.service <<EOF
[Unit]
Description=nf health check
After=network.target

[Service]
Type=oneshot
ExecStart=$HEALTH_SCRIPT
EOF
      cat > /etc/systemd/system/nf-health.timer <<EOF
[Unit]
Description=nf health check timer

[Timer]
OnBootSec=30s
OnUnitActiveSec=5s
AccuracySec=1s
Unit=nf-health.service

[Install]
WantedBy=timers.target
EOF
      systemctl daemon-reload 2>/dev/null || true
      systemctl enable --now nf-health.timer >/dev/null 2>&1 && [ -z "$hq" ] && msg_ok "故障转移健康检查已启用（每 5 秒）"
      ;;
    openrc)
      cat > /usr/local/bin/nf-health-loop.sh <<'EOF'
#!/bin/sh
while :; do
  sleep 5
  /usr/local/bin/nf-health.sh >/dev/null 2>&1
done
EOF
      chmod +x /usr/local/bin/nf-health-loop.sh
      cat > /etc/init.d/nf-health <<'EOF'
#!/sbin/openrc-run
description="nf health check (every 5s)"
command="/usr/local/bin/nf-health-loop.sh"
supervisor="supervise-daemon"
depend() { need net; after firewall; }
EOF
      chmod +x /etc/init.d/nf-health
      rc-update add nf-health default >/dev/null 2>&1
      rc-service nf-health start >/dev/null 2>&1 && [ -z "$hq" ] && msg_ok "故障转移健康检查已启用（每 5 秒）"
      ;;
    *)
      [ -z "$hq" ] && msg_warn "未识别 init 系统，请自行安排每 5 秒执行 $HEALTH_SCRIPT"
      ;;
  esac
}


failover_menu() {
  while true; do
    clear 2>/dev/null || true
    echo -e "${GREEN}=== 负载均衡管理 ===${NC}"
    echo ""
    load_health
    local ids id any=0
    ids=$(list_rule_ids)
    echo -e "${BLUE}中转服务器:${NC}"
    for id in $ids; do
      load_rule "$(rule_file "$id")" || continue
      local tcnt; tcnt=$(target_count)
      [ "$tcnt" -ge 2 ] || continue
      any=1
      local mode="未开启均衡"
      [ "$BALANCE" = "roundrobin" ] && mode="轮询"
      [ "$BALANCE" = "iphash" ] && mode="源IP哈希"
      local fo_tag=""
      [ "$FAILOVER" = "true" ] && fo_tag=" | 故障转移已开"
      echo -e "  ${GREEN}端口 $LISTEN_PORT${NC}: ${RULE_NAME:-未命名} [ [$mode] ] - $tcnt 个服务器$fo_tag"
      # 目标列表：权重 / 百分比 / 健康状态
      local -a _ts _ws
      IFS=',' read -ra _ts <<< "$REMOTE"
      if [ -n "$WEIGHTS" ]; then IFS=',' read -ra _ws <<< "$WEIGHTS"; else _ws=(); fi
      local total=0 i _h _p _w
      for ((i = 0; i < ${#_ts[@]}; i++)); do
        _w="$(printf '%s' "${_ws[$i]:-1}" | tr -d ' ')"
        [[ "$_w" =~ ^[0-9]+$ ]] || _w=1
        total=$((total + _w))
      done
      for ((i = 0; i < ${#_ts[@]}; i++)); do
        IFS='|' read -r _h _p < <(split_target "$(printf '%s' "${_ts[$i]}" | tr -d ' ')")
        _w="$(printf '%s' "${_ws[$i]:-1}" | tr -d ' ')"
        [[ "$_w" =~ ^[0-9]+$ ]] || _w=1
        local pct tok htag=""
        pct=$(awk -v w="$_w" -v t="$total" 'BEGIN{ if (t>0) printf "%.1f", w*100/t; else print "0.0" }')
        tok=$(format_target "$_h" "$_p")
        if [ "$FAILOVER" = "true" ]; then
          case "${HEALTH_STATUS["${id}|${tok}"]:-healthy}" in
            failed) htag=" ${RED}[故障]${NC}" ;;
            *) htag=" ${GREEN}[健康]${NC}" ;;
          esac
        fi
        echo -e "    $((i + 1)). ${tok} [权重: $_w] ($pct%)${htag}"
      done
      echo ""
    done
    if [ "$any" -eq 0 ]; then
      echo -e "  ${BLUE}暂无多目标（负载均衡）规则${NC}"
      echo ""
    fi
    echo ""
    echo "请选择操作:"
    echo -e "${GREEN}1.${NC} 开启/关闭故障转移"
    echo -e "${GREEN}2.${NC} 立即检查一次"
    echo -e "${GREEN}0.${NC} 返回主菜单"
    echo ""
    rd "请输入选择 [0-2]: " o
    echo ""
    case "$o" in
      1)
        local sid
        sid=$(pick_rule) || continue
        load_rule "$(rule_file "$sid")" || continue
        if [ "$(target_count)" -le 1 ]; then
          if [ "$FAILOVER" = "true" ]; then
            FAILOVER="false"
            rules_snapshot
            save_current_rule
            commit_or_rollback || true
            echo -e "${GREEN}✓ 规则 [$sid] 只有 1 个目标，故障转移已关闭${NC}"
          else
            echo -e "${RED}规则 [$sid] 只有 1 个目标，无需故障转移${NC}"
            sleep 2
          fi
          continue
        fi
        if [ "$FAILOVER" = "true" ]; then FAILOVER="false"; else FAILOVER="true"; fi
        rules_snapshot
        save_current_rule
        if commit_or_rollback; then
          echo -e "${GREEN}✓ 规则 [$sid] 故障转移: $FAILOVER${NC}"
        fi
        sleep 1
        ;;
      2)
        if [ -x "$HEALTH_SCRIPT" ]; then "$HEALTH_SCRIPT"; echo -e "${GREEN}✓ 已检查${NC}"; else ensure_health_module; fi
        sleep 1
        ;;
      "") continue ;;
      0) return 0 ;;
    esac
  done
}

show_brief_status() {
  local ids id enabled=0 disabled=0 failover_n=0 ports=""
  ids=$(list_rule_ids)
  for id in $ids; do
    load_rule "$(rule_file "$id")" || continue
    if [ "$ENABLED" = "true" ]; then
      enabled=$((enabled + 1))
      ports+="${LISTEN_PORT} "
      if [ "$FAILOVER" = "true" ] && [ "$(target_count)" -gt 1 ]; then failover_n=$((failover_n + 1)); fi
    else
      disabled=$((disabled + 1))
    fi
  done
  if table_exists && [ "$enabled" -gt 0 ]; then
    echo -e "服务状态: ${GREEN}●${NC} 运行中"
  elif [ "$enabled" -eq 0 ] && [ "$disabled" -eq 0 ]; then
    echo -e "服务状态: ${YELLOW}●${NC} 未配置（先添加转发规则）"
  elif [ "$enabled" -eq 0 ]; then
    echo -e "服务状态: ${RED}●${NC} 已停止（没有启用的规则）"
  else
    echo -e "服务状态: ${RED}●${NC} 未加载（执行 nf render 查看报错）"
  fi
  if [ $((enabled + disabled)) -gt 0 ]; then
    echo -e "转发规则: ${GREEN}$enabled${NC} 启用 / ${YELLOW}$disabled${NC} 禁用 / 共 $((enabled + disabled)) 条"
    if [ -n "$ports" ]; then
      ports=$(printf '%s\n' $ports | sort -n -u | tr '\n' ' ')
      echo -e "入口端口: $ports"
    fi
    [ "$failover_n" -gt 0 ] && echo -e "故障转移: ${GREEN}$failover_n${NC} 条开启"
  else
    echo -e "转发规则: ${BLUE}暂无${NC}"
  fi
}

# ─────────────────────────── 主菜单 ───────────────────────────
main_menu() {
  while true; do
    clear 2>/dev/null || true
    echo -e "${GREEN}=== Nftables 端口转发管理 ===${NC}"
    echo ""
    echo -e "${BLUE}=== 当前状态 ===${NC}"
    show_brief_status
    echo ""

    local ids id enabled_ids="" disabled_ids=""
    ids=$(list_rule_ids)
    for id in $ids; do
      load_rule "$(rule_file "$id")" || continue
      if [ "$ENABLED" = "true" ]; then enabled_ids+="$id "; else disabled_ids+="$id "; fi
    done
    if [ -n "$enabled_ids" ]; then
      echo -e "${GREEN}启用的规则:${NC}"
      for id in $enabled_ids; do rule_line "$id"; done
    fi
    if [ -n "$disabled_ids" ]; then
      [ -n "$enabled_ids" ] && echo ""
      echo -e "${YELLOW}已禁用的规则:${NC}"
      for id in $disabled_ids; do rule_line "$id"; done
    fi
    [ -z "$ids" ] && echo -e "${BLUE}暂无规则${NC}"
    echo ""
    echo "请选择操作:"
    echo -e "${GREEN}1.${NC} 添加规则"
    echo -e "${GREEN}2.${NC} 编辑规则"
    echo -e "${GREEN}3.${NC} 删除规则"
    echo -e "${BLUE}4.${NC} 负载均衡"
    echo -e "${BLUE}5.${NC} 查看状态"
    echo -e "${GREEN}6.${NC} 重载规则"
    echo -e "${GREEN}7.${NC} 导入/导出"
    echo -e "${GREEN}8.${NC} 启用/禁用"
    echo -e "${YELLOW}0.${NC} 退出"
    echo ""
    rd "请输入选择 [0-8]: " o
    echo ""
    case "$o" in
      "") continue ;;
      1) add_rule_wizard ;;
      2) id=$(pick_rule noprint) && edit_rule_menu "$id" ;;
      3) id=$(pick_rule noprint) && delete_rule "$id" ;;
      4) failover_menu ;;
      5) show_status pause ;;
      6) apply_nft; pause ;;
      7) local e=""; echo -e "${GREEN}1.${NC} 导入配置    ${GREEN}2.${NC} 导出配置"; rd "请选择 [1-2]: " e; case "$e" in 1) import_rules ;; 2) export_rules ;; esac ;;
      8) id=$(pick_rule noprint) && toggle_rule "$id" ;;
      0) echo -e "${BLUE}感谢使用 nf！${NC}"; exit 0 ;;
    esac
  done
}

# ─────────────────────────── CLI ───────────────────────────
cmd_render() {
  local quiet=""
  [ "${1:-}" = "--quiet" ] && quiet="--quiet"
  apply_nft $quiet
}

cmd_refresh() {
  # 定时刷新：重建规则文本，只有内容变化（域名解析结果、本机 IP、健康状态）才重载
  require_nft
  [ -d "$RULES_DIR" ] || return 0
  local tmp
  tmp=$(mktemp "${NFT_FILE}.chk.XXXXXX" 2>/dev/null) || tmp="${NFT_FILE}.chk.$$"
  if ! generate_nft_body > "$tmp" 2>/dev/null; then rm -f "$tmp"; return 1; fi
  # 有规则被跳过（比如 DNS 抽风解析不了）时保持旧表，不拿残缺规则覆盖
  if [ -n "${RENDER_WARNINGS:-}" ]; then
    rm -f "$tmp"; ensure_forward_accept --quiet
    [ "${V6_USED:-0}" = "1" ] && ensure_v6_forward --quiet
    return 0
  fi
  if [ -f "$NFT_FILE" ] && cmp -s "$tmp" "$NFT_FILE"; then
    rm -f "$tmp"
    ensure_forward_accept --quiet
    [ "${V6_USED:-0}" = "1" ] && ensure_v6_forward --quiet
    return 0
  fi
  rm -f "$tmp"
  apply_nft --quiet
}

cmd_boot() {
  # 开机用：域名可能还没解析出来、网卡 IPv4 可能还没到位。
  # 有规则被跳过（比如解析失败）也当没就绪，重试；重试完仍不行再照常加载（带告警）
  local i tmp
  for i in 1 2 3 4 5 6 7 8 9 10; do
    tmp=$(mktemp "${NFT_FILE}.boot.XXXXXX" 2>/dev/null) || tmp="${NFT_FILE}.boot.$$"
    if generate_nft_body > "$tmp" 2>/dev/null && [ -z "${RENDER_WARNINGS:-}" ]; then
      rm -f "$tmp"
      apply_nft --quiet && return 0
    else
      rm -f "$tmp"
    fi
    sleep 3
  done
  apply_nft
}

cmd_list() {
  local ids id
  ids=$(list_rule_ids)
  [ -n "$ids" ] || { echo "（无规则）"; return 0; }
  for id in $ids; do
    load_rule "$(rule_file "$id")" || continue
    echo "[$id] ${RULE_NAME} | $PROTOCOL ${LISTEN_IP:+$LISTEN_IP:}${LISTEN_PORT} -> ${REMOTE} | balance=${BALANCE} weights=${WEIGHTS:-1} | out=${OUT_IP:-masq}/${OUT_IFACE:-route} | failover=${FAILOVER} | $ENABLED | $NOTE"
  done
}

main() {
  local cmd="${1:-menu}"
  case "$cmd" in
    menu) main_menu ;;
    render) shift || true; cmd_render "$@" ;;
    boot) shift || true; cmd_boot "$@" ;;
    refresh) cmd_refresh ;;
    list) cmd_list ;;
    status) show_status nopause ;;
    version) echo "nf $SCRIPT_VERSION" ;;
    *) echo "用法: nf [menu|render [--quiet]|boot|refresh|list|status|version]" ;;
  esac
}

need_root
if [ "$(id -u)" -eq 0 ]; then
  main "$@"
fi
