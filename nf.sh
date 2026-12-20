#!/usr/bin/env bash
# nf — nftables 内核级端口转发管理（TUI）
#
# 表名: ip nf      配置: /etc/nf/rules/rule-*.conf
# 仅做 L4 (TCP/UDP) 转发；不含加密伪装、流量统计、限速。
set -uo pipefail

SCRIPT_VERSION="v2.0.0"
CONF_DIR="/etc/nf"
RULES_DIR="$CONF_DIR/rules"
NFT_FILE="$CONF_DIR/nf.nft"
HEALTH_FILE="$CONF_DIR/health.conf"
SETTINGS_FILE="$CONF_DIR/settings.conf"
HEALTH_SCRIPT="/usr/local/bin/nf-health.sh"
SELF_PATH="/usr/local/bin/nf"
TABLE="nf"
MARK_BASE=$((0x6e6600))
MAX_RULES=255
INIT_SYSTEM="systemd"

# 颜色
R='\033[0;31m'; G='\033[0;32m'; Y='\033[1;33m'; B='\033[0;34m'; C='\033[0;36m'; GRAY='\033[0;90m'; NC='\033[0m'
# 兼容 xwPF 风格的变量名
GREEN="$G"; BLUE="$B"; YELLOW="$Y"; RED="$R"; CYAN="$C"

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
valid_port() { [[ "$1" =~ ^[0-9]+$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; }
valid_ipv4() { [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
  local IFS=. p; for p in $1; do [ "$p" -le 255 ] || return 1; done; return 0; }
valid_iface() { [ -d "/sys/class/net/$1" ]; }
valid_target() {
  # host:port — host 允许域名，port 必须合法
  local t="$1" h p
  [[ "$t" == *:* ]] || return 1
  h="${t%:*}"; p="${t##*:}"
  [ -n "$h" ] && valid_port "$p" || return 1
}
resolve_ipv4() {
  # 输出 IPv4 地址；已是 IP 则原样返回
  local h="$1" ip=""
  if valid_ipv4 "$h"; then echo "$h"; return 0; fi
  if command -v getent >/dev/null 2>&1; then
    ip=$(getent ahostsv4 "$h" 2>/dev/null | awk '{print $1}' | head -1)
    [ -n "$ip" ] || ip=$(getent hosts "$h" 2>/dev/null | awk '{print $1}' | head -1)
  fi
  if [ -z "$ip" ] && command -v nslookup >/dev/null 2>&1; then
    ip=$(nslookup "$h" 2>/dev/null | awk '/^Address 1:/{print $3; exit} /^Address: /{print $2; exit}')
  fi
  [ -n "$ip" ] || return 1
  echo "$ip"
}

# 内部加速项（默认开，无需用户配置）：
#   OFFLOAD=flowtable 快路径  AUTO_SNAT=渲染时解析出口源 IP 写 snat 替代 masquerade
OFFLOAD_STATUS=""      # 本轮渲染实际启用情况
load_settings() {
  OFFLOAD="true"; AUTO_SNAT="true"
  [ -f "$SETTINGS_FILE" ] && { local _s; _s=$(cat "$SETTINGS_FILE" 2>/dev/null); [ -n "$_s" ] && source "$SETTINGS_FILE"; }
}
settings_save() {
  mkdir -p "$CONF_DIR"
  printf "OFFLOAD='%s'\nAUTO_SNAT='%s'\n" "${OFFLOAD:-true}" "${AUTO_SNAT:-true}" > "$SETTINGS_FILE"
}

ip_route_src() {
  # 到目标 IP 的出口源地址；无路由则输出空
  local ip="$1" oif="${2:-}" out=""
  if [ -n "$oif" ]; then out=$(ip route get "$ip" oif "$oif" 2>/dev/null || true); fi
  [ -n "$out" ] || out=$(ip route get "$ip" 2>/dev/null || true)
  printf '%s\n' "$out" | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}'
}

# ─────────────────────────── 规则读写 ───────────────────────────
reset_rule_vars() {
  RULE_ID=""; RULE_NAME=""; PROTOCOL="both"; LISTEN_IP=""; LISTEN_PORT=""
  IN_IFACE=""; REMOTE=""; WEIGHTS=""; BALANCE="off"; FAILOVER="false"
  OUT_IP=""; OUT_IFACE=""; ENABLED="true"; NOTE=""; CREATED_TIME=""
}

load_rule() {
  reset_rule_vars
  [ -f "$1" ] || return 1
  # shellcheck disable=SC1090
  source "$1"
  return 0
}

rule_file() { echo "$RULES_DIR/rule-$1.conf"; }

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
  cat > "$f" <<EOF
RULE_ID='$RULE_ID'
RULE_NAME='$(printf '%s' "$RULE_NAME" | sed "s/'/'\\\\''/g")'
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
NOTE='$(printf '%s' "$NOTE" | sed "s/'/'\\\\''/g")'
CREATED_TIME='$CREATED_TIME'
EOF
}

next_rule_id() {
  local max=0 id
  for id in $(list_rule_ids); do [ "$id" -gt "$max" ] && max="$id"; done
  echo $((max + 1))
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
  local -a hosts ports weights
  IFS=',' read -ra hosts <<< "$REMOTE"
  if [ -n "$WEIGHTS" ]; then IFS=',' read -ra weights <<< "$WEIGHTS"; else weights=(); fi
  local i=0 h w
  for h in "${hosts[@]}"; do
    h="$(echo "$h" | tr -d ' ')"
    [ -n "$h" ] || continue
    T_HOSTS+=("${h%:*}"); T_PORTS+=("${h##*:}")
    w="${weights[$i]:-}"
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
  RENDER_PRE=""; RENDER_POST=""; RENDER_FWD=""
  [ "$ENABLED" = "true" ] || return 0

  local mark="$(printf '0x%x' $((MARK_BASE + id)))"
  RENDER_MARK="$mark"

  parse_targets
  [ "$T_COUNT" -gt 0 ] || return 0

  # 故障转移过滤
  local -a f_hosts=() f_ports=() f_weights=()
  local i
  for ((i = 0; i < T_COUNT; i++)); do
    local tgt="${T_HOSTS[$i]}:${T_PORTS[$i]}"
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

  # 目标地址需要是 IPv4（nft 不支持域名）
  local -a ips=()
  for ((i = 0; i < n; i++)); do
    local rip
    rip=$(resolve_ipv4 "${f_hosts[$i]}") || {
      msg_err "规则 $id: 无法解析目标 ${f_hosts[$i]} 的 IPv4 地址"
      return 1
    }
    ips+=("$rip")
  done

  # 匹配段
  local match=""
  [ -n "$IN_IFACE" ] && match+="iifname \"$IN_IFACE\" "
  if [ -n "$LISTEN_IP" ]; then
    match+="ip daddr $LISTEN_IP "
  elif [ "${USE_LOCAL_SET:-false}" = "true" ]; then
    match+="ip daddr @local4 "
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
    dnat="dnat to ${ips[0]}:${f_ports[0]}"
  else
    local total=0 entries="" w j k
    for ((i = 0; i < n; i++)); do
      w="${f_weights[$i]}"
      [[ "$w" =~ ^[0-9]+$ ]] && [ "$w" -ge 1 ] || w=1
      for ((j = 0; j < w; j++)); do
        entries+=" $total : ${ips[$i]} . ${f_ports[$i]},"
        total=$((total + 1))
      done
    done
    entries="${entries%,}"
    if [ "$BALANCE" = "iphash" ]; then
      dnat="dnat to jhash ip saddr mod $total map {$entries }"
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
      s=$(ip_route_src "${ips[$k]}" "$OUT_IFACE")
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
  local pre="" post="" fwd="" rule_marks=""
  local old_IFS="$IFS"
  load_health
  load_settings

  # 本机 IPv4 列表 → set local4（替代每包 fib 查找）
  local local_ips
  local_ips=$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | sort -u | tr '\n' ' ' | sed 's/ $//')
  USE_LOCAL_SET="false"
  if [ -n "$local_ips" ] && [ "$(printf '%s' "$local_ips" | wc -w)" -ge 1 ]; then USE_LOCAL_SET="true"; fi

  # flowtable 设备集合
  local flow_explicit="" need_all=0 ft_devices="" ft_count=0
  for id in $ids; do
    load_rule "$(rule_file "$id")" || continue
    [ "$ENABLED" = "true" ] || continue
    if [ -n "$IN_IFACE" ]; then flow_explicit+="$IN_IFACE"$'\n'; fi
    if [ -n "$OUT_IFACE" ]; then flow_explicit+="$OUT_IFACE"$'\n'; fi
    if [ -z "$IN_IFACE" ] || [ -z "$OUT_IFACE" ]; then need_all=1; fi
    build_rule_nft "$id" || return 1
    [ -n "$RENDER_PRE" ] && pre+="$RENDER_PRE"$'\n'
    [ -n "$RENDER_POST" ] && post+="$RENDER_POST"$'\n'
    if [ -n "$RENDER_FWD" ]; then fwd+="$RENDER_FWD"$'\n'; rule_marks+="$RENDER_MARK"$'\n'; fi
  done
  IFS="$old_IFS"

  # 组装 flowtable 设备：显式引用的网卡 + (有规则未限定网卡时) 所有物理网卡
  OFFLOAD_STATUS="off"
  if [ "${OFFLOAD:-false}" = "true" ] && [ "${FORCE_NO_OFFLOAD:-0}" != "1" ] && [ -n "$ids" ]; then
    local cand="$flow_explicit"
    if [ "$need_all" -eq 1 ]; then
      cand+="$(ls /sys/class/net 2>/dev/null | grep -vE '^(lo|ifb.*|docker.*|br-.*|veth.*|virbr.*|wg.*|tun.*|tap.*)$' || true)"$'\n'
    fi
    ft_devices=$(printf '%s' "$cand" | grep -v '^$' | sort -u | while read -r d; do [ -d "/sys/class/net/$d" ] && echo "$d"; done | tr '\n' ',' | sed 's/,$//; s/,/, /g')
    ft_count=$(printf '%s' "$ft_devices" | tr ',' '\n' | grep -c . || true)
    if [ "$ft_count" -ge 1 ]; then
      OFFLOAD_STATUS="on:$ft_devices"
    else
      OFFLOAD_STATUS="skip:没有可选网卡"
      ft_devices=""
    fi
  fi

  {
    printf '%s\n' "#!/usr/sbin/nft -f" \
      "# nf $SCRIPT_VERSION — 自动生成，请勿手改（改 /etc/nf/rules/ 后执行 nf render）" \
      "# generated: $(date '+%Y-%m-%d %H:%M:%S')" \
      "table ip $TABLE" \
      "delete table ip $TABLE" \
      "table ip $TABLE {"
    if [ "$USE_LOCAL_SET" = "true" ]; then
      printf '    set local4 {\n        type ipv4_addr;\n        elements = { %s }\n    }\n' "$(printf '%s' "$local_ips" | sed 's/ /, /g')"
    fi
    if [ -n "$ft_devices" ]; then
      printf '    flowtable ft {\n        hook ingress priority filter;\n        devices = { %s }\n    }\n' "$ft_devices"
      local flow_adds="" _m
      while read -r _m; do [ -n "$_m" ] && flow_adds+="        ct mark $_m ct state established,related flow add @ft"$'\n'; done <<< "$rule_marks"
      fwd="$flow_adds$fwd"
    fi
    printf '%s\n' \
      "    chain prerouting {" \
      "        type nat hook prerouting priority dstnat; policy accept;" \
      "${pre}    }" \
      "    chain postrouting {" \
      "        type nat hook postrouting priority srcnat; policy accept;" \
      "${post}    }" \
      "    chain forward {" \
      "        type filter hook forward priority filter; policy accept;" \
      "${fwd}    }" \
      "}"
  }
}

apply_nft() {
  local quiet="${1:-}"
  require_nft
  mkdir -p "$CONF_DIR"
  local tmp="$NFT_FILE.new"
  if ! generate_nft_body > "$tmp"; then
    rm -f "$tmp"
    [ -z "$quiet" ] && msg_err "生成规则失败"
    return 1
  fi
  # 语法检查
  local err
  if ! err=$(nft -c -f "$tmp" 2>&1); then
    # 内核没编入 flowtable 表达式时自动回退一次
    if grep -q 'flowtable' "$tmp" && [ "${FORCE_NO_OFFLOAD:-0}" != "1" ]; then
      FORCE_NO_OFFLOAD=1
      [ -z "$quiet" ] && msg_warn "内核不支持 flowtable，本次回退为不启用卸载（已关掉该选项）"
      generate_nft_body > "$tmp" || { rm -f "$tmp"; return 1; }
      if ! err=$(nft -c -f "$tmp" 2>&1); then
        [ -z "$quiet" ] && { msg_err "nft 语法检查失败，未应用："; echo "$err" >&2; }
        rm -f "$tmp"
        return 1
      fi
      OFFLOAD="false"; settings_save
    else
      [ -z "$quiet" ] && { msg_err "nft 语法检查失败，未应用："; echo "$err" >&2; }
      rm -f "$tmp"
      return 1
    fi
  fi
  if ! err=$(nft -f "$tmp" 2>&1); then
    [ -z "$quiet" ] && { msg_err "nft 加载失败，内核状态保持原样："; echo "$err" >&2; }
    rm -f "$tmp"
    return 1
  fi
  mv -f "$tmp" "$NFT_FILE"
  [ -z "$quiet" ] && msg_ok "nft 规则已加载（表 ip $TABLE）"
  # 有规则启用了故障转移就自动装好健康检查模块
  local _fid _need_fo=0
  for _fid in $(list_rule_ids); do
    load_rule "$(rule_file "$_fid")" || continue
    if [ "$ENABLED" = "true" ] && [ "$FAILOVER" = "true" ]; then _need_fo=1; break; fi
  done
  if [ "$_need_fo" = "1" ]; then
    ensure_health_module
  fi
  return 0
}

table_exists() { nft list table ip "$TABLE" >/dev/null 2>&1; }

# ─────────────────────────── 规则向导 ───────────────────────────
ask_protocol() {
  local cur="${1:-both}" d
  case "$cur" in tcp) d=2;; udp) d=3;; *) d=1;; esac
  echo ""
  echo -e "${YELLOW}=== 转发协议 ===${NC}"
  echo -e "${GREEN}[1]${NC} TCP+UDP 双栈"
  echo -e "${GREEN}[2]${NC} 仅 TCP"
  echo -e "${GREEN}[3]${NC} 仅 UDP"
  local i
  while true; do
    rd "请输入选择(回车默认${d}) [1-3]: " i
    i="${i:-$d}"
    case "$i" in
      1) PROTOCOL="both"; echo -e "${GREEN}已选择: TCP+UDP 双栈${NC}"; return 0 ;;
      2) PROTOCOL="tcp";  echo -e "${GREEN}已选择: 仅 TCP${NC}"; return 0 ;;
      3) PROTOCOL="udp";  echo -e "${GREEN}已选择: 仅 UDP${NC}"; return 0 ;;
      *) echo -e "${RED}无效选择，请输入 1-3${NC}" ;;
    esac
  done
}

ask_targets() {
  # 目标 IP（可多个，逗号分隔）与端口分开输入；回车沿用作默认/返回
  echo ""
  echo -e "${YELLOW}=== 出口服务器信息配置 ===${NC}"
  local def_ip="${REMOTE_IP:-}" def_port="${REMOTE_PORT:-}"
  [ -z "$def_ip" ] && def_ip=$(echo "$REMOTE" | cut -d, -f1 | cut -d: -f1)
  [ -z "$def_port" ] && def_port=$(echo "$REMOTE" | cut -d, -f1 | cut -d: -f2)
  local t
  while true; do
    rd "出口服务器的IP地址或域名(多IP用逗号分隔做负载均衡)${def_ip:+，回车默认 $def_ip}: " t
    [ -n "$t" ] || t="$def_ip"
    t="$(echo "$t" | tr -d ' ')"
    if [ -z "$t" ]; then echo "已返回"; return 1; fi
    local ok=1 x
    IFS=',' read -ra arr_ip <<< "$t"
    for x in "${arr_ip[@]}"; do
      if ! valid_ipv4 "$x" && ! [[ "$x" =~ ^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$ ]]; then
        echo -e "${RED}无效的IP地址或域名: $x${NC}"; ok=0
      fi
    done
    [ "$ok" -eq 1 ] && { REMOTE_IP="$t"; break; }
  done
  while true; do
    rd "出口服务器的监听端口${def_port:+，回车默认 $def_port}: " t
    [ -n "$t" ] || t="$def_port"
    if valid_port "$t"; then REMOTE_PORT="$t"; break; fi
    echo -e "${RED}无效端口号，请输入 1-65535${NC}"
  done
  # 组装 REMOTE 列表
  REMOTE=""
  IFS=',' read -ra arr_ip <<< "$REMOTE_IP"
  for x in "${arr_ip[@]}"; do
    [ -n "$REMOTE" ] && REMOTE+=","
    REMOTE+="$x:$REMOTE_PORT"
  done
  local cnt="${#arr_ip[@]}"
  if [ "$cnt" -le 1 ]; then BALANCE="off"; WEIGHTS=""; else ask_balance "$cnt"; fi
  return 0
}

ask_balance() {
  local cnt="$1" i w k
  echo ""
  echo -e "${YELLOW}=== 负载均衡 ===${NC}"
  echo "检测到 $cnt 个目标 IP，负载均衡方式:"
  echo -e "${GREEN}[1]${NC} 轮询(每条新连接依次分配)"
  echo -e "${GREEN}[2]${NC} 源IP哈希(同一客户端固定一台)"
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
  while true; do
    rd "权重(逗号分隔，个数=$cnt，回车默认全 1): " w
    if [ -z "$w" ]; then
      w=""
      for ((k = 0; k < cnt; k++)); do [ $k -eq 0 ] && w="1" || w+=",1"; done
    fi
    w="$(echo "$w" | tr -d ' ')"
    IFS=',' read -ra wa <<< "$w"
    if [ "${#wa[@]}" -ne "$cnt" ]; then echo -e "${RED}权重个数(${#wa[@]})与目标个数($cnt)不一致${NC}"; continue; fi
    local bad=0 x
    for x in "${wa[@]}"; do [[ "$x" =~ ^[0-9]+$ ]] && [ "$x" -ge 1 ] && [ "$x" -le 16 ] || bad=1; done
    if [ "$bad" -eq 0 ]; then WEIGHTS="$w"; return 0; fi
    echo -e "${RED}权重需为 1-16 的整数${NC}"
  done
}

add_rule_wizard() {
  reset_rule_vars
  RULE_ID=$(next_rule_id)
  if [ "$RULE_ID" -gt "$MAX_RULES" ]; then msg_err "规则数超过上限 $MAX_RULES"; return 1; fi
  CREATED_TIME="$(date '+%Y-%m-%d %H:%M:%S')"

  echo -e "${YELLOW}=== 添加新转发配置 ===${NC}"
  echo ""
  echo -e "${BLUE}多端口使用,逗号分隔(回车随机端口)${NC}"
  local p
  while true; do
    rd "请输入本地监听端口 (客户端连接的端口): " p
    if [ -z "$p" ]; then p=$((RANDOM % 64512 + 1024)); fi
    if valid_port "$p"; then LISTEN_PORT="$p"; echo -e "${GREEN}监听端口设置为: $LISTEN_PORT${NC}"; break; fi
    echo -e "${RED}无效端口号，请输入 1-65535 之间的数字${NC}"
  done
  echo ""
  rd "入口网卡(客户端连接网卡,回车默认全部): " IN_IFACE
  [ -n "$IN_IFACE" ] && ! valid_iface "$IN_IFACE" && { echo -e "${RED}无效网卡名，已按全部处理${NC}"; IN_IFACE=""; }

  ask_targets || return 0
  ask_protocol both
  echo ""
  echo -e "${YELLOW}正在测试与出口服务器的连通性...${NC}"
  local _h _t _ip
  _h="${REMOTE%%,*}"; _t="${_h##*:}"; _h="${_h%:*}"
  _ip=$(resolve_ipv4 "$_h" 2>/dev/null || echo "$_h")
  if ( timeout 3 bash -c "exec 3<>/dev/tcp/$_ip/$_t" ) >/dev/null 2>&1; then
    echo -e "${GREEN}✓ 连接测试成功！${NC}"
  else
    echo -e "${YELLOW}! 连接测试失败(出口机未启动或端口不对也能继续添加)${NC}"
  fi
  echo ""
  local n
  rd "规则名称(备注，回车跳过): " n
  RULE_NAME="$n"

  save_current_rule
  if apply_nft; then
    echo -e "${GREEN}✓ 配置已保存并生效${NC}"
  else
    echo -e "${RED}✗ 配置已保存，但 nft 加载失败（见上方报错）${NC}"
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
  local entry="${LISTEN_IP:-任意}:${LISTEN_PORT}"
  local extra=""
  if [ "$BALANCE" != "off" ] && [ -n "$BALANCE" ]; then
    if [ "$BALANCE" = "iphash" ]; then extra+=" | 源IP哈希"; else extra+=" | 轮询"; fi
    [ -n "$WEIGHTS" ] && extra+=" 权重 $WEIGHTS"
    [ "$FAILOVER" = "true" ] && extra+=" | 故障转移"
  elif [ "$FAILOVER" = "true" ]; then
    extra+=" | 故障转移"
  fi
  local name="${RULE_NAME:-未命名}"
  if [ "$ENABLED" = "true" ]; then
    echo -e "  • ${GREEN}[$id]${NC} ${GREEN}$name${NC}: $entry → $REMOTE$extra"
  else
    echo -e "  • ${GRAY}[$id] $name: $entry → $REMOTE$extra (已禁用)${NC}"
  fi
}

pick_rule() {
  # 列出规则并让用户选一个；回车返回，echo 选中的 ID
  local ids id
  ids=$(list_rule_ids)
  if [ -z "$ids" ]; then echo "暂无配置" >&2; return 1; fi
  for id in $ids; do rule_line "$id"; done >&2
  echo "" >&2
  local sel
  read -r -p "请输入规则 ID (回车返回): " sel || return 1
  [ -n "$sel" ] || return 1
  [ -f "$(rule_file "$sel")" ] || { echo -e "${RED}规则 ID 不存在${NC}" >&2; return 1; }
  echo "$sel"
}

toggle_rule() {
  load_rule "$(rule_file "$1")" || { msg_err "规则不存在"; return 1; }
  [ "$ENABLED" = "true" ] && ENABLED="false" || ENABLED="true"
  save_current_rule
  apply_nft
  pause
}

delete_rule() {
  local id="$1"
  [ -f "$(rule_file "$id")" ] || { msg_err "规则不存在"; return 1; }
  load_rule "$(rule_file "$id")"
  echo "将删除规则 [$id] ${RULE_NAME:-未命名} ${PROTOCOL} ${LISTEN_PORT} → ${REMOTE}"
  rd "确认？[y/N]: " a
  [[ "$a" =~ ^[Yy]$ ]] || return 0
  rm -f "$(rule_file "$id")"
  apply_nft
  # 清理健康状态中该规则条目
  if [ -f "$HEALTH_FILE" ]; then
    grep -v "^${id}|" "$HEALTH_FILE" > "$HEALTH_FILE.tmp" || true
    mv -f "$HEALTH_FILE.tmp" "$HEALTH_FILE"
  fi
  pause
}

edit_rule_menu() {
  local id="$1"
  load_rule "$(rule_file "$id")" || { echo -e "${RED}规则不存在${NC}"; return 1; }

  echo -e "${YELLOW}=== 编辑规则 [$id] ${RULE_NAME:-未命名} ===${NC}"
  echo ""
  local v

  # 本地监听端口
  while true; do
    echo -ne "请输入本地监听端口 (客户端连接的端口，回车默认${GREEN}${LISTEN_PORT}${NC}): "
    read -r v || v=""
    [ -n "$v" ] || v="$LISTEN_PORT"
    if valid_port "$v"; then LISTEN_PORT="$v"; break; fi
    echo -e "${RED}无效端口号${NC}"
  done

  # 入口网卡
  echo -ne "入口网卡(客户端连接网卡,回车默认${GREEN}${IN_IFACE:-全部}${NC}): "
  read -r v || v=""
  v="$(echo "$v" | tr -d ' ')"
  if [ -n "$v" ]; then
    if valid_iface "$v"; then IN_IFACE="$v"; else echo -e "${RED}无效网卡名，保持原值${NC}"; fi
  fi

  echo ""
  echo -e "${YELLOW}=== 出口服务器信息配置 ===${NC}"

  # 目标 IP（可能多个）
  local cur_ips cur_port
  cur_ips=$(echo "$REMOTE" | awk -F, '{for(i=1;i<=NF;i++){split($i,a,":"); printf "%s%s", (i>1?",":""), a[1]}}')
  cur_port=$(echo "$REMOTE" | awk -F, '{split($1,a,":"); print a[2]}')
  while true; do
    echo -ne "出口服务器的IP地址或域名(多IP用逗号分隔${cur_ips:+，回车默认 }${GREEN}${cur_ips}${NC}): "
    read -r v || v=""
    v="$(echo "$v" | tr -d ' ')"
    [ -n "$v" ] || v="$cur_ips"
    local ok=1 x
    IFS=',' read -ra arr_ip <<< "$v"
    for x in "${arr_ip[@]}"; do
      if ! valid_ipv4 "$x" && ! [[ "$x" =~ ^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$ ]]; then
        echo -e "${RED}无效的IP地址或域名: $x${NC}"; ok=0
      fi
    done
    [ "$ok" -eq 1 ] && { REMOTE_IP="$v"; break; }
  done
  while true; do
    echo -ne "出口服务器的监听端口(回车默认${GREEN}${cur_port}${NC}): "
    read -r v || v=""
    [ -n "$v" ] || v="$cur_port"
    if valid_port "$v"; then REMOTE_PORT="$v"; break; fi
    echo -e "${RED}无效端口号${NC}"
  done
  REMOTE=""
  IFS=',' read -ra arr_ip <<< "$REMOTE_IP"
  for x in "${arr_ip[@]}"; do
    [ -n "$REMOTE" ] && REMOTE+=","
    REMOTE+="$x:$REMOTE_PORT"
  done
  local cnt="${#arr_ip[@]}"
  if [ "$cnt" -le 1 ]; then BALANCE="off"; WEIGHTS=""; else ask_balance "$cnt"; fi

  ask_protocol "$PROTOCOL"

  echo ""
  echo -ne "规则名称(备注，回车跳过${RULE_NAME:+，当前 $RULE_NAME}): "
  read -r v || v=""
  [ -n "$v" ] && RULE_NAME="$v"

  save_current_rule
  if apply_nft; then
    echo -e "${GREEN}✓ 配置已更新${NC}"
  else
    echo -e "${RED}✗ 配置已保存，但 nft 加载失败（见上方报错）${NC}"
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
  echo "  ip_forward: $(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo ?)"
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
  pause
}

# ─────────────────────────── 导出 / 导入 ───────────────────────────
export_rules() {
  local f="/root/nf-export-$(date '+%Y%m%d-%H%M%S').tar.gz"
  [ -d "$RULES_DIR" ] || { msg_err "无规则目录"; return 1; }
  tar czf "$f" -C "$CONF_DIR" rules 2>/dev/null && msg_ok "已导出: $f"
  pause
}

import_rules() {
  rd "导入压缩包路径: " p
  [ -f "$p" ] || { msg_err "文件不存在"; return 1; }
  local tmpd; tmpd=$(mktemp -d)
  tar xzf "$p" -C "$tmpd" 2>/dev/null || { msg_err "解压失败"; rm -rf "$tmpd"; return 1; }
  [ -d "$tmpd/rules" ] || { msg_err "压缩包缺少 rules/ 目录"; rm -rf "$tmpd"; return 1; }
  rd "导入将覆盖 $RULES_DIR 现有规则，确认？[y/N]: " a
  [[ "$a" =~ ^[Yy]$ ]] || { rm -rf "$tmpd"; return 0; }
  mkdir -p "$RULES_DIR"
  rm -f "$RULES_DIR"/rule-*.conf
  cp -f "$tmpd"/rules/rule-*.conf "$RULES_DIR"/ 2>/dev/null || true
  rm -rf "$tmpd"
  apply_nft
  msg_ok "导入完成，规则数: $(list_rule_ids | wc -l)"
  pause
}

# ─────────────────────────── 故障转移模块 ───────────────────────────
ensure_health_module() {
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
  local host="$1" port="$2"
  timeout 3 bash -c "exec 3<>/dev/tcp/$host/$port" 2>/dev/null
}

probe_udp() {
  # 纯 UDP 规则没有 TCP 握手，只能 nc -zu 粗测；没有 nc 时视为正常，不误摘除
  local host="$1" port="$2"
  command -v nc >/dev/null 2>&1 || return 0
  timeout 3 nc -zu "$host" "$port" >/dev/null 2>&1
}

load_rule() {
  RULE_ID=""; ENABLED="true"; FAILOVER="false"; REMOTE=""; PROTOCOL="both"
  [ -f "$1" ] && source "$1"
}

# 读取既有状态: key=id|target  value=status|fail|succ|first_fail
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
  load_rule "$f"
  [ "$ENABLED" = "true" ] && [ "$FAILOVER" = "true" ] || continue
  IFS=',' read -ra targets <<< "$REMOTE"
  for t in "${targets[@]}"; do
    t="$(echo "$t" | tr -d ' ')"
    [ -n "$t" ] || continue
    host="${t%:*}"; port="${t##*:}"
    key="${RULE_ID}|${t}"
    IFS='|' read -r status fail succ firstfail <<< "${ST[$key]:-healthy|0|0|0}"
    status="${status:-healthy}"; fail="${fail:-0}"; succ="${succ:-0}"; firstfail="${firstfail:-0}"
    if [ "${PROTOCOL:-both}" = "udp" ]; then
      probe_udp "$host" "$port"
    else
      probe "$host" "$port"
    fi
    if [ $? -eq 0 ]; then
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
mv -f "$tmp" "$HEALTH_FILE"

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
      systemctl enable --now nf-health.timer >/dev/null 2>&1 && msg_ok "故障转移健康检查已启用（每 5 秒）"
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
command_background="yes"
pidfile="/run/nf-health.pid"
depend() { need net; after firewall; }
EOF
      chmod +x /etc/init.d/nf-health
      rc-update add nf-health default >/dev/null 2>&1
      rc-service nf-health start >/dev/null 2>&1 && msg_ok "故障转移健康检查已启用（每 5 秒）"
      ;;
    *)
      msg_warn "未识别 init 系统，请自行安排每 5 秒执行 $HEALTH_SCRIPT"
      ;;
  esac
}


failover_menu() {
  while true; do
    clear
    echo -e "${GREEN}=== 故障转移 ===${NC}"
    echo -e "每 5 秒 TCP 探活；连续 2 次失败摘除目标，连续 2 次成功且冷却 120 秒恢复"
    echo ""
    local ids id
    ids=$(list_rule_ids)
    if [ -n "$ids" ]; then
      echo -e "${BLUE}当前配置:${NC}"
      for id in $ids; do
        load_rule "$(rule_file "$id")" || continue
        if [ "$FAILOVER" = "true" ]; then
          echo -e "  • [${GREEN}$id${NC}] ${RULE_NAME:-未命名}: 故障转移 ${GREEN}已开启${NC}"
        else
          echo -e "  • [${GRAY}$id${NC}] ${RULE_NAME:-未命名}: 故障转移 ${GRAY}未开启${NC}"
        fi
      done
    else
      echo -e "${BLUE}暂无配置${NC}"
    fi
    echo ""
    if [ -f "$HEALTH_FILE" ] && [ -s "$HEALTH_FILE" ]; then
      echo -e "${BLUE}当前健康状态:${NC}"
      while IFS='|' read -r hid htarget hstatus _; do
        case "$hid" in ''|\#*) continue ;; esac
        if [ "$hstatus" = "failed" ]; then
          echo -e "  • [${YELLOW}$hid${NC}] $htarget ${RED}不可用${NC}"
        else
          echo -e "  • [${GREEN}$hid${NC}] $htarget ${GREEN}正常${NC}"
        fi
      done < "$HEALTH_FILE"
      echo ""
    fi
    echo "请选择操作:"
    echo -e "${GREEN}1.${NC} 开启/关闭规则故障转移"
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
        if [ "$FAILOVER" = "true" ]; then FAILOVER="false"; else FAILOVER="true"; fi
        save_current_rule
        apply_nft
        echo -e "${GREEN}✓ 规则 [$sid] 故障转移: $FAILOVER${NC}"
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
  local ids id enabled=0 disabled=0 ports=""
  ids=$(list_rule_ids)
  for id in $ids; do
    load_rule "$(rule_file "$id")" || continue
    if [ "$ENABLED" = "true" ]; then
      enabled=$((enabled + 1))
      ports+="${LISTEN_PORT} "
    else
      disabled=$((disabled + 1))
    fi
  done
  if table_exists && [ "$enabled" -gt 0 ]; then
    echo -e "服务状态: ${GREEN}●${NC} 运行中"
  elif [ "$enabled" -eq 0 ] && [ "$disabled" -eq 0 ]; then
    echo -e "服务状态: ${YELLOW}●${NC} 未配置（先添加转发规则）"
  else
    echo -e "服务状态: ${RED}●${NC} 已停止（没有启用的规则）"
  fi
  if [ $((enabled + disabled)) -gt 0 ]; then
    echo -e "转发规则: ${GREEN}$enabled${NC} 启用 / ${YELLOW}$disabled${NC} 禁用 / 共 $((enabled + disabled)) 条"
    [ -n "$ports" ] && echo -e "入口端口: $ports"
  else
    echo -e "转发规则: ${BLUE}暂无${NC}"
  fi
}

# ─────────────────────────── 主菜单 ───────────────────────────
main_menu() {
  while true; do
    clear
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
    [ -z "$ids" ] && echo -e "${BLUE}暂无配置${NC}"
    echo ""
    echo "请选择操作:"
    echo -e "${GREEN}1.${NC} 添加转发规则"
    echo -e "${GREEN}2.${NC} 编辑现有规则"
    echo -e "${GREEN}3.${NC} 删除配置"
    echo -e "${GREEN}4.${NC} 启用/禁用规则"
    echo -e "${BLUE}5.${NC} 故障转移"
    echo -e "${BLUE}6.${NC} 查看运行状态"
    echo -e "${GREEN}7.${NC} 重载规则（立即生效）"
    echo -e "${GREEN}8.${NC} 一键导出/导入配置"
    echo -e "${YELLOW}0.${NC} 退出"
    echo ""
    rd "请输入选择 [0-8]: " o
    echo ""
    case "$o" in
      "") continue ;;
      1) add_rule_wizard ;;
      2) id=$(pick_rule) && edit_rule_menu "$id" ;;
      3) id=$(pick_rule) && delete_rule "$id" ;;
      4) id=$(pick_rule) && toggle_rule "$id" ;;
      5) failover_menu ;;
      6) show_status ;;
      7) apply_nft; pause ;;
      8) echo -e "${GREEN}1.${NC} 导出配置    ${GREEN}2.${NC} 导入配置"; rd "请选择 [1-2]: " e; case "$e" in 1) export_rules ;; 2) import_rules ;; esac ;;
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

cmd_boot() {
  # 开机用：域名可能还没解析出来、网卡 IPv4 可能还没到位，失败重试几次
  local i
  for i in 1 2 3 4 5 6 7 8 9 10; do
    apply_nft --quiet && return 0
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
    list) cmd_list ;;
    status) show_status ;;
    version) echo "nf $SCRIPT_VERSION" ;;
    *) echo "用法: nf [menu|render [--quiet]|boot|list|status|version]" ;;
  esac
}

need_root
if [ "$(id -u)" -eq 0 ]; then
  main "$@"
fi
