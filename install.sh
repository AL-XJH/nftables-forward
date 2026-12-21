#!/bin/sh
# nf 一键安装 / 卸载脚本（POSIX sh，Debian/Ubuntu/RHEL/Alpine 通用）
# 安装: curl -fsSL https://raw.githubusercontent.com/AL-XJH/nftables-forward/main/install.sh | sudo sh
# 卸载: curl -fsSL https://raw.githubusercontent.com/AL-XJH/nftables-forward/main/install.sh | sudo sh -s uninstall -y
set -u

REPO_RAW="https://raw.githubusercontent.com/AL-XJH/nftables-forward/main"
BIN="/usr/local/bin/nf"
CONF_DIR="/etc/nf"
RULES_DIR="/etc/nf/rules"
HEALTH_SCRIPT="/usr/local/bin/nf-health.sh"
HEALTH_LOOP="/usr/local/bin/nf-health-loop.sh"
REFRESH_LOOP="/usr/local/bin/nf-refresh-loop.sh"
TABLE="nf"

R=''; G=''; Y=''; B=''; NC=''
if [ -t 1 ]; then
  R=$(printf '\033[0;31m'); G=$(printf '\033[0;32m'); Y=$(printf '\033[1;33m'); B=$(printf '\033[0;34m'); NC=$(printf '\033[0m')
fi
ok()   { printf '%s✓%s %s\n' "$G" "$NC" "$*"; }
err()  { printf '%s✗%s %s\n' "$R" "$NC" "$*" >&2; }
warn() { printf '%s!%s %s\n' "$Y" "$NC" "$*"; }
info() { printf '%s==>%s %s\n' "$B" "$NC" "$*"; }

has_tty() { (true < /dev/tty) 2>/dev/null; }

need_root() { [ "$(id -u)" -eq 0 ] || { err "需要 root 权限，请用 sudo 运行"; exit 1; }; }

detect_init() {
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    INIT_SYSTEM="systemd"
  elif command -v rc-update >/dev/null 2>&1 || [ -x /sbin/openrc-run ]; then
    INIT_SYSTEM="openrc"
  else
    INIT_SYSTEM="none"
  fi
}

run_pkg() {
  # 执行包管理命令；失败时输出日志尾部，避免把报错误吞掉
  log="/tmp/nf-pkg.$$.log"
  if "$@" >"$log" 2>&1; then
    rm -f "$log"
    return 0
  fi
  err "命令失败: $*"
  tail -n 20 "$log" 2>/dev/null | sed 's/^/    /' >&2
  rm -f "$log"
  return 1
}

need_pkgs() {
  pkgs=""
  if command -v apk >/dev/null 2>&1; then
    command -v nft >/dev/null 2>&1 || pkgs="$pkgs nftables"
    command -v bash >/dev/null 2>&1 || pkgs="$pkgs bash"
    apk info -e iproute2 >/dev/null 2>&1 || pkgs="$pkgs iproute2"
    command -v tar >/dev/null 2>&1 || pkgs="$pkgs tar"
    command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 || pkgs="$pkgs curl"
    [ -f /etc/ssl/certs/ca-certificates.crt ] || pkgs="$pkgs ca-certificates"
    command -v nc >/dev/null 2>&1 || pkgs="$pkgs netcat-openbsd"
    command -v iptables >/dev/null 2>&1 || pkgs="$pkgs iptables"
    if [ -n "$pkgs" ]; then
      info "apk add$pkgs"
      run_pkg apk add --no-cache $pkgs || return 1
    fi
  elif command -v apt-get >/dev/null 2>&1; then
    command -v nft >/dev/null 2>&1 || pkgs="$pkgs nftables"
    command -v bash >/dev/null 2>&1 || pkgs="$pkgs bash"
    command -v ip >/dev/null 2>&1 || pkgs="$pkgs iproute2"
    command -v tar >/dev/null 2>&1 || pkgs="$pkgs tar"
    command -v curl >/dev/null 2>&1 || pkgs="$pkgs curl"
    [ -f /etc/ssl/certs/ca-certificates.crt ] || pkgs="$pkgs ca-certificates"
    command -v nc >/dev/null 2>&1 || pkgs="$pkgs netcat-openbsd"
    command -v iptables >/dev/null 2>&1 || pkgs="$pkgs iptables"
    if [ -n "$pkgs" ]; then
      info "apt-get install$pkgs"
      DEBIAN_FRONTEND=noninteractive
      export DEBIAN_FRONTEND
      run_pkg apt-get update -qq || true
      run_pkg apt-get install -y -qq $pkgs || return 1
    fi
  elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
    pm="dnf"; command -v dnf >/dev/null 2>&1 || pm="yum"
    command -v nft >/dev/null 2>&1 || pkgs="$pkgs nftables"
    command -v bash >/dev/null 2>&1 || pkgs="$pkgs bash"
    command -v ip >/dev/null 2>&1 || pkgs="$pkgs iproute2"
    command -v tar >/dev/null 2>&1 || pkgs="$pkgs tar"
    command -v curl >/dev/null 2>&1 || pkgs="$pkgs curl"
    [ -f /etc/ssl/certs/ca-certificates.crt ] || pkgs="$pkgs ca-certificates"
    command -v nc >/dev/null 2>&1 || pkgs="$pkgs nmap-ncat"
    command -v iptables >/dev/null 2>&1 || pkgs="$pkgs iptables-nft"
    if [ -n "$pkgs" ]; then
      info "$pm install$pkgs"
      run_pkg $pm install -y -q $pkgs || return 1
    fi
  else
    err "不认识的包管理器，请手动安装 nftables / bash / iproute2 后重试"
    return 1
  fi
  command -v nft >/dev/null 2>&1 || { err "nftables 安装失败"; return 1; }
  command -v bash >/dev/null 2>&1 || { err "未找到 bash，nf 需要 bash 运行（请先安装 bash）"; return 1; }
  ok "nft: $(nft --version 2>/dev/null | head -1)"
  return 0
}

download_nf() {
  tmp="$BIN.tmp.$$"
  src=""
  # 只有脚本文件真实存在于磁盘时才用同目录 nf.sh；管道安装（$0 是 sh/bash）跳过
  if [ -f "$0" ] && [ -f "$(dirname "$0")/nf.sh" ]; then
    src="$(dirname "$0")/nf.sh"
  fi
  if [ -n "$src" ]; then
    info "使用本地文件: $src"
    cp -f "$src" "$tmp" || { err "复制 nf.sh 失败"; return 1; }
  else
    info "从 GitHub 下载 nf.sh ..."
    if command -v curl >/dev/null 2>&1; then
      curl -fsSL --connect-timeout 10 --max-time 60 "$REPO_RAW/nf.sh" -o "$tmp" || { err "下载 nf.sh 失败"; rm -f "$tmp"; return 1; }
    elif command -v wget >/dev/null 2>&1; then
      wget -q -T 10 -O "$tmp" "$REPO_RAW/nf.sh" || { err "下载 nf.sh 失败"; rm -f "$tmp"; return 1; }
    else
      err "缺少 curl/wget，无法下载 nf.sh"
      return 1
    fi
  fi
  if [ ! -s "$tmp" ]; then err "nf.sh 为空文件"; rm -f "$tmp"; return 1; fi
  if command -v bash >/dev/null 2>&1; then
    if ! bash -n "$tmp" 2>/dev/null; then err "nf.sh 语法校验失败，未覆盖现有版本"; rm -f "$tmp"; return 1; fi
  fi
  chmod +x "$tmp"
  mv -f "$tmp" "$BIN" || { err "安装 nf 失败"; rm -f "$tmp"; return 1; }
  ok "主程序: $BIN"
  return 0
}

setup_sysctl() {
  f="/etc/sysctl.d/99-nf.conf"
  mkdir -p /etc/sysctl.d /var/lib/nf
  echo "net.ipv4.ip_forward = 1" > "$f"
  if [ -f /etc/sysctl.conf ]; then
    # 记下原状态，卸载时还原
    if [ ! -f /var/lib/nf/sysctl.state ]; then
      if grep -q '^[[:space:]]*net\.ipv4\.ip_forward' /etc/sysctl.conf; then
        grep '^[[:space:]]*net\.ipv4\.ip_forward' /etc/sysctl.conf | head -1 > /var/lib/nf/sysctl.state
      else
        echo "#nf-added" > /var/lib/nf/sysctl.state
      fi
    fi
    if grep -q '^[[:space:]]*net\.ipv4\.ip_forward' /etc/sysctl.conf; then
      sed -i 's/^[[:space:]]*net\.ipv4\.ip_forward[[:space:]]*=.*/net.ipv4.ip_forward = 1/' /etc/sysctl.conf
    else
      echo "net.ipv4.ip_forward = 1" >> /etc/sysctl.conf
    fi
  fi
  # 极简 Debian/容器镜像可能没有 sysctl 命令，直接写 /proc 兜底
  sysctl -p "$f" >/dev/null 2>&1 || sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
  if [ "$(read_ip_forward)" != "1" ]; then
    echo 1 > /proc/sys/net/ipv4/ip_forward 2>/dev/null || true
  fi
  if [ "$(read_ip_forward)" != "1" ]; then
    err "开启 ip_forward 失败，请手动检查 net.ipv4.ip_forward"
    return 1
  fi
  ok "已开启 ip_forward（$f）"
  return 0
}

read_ip_forward() {
  if [ -r /proc/sys/net/ipv4/ip_forward ]; then
    cat /proc/sys/net/ipv4/ip_forward 2>/dev/null
  elif command -v sysctl >/dev/null 2>&1; then
    sysctl -n net.ipv4.ip_forward 2>/dev/null
  fi
}

setup_service() {
  NFT_BIN="$(command -v nft 2>/dev/null || echo /usr/sbin/nft)"
  detect_init
  if [ "$INIT_SYSTEM" = "openrc" ]; then
    {
      echo "#!/sbin/openrc-run"
      echo "description=\"nf nftables port forwarding\""
      echo "depend() { need net; after firewall; }"
      echo "start() {"
      echo "  ebegin \"Loading nf rules\""
      echo "  $BIN boot"
      echo "  eend \$?"
      echo "}"
      echo "stop() {"
      echo "  ebegin \"Stopping nf rules\""
      echo "  $NFT_BIN delete table ip $TABLE 2>/dev/null"
      echo "  $NFT_BIN delete table ip6 $TABLE 2>/dev/null"
      echo "  eend 0"
      echo "}"
    } > /etc/init.d/nf
    chmod +x /etc/init.d/nf
    rc-update add nf default >/dev/null 2>&1 && ok "开机自启: nf (OpenRC)" || { err "rc-update 注册 nf 失败"; return 1; }
    # 定时刷新（域名/本机 IP 变化后自动重载）
    cat > "$REFRESH_LOOP" <<'EOF'
#!/bin/sh
while :; do
  sleep 60
  /usr/local/bin/nf refresh >/dev/null 2>&1
done
EOF
    chmod +x "$REFRESH_LOOP"
    cat > /etc/init.d/nf-refresh <<'EOF'
#!/sbin/openrc-run
description="nf periodic refresh (60s)"
command="/usr/local/bin/nf-refresh-loop.sh"
supervisor="supervise-daemon"
depend() { need net; }
EOF
    chmod +x /etc/init.d/nf-refresh
    rc-update add nf-refresh default >/dev/null 2>&1 || warn "rc-update 注册 nf-refresh 失败"
    return 0
  fi
  if [ "$INIT_SYSTEM" != "systemd" ]; then
    warn "未识别 init 系统，未设置开机自启"
    return 0
  fi
  cat > /etc/systemd/system/nf.service <<EOF
[Unit]
Description=nf nftables port forwarding
After=network-online.target nftables.service
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$BIN boot
ExecStop=-$NFT_BIN delete table ip $TABLE
ExecStop=-$NFT_BIN delete table ip6 $TABLE

[Install]
WantedBy=multi-user.target
EOF
  cat > /etc/systemd/system/nf-refresh.service <<EOF
[Unit]
Description=nf periodic refresh

[Service]
Type=oneshot
ExecStart=$BIN refresh
EOF
  cat > /etc/systemd/system/nf-refresh.timer <<EOF
[Unit]
Description=nf periodic refresh timer

[Timer]
OnBootSec=60s
OnUnitActiveSec=60s
AccuracySec=5s
Unit=nf-refresh.service

[Install]
WantedBy=timers.target
EOF
  systemctl daemon-reload 2>/dev/null || true
  systemctl enable nf.service >/dev/null 2>&1 && ok "开机自启: nf.service" || { err "systemctl enable nf.service 失败"; return 1; }
  systemctl enable --now nf-refresh.timer >/dev/null 2>&1 && ok "定时刷新: nf-refresh.timer（60 秒）" || warn "nf-refresh.timer 启用失败"
  return 0
}

start_service() {
  detect_init
  if [ "$INIT_SYSTEM" = "systemd" ]; then
    if systemctl restart nf.service >/dev/null 2>&1; then
      ok "nf.service 已启动"
    else
      err "nf.service 启动失败，可手动运行 nf render 查看报错"
      return 1
    fi
  elif [ "$INIT_SYSTEM" = "openrc" ]; then
    if rc-service nf restart >/dev/null 2>&1; then
      ok "nf 服务已启动"
    else
      err "nf 服务启动失败，可手动运行 nf render 查看报错"
      return 1
    fi
  else
    "$BIN" render || { err "初始规则加载失败"; return 1; }
  fi
  return 0
}

do_install() {
  need_root
  printf '%s=== nf 安装 ===%s\n' "$B" "$NC"
  need_pkgs || exit 1
  mkdir -p "$CONF_DIR" "$RULES_DIR"
  download_nf || exit 1
  # 首次安装写默认内部设置；升级重装保留已有设置
  [ -f "$CONF_DIR/settings.conf" ] || printf "OFFLOAD='true'\nAUTO_SNAT='true'\n" > "$CONF_DIR/settings.conf"
  setup_sysctl || exit 1
  setup_service || exit 1
  start_service || exit 1
  echo ""
  ok "安装完成"
  echo ""
  if has_tty; then
    "$BIN" < /dev/tty > /dev/tty 2>&1
  else
    echo "运行 nf 开始使用"
  fi
}

do_uninstall() {
  need_root
  printf '%s=== nf 卸载 ===%s\n' "$B" "$NC"
  if [ "${1:-}" != "-y" ]; then
    if has_tty; then
      printf '将删除 nft 表 ip %s、%s、%s 及相关服务，确认？[y/N]: ' "$TABLE" "$CONF_DIR" "$BIN"
      read -r a < /dev/tty || a=""
      case "$a" in y|Y) ;; *) echo "已取消"; exit 0 ;; esac
    else
      err "非交互模式下卸载需要显式加 -y"
      exit 1
    fi
  fi
  NFT_BIN="$(command -v nft 2>/dev/null || echo /usr/sbin/nft)"
  systemctl disable --now nf-health.timer >/dev/null 2>&1 || true
  systemctl disable --now nf.service >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/nf.service /etc/systemd/system/nf-health.service /etc/systemd/system/nf-health.timer
  systemctl daemon-reload >/dev/null 2>&1 || true
  if command -v rc-service >/dev/null 2>&1; then
    rc-service nf-health stop >/dev/null 2>&1 || true
    rc-service nf stop >/dev/null 2>&1 || true
  fi
  if command -v rc-update >/dev/null 2>&1; then
    rc-update del nf-health default >/dev/null 2>&1 || true
    rc-update del nf default >/dev/null 2>&1 || true
  fi
  if command -v rc-service >/dev/null 2>&1; then rc-service nf-refresh stop >/dev/null 2>&1 || true; fi
  if command -v rc-update >/dev/null 2>&1; then rc-update del nf-refresh default >/dev/null 2>&1 || true; fi
  systemctl disable --now nf-refresh.timer >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/nf-refresh.service /etc/systemd/system/nf-refresh.timer
  rm -f /etc/init.d/nf /etc/init.d/nf-health /etc/init.d/nf-refresh "$HEALTH_LOOP" "$REFRESH_LOOP"
  "$NFT_BIN" delete table ip "$TABLE" >/dev/null 2>&1 || true
  "$NFT_BIN" delete table ip6 "$TABLE" >/dev/null 2>&1 || true
  # 清掉安装时可能插过的 iptables 放行规则（FORWARD 默认 DROP 的机器）
  if command -v iptables >/dev/null 2>&1; then
    i=0
    while [ "$i" -lt 5 ]; do
      iptables -D FORWARD -m connmark --mark 0x6e6600/0xffffff00 -j ACCEPT >/dev/null 2>&1 || break
      i=$((i + 1))
    done
  fi
  rm -rf "$CONF_DIR" "$BIN" "$HEALTH_SCRIPT" /etc/sysctl.d/99-nf.conf
  if [ -f /etc/sysctl.conf ]; then
    if [ -f /var/lib/nf/sysctl.state ]; then
      st=$(cat /var/lib/nf/sysctl.state)
      sed -i '/^[[:space:]]*net\.ipv4\.ip_forward/d' /etc/sysctl.conf
      case "$st" in
        "#nf-added") ;;
        net.ipv4.ip_forward*) echo "$st" >> /etc/sysctl.conf ;;
      esac
    else
      sed -i '/^[[:space:]]*net\.ipv4\.ip_forward[[:space:]]*=[[:space:]]*1[[:space:]]*$/d' /etc/sysctl.conf
    fi
  fi
  rm -rf /var/lib/nf
  ok "已卸载（ip_forward 当前值 $(read_ip_forward | tr -d '\n' || true)，如需关闭请 sysctl -w net.ipv4.ip_forward=0 或 echo 0 > /proc/sys/net/ipv4/ip_forward）"
}

case "${1:-install}" in
  install)   do_install ;;
  uninstall) shift || true; do_uninstall "${1:-}" ;;
  *) echo "用法: install.sh [install | uninstall [-y]]"; exit 2 ;;
esac
