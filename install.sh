#!/usr/bin/env bash
# nf 一键安装 / 卸载脚本
# 安装:   curl -fsSL https://raw.githubusercontent.com/AL-XJH/nftables-forward/main/install.sh | sudo bash
# 卸载:   curl -fsSL https://raw.githubusercontent.com/AL-XJH/nftables-forward/main/install.sh | sudo bash -s uninstall
set -uo pipefail

REPO_RAW="https://raw.githubusercontent.com/AL-XJH/nftables-forward/main"
BIN="/usr/local/bin/nf"
CONF_DIR="/etc/nf"
RULES_DIR="/etc/nf/rules"
NFT_FILE="/etc/nf/nf.nft"
HEALTH_SCRIPT="/usr/local/bin/nf-health.sh"
TABLE="nf"

R='\033[0;31m'; G='\033[0;32m'; Y='\033[1;33m'; B='\033[0;34m'; NC='\033[0m'
ok()   { echo -e "${G}✓${NC} $*"; }
err()  { echo -e "${R}✗${NC} $*" >&2; }
warn() { echo -e "${Y}!${NC} $*"; }
info() { echo -e "${B}==>${NC} $*"; }

need_root() { [ "$(id -u)" -eq 0 ] || { err "需要 root 权限，请用 sudo 运行"; exit 1; }; }

has_tty() { (true < /dev/tty) 2>/dev/null; }

install_nftables() {
  if command -v nft >/dev/null 2>&1; then
    ok "nft 已安装: $(nft --version 2>/dev/null | head -1)"
    return 0
  fi
  info "未检测到 nft，正在安装 nftables ..."
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nftables >/dev/null 2>&1
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q nftables >/dev/null 2>&1
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q nftables >/dev/null 2>&1
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache nftables >/dev/null 2>&1
  else
    err "不认识的包管理器，请手动安装 nftables 后重试"
    return 1
  fi
  if command -v nft >/dev/null 2>&1; then
    ok "nftables 安装完成: $(nft --version 2>/dev/null | head -1)"
  else
    err "nftables 安装失败，请手动安装后重试"
    return 1
  fi
}

download_nf() {
  local src="" dir=""
  # 从本地（仓库目录 / 同目录）找 nf.sh，找不到就从 GitHub 拉
  dir="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || true)"
  if [ -n "$dir" ] && [ -f "$dir/nf.sh" ]; then
    src="$dir/nf.sh"
  fi
  if [ -n "$src" ]; then
    cp -f "$src" "$BIN"
  else
    if command -v curl >/dev/null 2>&1; then
      curl -fsSL --connect-timeout 10 --max-time 60 "$REPO_RAW/nf.sh" -o "$BIN" || { err "下载 nf.sh 失败"; return 1; }
    elif command -v wget >/dev/null 2>&1; then
      wget -q -T 10 -O "$BIN" "$REPO_RAW/nf.sh" || { err "下载 nf.sh 失败"; return 1; }
    else
      err "缺少 curl/wget，无法下载 nf.sh"
      return 1
    fi
  fi
  chmod +x "$BIN"
  ok "主程序: $BIN"
}

setup_sysctl() {
  local f=/etc/sysctl.d/99-nf.conf
  echo "net.ipv4.ip_forward = 1" > "$f"
  sysctl -p "$f" >/dev/null 2>&1 || sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1
  ok "已开启 ip_forward（$f）"
}

setup_service() {
  cat > /etc/systemd/system/nf.service <<EOF
[Unit]
Description=nf nftables port forwarding
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$BIN render
ExecStop=/usr/sbin/nft delete table ip $TABLE

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload 2>/dev/null || true
  systemctl enable nf.service >/dev/null 2>&1 && ok "开机自启: nf.service"
}

do_install() {
  need_root
  echo -e "${B}=== nf 安装 ===${NC}"
  install_nftables || exit 1
  mkdir -p "$CONF_DIR" "$RULES_DIR"
  download_nf || exit 1
  [ -f "$CONF_DIR/settings.conf" ] || printf "OFFLOAD='true'\nAUTO_SNAT='true'\n" > "$CONF_DIR/settings.conf"
  setup_sysctl
  setup_service
  "$BIN" render || { err "初始规则加载失败"; exit 1; }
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
  echo -e "${B}=== nf 卸载 ===${NC}"
  if [ "${1:-}" != "-y" ] && has_tty; then
    read -r -p "将删除 nft 表 ip $TABLE、$CONF_DIR、$BIN 及相关服务，确认？[y/N]: " a < /dev/tty
    [[ "$a" =~ ^[Yy]$ ]] || { echo "已取消"; exit 0; }
  fi
  systemctl disable --now nf-health.timer >/dev/null 2>&1 || true
  systemctl disable --now nf.service >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/nf.service /etc/systemd/system/nf-health.service /etc/systemd/system/nf-health.timer
  systemctl daemon-reload >/dev/null 2>&1 || true
  nft delete table ip "$TABLE" >/dev/null 2>&1 || true
  rm -rf "$CONF_DIR" "$BIN" "$HEALTH_SCRIPT" /etc/sysctl.d/99-nf.conf
  ok "已卸载（ip_forward 内核当前值 $(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo ?)，未回滚）"
}

case "${1:-install}" in
  install)   do_install ;;
  uninstall) shift || true; do_uninstall "${1:-}" ;;
  *) echo "用法: install.sh [install|uninstall [-y]]"; exit 2 ;;
esac
