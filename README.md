# nf — Nftables 端口转发管理

nftables 内核级端口转发的一键管理脚本（TUI）。纯 bash 单文件，无守护进程、无额外二进制，规则一条条存文件，渲染成 nft 规则交给内核 conntrack 完成转发。

## 一键安装

```bash
curl -fsSL https://raw.githubusercontent.com/AL-XJH/nftables-forward/main/install.sh | sudo sh
```

安装脚本是 POSIX sh，全新 Alpine（没有 bash/curl）也能跑；会自己补 `nftables` / `bash` / `iproute2` / `curl` / `ca-certificates`。

安装脚本会：缺 `nftables` 就装好（Debian/Ubuntu/CentOS/RHEL/Alpine 都支持，Alpine 上顺带装 bash 和 iproute2）→ 放主程序到 `/usr/local/bin/nf` → 开启 `ip_forward` → 注册开机加载（systemd 或 OpenRC）→ 加载空表 → 直接进入菜单。

安装完成后日常直接用：

```bash
nf
```

卸载：

```bash
curl -fsSL https://raw.githubusercontent.com/AL-XJH/nftables-forward/main/install.sh | sudo sh -s uninstall -y
```

（非交互模式必须带 `-y`，不带会拒绝执行，避免误删；交互模式会问确认。）

## 功能

- TCP / UDP / 双协议 逐端口 DNAT，内核转发
- 入口 IP（不填=本机任意 IP）、入口网卡可选
- 多目标 + 负载均衡：出口 IP 用逗号分隔多个，添加时问均衡方式（轮询 / 源 IP 哈希）和权重
- 出口 IP（不填自动解析出口源地址写 `snat to`；解析不到时用 masquerade）、出口网卡可选
- 故障转移：主菜单独立项，按规则开关；连续 2 次 TCP 探测失败摘除目标，连续 2 次成功且冷却 120 秒恢复；systemd 下用 timer，Alpine/OpenRC 下用后台循环服务，每 5 秒探测，状态变化时原子重载，不断已有连接
- 规则备注、启用/禁用、一键导出/导入配置
- 自动加速：flowtable 快路径（只对本工具标记的流生效；内核没有该表达式时自动回退）、本机 IP 集合匹配入口（`ip daddr @local4`）

## 不做

- ws / wss / tls 加密解密与伪装中转
- MPTCP、Proxy Protocol、跨族转发（v6↔v4）
- 源 IP 保留（DNAT 后回程必须 SNAT/masquerade，落地机看到的是中转机 IP）
- 端口流量统计 / 限速 / 通知

## 机制

- 独立表 `ip nf`，三条 base chain：
  - `prerouting`（nat, priority dstnat）：按规则打 `ct mark 0x6e66<id>` 并 DNAT
  - `postrouting`（nat, priority srcnat）：按 ct mark 做 `snat to <出口IP>` 或 `masquerade`
  - `forward`（filter）：按 ct mark `accept`，有 flowtable 时同时 `flow add @ft`
- 重载是原子事务：`table ip nf; delete table ip nf; table ip nf { ... }` 通过 `nft -f` 一次提交
- 改了规则/换了 IP 后 `nf render`（或菜单里重载）即可；开机时 `nf.service` / `/etc/init.d/nf` 调 `nf boot`（域名/DNS 没就绪时最多重试 10 次，每次隔 3 秒）
- 如果本机还启用了系统自带 `nftables.service`，它的 `/etc/nftables.conf` 常带 `flush ruleset`，重启它会把 `ip nf` 表清掉；`nf.service` 已排在它后面启动，但别手动 `systemctl restart nftables`，或被清后执行一次 `nf boot`
- nftables NAT 只对每个连接的第一个包评估；已有 conntrack 条目不受新规则影响，要立刻生效用 `conntrack -D` 或等老化
- 需要 `net.ipv4.ip_forward=1`（安装脚本写入 `/etc/sysctl.d/99-nf.conf`）

## 文件

```
/usr/local/bin/nf                主程序（TUI）
/usr/local/bin/nf-health.sh      故障转移探活脚本（有规则启用故障转移时自动安装）
/etc/nf/rules/rule-N.conf        规则配置
/etc/nf/nf.nft                   生成的 nft 规则集
/etc/nf/settings.conf            内部加速开关
/etc/nf/health.conf              健康状态
/etc/systemd/system/nf.service   开机加载
/etc/systemd/system/nf-health.{service,timer}
```

## 命令行

```bash
nf                      进入 TUI
nf render [--quiet]     从 /etc/nf/rules 重新生成并加载
nf list                 列出规则
nf status               当前 nft 表
nf version              版本
```
