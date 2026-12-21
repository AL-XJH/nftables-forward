# nf — Nftables 端口转发管理

nftables 内核级端口转发的一键管理脚本（TUI）。纯 bash 单文件，无守护进程、无额外二进制，规则一条条存文件，渲染成 nft 规则交给内核 conntrack 完成转发。

## 一键安装

```bash
curl -fsSL https://raw.githubusercontent.com/AL-XJH/nftables-forward/main/install.sh | sudo sh
```

安装脚本是 POSIX sh，全新 Alpine（没有 bash/curl）也能跑；会自己补 `nftables` / `bash` / `iproute2` / `curl` / `ca-certificates` / `netcat`（Alpine 用自带的 busybox nc，Debian/RHEL 装 netcat-openbsd / nmap-ncat）。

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
- **IPv6 纯 v6 转发**：目标写成 IPv6（如 `fd00::20` 或 `[fd00::20]`）时自动生成 `table ip6 nf`，入口匹配/负载均衡（numgen/jhash ip6 saddr）/回程 snat/flowtable 全套照搬 v4 逻辑；同一规则不支持 v4/v6 目标混用；有 v6 规则时自动开启 `net.ipv6.conf.all.forwarding=1`；域名目标优先 A 记录，没有 A 再用 AAAA
- 添加规则第一步问是否设置「高级项」：选 y 才依次问 入口 IP / 入口网卡 / 出口 IP / 出口网卡（不存在的网卡名只警告不拦）；回车默认 N 直接走常规流程
- 多目标 + 负载均衡：出口 IP 用逗号分隔多个，添加时问均衡方式（轮询 / 源 IP 哈希）和权重
- 出口 IP（不填自动解析出口源地址写 `snat to`；解析不到时用 masquerade）、出口网卡可选
- 故障转移：多目标（负载均衡）规则**默认开启**，目标不可用自动摘除；单目标不开。主菜单「4. 负载均衡管理（按端口组管理）」按端口分组显示每条多目标规则的均衡方式、各目标权重/百分比/健康状态，可单独关停某规则的故障转移或立即检查一次。每 5 秒探测（TCP 规则 TCP 连通、纯 UDP 规则 `nc -zu`），连续 2 次失败摘除目标，连续 2 次成功且冷却 120 秒恢复；状态变化时原子重载，不断已有连接
- 定时刷新（`nf-refresh.timer` / OpenRC 循环服务，60 秒）：目标域名解析结果、本机 IP 集合、出口源 IP 都是渲染时写死的快照，刷新检测到内容变化才重载，所以 DDNS 换 IP / 本机换 IP 不用手动干预
- 规则名称(备注)、启用/禁用、一键导出/导入配置（导入先校验再覆盖，失败自动回滚）
- 规则文件是纯 `KEY='值'` 数据，脚本按白名单字段解析、不执行，导入/手改的规则文件不会被当 shell 跑
- 自动加速：flowtable 快路径（只对本工具标记的流生效；内核没有该表达式时自动回退）、本机 IP 集合匹配入口（`ip daddr @local4`）

## 注意

- 出口网卡（`OUT_IFACE`）只是 postrouting 的 `oifname` 匹配条件，不强制路由走那张网卡；多出口要生效需自己配策略路由
- 入口 IP 集合只收本机地址的渲染快照（含 lo），换 IP 后等 60 秒刷新或手动 `nf refresh`
- 同端口多规则会提示冲突，需显式确认才继续
- 若本机 `FORWARD` 默认策略是 DROP（常见于装了 Docker 的机器），别的表里的 accept 拦不住它，nf 会自动用 iptables 插一条只匹配本工具 ct mark（`0x6e66xx`）的放行规则；`nf refresh` 每 60 秒会补一次（容器/docker 重启冲掉后能自愈）。nft-only 防火墙没有 iptables 时需自己放行 `ct mark 0x6e6600/0xffffff00`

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
nf boot                 开机用：渲染失败自动重试 10 次（等 DNS / 网卡就绪）
nf refresh              内容有变化才重载（定时刷新用，保持域名/本机 IP 最新）
nf list                 列出规则
nf status               当前 nft 表
nf version              版本
```
