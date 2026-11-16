# 两台服务器信息清单

> 采集时间：2026-11-16 19:50 (CST) · 全部为**只读采集**，未修改任何配置  
> ⚠️ 本文含公网 IP、登录用户、面板端口。**不要提交到公开仓库或外发**；令牌、密码、私钥内容一律未写入。



---

## 0. 概览

|             | **A：Vultr**                                 | **B：腾讯云**                       |
| ----------- | ------------------------------------------- | ------------------------------- |
| 公网 IP       | `149.28.202.220`                            | `43.142.120.250`                |
| 主机名         | `us-west-01`                                | `VM-0-10-opencloudos`           |
| 系统          | Ubuntu 24.04.5 LTS（kernel 6.8.0-149）        | OpenCloudOS 9.6（kernel 6.6.119） |
| 规格          | 1 核 / 955 MiB / 23 GB（用 32%）                | 4 核 / 3.6 GiB / 60 GB（用 18%）    |
| 时区          | **America/Los_Angeles (PST)**               | Asia/Shanghai                   |
| 运行时长        | 3 天 4 小时                                    | 5 周 20 小时                       |
| 角色          | **ofVPN 的订阅服务 + 全部节点**                      | 晚辅投屏、官网等                        |
| 登录          | `linuxuser` + `~/.ssh/id_ed25519`（有免密 sudo） | `root` + `Downloads/txy.pem`    |
| 与 ofVPN 的关系 | **核心**：客户端拉订阅、连节点都在这台                       | **无关**：只做过一次临时安装包分发，已清理         |

一句话：**ofVPN 全部依赖 A；B 只是这台机器上另一个项目（晚辅投屏）的站点服务器。**

---

## A. Vultr `149.28.202.220`

### A1. 登录

```bash
ssh -i "C:/Users/ofwangzi/.ssh/id_ed25519" linuxuser@149.28.202.220
```

- 用户 `linuxuser`，**有免密 sudo**；`root` 直连被拒（正确）。
- 公钥认证 only，无密码登录。`fail2ban` 只开了 `sshd` 一个 jail。
- 最近登录来源：`103.151.173.202`（2026-11-15）。

### A2. 跑着什么

| 服务                 | systemd 单元                              | 用户         | 说明                                                              |
| ------------------ | --------------------------------------- | ---------- | --------------------------------------------------------------- |
| `ofwz-sub`         | `/etc/systemd/system/ofwz-sub.service`  | `ofwz-sub` | 订阅 API，`python3 /opt/ofwz-sub/ofwz_sub.py`，监听 `127.0.0.1:10010` |
| `x-ui`             | `/etc/systemd/system/x-ui.service`      | root       | 3x-ui **3.11.0** 面板，带 Xray **26.10.21**                         |
| `nginx`            | `/usr/lib/systemd/system/nginx.service` | root       | nginx **1.24.0**，对外 8443（TLS）                                   |
| `ofvpn-test`       | transient（`systemd-run`）                | root       | **临时**协议测试入站，2443–2448                                          |
| `fail2ban` / `ufw` | —                                       | —          | 均 active + enabled                                              |

`ofwz-sub` 与 `x-ui` 都是 **enabled**（开机自启）；`ofvpn-test` 是 transient，重启即消失。

### A3. 端口

| 端口                | 监听            | 用途                                            |
| ----------------- | ------------- | --------------------------------------------- |
| 22                | 0.0.0.0       | SSH                                           |
| 443/tcp + 443/udp | `*`           | Xray：VLESS+REALITY（tcp）、Hysteria2（udp）        |
| 8443/tcp          | 0.0.0.0       | nginx TLS：`ofwz.fun`、`sub.ofwz.fun`           |
| 2443–2446         | `*`           | **临时**测试入站（reality / ss2022 / vmess / trojan） |
| 2447–2448         | `*`           | **临时** HTTP / SOCKS5 代理（客户端不支持，仅供 curl）       |
| 10001、10002       | 127.0.0.1     | x-ui 的 `CF-WS`、`CF-gRPC` 入站（回源口）              |
| 10010             | 127.0.0.1     | 订阅服务                                          |
| 60511             | 127.0.0.1     | 3x-ui 面板（路径见 `x-ui.db` 的 `webBasePath`，敏感）    |
| 11111、62789       | 127.0.0.1     | 内部（x-ui / 其它）                                 |
| 53                | 127.0.0.53/54 | systemd-resolved                              |

### A4. x-ui 里的入站

| id | 备注                  | 协议        | 端口      |
| -- | ------------------- | --------- | ------- |
| 1  | `REALITY-cisco-443` | vless     | 443     |
| 2  | `Hysteria2-443`     | hysteria2 | 443/udp |
| 3  | `CF-WS`             | vless     | 10001   |
| 4  | `CF-gRPC`           | vless     | 10002   |

`CF-WS` / `CF-gRPC` 是 Cloudflare 回源的落地端：外部走 `ofwz.fun:443`（CF 橙云）→ 隧道 → 本机 10001/10002。

### A5. 目录

```
/opt/ofwz-sub/            92K   ofwz_sub.py(12.7K) + 历史备份 + __pycache__
/etc/ofwz-sub/            36K   nodes.json / secrets.json / cf-ranges.txt（640 root:ofwz-sub）
/opt/ofvpn-test/          78M   临时：sing-box 1.14.4 + server.json + client.json + links.txt + 自签证书
/etc/x-ui/x-ui.db              3x-ui 数据库（含面板设置与入站）
```

`/etc/ofwz-sub/` 的三个文件是订阅服务的全部状态：

- `nodes.json` — 节点参数（名称/协议/地址/端口/凭据/**可选 `expires`**）
- `secrets.json` — `tokens`（**只有 SHA-256，明文不可恢复**）+ `upload_key`（优选 IP 上传签名）
- `cf-ranges.txt` — 允许上报的 Cloudflare 网段

### A6. 域名与证书

| 域名             | 用途                                            | 证书                                    |
| -------------- | --------------------------------------------- | ------------------------------------- |
| `ofwz.fun`     | CF-WS / CF-gRPC 的 CF 入口                       | Cloudflare Origin CA，到 **2041-11-09** |
| `sub.ofwz.fun` | 订阅入口（`https://sub.ofwz.fun:8443/sub/<token>`） | 同上（`/etc/ofwz-origin/origin.crt`）     |

### A7. 防火墙（ufw，active）

- `22/tcp` 全开
- `443/tcp`、`443/udp` 全开（节点）
- `8443/tcp` **只对 Cloudflare 网段放行**（15 条 v4 + 4 条 v6）——所以订阅链接必须走 `sub.ofwz.fun` 域名，直接换成 IP 会连不上
- `2443:2448/tcp` 全开（**临时**，随测试入站一起清理）

### A8. 定时器

- `ofvpn-test-stop.timer` — 到期执行 `systemctl stop ofvpn-test` + `ufw delete allow 2443:2448/tcp`
- 另有若干系统定时器（apt / logrotate 等）

### A9. 注意

1. **时区是 PST**，不是 UTC 也不是北京时间。`systemctl list-timers` 显示的时间要 -16 小时才是北京时间。
2. **1 核 955 MiB**，内存紧。`x-ui` + `nginx` + `ofwz-sub` 已占约 456 MiB；再跑编译/大流量要留意 OOM。
3. 订阅服务的令牌**只存哈希**：忘记某台设备的链接只能新开一条令牌，无法找回原链接。
4. 改 `nodes.json` / `ofwz_sub.py` 后**必须**确认属主是 `root:ofwz-sub` + `640`，否则服务以 `ofwz-sub` 身份读不到，订阅直接 500。

---

## B. 腾讯云 `43.142.120.250`

### B1. 登录

```bash
ssh -i "C:/Users/ofwangzi/Downloads/txy.pem" root@43.142.120.250
```

- 直接 `root`，密钥 `Downloads/txy.pem`（**不是** `~/.ssh/id_ed25519`，那把在这台没授权）。
- 用户名出处：`C:/Users/ofwangzi/Downloads/晚辅投屏-Windows版/deploy.sh`。
- 公网 IP 是 **NAT**，网卡上只有内网地址 `10.0.0.10/22`。

### B2. 跑着什么

| 组件      | 版本 / 形态                   | 说明                                 |
| ------- | ------------------------- | ---------------------------------- |
| 宝塔面板    | **13.1.0**，端口 **8888**    | `BT-Panel` 进程                      |
| nginx   | 宝塔管理，6 个进程                | 80 / 443 / 888（phpMyAdmin）/ 8903 等 |
| PHP-FPM | 6 个进程                     | 站点后端                               |
| MySQL   | **5.7.44**，监听 `*:3306`    | ⚠️ 见 B5                            |
| 其它      | 8899、8787、8900–8902、20241 | 宝塔内部服务                             |

### B3. 站点

| 域名                        | 根目录                                    |
| ------------------------- | -------------------------------------- |
| `www.ofwz.top`、`ofwz.top` | `/www/wwwroot/ofwz-homepage/`（79M）     |
| `wanfu.ofwz.top`          | `/www/wwwroot/tuoguan/`（**2.0G**，晚辅投屏） |
| `fit.ofwz.top`            | `/www/wwwroot/offit/`（96M）             |
| `43.142.120.250`（直连 IP）   | 同上 `offit`                             |

证书：Let's Encrypt `wanfu.ofwz.top`，到期 **2027-01-31**（另有宝塔自签的 `.pem` 在 `vhost/cert/`）。

### B4. 安装包分发目录

```
/www/wwwroot/tuoguan/app/dl/          公开直链 https://wanfu.ofwz.top/dl/<文件名>
    WanfuTouping-Setup-2.32.13.exe    88.6 MB
    WanfuTouping-Setup-2.32.14.exe    83.0 MB
    WanfuTouping-Setup-2.32.15.exe    83.0 MB
    晚辅投屏-Windows版-v2.24.7.tar.gz  117 MB
    updates/                          晚辅投屏自己的更新源，**不要往里塞别的文件**
```

目录列表是 404（不可浏览），支持 Range（断点续传）。ofVPN 的 0.2.4 安装包当时放在这里，2 小时定时器已按时删除。

### B5. 风险项（建议处理，本次未改动）

1. **MySQL 监听 `*:3306`** —— 数据库端口对公网开放。若云安全组也放行，等于把数据库暴露在扫描器面前。建议改成 `bind-address = 127.0.0.1`，需要远程访问就走 SSH 隧道。
2. **宝塔面板 8888 对公网开放** —— 面板是高价值目标。建议在云安全组里限制来源 IP，或只允许内网/跳板访问。
3. **phpMyAdmin 在 888 端口** —— 同上。
4. `/www/wwwroot/tuoguan` 占 2.0G，`dl/` 里堆着多个历史安装包，可考虑只留最新两个。

### B6. 注意

1. **不要在这台搭 ofVPN 节点**（用户明确要求）。它与 ofVPN 唯一的关系是曾借 `dl/` 目录发过一次安装包。
2. 站点由**宝塔**管理，改 nginx 配置要通过面板或 `vhost/nginx/*.conf`，直接改主配置会被面板覆盖。
3. `vhost/nginx/` 下有大量 `.bak` 文件（`ip-direct.conf.bak.*`、`offit.conf.bak.*`），是历次调整留下的，排查问题时注意别读错文件。

---

## C. 两台之间怎么配合

```
                    ┌──────────────────────────────┐
   ofVPN 客户端 ──▶  │ sub.ofwz.fun:8443 (Cloudflare)│
                    └──────────────┬───────────────┘
                                   │ 只允许 CF 网段（ufw）
                                   ▼
                    ┌──────────────────────────────┐
                    │  A: 149.28.202.220           │
                    │  nginx 8443 → ofwz-sub:10010 │
                    │  nodes.json → 订阅正文        │
                    └──────────────┬───────────────┘
                                   │ 返回 8 条线路
                                   ▼
        客户端连节点：443 (REALITY/Hy2) / CF 回源 (WS/gRPC) / 2443-2446 (临时测试)
```

**B（腾讯云）不在这条链路上。** 它只承载晚辅投屏、官网等站点，与 VPN 数据流无关。

---

## D. 敏感信息清单（哪些绝对不能外发）

| 内容         | 位置                                             | 说明                     |
| ---------- | ---------------------------------------------- | ---------------------- |
| 订阅令牌       | `/etc/ofwz-sub/secrets.json` 的 `tokens`        | 只存 SHA-256；明文只在签发时出现一次 |
| 优选 IP 上传密钥 | 同文件 `upload_key`                               | HMAC 签名用               |
| 节点凭据       | `/etc/ofwz-sub/nodes.json`、`/etc/x-ui/x-ui.db` | UUID / 密码 / REALITY 私钥 |
| 面板路径       | `x-ui.db` 的 `webBasePath`                      | 隐藏面板入口用                |
| SSH 私钥     | `~/.ssh/id_ed25519`、`Downloads/txy.pem`        | —                      |
| 宝塔面板入口     | 8888 + 面板安全入口                                  | 见面板设置                  |

本文档只写了**位置**，没有写任何值。

---

## E. 常用命令备忘

```bash
# ---- A: Vultr ----
ssh -i "C:/Users/ofwangzi/.ssh/id_ed25519" linuxuser@149.28.202.220

# 订阅服务
sudo systemctl status ofwz-sub
sudo journalctl -u ofwz-sub -n 30 --no-pager
curl -s "http://127.0.0.1:10010/sub/<token>" | base64 -d      # 看当前订阅正文

# 节点（x-ui / xray）
sudo systemctl status x-ui
sudo /usr/local/x-ui/x-ui -v

# 临时测试入站（会被定时器自动清理）
sudo systemctl status ofvpn-test
sudo systemctl list-timers ofvpn-test-stop.timer
# 手动清理：
#   sudo systemctl stop ofvpn-test
#   sudo ufw delete allow 2443:2448/tcp
#   sudo rm -rf /opt/ofvpn-test

# 改完 nodes.json 记得修属主
sudo chown root:ofwz-sub /etc/ofwz-sub/nodes.json && sudo chmod 640 /etc/ofwz-sub/nodes.json

# ---- B: 腾讯云 ----
ssh -i "C:/Users/ofwangzi/Downloads/txy.pem" root@43.142.120.250
nginx -t && nginx -s reload
ls -l /www/wwwroot/tuoguan/app/dl/
```

---

## F. 待办 / 建议

| 优先级 | 项                                              | 在哪 |
| --- | ---------------------------------------------- | -- |
| 高   | MySQL `*:3306` 收回到 127.0.0.1                   | B  |
| 高   | 宝塔面板 8888 限制来源 IP                              | B  |
| 中   | 清理 `dl/` 里的历史安装包（2.0G 目录）                      | B  |
| 中   | A 只有 1 核 955 MiB，留意 OOM                        | A  |
| 低   | 删掉 `/opt/ofvpn-test` 的旧备份与 `vhost/nginx/*.bak` | 两台 |
| 低   | 服务器时区统一（A 是 PST，排查日志容易算错）                      | A  |
