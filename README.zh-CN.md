# SubPool

[English](README.md) | [中文](README.zh-CN.md)

**订阅一键生成 IP 代理池**

把机场 / 代理订阅（v2rayN、Clash YAML）转成本地 HTTP / SOCKS5 代理池，支持轮询、健康检查、定时热更新、Hysteria2 与 VLESS REALITY。

> 请仅在合法、合规的前提下使用本工具，并遵守当地法律法规与服务条款。不要把真实订阅链接提交到 issue 或 PR。

## 功能

- 解析常见订阅：VMess / VLESS（含 REALITY + xtls-rprx-vision）/ SS / SSR / Trojan / Hysteria2 / Clash YAML
- 以 Clash Meta 客户端的身份拉订阅，面板会给出 vless、hysteria2 和 REALITY 节点
- 上游 HTTPS 代理支持 Clash 的 `type: https` 和 `type: http` 加 `tls: true`。SubPool 用 `sni`、`servername` 或服务器地址校验证书，通过后才发送 CONNECT 和认证信息。此类代理忽略 `skip-cert-verify: true`，校验失败时不会回退到明文 HTTP。
- 本地监听：`http://` / `socks5://` / `mixed://`
- 调度策略：`rr` / `random` / `wrr` / `ha` / `lha` / `dh`
- 订阅定时刷新、节点健康检查、拨号失败换节点
- 分级日志（按天滚动）、访问日志、简易 stats HTTP

## 要求

- Go 1.24+

## 安装

```bash
git clone https://github.com/datehoer/subpool.git
cd subpool
go build -o subpool .
./subpool -version
./subpool -h
```

或直接：

```bash
go install github.com/datehoer/subpool@latest
```

预编译二进制（Linux / macOS / Windows）见 [Releases](https://github.com/datehoer/subpool/releases)。

## 快速开始

```bash
./subpool -l mixed://:6666 -u "https://example.com/subscribe?token=xxx"

# 日志文件 + 统计 + 访问日志
./subpool -l mixed://:6666 -u "URL" \
  -log ./logs/subpool.log -level info \
  -stats 127.0.0.1:9090 -access-log

# 配置文件
cp subpool.conf.example subpool.conf
# 编辑 subpool.conf（勿提交含真实订阅的配置）
./subpool -config ./subpool.conf
```

测试：

```bash
curl -sx "http://127.0.0.1:6666" https://api.ipify.org
curl -s http://127.0.0.1:9090/stats | head
curl -s http://127.0.0.1:9090/healthz
```

## 参数一览

| 参数 | 含义 | 默认 |
|------|------|------|
| `-l` | 监听 `http://` / `socks5://` / `mixed://` | 必填 |
| `-u` / `-f` | 订阅 URL / 文件 | 至少一个 |
| `-s` | `rr` `random` `wrr` `ha` `lha` `dh` | `rr` |
| `-dr` | 拨号失败换节点次数 | `3` |
| `-ri` | 订阅刷新秒，`0` 关 | `3600` |
| `-ua` | 拉订阅的 User-Agent，面板按它决定给哪种格式和哪些节点 | `ClashMetaForAndroid/2.11.5.Meta` |
| `-c` `-ci` `-ct` | 健康检查 URL / 间隔 / 超时 | msft / 600 / 10 |
| **`-level`** | `debug` `info` `warn` `error` | `info` |
| **`-log`** | 日志文件或目录（**按天滚动**） | 空=仅 stderr |
| **`-log-nostd`** | 有文件时不再打 stderr | `false` |
| **`-access-log`** | 每次拨号访问日志 | `false` |
| **`-stats`** | 统计 HTTP，如 `127.0.0.1:9090` | 空=关 |
| **`-wi`** | 看门狗探测间隔（秒），`0` 关 | `60` |
| **`-wf`** | 连续几次探测经监听失败、直接走节点池却成功就退出，`0` 不退出 | `0` |
| **`-version`** | 打印版本退出 | |
| `-v` | 兼容旧参数，等价 `-level debug` | |
| `-config` | conflag 配置文件 | |

### 调度

| 策略 | 行为 |
|------|------|
| `rr` | 轮询 |
| `random` | 随机 |
| `wrr` | 延迟加权轮询 |
| `ha` | 固定首选存活节点 |
| `lha` | 最低延迟 |
| `dh` | 同目标主机粘滞 |

任意策略下 Dial 失败会按 `-dr` 换节点重试。

### 钉死某一个节点

默认请求按 `-s` 调度（建议 `random`）。需要固定出口时：

1. `curl -sx http://127.0.0.1:6666 http://whoami.subpool/` 或 `curl -s http://127.0.0.1:9090/pick` 拿到 `key`
2. 之后带上 pin：HTTP 头 `X-Subpool-Pin: <key>`，或代理用户名 `user+<key>`（SOCKS5 同样）
3. 明文 HTTP 和 CONNECT 的响应头会带回 `X-Subpool-Node` / `X-Subpool-Addr`
4. 不带 pin 的请求仍走默认调度，互不影响

`/stats` 的每个 node 都有 `key`。pin 始终走该节点，即使健康检查暂时把它标成不可用。

### 订阅刷新与故障恢复

每个订阅单独验证。下载失败、解析失败或全部节点初始化失败时，保留该订阅上次成功加载的节点和流量信息，其他订阅正常更新。部分节点有效时只加载有效节点。缓存保存在内存中，重启后清空。

没有健康节点时，未指定 Pin 的 `/pick` 和 `whoami.subpool` 返回 HTTP 503。显式指定 Pin 仍可选择停用节点。普通代理流量在没有健康节点时仍会尝试全部节点。

探测失败后，首次重试最多等待 30 秒，之后等待时间逐次翻倍，上限取 `-ci` 和 10 分钟中的较短值。成功后恢复正常检测间隔。Hysteria2 探测失败时，旧 QUIC 会话上的传输可以继续，新拨号会创建新会话。

`/stats` 的节点字段 `check_error` 仅展示最近的探测失败类别，成功后清除。可见类别包括 `dns`、`unreachable`、`timeout`、`http_status`、`authentication`、`certificate` 和 `connection`。如果仅有 IPv6 地址的节点显示 `unreachable`，请检查运行主机的 IPv6 路由。

Shadowsocks 2022 支持 Clash、`ss://` 和明文或 Base64 列表中的 `ss2022://` 链接。连接建立时立即发送目标地址，支持由服务端先发送欢迎消息的协议。

### 日志级别

- `debug`：节点列表、每次健康检查、拨号失败细节
- `info`：启动、刷新、状态变更、池加载
- `warn` / `error`：告警与错误

访问日志格式（`-access-log`）：

```text
INFO [access] tcp api.ipify.org:443 via node.example:443 ok 120ms tries=1
```

### 统计 HTTP

- `GET /stats` 或 `/` — JSON：`pool`（节点数、拨号成功/失败、uptime…）、`subscribe`（最近一次加载订阅的时间、节点数和错误；面板发了 `subscription-userinfo` 头时还有每个订阅的流量和到期时间）、`watchdog`（最近一天的探测结果）、`nodes`（key、地址、协议、健康状态、延迟；节点 URL 含密码，不输出）
- `GET /pick` — JSON：随机一个存活节点（`key` / `addr` / `kind`），用来钉死
- `GET /healthz` — 有存活节点则 `ok`

### 看门狗

每隔 `-wi` 秒经自己的第一个监听跑一次节点健康检查（`-c`，含 `#expect` 和 `-ct` 超时），走的是客户端的路径，结果见 `/stats`。探测失败时会再直接经节点池跑一次。设了 `-wf N` 时，连续 N 次经监听失败、经节点池却成功，说明是监听卡住了，就退出交给 systemd 重启。节点池也失败（上游或目标站故障、没有可用节点）时重启也没用，所以不会因此退出。`-c disable` 时看门狗也关闭。在 systemd 下设了 `WatchdogSec` 时，SubPool 还会定时向 systemd 报平安，报不上来就会被重启。

## 目录

```text
subpool/
├── main.go config.go usage.go stats.go
├── pool/              # 热更新节点池 + 调度
├── proxy/hy2/         # Hysteria2 dialer
├── proxy/reality/     # VLESS REALITY dialer（xtls-rprx-vision）
├── subscribe/         # 订阅解析
├── pkg/xlog/          # 分级日志 + 文件滚动
├── subpool.conf.example
├── systemd/subpool.service
├── README.md
└── README.zh-CN.md
```

## systemd

```bash
sudo mkdir -p /opt/subpool
sudo cp subpool /opt/subpool/
sudo cp subpool.conf.example /opt/subpool/subpool.conf
# 编辑 /opt/subpool/subpool.conf
sudo cp systemd/subpool.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now subpool
```

unit 用 `Type=notify`、`WatchdogSec=120` 和 `Restart=always`；配置里加 `wf=5`，探测连续失败时也会重启。

## 开发

```bash
go test ./...
go build -o subpool .
```

## 依赖与许可证

本项目以 **[GPL-3.0](LICENSE)** 发布。

主要依赖：

- [glider](https://github.com/nadoo/glider) v0.16.4（GPL-3.0）
- [hysteria](https://github.com/apernet/hysteria) core/extras v2
- [uTLS](https://github.com/refraction-networking/utls) v1.8（BSD-3-Clause）

请同时遵守各上游项目的许可证条款。

## 安全说明

- 真实订阅 URL、节点密码、认证信息只应放在本地配置（如 `subpool.conf`），且已被 `.gitignore` 忽略
- 配置备份、`.env` 文件、`subscriptions/`、日志和本地 `.learnings/` 运维记录也会被忽略；可复用示例放在 `subpool.conf.example`
- 日志会隐藏 URL 中的认证信息、路径、查询参数和片段，日志文件仅当前用户可读写；统计接口仍展示订阅来源域名与节点地址
- 若 `stats` 暴露在公网，请自行做好访问控制
- 漏洞报告请通过 GitHub Security Advisories 或私信维护者，勿在公开 issue 中贴敏感信息
