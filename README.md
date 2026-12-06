# Site Security Gateway

给多个网站共用的 HTTP 入口。每个域名映射到固定源站，并独立配置请求速率、并发预算和敏感接口。示例按行情工作台设计，搜索、行情明细和导出各消耗 10 个令牌，普通页面消耗 1 个。Go 1.26+。构建后可直接运行单个二进制。

## 在新项目中使用

已有网站可以把网关部署在源站前。新建 Go 服务可以直接注册业务处理器，TLS、连接预算、身份头重建和限流均在进程内执行。生成的示例只有一个业务监听端口，管理端口单独绑定回环。

```sh
./scripts/new-project.sh ../market-data-service example.com/market-data-service
cd ../market-data-service
go test -mod=vendor -race ./...
```

脚本在 Linux 上使用 Go、realpath 和本地基座源码生成新模块，收录运行需要的依赖。重复执行时使用新的目录名。项目内 README 说明如何注入服务端密钥并访问样本行情。直接集成已有 Go 处理器时，调用 `guard.Run(ctx, config, map[string]http.Handler{host: handler})`。注册的域名必须有策略且省略 origin；缺失路由和同时配置两种回源方式都会导致启动失败。

## 本地运行

在仓库根目录运行以下命令。示例源站只提供一个测试页面。

```sh
go test -race ./...
go vet ./...
go build -trimpath -o bin/site-security-gateway .
mkdir -p /tmp/gateway-demo
echo 'gateway demo' > /tmp/gateway-demo/index.html
python3 -m http.server 9100 --bind 127.0.0.1 --directory /tmp/gateway-demo
```

在第二个终端启动网关，第三个终端发起请求。

```sh
./bin/site-security-gateway -config examples/sites.json
```

```sh
curl -fsS -H 'Host: research.example.test' http://127.0.0.1:9080/
curl -fsS http://127.0.0.1:9081/healthz
curl -fsS http://127.0.0.1:9081/metrics
```

## 接入网站

1. 复制 `examples/sites.json` 为 `sites.local.json`。每个独立域名在 `sites` 数组添加一项。填写真实的 `host` 和固定的 `origin`。源站将收到源站 Host、网关生成的 `X-Forwarded-Host` 和客户端地址。
2. 在公网的 HTTPS 入口（例如 CDN 或现有反向代理）保留请求 Host，覆盖写入单值 `X-Real-IP`。在 `trusted_proxies` 只填写最后一跳代理的精确 IP/CIDR。仅接受代理流量时设置顶层 `require_trusted_proxy: true`。客户端直连模式将代理列表留空。用防火墙限制网关只接收该入口的连接，源站只接收网关的连接。源站识别客户地址时只使用网关重建的头。
3. 保留 `client_mode: observe` 覆盖至少一个业务峰值。对照工作台自动刷新、办公室共享出口、合法批量查询的实际用量与指标。调整 `client_rps`、`client_burst` 和 `sensitive_cost`。例如示例允许同一地址瞬时请求 3 次敏感接口，随后每秒补回一次敏感调用的成本。
4. 选择一个域名灰度切到 `enforce`。若正常客户受影响，切回 `observe` 并重启该实例。多实例滚动更新时先摘除流量，发送 SIGTERM，待在途请求结束再替换进程。
5. 先用真实响应大小和源站延迟测出单实例的安全容量，再设置 `site_rps`、`site_burst`、`max_inflight`。上限要给数据库和下游连接池留余量。共用一个源站的多个域名要合计预算。

## 请求处理与指标

| 条件 | 网关行为 |
| --- | --- |
| 未注册域名 | 返回 421 |
| 客户端预算耗尽 | 执行模式返回 429，观察模式计数并继续检查站点容量 |
| 站点预算耗尽或在途请求达到上限 | 两种模式都返回 503，保留客户的短期和长期额度 |
| 客户端表达到 `max_clients` | 优先回收已完全补足令牌的最久闲置项，否则对新地址返回 503 |
| 请求体超过限制或长度未知 | 分别返回 413、411 |
| 源站连接失败或响应头超过 64 KiB 等读取错误 | 返回 502，增加源站错误计数 |

配置敏感路径后，网关只接收可明确分段的路径。重复分隔符、点路径段、编码的路径分隔符和可再次解码的转义序列会返回 400。普通中文、编码空格、末尾斜杠均受支持。查询参数不影响成本。IPv4 按地址、IPv6 按 /64 计数。敏感路径要覆盖源站公开的所有路由别名。数据导出接口仍需在应用内实施用户鉴权、对象授权和账号配额。IP 限额可以压低高频采集量，低频分布式采集还需要结合账号行为和边缘防护。

`/metrics` 和 `/healthz` 仅通过本地管理端口提供。指标按站点统计转发、观察、429、过载、回源失败与当前在途数。健康检查表示进程可响应；上线探测还需用业务 Host 请求一个已知资源，并检查预期响应。监控建议结合入口的延迟分位数与源站错误率。

## 部署范围

- TLS 可由公网入口终止，也可在顶层配置 `tls.cert_file` 和 `tls.key_file` 启用原生 HTTPS（最低 TLS 1.2）。证书文件变更后滚动重启。公网大流量清洗仍需上游网络提供。静态素材可在 CDN 缓存，带权限的行情和导出要遵守应用的私有缓存策略。
- 每个实例独立计数，重启会清空令牌状态。多副本总预算按副本数拆分；需要跨区域严格账号配额的业务，应在鉴权层共享计数。
- 适用短时 HTTP 页面和 API。请求头超时 5 秒、回源响应头超时 15 秒、回源请求总时限 30 秒。WebSocket、长直播流、分块上传应分流到专用入口。
- Linux 部署可将二进制放在 `/usr/local/bin/site-security-gateway`，配置放在 `/etc/site-security-gateway/sites.json`，并由 `deploy/site-security-gateway.service` 以动态非特权用户启动。配置须允许服务用户读取。管理端口保持回环监听。

### 从 v0.2.0 升级

公网或通配地址监听需要原生 TLS。明文监听可绑定回环 IP；已有代理终止 TLS 的独立网关，也可以绑定指定的私网 IP，开启 `require_trusted_proxy` 并设置最后一跳 CIDR。这个模式按 TCP 对端地址核对代理，在 HTTP 层拒绝其他来源的业务请求。代理到网关的明文链路必须位于受控网络。原先绑定 `0.0.0.0` 运行明文 HTTP 的部署须先调整配置。行情示例携带服务密钥，跨机监听始终要求 TLS。

`trusted_proxies` 接受使用网络地址表示的 CIDR，拒绝单条覆盖全部 IPv4 或 IPv6 的规则。上游代理须覆盖写入客户地址头。升级前应核对依赖路径别名和大响应头的站点。

## 容量与采集策略

| 配置项 | 作用 |
| --- | --- |
| 顶层 `max_connections` | 每进程已接收的业务连接上限，默认 1024；连接已满时新连接在监听队列等待。管理端单独限制为 32。 |
| 站点 `allowed_methods` | 显式限制业务方法，越界返回 405。省略后兼容原有业务方法；CONNECT、TRACE 和协议升级单独拦截。 |
| 站点 `client_long_quota` | 可选令牌桶，与短时速率同时生效。`capacity` 为容量，`refill_seconds` 为从空补满所需秒数。所有请求按路径成本扣减，用于限制持续高频读取。 |

客户端额度按网络地址归集。共享出口可能产生误限；不同出口、不同进程分别计数。冷启动会恢复满额。大响应、HTTP/2 多路复用和真实数据库开销应纳入上线容量测试。嵌入式业务应响应请求上下文的取消信号，自行关闭占用的数据库或外部请求。动态查看误限及过载使用本地管理端的观测指标。

设计参考了 Envoy 对连接数和请求速率的分层控制，入口连接限制直接复用 Go 的 netutil.LimitListener。需要自动签发和续期证书时，可使用 Caddy 作为 HTTPS 前置代理。 [Envoy 连接限制](https://github.com/envoyproxy/envoy/blob/main/docs/root/configuration/listeners/network_filters/connection_limit_filter.rst) · [Go netutil](https://github.com/golang/net/blob/master/netutil/listen.go) · [Caddy](https://github.com/caddyserver/caddy)

## 验证

`go test -race ./...` 覆盖域名隔离、地址转发、限流与观察行为、客户端表上限、IPv6、请求体处理和慢源站过载。并发测试固定一个占满的回源槽位，再提交 256 个并发请求，断言源站只收到首个请求。

`go test ./guard -run '^$' -bench '^BenchmarkLocalProxy$' -benchtime=10000x -cpu=4` 在本地启动网关和测试源站，以 16 个并发客户端执行 10,000 次短响应请求，逐次校验状态码和内容。该数字适用于同机回环小响应，实际站点需使用自己的容量测试结果。

生成项目包含实际监听端口的 HTTPS 集成测试。测试使用受信的本地测试证书，验证连接配额、认证、方法限制、限流回退时间、指标和进程排空。
