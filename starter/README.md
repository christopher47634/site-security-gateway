# Market Data Service

独立 Go 服务，使用同进程的安全网关保护演示行情接口。数据源是固定样本。替换 `marketAPI` 可接入自己的业务；保留 `guard.Run` 作为统一入口。依赖已随生成项目收录在 `vendor/`，目录可单独交付。

```sh
go test -mod=vendor -race ./...
go build -buildvcs=false -mod=vendor -trimpath -o market-service .
export MARKET_API_KEY="$(openssl rand -hex 32)"
./market-service -config sites.json
```

在能访问同一服务密钥的受信客户端调用，授权值应由环境或密钥管理服务注入。

```sh
curl --fail -H 'Host: market.example.test' \
  -H "Authorization: Bearer $MARKET_API_KEY" http://127.0.0.1:9180/api/quotes
```

示例对 GET、HEAD 放行，行情调用消耗 10 个令牌。短额度可承受 3 次连续调用，长额度容量为 600，1 小时补满。管理端口 `127.0.0.1:9181` 提供 `/metrics` 和 `/healthz`。上线前根据合法客户实际调用量调整额度，替换示例域名，使用受信证书。跨机监听必须提供 `tls.cert_file` 和 `tls.key_file`。业务处理器应遵守请求上下文的取消信号。

服务密钥适用于受信服务器间访问。不要把它放入浏览器前端；多用户网站应在业务层使用自己的用户登录、权限与对象授权。轮换密钥后重启服务。复现相同构建使用 vendor 模式；更新基座时，在生成时的相对位置检出审核过的网关版本，再运行 `go mod tidy && go mod vendor`、测试并审查 vendor 差异。
