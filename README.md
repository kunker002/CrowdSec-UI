# CrowdSec-UI (Go)

使用纯 Go（无 CGO 依赖，单文件 `go:embed` 静态内嵌）实现的轻量级 **CrowdSec 实时防御控制台**。

原生对接 CrowdSec **Local API (LAPI)** 流式增量协议与本地 **SQLite (`crowdsec.db`)** 数据库，内置账号密码认证与多层防爆破锁定保护，编译产物为单一二进制文件。

---

## 核心特性

1. **账号密码安全认证与多层防爆破保护 (`internal/auth`)**
   - **PBKDF2-HMAC-SHA256 密码存储**：100,000 次迭代 + 随机 16 字节盐值，`config.json` 中绝不保存明文密码；用户名与密码均通过 `crypto/subtle` 恒定时间比对，杜绝枚举计时侧信道。
   - **未设密码安全兜底**：首次启动若未指定 `-auth-pass`，自动生成 12 位高强度随机初始密码输出在启动日志中，杜绝公网暴露默认弱口令风险；支持在线修改密码并自动注销其余会话。
   - **多层防爆破机制**：
     - **渐进式延迟 (Tarpit)**：密码错误时按连续失败次数阶梯延迟响应，遏制自动化撞库速率；
     - **IP 滑动窗口封锁 + 指数级惩罚**：默认 10 分钟内连续失败 5 次即锁定该 IP 15 分钟（重复触发按 $2^{n-1}$ 指数翻倍，最高 24 小时），封锁期间在 PBKDF2 计算前直接返回 `HTTP 429` 保护 CPU；
     - **并发算力限流 & 防伪造头绕过**：内置并发哈希信号量防止分布式算力耗尽，默认忽略伪造的 `X-Forwarded-For`（仅在显式开启 `-trust-proxy` 时信任反代头）。
   - **双模兼容**：同时支持 Web 安全会话 Cookie（`HttpOnly; SameSite=Strict`）与命令行 `HTTP Basic Auth` / `Bearer Token`。

2. **双引擎数据融合（LAPI + SQLite 只读增强）**
   - **LAPI 增量流引擎 (`GET /v1/decisions/stream`)**：启动时通过 `startup=true` 拉取全量基线，随后以 `startup=false` 轮询获取 `new` / `deleted` 增量变更，内存索引毫秒级检索数万条 CAPI 黑名单，并通过 **SSE (Server-Sent Events)** 实时推送至前端动态刷新表格。
   - **SQLite 只读安全直连 (`/var/lib/crowdsec/data/crowdsec.db`)**：使用纯 Go 驱动 `modernc.org/sqlite` 以 `mode=ro` + `query_only=1` + `busy_timeout=5000` 打开，不阻塞 CrowdSec 的 WAL 写入；读取 `alerts` 历史攻击告警并自动补充归属国家与机房 ASN 画像。

3. **本地实时拦截 vs 云端黑名单智能分流 & IP 深度诊断**
   - 一键切换 **`本地实时拦截 (origin != CAPI)`**、**`云端黑名单 (origin == CAPI)`** 与 **`全部记录`**；支持 CIDR 网段包含判定、实时 `GET /v1/decisions?ip=...` 探测及一键封禁/解封闭环。

---

## 快速启动

### 1. 编译单文件可执行程序

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o crowdsec-ui .
```

### 2. 连接本机 CrowdSec 启动（指定管理员账号密码）

```bash
./crowdsec-ui \
  -listen :8088 \
  -auth-user admin \
  -auth-pass "<YOUR_STRONG_PASSWORD>" \
  -lapi-url http://127.0.0.1:9180/v1 \
  -api-key "<YOUR_CROWDSEC_API_KEY>" \
  -db-path /var/lib/crowdsec/data/crowdsec.db
```

> 若不传 `-auth-pass` 且 `config.json` 中尚未保存密码哈希，程序启动时会自动生成随机初始密码并打印在终端日志中。

---

## 命令行参数与环境变量

| 参数 | 环境变量 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `-listen` | `LISTEN_ADDR` / `PORT` | `:8088` | Web 控制台 HTTP 监听地址 |
| `-auth` | `CROWDSEC_UI_AUTH_ENABLED` | `true` | 是否启用登录认证保护（可用 `-auth=false` 关闭） |
| `-auth-user` | `CROWDSEC_UI_USER` | `admin` | 控制台管理员用户名 |
| `-auth-pass` | `CROWDSEC_UI_PASSWORD` | *(随机生成)* | 控制台管理员初始密码 |
| `-auth-max-retry` | `CROWDSEC_UI_MAX_RETRY` | `5` | 防爆破允许的最大连续失败次数 |
| `-auth-ban-minutes` | `CROWDSEC_UI_BAN_MINUTES` | `15` | 触发防爆破后的初始 IP 锁定分钟数 |
| `-trust-proxy` | `CROWDSEC_UI_TRUST_PROXY` | `false` | 位于 Nginx/Traefik 反代后时信任 `X-Forwarded-For` |
| `-lapi-url` | `CROWDSEC_LAPI_URL` | `http://127.0.0.1:9180/v1` | CrowdSec Local API 地址 |
| `-api-key` | `CROWDSEC_API_KEY` | *(空)* | 请求头 `X-Api-Key` 密钥 |
| `-db-path` | `CROWDSEC_DB_PATH` | `/var/lib/crowdsec/data/crowdsec.db` | 本地 SQLite 数据库路径 |
| `-interval` | `CROWDSEC_STREAM_INTERVAL` | `5` | `/v1/decisions/stream` 增量轮询秒数 |
| `-enable-cscli` | `CROWDSEC_ENABLE_CSCLI` | `true` | 允许使用本机 `cscli` 执行封禁/解封回退 |
| `-demo` | `CROWDSEC_DEMO` | `false` | 强制启用模拟演练模式 |
| `-config` | `CROWDSEC_UI_CONFIG` | `config.json` | JSON 配置文件路径 |
