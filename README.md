# CrowdSec-UI (Go)

使用纯 Go（无 CGO 依赖，单文件 `go:embed` 静态内嵌）实现的轻量级 **CrowdSec 实时防御控制台**。

原生对接 CrowdSec **Local API (LAPI)** 流式增量协议与本地 **SQLite (`crowdsec.db`)** 数据库，开箱即用，编译产物为单一二进制文件。

---

## 核心特性

1. **双引擎数据融合（LAPI + SQLite 只读增强）**
   - **LAPI 增量流引擎 (`GET /v1/decisions/stream`)**：启动时通过 `startup=true` 拉取全量基线，随后以 `startup=false` 轮询获取 `new` / `deleted` 增量变更，内存索引毫秒级检索数万条 CAPI 黑名单，并通过 **SSE (Server-Sent Events)** 实时推送至前端动态刷新表格。
   - **SQLite 只读安全直连 (`/var/lib/crowdsec/data/crowdsec.db`)**：使用纯 Go 驱动 `modernc.org/sqlite` 以 `mode=ro` + `query_only=1` + `busy_timeout=5000` 打开，不阻塞 CrowdSec 的 WAL 写入；读取 `alerts` 历史攻击告警（国家代码、ASN 机房运营商、攻击载荷详情），并自动为当前封禁 IP 补充地理位置画像；若 LAPI 临时离线可自动降级直读 `decisions` 表。
2. **本地实时拦截 vs 云端黑名单智能分流**
   - 一键切换 **`本地实时拦截 (origin != CAPI)`**、**`云端黑名单 (origin == CAPI)`** 与 **`全部记录`**，避免本机真实抓取的 SSH/Web 爆破 IP 被上万条云端同步列表淹没。
3. **IP 深度威胁诊断 (`GET /v1/decisions?ip=...` + CIDR 网段匹配)**
   - 输入任意 IP 即可联合检索内存封禁池（含 CIDR 子网包含关系判定）、LAPI 实时查询与 SQLite 历史攻击时间线。
4. **一键解封与手动封禁闭环**
   - 支持调用 `DELETE /v1/decisions?ip=<IP>` 解封；若使用的 Bouncer `X-Api-Key` 为只读权限，支持自动安全回退调用本机 `cscli decisions delete / add`（严格经过 `net/netip` 校验，零 Shell 注入风险）。
5. **Web 在线热配置与内置演示模式**
   - 右上角「数据源」面板支持在线修改 LAPI 地址、API Key、SQLite 路径、测试连通性并持久化保存至 `config.json`（权限 `0600`）。当未检测到本地 CrowdSec 环境时，自动提供模拟演练数据流方便预览调试。

---

## 快速启动

### 1. 编译单文件可执行程序

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o crowdsec-ui .
```

### 2. 连接本机 CrowdSec 启动

```bash
./crowdsec-ui \
  -listen :8088 \
  -lapi-url http://127.0.0.1:9180/v1 \
  -api-key "<YOUR_CROWDSEC_API_KEY>" \
  -db-path /var/lib/crowdsec/data/crowdsec.db
```

或者使用环境变量启动：

```bash
CROWDSEC_LAPI_URL="http://127.0.0.1:9180/v1" \
CROWDSEC_API_KEY="<YOUR_CROWDSEC_API_KEY>" \
CROWDSEC_DB_PATH="/var/lib/crowdsec/data/crowdsec.db" \
LISTEN_ADDR=":8088" \
./crowdsec-ui
```

若需要开启控制台 API 访问口令保护，可附加 `-auth-token <TOKEN>`（或环境变量 `CROWDSEC_UI_TOKEN`）。

---

## 命令行参数与环境变量

| 参数 | 环境变量 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `-listen` | `LISTEN_ADDR` / `PORT` | `:8088` | Web 控制台 HTTP 监听地址 |
| `-lapi-url` | `CROWDSEC_LAPI_URL` | `http://127.0.0.1:9180/v1` | CrowdSec Local API 地址 |
| `-api-key` | `CROWDSEC_API_KEY` | *(空)* | 请求头 `X-Api-Key` 密钥 |
| `-db-path` | `CROWDSEC_DB_PATH` | `/var/lib/crowdsec/data/crowdsec.db` | 本地 SQLite 数据库路径 |
| `-interval` | `CROWDSEC_STREAM_INTERVAL` | `5` | `/v1/decisions/stream` 增量轮询秒数 |
| `-enable-cscli` | `CROWDSEC_ENABLE_CSCLI` | `true` | 允许使用本机 `cscli` 执行封禁/解封回退 |
| `-demo` | `CROWDSEC_DEMO` | `false` | 强制启用模拟演练模式 |
| `-config` | `CROWDSEC_UI_CONFIG` | `config.json` | JSON 配置文件路径 |

---

## 目录结构

```text
.
├── main.go                       # 程序入口与 go:embed 静态资源挂载
├── internal/
│   ├── config/config.go          # 线程安全配置管理与热更新持久化
│   ├── crowdsec/
│   │   ├── models.go             # LAPI / SQLite / SSE 核心数据模型
│   │   ├── lapi.go               # LAPI HTTP 客户端、时长解析与 cscli 安全封装
│   │   ├── sqlite.go             # 纯 Go SQLite 只读查询与 Geo/ASN 聚合
│   │   ├── demo.go               # 实时增量流与告警模拟器
│   │   ├── engine.go             # 内存状态索引、CIDR 检索与 SSE 广播中心
│   │   └── engine_test.go        # LAPI + SQLite 端到端集成测试
│   └── server/handlers.go        # RESTful API、CSV 导出与 SSE 推送路由
├── web/
│   ├── index.html                # 控制台前端视图
│   ├── styles.css                # 响应式深浅双色设计系统
│   └── app.js                    # SSE 实时流、倒计时与交互逻辑
├── Dockerfile                    # 多阶段静态编译镜像
└── systemd/crowdsec-ui.service   # Linux Systemd 守护进程配置
```
