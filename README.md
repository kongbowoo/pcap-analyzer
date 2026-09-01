# pcap-analyzer 在线 pcap 抓包分析器

上传 pcap / pcapng 抓包文件，自动解析流量、聚合会话、检测 9 类典型攻击特征，提供包级回溯与 HTML/JSON 分析报告。单文件支持最大 500MB（约 600 万包），解析 + 检测全程约 15 分钟内完成，峰值内存 ≤1GB。

## 功能特性

- **多格式解析**：pcap（自动识别大小端）与 pcapng（EPB 块），流式解析，损坏尾部自动跳过并计入 skipped
- **协议栈支持**：Ethernet / IPv4 / TCP / UDP / ARP / HTTP 请求-响应配对 / DNS
- **会话聚合**：双向流五元组归一化，统计包数、字节数、起止时间
- **攻击检测（9 类规则，参数可调）**：

| 类别 | 规则 | 默认阈值 |
|------|------|---------|
| 侦察 | 端口扫描 | 60s 窗口 ≥100 个不同端口 |
| 侦察 | 主机发现 | 60s 窗口 ≥50 个不同主机 |
| DoS | SYN 泛洪 | 10s 窗口 ≥1000 SYN 且握手完成率 <50% |
| Web 攻击 | SQL 注入 | URL 解码后匹配注入模式 |
| Web 攻击 | XSS | URL 解码后匹配脚本模式 |
| 凭据攻击 | 暴力破解 | 300s 窗口 ≥10 次登录失败 |
| DNS | DNS 隧道 / DGA | 域名长度 ≥60 / 标签 ≥30 / 熵 ≥3.5 / 高频查询 |
| 欺骗 | ARP 欺骗 | 单 MAC 映射 ≥3 个 IP |
| 数据泄露 | 敏感信息外发 | 响应体匹配密钥/身份证/卡号等模式 |

- **告警体系**：每条告警含级别（high/medium/low）、实体、统计特征与证据包序列，可从告警一键跳转到原始数据包十六进制详情
- **报告导出**：HTML（归档汇报）与 JSON（程序化处理）两种格式

## 架构

```
frontend (Vue3 + TS + Vite + ECharts)
   │  /api 反向代理
   ▼
backend (Go 1.25, 标准库 net/http)
   ├── internal/api      REST API：上传/任务/概览/包浏览/会话/告警/报告
   ├── internal/task     任务管理器：并发上限、进度、流水线编排
   ├── internal/pcap     pcap / pcapng 流式解析器（支持按偏移重读原始帧）
   ├── internal/proto    协议栈解码与十六进制分层详情
   ├── internal/flow     会话聚合 + HTTP/DNS/ARP/SYN 事件流式提取
   ├── internal/rule     9 类规则引擎（基于已落库数据 SQL 聚合执行）
   ├── internal/stats    协议分布 / 时间趋势 / TopN 统计
   └── internal/store    SQLite 持久化（任务/包索引/会话/事件/告警）
```

### 存储与性能设计

- SQLite（mattn/go-sqlite3，CGO 引擎）单文件持久化，分析结果可离线回看
- `journal_mode=MEMORY + synchronous=OFF`：面向一次性分析任务优化写入吞吐，崩溃只丢进行中的事务，任务可整体重跑
- 包索引二级索引延迟到数据落库后批量构建，消除逐行插入的索引写放大
- 50k 包/事务、2500 行/INSERT 批量提交

## 快速开始

### 环境要求

- Go ≥1.25（CGO_ENABLED=1，需要 gcc）
- Node.js ≥20

### 启动后端

```bash
cd backend
go run ./cmd/server
# 默认监听 :8080，数据目录 ./data
```

环境变量：

| 变量 | 默认值 | 说明 |
|------|--------|------|
| `SERVER_ADDR` | `:8080` | HTTP 监听地址 |
| `DATA_DIR` | `data` | 上传文件与 SQLite 数据库目录 |
| `MAX_RUNNING_TASKS` | `3` | 同时分析任务数上限 |

### 启动前端

```bash
cd frontend
npm install
npm run dev
# 开发服务器默认 :5173，/api 已代理到 localhost:8080
```

生产构建：

```bash
cd frontend
npm run build
# 产物在 dist/，用任意静态服务器托管，并将 /api 反代到后端 :8080
```

### 使用流程

1. 首页拖拽或点击上传 `.pcap` / `.pcapng` 文件（≤500MB）
2. 任务进入队列，进度条实时轮询（解析 → 聚合 → 索引 → 规则）
3. 点击任务进入详情：概览统计、数据包浏览（协议/IP/端口/关键字过滤）、会话列表、告警详情、报告下载
4. 告警页点击证据包编号，直接跳转到对应数据包的分层字段与十六进制视图

## API 概览

| 方法 | 路径 | 说明 |
|------|------|------|
| POST | `/api/tasks` | multipart 上传 pcap 文件 |
| GET | `/api/tasks` | 任务列表 |
| GET | `/api/tasks/{id}` | 任务状态与进度 |
| DELETE | `/api/tasks/{id}` | 删除任务及数据 |
| GET | `/api/tasks/{id}/overview` | 统计概览（协议/趋势/TopN） |
| GET | `/api/tasks/{id}/packets` | 包列表（proto/ip/port/keyword 过滤，分页） |
| GET | `/api/tasks/{id}/packets/{seq}` | 包详情（分层字段 + hex，按偏移重读原始帧） |
| GET | `/api/tasks/{id}/flows` | 会话列表 |
| GET | `/api/alerts?task_id=` | 告警列表（category/severity 筛选） |
| GET | `/api/tasks/{id}/alerts/{aid}` | 告警详情（实体/统计/证据包） |
| GET | `/api/tasks/{id}/report?format=json\|html` | 分析报告 |

错误码：`400 INVALID_FORMAT` / `413 FILE_TOO_LARGE` / `429 TOO_MANY_TASKS`

## 性能基准

500MB 合成 pcap（606 万包，混合 TCP/HTTP/DNS 流量）：

| 指标 | 目标 | 实测 |
|------|------|------|
| 解析 + 检测总耗时 | ≤15 分钟 | **14m22s** |
| 峰值内存 | ≤1GB | **997MB** |

复现：`go run ./cmd/perfcheck`（生成合成 pcap 并跑完整管线，输出耗时/内存/告警与达标判定）

## 开发

```bash
# 后端全量测试（含端到端攻击样本回归）
cd backend && go vet ./... && go test ./internal/...

# 前端类型检查 + 构建
cd frontend && npm run build
```

测试覆盖：解析正确性（parsed+skipped=total）、会话唯一归属、证据包可回放、重复分析确定性、9 类规则阈值边界与端到端命中、API 完整性与错误路径。

## 项目文档

需求与设计文档位于 `.monkeycode/specs/pcap-attack-analyzer/`（requirements.md / design.md / tasklist.md）。
