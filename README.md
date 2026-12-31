# PCAP Analyzer

[简体中文](README.md) · [English](README.en.md)

[![原生二进制 HTTPS CI](https://github.com/kongbowoo/pcap-analyzer/actions/workflows/native-ci.yml/badge.svg)](https://github.com/kongbowoo/pcap-analyzer/actions/workflows/native-ci.yml)

面向网络安全研究、流量分析与离线取证的 PCAP / PCAPNG 分析工作台。基于 Go、SQLite、Vue 3、TypeScript 和 ECharts，提供从抓包导入、协议解码、双向会话聚合到安全检测与原始报文证据回溯的一体化流程。

[功能特性](#功能特性) · [配置与启动](#快速开始) · [原生部署](#原生二进制部署) · [持续集成](#持续集成与验收) · [架构设计](docs/architecture/zh-CN.md)

> **发布验证**：以 [原生二进制 HTTPS CI](https://github.com/kongbowoo/pcap-analyzer/actions/workflows/native-ci.yml) 的最新运行结果为准；生产通过独立 ecs-ops 发布通道安装原生二进制并进行健康检查。

## 界面截图

以下为仓库此前实际运行的工作台截图，使用合成 PCAPNG 流量；不代表最新版本的浏览器验收结果。

**流量概览** · 查看包数、字节数和会话数，结合时间趋势、协议分布、通信拓扑和安全事件时间线分析抓包。

![流量概览，展示时间趋势、协议分布、网络通信拓扑和安全事件时间线](docs/screenshots/overview.png)

**数据包检索** · 按协议、IP 或端口过滤，点选一行查看协议分层和原始十六进制数据；选择带字节位置的字段，可同步高亮 Hex 与 ASCII，查看帧内偏移及长度。支持 VLAN、IPv4/TCP 可变头长及 DNS 首个问题的编码位置；派生值不标记虚假偏移，原始字节预览上限 1024 字节。

![数据包列表和选中数据包的协议分层及十六进制内容](docs/screenshots/packets.png)

**分析任务** · 上传 PCAP 或 PCAPNG 文件，并查看分析进度、包数和告警数。

![抓包上传区域和历史分析任务列表](docs/screenshots/tasks.png)

## 功能特性

- **输入格式**：PCAP / PCAPNG，单个文件最大 500 MiB，后台逐帧读取。
- **协议解析**：Ethernet（含 VLAN/QinQ）、IPv4、IPv6 基本头、TCP、UDP、ARP、ICMP/ICMPv6、DNS，以及单报文 HTTP 解析。
- **数据包检索**：支持协议、精确 IP、端口、会话 ID 与相对时间范围的服务端组合筛选；列表、协议树、Hex/ASCII 三窗格联动，并显示帧内字节偏移和长度。
- **流量建模**：双向五元组会话、协议事件、时间与流量统计；展示 Top 会话通信拓扑及安全事件时间线。
- **安全检测**：端口扫描、主机发现、SYN Flood、SQL 注入、XSS、暴力破解、DNS 隧道/DGA、ARP 欺骗、敏感信息外发。
- **证据追溯**：告警关联数据包序号，可按原始文件偏移重新读取帧。
- **结果输出**：Web 报告摘要预览、HTML 与 JSON 下载、浏览器打印/保存摘要 PDF。
- **分析工作台**：折叠导航、任务搜索和排序、深浅主题、移动端响应式布局；会话时序按捕获顺序展示实际数据包，告警证据可联动报文及会话。
- **交互说明**：概览协议/端点与拓扑节点可联动报文过滤，告警时间线可打开对应告警；会话列表筛选仅作用于当前分页，报文筛选作用于完整抓包。

**当前解析边界**：原始字节预览最多 1024 字节；未实现完整 TCP 流重组、IPv6 扩展头链和跨报文 HTTP/DNS 重组。检测结果是规则命中的分析线索，不能单独作为攻击归因结论。

## 架构概览

~~~mermaid
flowchart TB
  U[用户 / Browser] --> FE[Vue 3 + TypeScript + ECharts]
  FE -->|/api| HTTP[Go HTTP API]
  HTTP --> TASK[Task Manager]
  TASK --> PIPE[Analysis Pipeline]
  PIPE --> PCAP[PCAP / PCAPNG Reader]
  PIPE --> PROTO[Protocol Decoder]
  PIPE --> FLOW[Flow & Event Collector]
  PIPE --> STORE[(SQLite Store)]
  STORE --> RULE[Rule Engine]
  STORE --> STATS[Statistics & Query]
  RULE --> STORE
  HTTP --> STORE
  HTTP --> REPORT[HTML / JSON Reporter]
  REPORT --> FE
~~~

详细模块边界、数据流、扩展点与架构演进建议见 [架构设计（简体中文）](docs/architecture/zh-CN.md) · [Architecture (English)](docs/architecture/en.md)。

## 快速开始

### 环境要求

- Go 1.25+
- CGO_ENABLED=1 与可用的 C 编译器（SQLite 驱动使用 mattn/go-sqlite3）
- Node.js 20+

### 启动后端

~~~bash
cd backend
go run ./cmd/server
~~~

默认监听 :8080，数据目录为 backend/data。环境变量：

| 变量 | 默认值 | 说明 |
|---|---|---|
| SERVER_ADDR | :8080 | HTTP 监听地址 |
| DATA_DIR | data | 上传文件与 SQLite 数据目录 |
| MAX_RUNNING_TASKS | 3 | 最大并发分析任务数 |

### 启动前端

~~~bash
cd frontend
npm ci
npm run dev
~~~

启动后访问 [http://localhost:5173](http://localhost:5173)。开发服务器将 `/api` 转发到 `http://localhost:8080`。上传抓包后，可在任务列表查看进度。分析完成后，打开任务即可查看概览、检索数据包、查看会话与告警，或导出报告。

### 构建与测试

~~~bash
cd backend
go vet ./...
go test ./...

cd ../frontend
npm ci
npm run build
~~~

## 原生二进制部署

生产采用独立的 Go 可执行程序（内嵌 Vue 前端），无需 Docker 或 Nginx。以下命令在仓库根目录执行：

~~~bash
(cd frontend && npm ci && npm run build)
mkdir -p backend/internal/webui/dist
cp -a frontend/dist/. backend/internal/webui/dist/
(cd backend && CGO_ENABLED=1 go build -trimpath -o ../pcap-server ./cmd/server)
~~~

使用可信证书启动 HTTPS（证书与私钥路径请按实际环境设置）：

~~~bash
PCAP_NATIVE_HTTPS=1 SERVER_ADDR=127.0.0.1:8443 DATA_DIR=./data \
TLS_CERT_FILE=/path/to/fullchain.pem TLS_KEY_FILE=/path/to/privkey.pem ./pcap-server
~~~

生产由 systemd 管理，监听已授权的 HTTPS 端口；独立 ecs-ops 发布通道负责按主线提交构建、测试、校验、受限 SSH 安装、服务健康检查和失败回滚。持久化数据目录独立于版本目录，发布不重置账号或历史数据。每个数据目录只运行一个实例。

服务收到 SIGTERM 后停止接收新任务，在最长 40 秒内等待 HTTP 请求和后台分析完成。超时中断的任务在下次启动时标为失败（interrupted），释放并发名额，保留原始上传文件（未主动删除）和已有结果；不自动重跑未完成分析。前端会自动重试暂时失败的任务状态查询。分析中的任务暂不可删除。

旧版 Docker Compose 配置保留用于兼容测试，并非 ECS 生产部署方案。

## 持续集成与验收

[原生二进制 HTTPS CI](https://github.com/kongbowoo/pcap-analyzer/actions/workflows/native-ci.yml)：Go vet、Go 单元与集成测试、Vue 构建、原生 Linux 可执行程序、可信 HTTPS、Chromium 桌面及移动端全栈验收。测试使用独立的临时数据目录与合成抓包，Artifacts 提供截图和发布包。以实际运行结论为准。

## 分析流水线

~~~mermaid
flowchart LR
  A[上传文件] --> B[格式与文件头校验]
  B --> C[流式读取帧]
  C --> D[协议解码]
  D --> E[会话聚合 / 事件提取]
  E --> F[批量写入 SQLite]
  F --> G[批量建立索引]
  G --> H[规则检测]
  H --> I[告警与证据关联]
  I --> J[统计查询 / 报告导出]
~~~

## API 概览

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | /api/health | 服务健康检查 |
| POST | /api/tasks | 上传 PCAP 或 PCAPNG 文件并创建任务 |
| GET | /api/tasks | 查询任务列表 |
| GET | /api/tasks/{id} | 查询任务状态与进度 |
| DELETE | /api/tasks/{id} | 删除任务及分析数据 |
| GET | /api/tasks/{id}/overview | 概览统计 |
| GET | /api/tasks/{id}/packets | 分页查询；支持 flow_id 会话筛选 |
| GET | /api/tasks/{id}/packets/{seq} | 协议层、原始字节预览及字段字节范围 |
| GET | /api/tasks/{id}/flows | 查询会话 |
| GET | /api/tasks/{id}/alerts | 查询告警 |
| GET | /api/tasks/{id}/alerts/{aid} | 告警详情与证据 |
| GET | `/api/tasks/{id}/report?format=json` 或 `?format=html` | 导出报告 |

上传使用 `multipart/form-data`，文件字段为 `file`。任务接收成功返回 `201`，达到并发上限返回 `429`，服务排空时返回 `503`；删除分析中任务返回 `409`。

## 性能基准

项目现有记录：500MB 合成 PCAP（约 606 万包）解析与检测耗时 14 分 22 秒，峰值内存约 997MB。可在 backend 目录运行：

~~~bash
go run ./cmd/perfcheck
~~~

实际结果受 CPU、磁盘、编译参数和数据分布影响；上述数值是项目记录值，不代表所有环境的保证值。

## 项目结构

~~~text
pcap-analyzer/
├── backend/
│   ├── cmd/server/       # 服务启动入口
│   ├── cmd/perfcheck/    # 性能基准工具
│   └── internal/
│       ├── app/          # 应用初始化与依赖组装
│       ├── config/       # 环境配置读取与校验
│       ├── api/          # HTTP API 与请求适配
│       ├── task/         # 任务生命周期与异步调度
│       ├── pipeline/     # 抓包分析流水线执行
│       ├── pcap/         # PCAP/PCAPNG 帧读取
│       ├── proto/        # 协议解码
│       ├── flow/         # 会话聚合与事件提取
│       ├── rule/         # 检测规则引擎
│       ├── stats/        # 统计计算
│       └── store/        # SQLite 持久化
├── .github/workflows/    # 构建、端到端验证与 ECS 部署
├── deploy/               # Docker、Nginx、SSH 部署脚本
├── frontend/
│   ├── tests/            # Chromium 全栈验收
│   └── src/
│       ├── api.ts        # 类型化 API 客户端
│       ├── components/   # 报文检查器等组件
│       ├── views/        # 任务、数据包、会话、告警、报告视图
│       └── style.css     # 全局样式
└── docs/
    ├── architecture/    # 中英文架构文档
    └── screenshots/     # 工作台截图
~~~

目录示意用于解释职责边界；具体文件以仓库当前实现为准。

## 安全与数据说明

PCAP 可能包含账号标识、请求参数、Cookie 或其他敏感数据。请仅分析有权处理的数据，并妥善保护上传目录与 SQLite 文件。私有模式应保持端口仅绑定回环地址，并使用可信 SSH 隧道。应用内置注册、登录、密码修改和按账号隔离任务；公开服务务必启用可信 HTTPS、最小权限及必要的访问控制。分析库采用高吞吐 SQLite 配置，异常断电或强制终止时不保证数据库完整性；任务恢复不等于数据库灾备。
