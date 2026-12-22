# pcap-analyzer

[简体中文](README.md) · [English](README.en.md)

面向离线 PCAP/PCAPNG 文件的流量分析与攻击检测工具，支持流式解析、双向会话聚合、协议与统计分析、9 类攻击特征检测，以及带证据包回溯的 HTML/JSON 报告。

## 界面截图

截图来自实际运行的工作台，使用合成 PCAPNG 流量。

**流量概览** · 查看包数、字节数和会话数，结合时间趋势、协议分布、通信拓扑和安全事件时间线分析抓包。

![流量概览，展示时间趋势、协议分布、网络通信拓扑和安全事件时间线](docs/screenshots/overview.png)

**数据包检索** · 按协议、IP 或端口过滤，点选一行查看协议分层和原始十六进制数据；选择带字节位置的字段，可同步高亮 Hex 与 ASCII，查看帧内偏移及长度。支持 VLAN、IPv4/TCP 可变头长及 DNS 首个问题的编码位置；派生值不标记虚假偏移，原始字节预览上限 1024 字节。

![数据包列表和选中数据包的协议分层及十六进制内容](docs/screenshots/packets.png)

**分析任务** · 上传 PCAP 或 PCAPNG 文件，并查看分析进度、包数和告警数。

![抓包上传区域和历史分析任务列表](docs/screenshots/tasks.png)

## 功能特性

- **输入格式**：PCAP / PCAPNG，单个文件最大 500 MiB，后台逐帧读取。
- **协议解析**：Ethernet、IPv4、TCP、UDP、ARP、HTTP、DNS。
- **流量建模**：双向五元组会话、协议事件、时间与流量统计。
- **安全检测**：端口扫描、主机发现、SYN Flood、SQL 注入、XSS、暴力破解、DNS 隧道/DGA、ARP 欺骗、敏感信息外发。
- **证据追溯**：告警关联数据包序号，可按原始文件偏移重新读取帧。
- **结果输出**：Web 控制台、HTML 与 JSON 报告。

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

### GitHub Actions 全栈验证

[查看自动化验证](https://github.com/kongbowoo/pcap-analyzer/actions/workflows/verify.yml)。每次推送 main 或发起 PR，运行 Go vet、完整单元测试、服务端构建及 Vue 生产构建；随后在临时 Runner 启动 Go API 与 Vite Preview，使用 Chromium 上传标准小端的合成 PCAP，通过真实 API 和界面验证字段偏移、Hex/ASCII 高亮与清除操作。截图（桌面和手机尺寸）及服务日志保存在运行记录的 Artifacts 中。验证只使用合成报文，不上传真实抓包，不暴露公网分析 API。

GitHub Pages 只能托管静态前端，不能承载当前的 Go + SQLite 后端。本验证环境随工作流结束而销毁，并非永久在线服务。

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
| POST | /api/tasks | 上传 PCAP 或 PCAPNG 文件并创建任务 |
| GET | /api/tasks | 查询任务列表 |
| GET | /api/tasks/{id} | 查询任务状态与进度 |
| DELETE | /api/tasks/{id} | 删除任务及分析数据 |
| GET | /api/tasks/{id}/overview | 概览统计 |
| GET | /api/tasks/{id}/packets | 分页查询数据包 |
| GET | /api/tasks/{id}/packets/{seq} | 数据包分层详情与十六进制内容 |
| GET | /api/tasks/{id}/flows | 查询会话 |
| GET | /api/tasks/{id}/alerts | 查询告警 |
| GET | /api/tasks/{id}/alerts/{aid} | 告警详情与证据 |
| GET | `/api/tasks/{id}/report?format=json` 或 `?format=html` | 导出报告 |

上传使用 `multipart/form-data`，文件字段为 `file`。任务接收成功返回 `201`，达到并发上限返回 `429`。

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
├── frontend/
│   └── src/
│       ├── api.ts        # 类型化 API 客户端
│       ├── views/        # 任务、数据包、会话、告警、报告视图
│       └── style.css     # 全局样式
└── docs/
    ├── architecture/    # 中英文架构文档
    └── screenshots/     # 工作台截图
~~~

目录示意用于解释职责边界；具体文件以仓库当前实现为准。

## 安全与数据说明

PCAP 可能包含账号标识、请求参数、Cookie 或其他敏感数据。请仅分析有权处理的数据，并妥善保护上传目录与 SQLite 文件。生产部署时应在 API 网关或反向代理层增加身份认证、访问控制、上传限额和 HTTPS。
