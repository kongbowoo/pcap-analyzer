# 架构设计（简体中文）

[README](../../README.md) · [English](en.md)

## 1. 设计目标

pcap-analyzer 是离线抓包分析系统。目标不是将每个功能拆成独立微服务，而是在模块化单体形态下保持清晰的领域边界、可替换的处理阶段、可控的资源使用和可追溯的检测证据。

核心原则：

1. **分层依赖**：HTTP/API 负责协议适配；任务层负责生命周期和编排；领域模块负责解析、聚合、检测；存储层负责持久化。
2. **流式优先**：逐帧读取、批量落库，避免将完整 PCAP 或全部包对象加载到内存。
3. **证据可追溯**：包索引保存原始文件偏移，告警保存证据包序号。
4. **阶段可观测**：任务状态、阶段和进度由任务管理器统一维护。
5. **模块可测试**：解析器、聚合器、规则引擎与存储分别测试，再用端到端样本验证流水线。

## 2. 逻辑分层

~~~mermaid
flowchart TB
  subgraph Presentation[表现层]
    WEB[Vue 3 Web UI]
    REST[Go REST API]
  end
  subgraph Application[应用编排层]
    TM[Task Manager]
    PIPE[Analysis Pipeline]
    REPORT[Report Builder]
  end
  subgraph Domain[分析领域层]
    READER[PCAP Reader]
    DECODER[Protocol Decoder]
    FLOW[Flow Aggregator]
    COLLECTOR[Event Collector]
    ENGINE[Rule Engine]
    METRICS[Statistics]
  end
  subgraph Infrastructure[基础设施层]
    DB[(SQLite)]
    FS[(Capture Files)]
  end
  WEB --> REST
  REST --> TM
  REST --> REPORT
  TM --> PIPE
  PIPE --> READER --> DECODER
  DECODER --> FLOW
  FLOW --> COLLECTOR
  PIPE --> DB
  ENGINE --> DB
  METRICS --> DB
  READER --> FS
  REPORT --> DB
~~~

## 3. 后端模块职责与边界

| 模块 | 主要职责 | 不应承担的职责 |
|---|---|---|
| app | 依赖组装、HTTP Handler 构建、存储生命周期 | 具体协议解析或规则实现 |
| config | 环境变量读取、进程配置默认值与校验 | 业务状态与持久化操作 |
| api | 路由、参数校验、HTTP 状态码、DTO/响应 | 直接解析 PCAP 或实现检测规则 |
| task | 任务生命周期、并发限制、异步调度 | 维护协议解析细节或执行数据面处理 |
| pipeline | 逐包解析、聚合、批量持久化、索引构建与规则阶段编排 | HTTP 路由和任务入口参数校验 |
| pcap | PCAP/PCAPNG 格式识别、帧读取、偏移定位 | 会话统计与告警策略 |
| proto | 链路层/网络层/传输层及应用层字段解码 | 数据库访问 |
| flow | 双向流归一化、会话统计、事件抽取 | HTTP 路由与报告渲染 |
| rule | 规则参数、检测执行、告警聚合与证据关联 | 管理上传文件或任务生命周期 |
| stats | 协议分布、趋势、Top-N 等统计查询 | 修改任务状态 |
| store | Schema、事务、批量写入、索引与查询 | 业务规则决策或 HTTP 响应 |

## 4. 关键数据流

~~~mermaid
sequenceDiagram
  participant U as User
  participant A as API
  participant T as Task Manager
  participant P as Parser Pipeline
  participant D as Decoder / Flow
  participant S as SQLite
  participant R as Rule Engine
  U->>A: Upload PCAP
  A->>S: Create task metadata
  A->>T: Launch(taskID)
  T->>P: Start asynchronous pipeline
  loop Each frame
    P->>D: Decode and aggregate
    P->>S: Batch insert packet index
  end
  P->>S: Persist protocol events and flows
  P->>S: Build deferred indexes
  P->>R: Run detection rules
  R->>S: Persist alerts and evidence
  P->>S: Mark task completed
  U->>A: Query alerts / packets / report
  A->>S: Read analysis results
  A-->>U: JSON / HTML response
~~~

## 5. 性能与可靠性设计

- **流式读取**：Reader 每次产出一个帧对象，处理后进入聚合和批量写入。
- **批量写入**：包索引按批次写入，减少逐包事务开销。
- **延迟索引**：大规模导入期间不维护高成本二级索引，基础数据写入后统一构建。
- **单连接写入**：当前 SQLite 配置使用单连接，降低写锁竞争；并发任务数应结合磁盘吞吐和内存设置。
- **任务可重跑**：原始上传文件与分析结果分离；失败任务保留错误状态，便于定位和重新分析。
- **证据定位**：包索引记录 file_offset，详情查询可从原始文件重读目标帧。

当前 SQLite 配置使用内存 journal 与 synchronous=OFF，是吞吐优先的取舍。若部署环境要求更强的断电持久性，应提供可配置的 durability profile，并重新进行性能基准测试。

## 6. 推荐的架构演进

以下为渐进式建议，不代表这些能力已经全部实现。

### P0：稳固应用边界

- **已实现**：`internal/config` 集中读取并校验 `SERVER_ADDR`、`DATA_DIR`、`MAX_RUNNING_TASKS`；`internal/app` 负责依赖组装和存储生命周期。
- **已实现**：`cmd/server/main.go` 已精简为配置加载、应用初始化和 HTTP 服务启动。
- **待完善**：将上传上限、数据库 durability 参数纳入配置，并为应用初始化补充独立测试。
- 为任务定义明确的状态转换与取消语义，避免后台任务依赖已结束的请求上下文，也避免永久使用不可取消的 context.Background()。
- 统一错误类型和结构化日志字段，例如 task_id、stage、error_code。

### P1：流水线可扩展

- **已实现第一步**：新增 `internal/pipeline.Runner`，从 `task.Manager` 中抽离逐包读取、解码、聚合、批量落库、索引和规则执行。
- **待完善**：将 Runner 内部进一步拆成 FrameSource → Decoder → Enricher/Aggregator → BatchSink → Detector 阶段接口，并加入有界队列与背压。
- 通过配置注入规则集与参数，规则实现不依赖 HTTP 层。
- 对大规模事件集合增加有界缓冲与背压，避免 collector 长期积累大量内存对象。
- 为规则执行定义超时、取消和阶段耗时指标。

### P2：存储与任务生命周期

- 抽象 TaskRepository、PacketRepository、AlertRepository 等窄接口，应用层依赖接口而非完整 Store。
- 增加过期文件、数据库记录和失败任务的清理策略，并保护磁盘空间。
- 将 SQLite durability / throughput 参数做成显式配置，提供安全默认值和高吞吐可选档。
- 增加数据库迁移版本，避免未来 Schema 变化只依赖启动时 CREATE TABLE。

### P3：前端边界

- 将 API client、领域类型、视图组件分层，统一错误处理、分页模型和请求取消。
- 将任务轮询封装为 composable，页面切换或组件卸载时统一停止。
- 增加前端 i18n 字典，避免界面文案散落在组件中。

## 7. 建议的目标目录

~~~text
backend/
├── cmd/
│   ├── server/
│   └── perfcheck/
└── internal/
    ├── app/             # 依赖组装、生命周期
    ├── config/          # 配置读取与校验
    ├── api/             # HTTP transport / DTO
    ├── task/            # 任务用例与状态机
    ├── pipeline/        # 分析流水线执行
    ├── pcap/            # 文件格式与帧源
    ├── proto/           # 协议解码
    ├── flow/            # 会话与事件建模
    ├── rule/            # 检测策略
    ├── stats/           # 统计查询
    └── store/           # 持久化适配器
~~~

目录拆分应按真实依赖逐步迁移，不建议为了目录整齐一次性大规模搬动代码。

## 8. 验收建议

- go test ./... 与 go vet ./... 全部通过。
- 对同一 PCAP 重复分析，包数、会话数、告警和证据序号保持确定性。
- 覆盖截断文件、异常长度、未知链路类型和超大输入。
- 并发任务达到上限时返回明确错误，且不会出现任务状态卡死。
- 对 500MB 基准记录耗时、峰值 RSS、磁盘写入量和告警数量。
- 对上传、任务查询、包详情、告警证据和报告导出进行 API 集成测试。
