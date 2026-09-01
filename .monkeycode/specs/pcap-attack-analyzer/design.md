# 在线 pcap 抓包分析器技术设计

Feature Name: pcap-attack-analyzer
Updated: 2026-08-31

## Description

前后端分离的 Web 应用。用户上传 pcap/pcapng 文件（≤500MB），Go 后端以异步任务方式流式解析流量，逐包提取元数据写入索引，聚合五元组会话，运行 9 类攻击特征规则生成告警，结果持久化到 SQLite。前端提供概览、包浏览、会话视图、告警研判与报告导出。原始抓包文件保留在服务器磁盘，数据包详情通过文件偏移量按需读取，全量解析期间原始包数据不驻留内存。

## Architecture

```mermaid
graph TD
    A["前端 Vue3 + Vite"] -->|"REST /api"| B["Go API 层"]
    B --> C["任务管理器"]
    C -->|"goroutine worker"| D["pcap 流式解析器"]
    D --> E["协议解析器栈<br/>Ethernet/IP/TCP/UDP/ICMP/ARP/DNS/HTTP"]
    E --> F["会话聚合器"]
    E --> G["统计聚合器"]
    E --> H["规则引擎 9 类规则"]
    H --> I["告警聚合器"]
    F --> J["存储层"]
    G --> J
    I --> J
    C --> J
    J --> K["SQLite 数据库"]
    D -->|"原始包偏移索引"| K
    A -->|"原始抓包文件"| L["文件存储 data/uploads"]
    D -->|"按偏移读取原始包"| L
```

```mermaid
sequenceDiagram
    participant U as 用户浏览器
    participant API as Go API
    participant W as 解析 Worker
    participant DB as SQLite
    participant FS as 文件存储
    U->>API: POST /api/tasks (multipart 上传)
    API->>API: 魔数与大小校验
    API->>FS: 保存原始文件
    API->>DB: 创建任务记录 status=queued
    API-->>U: 返回 task_id
    W->>FS: 流式逐包读取
    W->>DB: 批量写入包索引/会话/统计
    W->>DB: 规则执行后写入告警
    U->>API: GET /api/tasks/:id (轮询进度)
    API-->>U: status/progress/stage
```

关键架构决策：

- **流式解析 + 偏移引用**：500MB 抓包可达数百万包，解析器逐包读取后只保留轻量元数据（时间戳、五元组哈希、长度、文件偏移），原始包数据保留在用户上传的文件中，详情查看时按偏移二次读取，内存占用与文件大小解耦
- **SQLite 单文件存储**：单机分析场景，避免引入独立数据库服务，WAL 模式支持分析进行中边写边读
- **goroutine worker 同步执行**：任务表作为队列（queued → running → completed/failed），每任务一个 goroutine，与 Go 的并发模型一致，免去消息中间件
- **规则引擎参数化**：每条规则的阈值/正则定义为结构体参数，第一版内置默认值，未来扩展为配置文件或界面配置

## Components and Interfaces

### 后端 backend/ (Go 1.22+)

| 组件 | 路径 | 职责 |
|------|------|------|
| API 层 | internal/api | REST 路由、参数校验、错误码、报告生成 |
| 任务管理器 | internal/task | 任务状态机、worker 调度、进度上报 |
| pcap 解析器 | internal/pcap | pcap 与 pcapng 文件头/逐包解析、魔数校验、损坏包容错 |
| 协议解析栈 | internal/proto | 分层解析 Ethernet/IP/TCP/UDP/ICMP/ARP/DNS/HTTP |
| 会话聚合器 | internal/flow | 五元组流表、双向包计数、字节计数、时间统计 |
| 统计聚合器 | internal/stats | 协议分布、时间分桶、Top N |
| 规则引擎 | internal/rule | 规则接口、9 类规则实现、统计窗口计算 |
| 告警聚合 | internal/alert | 事件按实体+规则聚合、严重级别判定 |
| 存储层 | internal/store | SQLite 访问（modernc.org/sqlite 纯 Go 驱动） |

规则引擎接口：

```go
type Rule interface {
    Name() string
    Category() AlertCategory
    DefaultParams() json.RawMessage
    Evaluate(ctx *AnalysisContext) []Event
}

type AnalysisContext struct {
    Packets  PacketMetaIndex   // 包元数据只读索引
    Flows    FlowIndex         // 会话统计
    HTTPReqs HTTPEventIndex    // 流式提取的 HTTP 请求事件
    DNSQuery DNSQueryIndex     // 流式提取的 DNS 查询事件
    ARPObs   ARPEventIndex     // ARP 声明事件
    Params   map[string]RuleParams
}
```

解析器逐包产出的事件流（HTTP 请求、DNS 查询、ARP 声明）在解析阶段同步提取并落库，规则引擎基于已落库的事件索引执行统计查询，两阶段解耦。

### 前端 frontend/ (Vue3 + TypeScript + Vite + ECharts)

| 页面/组件 | 职责 |
|-----------|------|
| 任务列表页 | 上传入口、历史任务列表、状态轮询 |
| 概览页 | 流量统计卡片、协议分布图、时间趋势图、Top N 表格 |
| 包浏览页 | 数据包表格（虚拟滚动）、过滤表达式输入、包详情侧栏（分层字段 + hex） |
| 会话页 | 会话表格、会话内包序列 |
| 告警页 | 告警列表（类型/级别筛选）、告警详情、证据包跳转 |
| 报告导出 | HTML/JSON 下载按钮 |

vite 反向代理：`/api` → `http://localhost:8080`。

### REST API

| 方法与路径 | 说明 |
|-----------|------|
| POST /api/tasks | multipart 上传，返回 task_id |
| GET /api/tasks | 任务列表 |
| GET /api/tasks/:id | 任务状态与进度（前端轮询，≤1s 间隔） |
| GET /api/tasks/:id/overview | 概览统计 |
| GET /api/tasks/:id/packets | 包列表，支持 page/filter 参数 |
| GET /api/tasks/:id/packets/:seq | 单包详情（分层字段 + hex） |
| GET /api/tasks/:id/flows | 会话列表 |
| GET /api/tasks/:id/alerts | 告警列表 |
| GET /api/tasks/:id/alerts/:aid | 告警详情与证据包列表 |
| GET /api/tasks/:id/report | 下载报告，format=html/json |
| DELETE /api/tasks/:id | 删除任务及其文件 |

错误码：400 INVALID_FORMAT（魔数不符）、413 FILE_TOO_LARGE（>500MB）、404 TASK_NOT_FOUND、429 TOO_MANY_TASKS（并发 worker 上限 2）。

## Data Models

SQLite 表：

```
tasks         (id TEXT PK, filename, size_bytes, upload_time, status,
               progress REAL, stage TEXT, packet_total, packet_skipped,
               parse_duration_ms, error_message)

packet_index  (task_id, seq INTEGER, ts_offset_us, src_ip BLOB, dst_ip BLOB,
               src_port, dst_port, proto, length, flow_id, file_offset BLOB,
               PK(task_id, seq))

flows         (task_id, flow_id INTEGER PK, key_hash, src_ip, dst_ip, src_port,
               dst_port, proto, pkt_count, byte_count, first_ts, last_ts)

http_events   (task_id, seq, flow_id, method, host, path, query, req_len,
               status_code, resp_len, ts_offset_us)

dns_events    (task_id, seq, flow_id, query_name, query_type, query_len,
               answer_count, ts_offset_us)

arp_events    (task_id, seq, op, sender_mac, sender_ip, ts_offset_us)

alerts        (task_id, alert_id INTEGER PK, rule_name, category, severity,
               first_ts, last_ts, entities TEXT, event_count,
               evidence TEXT /* json: [{seq, snippet}] */)

alert_events  (task_id, alert_id, seq, ts_offset_us, detail TEXT)
```

`packet_index.file_offset` 记录该数据包在原始文件中的字节偏移，包详情 API 据此重新读取并完整解析。500MB 文件约数百万包，`packet_index` 采用解析期批量事务（每 10000 包一批）写入。

## Correctness Properties

- P1 完整性：任一任务的 packet_total = 正常解析包数 + packet_skipped
- P2 会话无损：每个 packet_index 记录的 flow_id 均可归属到唯一 flows 行，双向流量归并到同一会话
- P3 证据可回放：每条告警 evidence 中的 seq 均可通过 packets/:seq 成功解析并复现规则命中依据
- P4 统计一致：overview 各项数值与 packet_index/flows 聚合结果一致
- P5 确定性：同一文件重复上传产生相同的告警集合与统计结果（解析与规则执行均为确定性计算）

## Error Handling

| 场景 | 处理 |
|------|------|
| 魔数不符 | 拒绝入库，返回 400 INVALID_FORMAT |
| 超过 500MB | 上传中断并清理临时文件，返回 413 |
| 损坏/截断包 | 跳过该包，packet_skipped 计数，解析继续 |
| 解析期致命错误（IO 失败） | 任务置为 failed，error_message 记录原因，已入库部分数据保留供排查 |
| 并发任务超过 2 个 | 返回 429，前端提示稍后重试 |
| 磁盘写入失败 | 任务 failed；上传前预检剩余磁盘空间 |
| 进度轮询中断 | 前端指数退避重试，任务状态可恢复 |

## Test Strategy

- 单元测试（后端）：pcap 与 pcapng 头解析、损坏包容错、五元组聚合双向归并、9 类规则各自构造合成流量验证命中与阈值边界（如端口扫描恰好达标/差 1 端口）
- 合成攻击样本：测试用例程序化构造含端口扫描、SQLi 请求、DNS 隧道、ARP 欺骗等行为的 pcap 字节流，作为规则引擎回归数据集
- 集成测试：上传样例文件 → 轮询至 completed → 断言 overview 与告警内容 → 读取告警证据包详情
- 性能测试：500MB 合成 pcap 验证解析耗时（目标 ≤15 分钟，2026-09-01 用户决策调整）与峰值内存（目标 ≤1GB）
- 前端：关键组件渲染测试与过滤表达式解析测试

## References

[^1]: (Website) - gopacket 解析库 https://github.com/google/gopacket
[^2]: (Website) - pcapng 格式规范 https://pcapng.github.io/pcapng/
[^3]: (Website) - modernc.org/sqlite 纯 Go SQLite 驱动 https://gitlab.com/cznic/sqlite
[^4]: (Website) - ECharts 可视化 https://echarts.apache.org/
