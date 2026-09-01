# 需求实施计划

Feature: pcap-attack-analyzer
依据: requirements.md / design.md (2026-08-31)

- [x] 1. 初始化项目骨架
  - 创建 backend/ Go 模块（go.mod）与 internal 目录结构：api、task、pcap、proto、flow、stats、rule、alert、store
  - 创建 frontend/ Vue3 + TypeScript + Vite 脚手架，配置 vite 反向代理（/api → http://localhost:8080）与 allowedHosts
  - 编写后端入口 cmd/server/main.go：启动 HTTP 服务、初始化 data/uploads 数据目录、注册路由骨架
  - 对应 design.md "Components and Interfaces"

- [x] 2. 实现存储层（design.md "Data Models"）
  - 2.1 实现 SQLite 连接管理（modernc.org/sqlite 纯 Go 驱动，WAL 模式）与 8 张表建表语句（tasks/packet_index/flows/http_events/dns_events/arp_events/alerts/alert_events）
  - 2.2 实现仓储方法：任务 CRUD、包索引批量写入（每 10000 包一个事务）、会话 upsert、HTTP/DNS/ARP 事件批量插入、告警与事件写入、分页查询
  - 2.3 实现存储层错误处理工具（错误包装与错误码映射）
  - 2.4* 编写存储层单元测试（建表、批量写入、分页查询）

- [x] 3. 实现 pcap/pcapng 解析器（Requirement 2）
  - 3.1 实现 pcap 文件解析：全局头（大端/小端魔数）、逐包头读取、数据包字节偏移记录
  - 3.2 实现 pcapng 解析：SHB/IDB/EPB 块遍历、接口时间分辨率处理
  - 3.3 实现损坏/截断包容错：跳过数据包、累计 skipped 计数、解析继续（Requirement 2 AC3）
  - 3.4* 编写解析器属性测试，验证 design.md 正确性属性 P1（packet_total = 解析成功数 + skipped）
  - 3.5* 编写魔数校验与损坏包单元测试（截断文件、坏长度字段）

- [x] 4. 实现协议解析栈（Requirement 3 AC2）
  - 4.1 实现 Ethernet/IPv4/IPv6/TCP/UDP/ICMP/ARP 分层解析，产出分层字段结构
  - 4.2 实现 DNS 解析与 DNS 查询事件提取（域名、类型、长度、应答数）
  - 4.3 实现 TCP 会话内 HTTP 请求/响应提取（请求行、Host、Path、Query、Content-Length）
  - 4.4* 编写协议解析单元测试（合成二进制报文断言分层字段）

- [x] 5. 实现会话聚合与统计（Requirement 6，design.md P2/P4）
  - 5.1 实现五元组流表：双向流量归并到同一会话、包/字节计数、首末时间戳
  - 5.2 实现统计聚合器：协议分布、时间分桶趋势、Top N 会话/源/目标
  - 5.3* 编写属性测试验证 P2（每个包归属唯一会话）与 P4（overview 与索引聚合一致）

- [x] 6. 实现任务管理与核心 API（Requirement 1、2、8）
  - 6.1 实现任务状态机与 worker 调度（queued→running→completed/failed、goroutine 执行、并发上限 2、进度与阶段上报）
  - 6.2 实现上传 API：multipart 接收、魔数与 500MB 校验、错误码 400 INVALID_FORMAT / 413 FILE_TOO_LARGE / 429（Requirement 1 AC1-3）
  - 6.3 实现任务列表、状态进度、删除 API（Requirement 8 AC2）
  - 6.4 实现包浏览 API：包列表（分页+过滤参数）、单包详情按 file_offset 重读解析并返回分层字段与 hex（Requirement 3 AC1-3）
  - 6.5 实现会话列表与概览统计 API（Requirement 6）
  - 6.6* 编写集成测试：上传合成 pcap → 轮询至 completed → 断言任务统计

- [x] 7. 实现规则引擎与 9 类攻击特征（Requirement 4、5）
  - 7.1 实现 Rule 接口、参数化框架（DefaultParams/Params 加载）、事件记录与告警聚合器（同源实体+规则聚合、severity 判定，Requirement 4 AC1-3）
  - 7.2 实现端口扫描、主机发现、SYN 泛洪规则（统计窗口阈值，Requirement 5 AC1-3）
  - 7.3 实现 SQL 注入与 XSS 规则（特征正则集，Requirement 5 AC4-5）
  - 7.4 实现暴力破解规则（同源对同端点失败认证窗口统计，Requirement 5 AC6）
  - 7.5 实现 DNS 隧道/DGA 规则（查询长度、熵、频率阈值，Requirement 5 AC7）
  - 7.6 实现 ARP 欺骗规则（同 MAC 多 IP 声明）与敏感信息泄露规则（HTTP 明文特征，Requirement 5 AC8-9）
  - 7.7 实现合成攻击样本构造器：程序化生成含 9 类攻击行为的 pcap 字节流测试数据
  - 7.8* 编写规则单元测试：每类规则命中验证与阈值边界（恰好达标/差 1）
  - 7.9* 编写属性测试验证 P3（告警证据可通过 packets/:seq 回放）与 P5（同文件重复分析结果一致）

- [x] 8. 实现告警与报告 API（Requirement 4 AC4、7）
  - 8.1 实现告警列表（类型/级别筛选）与告警详情+证据包列表 API
  - 8.2 实现报告生成与下载 API（format=html/json，含元信息、概览摘要、全部告警明细）
  - 8.3* 编写报告内容完整性测试

- [x] 9. 实现前端页面（Requirement 1、3、4、6、7、8 的 UI）
  - 9.1 任务列表页：上传组件、历史任务表格、任务状态轮询、413/400/429 错误提示
  - 9.2 概览页：统计卡片、ECharts 协议分布与时间趋势、Top N 表格
  - 9.3 包浏览页：虚拟滚动数据包表格、过滤表达式输入、包详情侧栏（分层字段+hex）
  - 9.4 会话页：会话表格与会话内包序列
  - 9.5 告警页：告警列表筛选、详情侧栏、证据包点击跳转到包浏览
  - 9.6 报告下载与任务删除交互
  - 9.7* 编写前端关键组件测试

- [x] 10. 检查点 - 确保所有测试通过,如有疑问请询问用户
  - 运行后端 go test 全量测试与 go build
  - 运行前端 npm run build
  - 验证 500MB 合成 pcap 性能目标（解析 ≤15 分钟【用户决策调整，原 3 分钟】、峰值内存 ≤1GB）
    - 实测：606 万包 14m22s、峰值 RSS 997MB、状态 completed、告警正常产出、P1 正确性通过
