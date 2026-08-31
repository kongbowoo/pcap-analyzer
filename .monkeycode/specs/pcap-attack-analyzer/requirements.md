# Requirements Document

Feature Name: pcap-attack-analyzer
Created: 2026-08-31
Status: confirmed (关键决策已确认)

## Key Decisions

1. 解析架构：服务端解析（Go 流式解析），文件上传至服务器处理
2. 首批规则范围：Requirement 5 全部 9 类攻击特征纳入第一版
3. 单文件大小上限：500MB
4. 规则配置：第一版内置默认规则，阈值与特征参数设计为可配置项
5. 分析结果：持久化存储，支持历史任务回看

## Introduction

开发一个在线 pcap 抓包分析器。安全分析师通过浏览器上传 pcap/pcapng 抓包文件，系统解析网络流量，提供数据包浏览与会话视图，并自动提取攻击特征生成告警与分析报告，辅助研判网络攻击行为。

## Glossary

- **系统**：在线 pcap 抓包分析器 Web 应用
- **pcap/pcapng**：网络抓包文件格式
- **数据包 (Packet)**：抓包文件中的一帧原始网络数据
- **会话 (Flow)**：由五元组（源 IP、源端口、协议、目标 IP、目标端口）聚合的一组双向数据包
- **攻击特征 (Attack Signature)**：描述攻击行为的可量化判定规则（阈值、正则模式、统计特征）
- **规则引擎**：加载并执行攻击特征规则、产生命中事件的组件
- **告警 (Alert)**：规则命中后聚合生成的结构化结果，含类型、级别、证据与参与实体
- **证据 (Evidence)**：支撑告警成立的数据包或会话引用列表

## Requirements

### Requirement 1: 文件上传与校验

**User Story:** AS 安全分析师, I want 上传 pcap/pcapng 文件, so that 对本地抓包数据进行分析

#### Acceptance Criteria

1. WHEN 用户选择扩展名为 .pcap 或 .pcapng 的文件, the 系统 SHALL 校验文件魔数并进入上传流程
2. IF 文件魔数与 pcap/pcapng 格式定义不符, the 系统 SHALL 展示"文件格式不受支持"错误提示
3. IF 文件大小超过 500MB, the 系统 SHALL 展示"文件超出大小限制"错误提示并终止上传
4. WHEN 上传完成, the 系统 SHALL 在分析列表中展示该文件，字段包括文件名、大小、上传时间与分析状态

### Requirement 2: 流量解析

**User Story:** AS 安全分析师, I want 系统解析抓包文件, so that 获得结构化的数据包与会话数据

#### Acceptance Criteria

1. WHEN 文件上传成功, the 系统 SHALL 以异步任务方式解析文件头与逐包元数据
2. WHILE 解析任务处于进行中, the 系统 SHALL 在分析详情页展示解析进度
3. IF 解析过程遇到损坏或截断的数据包, the 系统 SHALL 跳过该数据包、累计解析告警计数并继续解析后续数据包
4. WHEN 解析完成, the 系统 SHALL 按五元组聚合会话并构建按时间排序的数据包索引
5. WHEN 解析完成, the 系统 SHALL 在详情页展示解析统计（总包数、跳过包数、解析耗时）

### Requirement 3: 流量浏览与过滤

**User Story:** AS 安全分析师, I want 浏览和过滤数据包, so that 定位可疑流量

#### Acceptance Criteria

1. WHEN 解析完成, the 系统 SHALL 展示数据包列表，字段包括序号、相对时间、源地址、目标地址、协议与长度
2. WHEN 用户点击一个数据包, the 系统 SHALL 展示该数据包的分层协议字段与原始十六进制内容
3. WHEN 用户输入过滤表达式, the 系统 SHALL 按协议、IP、端口、时间范围与关键字过滤数据包列表
4. WHEN 用户选择一个会话, the 系统 SHALL 展示该会话的双向数据包序列与流量统计

### Requirement 4: 告警机制（通用）

**User Story:** AS 安全分析师, I want 系统自动生成攻击告警, so that 快速聚焦可疑行为

#### Acceptance Criteria

1. WHEN 解析完成, the 系统 SHALL 执行攻击特征规则集并生成告警列表
2. 每条告警 SHALL 包含攻击类型、严重级别（低/中/高）、首次与末次命中时间、参与实体（IP/端口/域名）、证据数据包引用列表
3. WHEN 同一源实体在统计窗口内命中同一规则的多次事件, the 系统 SHALL 将事件聚合为单个告警并保留全部证据明细
4. WHEN 用户点击一条告警, the 系统 SHALL 展示证据数据包列表并支持跳转至数据包详情
5. 系统 SHALL 将规则阈值与特征参数作为可配置项加载，第一版提供内置默认值

### Requirement 5: 攻击特征提取（9 类规则全部纳入第一版）

**User Story:** AS 安全分析师, I want 系统识别常见攻击行为, so that 获得可研判的攻击证据

#### Acceptance Criteria

1. WHEN 单一源 IP 在统计窗口内向超过阈值数量的不同端口发起连接尝试, the 系统 SHALL 生成端口扫描告警
2. WHEN 单一源 IP 在统计窗口内向超过阈值数量的不同目标 IP 发起探测, the 系统 SHALL 生成主机发现/横向探测告警
3. WHEN 目标在统计窗口内收到的 SYN 包数量超过阈值且完成握手比例低于阈值, the 系统 SHALL 生成 SYN 泛洪告警
4. WHEN HTTP 请求的 URI 或参数命中 SQL 注入特征正则集, the 系统 SHALL 生成 SQL 注入告警
5. WHEN HTTP 请求参数命中 XSS 载荷特征正则集, the 系统 SHALL 生成 XSS 告警
6. WHEN 同一源对同一登录端点在统计窗口内的失败认证请求超过阈值, the 系统 SHALL 生成暴力破解告警
7. WHEN 单个域名的查询长度、查询熵或查询频率超过阈值, the 系统 SHALL 生成 DNS 隧道/DGA 嫌疑告警
8. WHEN 同一 MAC 地址在抓包时段内声明多个不同 IP, the 系统 SHALL 生成 ARP 欺骗告警
9. WHEN HTTP 明文内容命中敏感信息特征（密码字段、身份证、银行卡号）, the 系统 SHALL 生成敏感信息泄露告警

### Requirement 6: 流量统计概览

**User Story:** AS 安全分析师, I want 查看流量总览, so that 把握整体流量特征

#### Acceptance Criteria

1. WHEN 解析完成, the 系统 SHALL 展示流量概览，包括总包数、总字节数、抓包时间范围、协议分布与会话总数
2. WHEN 用户查看概览, the 系统 SHALL 展示按时间分桶的流量趋势图与 Top N 会话/源/目标列表

### Requirement 7: 分析报告导出

**User Story:** AS 安全分析师, I want 导出分析报告, so that 归档与汇报分析结论

#### Acceptance Criteria

1. WHEN 用户请求导出报告, the 系统 SHALL 生成包含文件元信息、流量统计摘要与全部告警明细的报告
2. 报告 SHALL 提供 HTML 与 JSON 两种导出格式
3. WHEN 导出完成, the 系统 SHALL 触发报告文件下载

### Requirement 8: 分析记录持久化与历史回看

**User Story:** AS 安全分析师, I want 查看历史分析任务, so that 回溯既往结论并对比多次分析

#### Acceptance Criteria

1. WHEN 解析与规则分析完成, the 系统 SHALL 持久化分析结果（任务元信息、概览统计、告警、数据包索引）
2. WHEN 用户打开分析列表, the 系统 SHALL 展示全部历史任务及其状态、文件名与分析时间
3. WHEN 用户打开一个历史任务, the 系统 SHALL 恢复该任务的完整分析视图（概览、包浏览、告警、会话）

## Open Questions

（无 —— 关键决策见 Key Decisions）
