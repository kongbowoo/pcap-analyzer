# pcap-analyzer

[简体中文](README.zh-CN.md) | [English](README.en.md)

离线 PCAP/PCAPNG 流量分析与攻击检测工具。请选择语言查看完整说明：

- [简体中文文档](README.zh-CN.md)
- [English documentation](README.en.md)

## 架构文档 / Architecture

- [架构设计（简体中文）](docs/architecture/zh-CN.md)
- [Architecture (English)](docs/architecture/en.md)

## Architecture preview

~~~mermaid
flowchart TB
  B[Browser / Vue 3] -->|REST /api| A[Go API]
  A --> T[Task Manager]
  T --> P[Streaming Analysis Pipeline]
  P --> D[PCAP Reader + Protocol Decoder]
  D --> F[Flow Aggregation + Event Collection]
  F --> S[(SQLite)]
  S --> R[Detection Rule Engine]
  R --> S
  A --> Q[Statistics / Packet / Alert Queries]
  Q --> S
  A --> X[HTML / JSON Reports]
~~~
