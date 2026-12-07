# pcap-analyzer

[English](README.en.md) · [简体中文](README.zh-CN.md)

Offline PCAP/PCAPNG traffic analysis and attack detection tool.

## Architecture / 架构

- [Architecture (English)](docs/architecture/en.md)
- [架构设计（简体中文）](docs/architecture/zh-CN.md)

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
