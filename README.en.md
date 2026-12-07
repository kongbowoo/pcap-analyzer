# pcap-analyzer

[简体中文](README.md) · [English](README.en.md)

An offline network traffic analysis and threat-detection tool for PCAP/PCAPNG files. It provides streaming packet parsing, bidirectional flow aggregation, protocol/statistical analysis, nine categories of detection rules, packet-level evidence tracing, and HTML/JSON reports.

## Features

- **Input**: PCAP and PCAPNG with streaming processing for large captures.
- **Protocol decoding**: Ethernet, IPv4, TCP, UDP, ARP, HTTP, and DNS.
- **Traffic model**: bidirectional five-tuple flows, protocol events, and time/traffic statistics.
- **Security detection**: port scanning, host discovery, SYN flood, SQL injection, XSS, brute force, DNS tunneling/DGA, ARP spoofing, and sensitive-data exfiltration.
- **Evidence tracing**: alerts reference packet sequence numbers; original frames can be reread by source-file offset.
- **Output**: Web console plus HTML and JSON reports.

## Architecture at a glance

~~~mermaid
flowchart TB
  U[User / Browser] --> FE[Vue 3 + TypeScript + ECharts]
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

See [Architecture (English)](docs/architecture/en.md) · [架构设计（简体中文）](docs/architecture/zh-CN.md) for module boundaries, data flow, extension points, and evolution guidance.

## Quick start

### Requirements

- Go 1.25+
- CGO_ENABLED=1 and a C compiler (SQLite uses mattn/go-sqlite3)
- Node.js 20+

### Start the backend

~~~bash
cd backend
go run ./cmd/server
~~~

The backend listens on :8080 by default and stores uploads/database files under backend/data. Environment variables:

| Variable | Default | Description |
|---|---|---|
| SERVER_ADDR | :8080 | HTTP listen address |
| DATA_DIR | data | Upload and SQLite data directory |
| MAX_RUNNING_TASKS | 3 | Maximum concurrent analysis tasks |

### Start the frontend

~~~bash
cd frontend
npm install
npm run dev
~~~

The development server listens on :5173 and proxies /api to the backend on :8080.

### Build and test

~~~bash
cd backend
go vet ./...
go test ./...

cd ../frontend
npm ci
npm run build
~~~

## Analysis pipeline

~~~mermaid
flowchart LR
  A[Upload] --> B[Format and header validation]
  B --> C[Streaming frame reader]
  C --> D[Protocol decoding]
  D --> E[Flow aggregation / event extraction]
  E --> F[Batch persistence to SQLite]
  F --> G[Build indexes]
  G --> H[Rule evaluation]
  H --> I[Alerts and evidence links]
  I --> J[Statistics / report export]
~~~

## API overview

| Method | Path | Description |
|---|---|---|
| POST | /api/tasks | Upload a capture and create a task |
| GET | /api/tasks | List tasks |
| GET | /api/tasks/{id} | Get task status and progress |
| DELETE | /api/tasks/{id} | Delete task and analysis data |
| GET | /api/tasks/{id}/overview | Overview statistics |
| GET | /api/tasks/{id}/packets | Paginated packet query |
| GET | /api/tasks/{id}/packets/{seq} | Decoded packet layers and hex dump |
| GET | /api/tasks/{id}/flows | Query flows |
| GET | /api/alerts?task_id={id} | Query alerts |
| GET | /api/tasks/{id}/alerts/{aid} | Alert details and evidence |
| GET | /api/tasks/{id}/report?format=json or html | Export report |

## Performance baseline

The repository records a benchmark using a 500MB synthetic capture (about 6.06 million packets): 14m22s for parsing and detection, with approximately 997MB peak memory. Run it from backend:

~~~bash
go run ./cmd/perfcheck
~~~

Actual results depend on CPU, storage, compiler settings, and traffic distribution. These are recorded project measurements, not universal guarantees.

## Repository layout

~~~text
pcap-analyzer/
├── backend/
│   ├── cmd/server/       # Server entry point
│   ├── cmd/perfcheck/    # Performance benchmark
│   └── internal/
│       ├── app/          # Application initialization and wiring
│       ├── config/       # Environment configuration and validation
│       ├── api/          # HTTP API and request adaptation
│       ├── task/         # Task lifecycle and async scheduling
│       ├── pipeline/     # Capture analysis pipeline execution
│       ├── pcap/         # PCAP/PCAPNG frame reader
│       ├── proto/        # Protocol decoding
│       ├── flow/         # Flow aggregation and event extraction
│       ├── rule/         # Detection rule engine
│       ├── stats/        # Statistics
│       └── store/        # SQLite persistence
├── frontend/
│   └── src/
│       ├── api.ts        # Typed API client
│       ├── views/        # Task, packet, flow, alert, and report views
│       └── style.css     # Global styles
└── docs/architecture/   # Architecture docs in Chinese and English
~~~

This tree illustrates responsibility boundaries; consult the repository for the exact current file layout.

## Security and data handling

PCAP files may contain identifiers, request parameters, cookies, or other sensitive information. Only analyze data you are authorized to handle, and protect the upload directory and SQLite database. For production deployments, add authentication, access control, upload limits, and HTTPS at an API gateway or reverse proxy.

