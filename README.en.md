# PCAP Analyzer

[简体中文](README.md) · [English](README.en.md)

[![Native binary HTTPS CI](https://github.com/kongbowoo/pcap-analyzer/actions/workflows/native-ci.yml/badge.svg)](https://github.com/kongbowoo/pcap-analyzer/actions/workflows/native-ci.yml)

An offline PCAP / PCAPNG workbench for network security research, traffic analysis, and network forensics. Go, SQLite, Vue 3, TypeScript, and ECharts support the workflow from capture import and protocol decoding to bidirectional flow aggregation, threat detection, and packet-level evidence tracing.

[Features](#features) · [Quick start](#quick-start) · [Native deployment](#native-binary-deployment) · [Continuous integration](#continuous-integration-and-verification) · [Architecture](docs/architecture/en.md)

> **Release verification:** see the latest [native binary HTTPS CI](https://github.com/kongbowoo/pcap-analyzer/actions/workflows/native-ci.yml). Production is deployed by the separate ecs-ops native release channel.

## Screenshots

These repository screenshots show an earlier running workbench with a synthetic PCAPNG capture, not the latest browser verification result.

**Traffic overview** · Explore packet, byte, and flow totals alongside traffic trends, protocol distribution, network topology, and the security event timeline.

![Traffic overview with traffic trends, protocol distribution, network topology, and the security event timeline](docs/screenshots/overview.png)

**Packet search** · Filter by protocol, IP address, or port, then select a packet to inspect its decoded layers and raw hex dump. Select a mapped field to highlight its encoded bytes in both Hex and ASCII, with frame-relative offset and length. VLAN tags, variable IPv4/TCP headers, and the first DNS question are accounted for; derived values are not assigned synthetic offsets. The byte preview is limited to 1,024 bytes.

![Packet list and the selected packet's protocol layers and hex dump](docs/screenshots/packets.png)

**Analysis tasks** · Upload a PCAP or PCAPNG file and track analysis progress, packet counts, and alert counts.

![Capture upload area and analysis task history](docs/screenshots/tasks.png)

## Features

- **Input**: PCAP and PCAPNG, up to 500 MiB per file, with streaming frame reads.
- **Protocol decoding**: Ethernet (including VLAN/QinQ), IPv4, basic IPv6 headers, TCP, UDP, ARP, ICMP/ICMPv6, DNS, and single-packet HTTP decoding.
- **Packet search**: filter by protocol, exact IP, port, or flow ID; highlight mapped protocol bytes in Hex and ASCII with frame-relative offset and length.
- **Traffic model**: bidirectional five-tuple flows, protocol events, time/traffic statistics, top-flow communication topology, and security event timelines.
- **Security detection**: port scanning, host discovery, SYN flood, SQL injection, XSS, brute force, DNS tunneling/DGA, ARP spoofing, and sensitive-data exfiltration.
- **Evidence tracing**: alerts reference packet sequence numbers; original frames can be reread by source-file offset.
- **Output**: Web console plus HTML and JSON reports.

**Current decoding limits:** raw byte preview is limited to 1,024 bytes; full TCP stream reassembly, IPv6 extension-header chains, and cross-packet HTTP/DNS reassembly are not implemented. Rule detections are investigation leads, not standalone proof of attribution.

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
npm ci
npm run dev
~~~

Open [http://localhost:5173](http://localhost:5173). The development server proxies `/api` to `http://localhost:8080`. Upload a capture and follow its progress in the task list. After analysis completes, open the task to explore the overview, packets, flows, and alerts, or export a report.

### Build and test

~~~bash
cd backend
go vet ./...
go test ./...

cd ../frontend
npm ci
npm run build
~~~

## Native binary deployment

Production runs a standalone Go executable with the embedded Vue UI, without Docker or Nginx. Build from the repository root:

~~~bash
(cd frontend && npm ci && npm run build)
mkdir -p backend/internal/webui/dist
cp -a frontend/dist/. backend/internal/webui/dist/
(cd backend && CGO_ENABLED=1 go build -trimpath -o ../pcap-server ./cmd/server)
~~~

Start native HTTPS with a trusted certificate and private key:

~~~bash
PCAP_NATIVE_HTTPS=1 SERVER_ADDR=127.0.0.1:8443 DATA_DIR=./data \
TLS_CERT_FILE=/path/to/fullchain.pem TLS_KEY_FILE=/path/to/privkey.pem ./pcap-server
~~~

Production uses systemd and the separate ecs-ops release channel for main-commit builds, tests, verification, restricted SSH installation, health checks and rollback on deployment failure. Persistent data is separate from versioned releases; run only one process per data directory.

On SIGTERM the server stops accepting analysis tasks and allows up to 40 seconds for HTTP requests and background analyses to drain. On startup any remaining queued/running records become failed (interrupted), freeing concurrency slots without actively deleting captures or partial results. Interrupted analyses are not automatically rerun. The browser retries temporary task-status failures; active analyses cannot be deleted until they finish or fail.

Legacy Docker Compose files remain for compatibility testing, not ECS production deployment.

## Continuous integration and verification

[Native binary HTTPS CI](https://github.com/kongbowoo/pcap-analyzer/actions/workflows/native-ci.yml) runs Go vet, Go unit and integration tests, Vue build, Linux binary build and trusted HTTPS Chromium desktop/mobile end-to-end tests on synthetic captures in isolated temporary data directories. See the actual workflow conclusions and artifacts for verification.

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
| GET | /api/health | Service health check |
| POST | /api/tasks | Upload a capture and create a task |
| GET | /api/tasks | List tasks |
| GET | /api/tasks/{id} | Get task status and progress |
| DELETE | /api/tasks/{id} | Delete task and analysis data |
| GET | /api/tasks/{id}/overview | Overview statistics |
| GET | /api/tasks/{id}/packets | Paginated packet query, including flow_id filtering |
| GET | /api/tasks/{id}/packets/{seq} | Decoded layers, raw byte preview, and field byte ranges |
| GET | /api/tasks/{id}/flows | Query flows |
| GET | /api/tasks/{id}/alerts | Query alerts |
| GET | /api/tasks/{id}/alerts/{aid} | Alert details and evidence |
| GET | `/api/tasks/{id}/report?format=json` or `?format=html` | Export report |

Upload the capture as the `file` field in a `multipart/form-data` request. The API returns `201` when it accepts a task and `429` when the concurrency limit is reached.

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
├── .github/workflows/    # Build, end-to-end tests and ECS deployment
├── deploy/               # Docker, Nginx, SSH deployment scripts
├── frontend/
│   ├── tests/            # Chromium full-stack verification
│   └── src/
│       ├── api.ts        # Typed API client
│       ├── components/   # Packet inspector and components
│       ├── views/        # Task, packet, flow, alert, and report views
│       └── style.css     # Global styles
└── docs/
    ├── architecture/    # Architecture docs in Chinese and English
    └── screenshots/     # Workbench screenshots
~~~

This tree illustrates responsibility boundaries; consult the repository for the exact current file layout.

## Security and data handling

PCAP files may contain identifiers, request parameters, cookies, or other sensitive information. Only analyze data you are authorized to handle, and protect the upload directory and SQLite database. Keep private-mode endpoints bound to loopback and use a trusted SSH tunnel. The application provides registration, login, password changes and per-account task isolation. Public deployment requires trusted HTTPS, least privilege and appropriate access controls. The current high-throughput SQLite configuration does not guarantee database integrity after an abrupt crash; interrupted-task reconciliation is not database disaster recovery.
