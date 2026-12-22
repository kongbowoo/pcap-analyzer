# PCAP Analyzer

[简体中文](README.md) · [English](README.en.md)

[![Full-stack verification](https://github.com/kongbowoo/pcap-analyzer/actions/workflows/verify.yml/badge.svg)](https://github.com/kongbowoo/pcap-analyzer/actions/workflows/verify.yml) [![Container build and deployment](https://github.com/kongbowoo/pcap-analyzer/actions/workflows/deploy-ecs.yml/badge.svg)](https://github.com/kongbowoo/pcap-analyzer/actions/workflows/deploy-ecs.yml)

An offline PCAP / PCAPNG workbench for network security research, traffic analysis, and network forensics. Go, SQLite, Vue 3, TypeScript, and ECharts support the workflow from capture import and protocol decoding to bidirectional flow aggregation, threat detection, and packet-level evidence tracing.

[Features](#features) · [Quick start](#quick-start) · [Container deployment](#container-deployment) · [Continuous integration](#continuous-integration-and-verification) · [Architecture](docs/architecture/en.md)

> **Current status:** core packet analysis, Go tests, the frontend build, and container builds have been verified. The latest browser regression after the ECharts 6 upgrade has not yet passed. ECS deployment configuration is prepared, but live server access and deployment have not been completed. See the verification records below.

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

## Container deployment

### Local Docker Compose

Use Docker Engine 28+ and Docker Compose v2 with `up --wait`. From the repository root in Bash or WSL:

~~~bash
docker build -t pcap-analyzer-backend:local -f deploy/Dockerfile.backend .
docker build -t pcap-analyzer-frontend:local -f deploy/Dockerfile.frontend .
PCAP_RELEASE=local docker compose -p pcap-analyzer -f deploy/compose.yml up -d --wait
~~~

Once healthy, open [http://127.0.0.1:18080](http://127.0.0.1:18080). The Go API is not directly published on the host; Nginx serves the static frontend and proxies API traffic. SQLite and uploaded captures reside in a persistent Docker volume. Stop with `PCAP_RELEASE=local docker compose -p pcap-analyzer -f deploy/compose.yml down`; do not add `-v`.

### Alibaba Cloud ECS: GitHub Actions + SSH

~~~mermaid
flowchart LR
  G[GitHub Actions] --> B[Build Go / Vue images]
  B --> T[Container end-to-end tests]
  T -->|Verified and enabled| S[Restricted SSH deployment]
  S --> N[Nginx + Vue]
  N --> A[Go API]
  A --> D[(SQLite / PCAP volume)]
  U[Local browser] -->|SSH tunnel| N
~~~

- Images are tagged by Git commit SHA, transferred in a compressed archive, checked for health on the server, and the previous healthy release is attempted on failure.
- By default, the server binds only to `127.0.0.1:18080`; access is through an encrypted SSH tunnel using a separate SSH login.
- Dedicated CI key, trusted host-key record, and server address are managed in GitHub Environment Secrets; secrets are not stored in the repository.
- SSH deployment is enabled only after container validation and setting repository variable `ECS_DEPLOY_ENABLED=true`.

[Deployment and secure access guide](deploy/README.md) · [Deployment workflow](https://github.com/kongbowoo/pcap-analyzer/actions/workflows/deploy-ecs.yml)

## Continuous integration and verification

| Workflow | Verification |
|---|---|
| [Full-stack verification](https://github.com/kongbowoo/pcap-analyzer/actions/workflows/verify.yml) | Go vet, Go tests, server and Vue builds, Chromium capture upload and byte highlighting |
| [Container build and ECS deployment](https://github.com/kongbowoo/pcap-analyzer/actions/workflows/deploy-ecs.yml) | Image builds, Compose health checks, Chromium verification, packaging and optional SSH deployment after success |

Tests use synthetic captures only. Available desktop/mobile-sized screenshots and logs can be downloaded from workflow artifacts. Temporary verification runners are not persistent websites.

**Verification records (2026-12-22)**

- [Previous full-stack verification passed](https://github.com/kongbowoo/pcap-analyzer/actions/runs/50937626710).
- [Full-stack verification of 03fea2c](https://github.com/kongbowoo/pcap-analyzer/actions/runs/50942859457): Go tests and frontend build passed; browser verification detected uncaught runtime errors.
- [Container verification of 03fea2c](https://github.com/kongbowoo/pcap-analyzer/actions/runs/50942859459): image builds, startup and health checks passed; browser verification failed, and image packaging and ECS deployment were skipped.

GitHub Pages can host static frontend assets only; full capture upload and analysis require the running Go API and SQLite.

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

PCAP files may contain identifiers, request parameters, cookies, or other sensitive information. Only analyze data you are authorized to handle, and protect the upload directory and SQLite database. Keep private-mode endpoints bound to loopback and use a trusted SSH tunnel. Private mode has no application-level login and must not be published directly. Public deployment requires authentication, authorization, access controls, upload limits, trusted HTTPS, and a security review.
