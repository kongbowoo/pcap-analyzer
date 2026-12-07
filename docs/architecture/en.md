# Architecture (English)

[README](../../README.md) · [简体中文](zh-CN.md)

## 1. Goals

pcap-analyzer is an offline capture-analysis system. The goal is not to split every capability into a microservice. It is to preserve clear domain boundaries, replaceable processing stages, bounded resource use, and traceable detection evidence within a modular monolith.

Principles:

1. **Layered dependencies**: HTTP/API adapts transport; the task layer owns lifecycle and orchestration; domain modules parse, aggregate, and detect; storage owns persistence.
2. **Streaming first**: read frames incrementally and persist in batches instead of loading an entire capture or all packet objects into memory.
3. **Traceable evidence**: packet indexes retain source-file offsets and alerts retain evidence packet sequence numbers.
4. **Observable stages**: task status, stage, and progress are managed consistently.
5. **Testable modules**: test readers, decoders, aggregators, rule engines, and storage independently, then validate the full pipeline with end-to-end fixtures.

## 2. Logical layers

~~~mermaid
flowchart TB
  subgraph Presentation[Presentation]
    WEB[Vue 3 Web UI]
    REST[Go REST API]
  end
  subgraph Application[Application orchestration]
    TM[Task Manager]
    PIPE[Analysis Pipeline]
    REPORT[Report Builder]
  end
  subgraph Domain[Analysis domain]
    READER[PCAP Reader]
    DECODER[Protocol Decoder]
    FLOW[Flow Aggregator]
    COLLECTOR[Event Collector]
    ENGINE[Rule Engine]
    METRICS[Statistics]
  end
  subgraph Infrastructure[Infrastructure]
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

## 3. Backend responsibilities

| Module | Responsibilities | Should not own |
|---|---|---|
| app | Dependency wiring, HTTP handler construction, storage lifecycle | Protocol decoding or rule implementation |
| config | Environment loading, process defaults, and validation | Business state or persistence operations |
| api | Routing, validation, HTTP status codes, DTOs/responses | PCAP parsing or detection rules |
| task | Task lifecycle, concurrency limits, and asynchronous scheduling | Protocol decoding details or packet processing |
| pipeline | Frame parsing, aggregation, batch persistence, index building, and rule-stage orchestration | HTTP routing and request validation |
| pcap | PCAP/PCAPNG detection, frame reading, offset lookup | Flow analytics or alert policy |
| proto | Link, network, transport, and application protocol decoding | Database access |
| flow | Bidirectional flow normalization, counters, event extraction | HTTP routing or report rendering |
| rule | Rule parameters, evaluation, alert aggregation, evidence association | Upload management or task lifecycle |
| stats | Protocol distribution, trends, Top-N queries | Task state mutation |
| store | Schema, transactions, batch writes, indexes, persistence queries | Business decisions or HTTP responses |

## 4. Main data flow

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

## 5. Performance and reliability

- **Streaming reader**: the reader yields one frame at a time for decoding, aggregation, and batched persistence.
- **Batch writes**: packet indexes are inserted in batches to reduce per-packet transaction overhead.
- **Deferred indexes**: expensive secondary indexes are built after bulk ingestion.
- **Single SQLite connection**: the current configuration serializes database access to reduce write-lock contention; tune task concurrency to available memory and disk throughput.
- **Retryable analysis**: uploaded captures are stored separately from analysis results; failed tasks retain an error state for diagnosis and reruns.
- **Evidence lookup**: packet rows retain file_offset, allowing a selected frame to be reread from the original capture.

The current SQLite configuration uses an in-memory journal and synchronous=OFF as a throughput-oriented trade-off. Deployments requiring stronger power-loss durability should expose a configurable durability profile and rerun benchmarks.

## 6. Recommended evolution

These are incremental recommendations; they are not claims that every capability is already implemented.

### P0: Strengthen application boundaries

- **Implemented**: `internal/config` loads and validates `SERVER_ADDR`, `DATA_DIR`, and `MAX_RUNNING_TASKS`; `internal/app` owns dependency wiring and storage lifecycle.
- **Implemented**: `cmd/server/main.go` now only loads configuration, initializes the app, and starts the HTTP server.
- **Remaining**: move upload limits and SQLite durability settings into configuration, and add focused app-initialization tests.
- Define task state transitions and cancellation semantics. Avoid tying background work to a completed request context, and avoid unconditionally using non-cancellable context.Background().
- Standardize typed errors and structured log fields such as task_id, stage, and error_code.

### P1: Make the pipeline extensible

- **First step implemented**: `internal/pipeline.Runner` now owns frame reading, decoding, aggregation, batch persistence, index building, and rule execution outside `task.Manager`.
- **Remaining**: split Runner into explicit FrameSource → Decoder → Enricher/Aggregator → BatchSink → Detector interfaces, then add bounded queues and backpressure.
- Inject rule sets and parameters through configuration; keep rules independent of HTTP.
- Add bounded buffers and backpressure for large event collections.
- Define timeout, cancellation, and stage-duration metrics for rule execution.

### P2: Storage and task lifecycle

- Introduce narrow interfaces such as TaskRepository, PacketRepository, and AlertRepository; depend on these instead of the full Store.
- Add retention policies for capture files, database rows, and failed tasks, plus disk-space safeguards.
- Make SQLite durability/throughput settings explicit, with safe defaults and an optional high-throughput profile.
- Add schema migration versions instead of relying only on startup-time CREATE TABLE statements.

### P3: Frontend boundaries

- Separate API client, domain types, and view components; standardize errors, pagination, and request cancellation.
- Encapsulate task polling in a composable and stop it consistently on navigation or component unmount.
- Add frontend i18n dictionaries so UI strings are not scattered through components.

## 7. Suggested target layout

~~~text
backend/
├── cmd/
│   ├── server/
│   └── perfcheck/
└── internal/
    ├── app/             # Dependency wiring and lifecycle
    ├── config/          # Configuration loading and validation
    ├── api/             # HTTP transport / DTOs
    ├── task/            # Use cases and state machine
    ├── pipeline/        # Analysis pipeline execution
    ├── pcap/            # Capture format and frame source
    ├── proto/           # Protocol decoding
    ├── flow/            # Flow and event modeling
    ├── rule/            # Detection policies
    ├── stats/           # Statistics queries
    └── store/           # Persistence adapter
~~~

Migrate incrementally along real dependency boundaries; avoid a large mechanical directory move for cosmetic consistency.

## 8. Acceptance checklist

- go test ./... and go vet ./... pass.
- Repeated analysis of the same capture produces deterministic packet, flow, alert, and evidence results.
- Test truncated files, malformed lengths, unknown link types, and oversized inputs.
- Reaching the concurrency limit produces a clear error without leaving tasks stuck.
- Record elapsed time, peak RSS, disk writes, and alert counts for the 500MB benchmark.
- Integration-test upload, task query, packet detail, alert evidence, and report export.
