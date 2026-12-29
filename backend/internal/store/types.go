package store

type TaskStatus string

const (
	StatusQueued    TaskStatus = "queued"
	StatusRunning   TaskStatus = "running"
	StatusCompleted TaskStatus = "completed"
	StatusFailed    TaskStatus = "failed"
)

type Task struct {
	ID              string     `json:"id"`
	OwnerID         string     `json:"-"`
	Filename        string     `json:"filename"`
	SizeBytes       int64      `json:"size_bytes"`
	UploadTime      int64      `json:"upload_time"`
	Status          TaskStatus `json:"status"`
	Progress        float64    `json:"progress"`
	Stage           string     `json:"stage"`
	PacketTotal     int64      `json:"packet_total"`
	PacketSkipped   int64      `json:"packet_skipped"`
	ParseDurationMs int64      `json:"parse_duration_ms"`
	ErrorMessage    string     `json:"error_message,omitempty"`
}

type PacketRow struct {
	Seq        int64
	TsOffsetUs int64
	SrcIP      []byte
	DstIP      []byte
	SrcPort    uint16
	DstPort    uint16
	Proto      uint8
	Length     int32
	FlowID     int64
	FileOffset int64
}

type FlowRow struct {
	FlowID    int64  `json:"flow_id"`
	KeyHash   uint64 `json:"-"`
	SrcIP     string `json:"src_ip"`
	DstIP     string `json:"dst_ip"`
	SrcPort   uint16 `json:"src_port"`
	DstPort   uint16 `json:"dst_port"`
	Proto     uint8  `json:"proto"`
	PktCount  int64  `json:"pkt_count"`
	ByteCount int64  `json:"byte_count"`
	FirstTsUs int64  `json:"first_ts_us"`
	LastTsUs  int64  `json:"last_ts_us"`
}

type HTTPEventRow struct {
	Seq         int64
	FlowID      int64
	Method      string
	Host        string
	Path        string
	Query       string
	ReqLen      int64
	StatusCode  int64
	RespLen     int64
	TsOffsetUs  int64
	BodyPreview []byte
}

type SYNEventRow struct {
	Seq        int64
	SrcIP      []byte
	DstIP      []byte
	SrcPort    uint16
	DstPort    uint16
	Kind       string
	TsOffsetUs int64
}

type DNSEventRow struct {
	Seq         int64
	FlowID      int64
	QueryName   string
	QueryType   int64
	QueryLen    int64
	AnswerCount int64
	TsOffsetUs  int64
}

type ARPEventRow struct {
	Seq        int64
	Op         int64
	SenderMAC  string
	SenderIP   string
	TsOffsetUs int64
}

type AlertRow struct {
	AlertID    int64
	RuleName   string
	Category   string
	Severity   string
	FirstTsUs  int64
	LastTsUs   int64
	Entities   string
	EventCount int64
	Evidence   string
}

type AlertEventRow struct {
	AlertID    int64
	Seq        int64
	TsOffsetUs int64
	Detail     string
}

type PacketFilter struct {
	FlowID int64
	Proto   uint8
	IP      string
	Port    uint16
	Keyword string
	After   int64
	Before  int64
	Limit   int64
	Offset  int64
}

type ProtoCount struct {
	Proto  uint8  `json:"proto"`
	Count  int64  `json:"count"`
	Bytes  int64  `json:"bytes"`
	Name   string `json:"name"`
}

type TimeBucket struct {
	BucketUs int64 `json:"bucket_us"`
	Count    int64 `json:"count"`
	Bytes    int64 `json:"bytes"`
}

type EndpointCount struct {
	Endpoint string `json:"endpoint"`
	Count    int64  `json:"count"`
	Bytes    int64  `json:"bytes"`
}

type Overview struct {
	PacketTotal int64           `json:"packet_total"`
	ByteTotal   int64           `json:"byte_total"`
	FirstTsUs   int64           `json:"first_ts_us"`
	LastTsUs    int64           `json:"last_ts_us"`
	FlowCount   int64           `json:"flow_count"`
	ProtoDist   []ProtoCount    `json:"proto_dist"`
	TimeBuckets []TimeBucket    `json:"time_buckets"`
	TopFlows    []FlowRow       `json:"top_flows"`
	TopSrcs     []EndpointCount `json:"top_srcs"`
	TopDsts     []EndpointCount `json:"top_dsts"`
}
