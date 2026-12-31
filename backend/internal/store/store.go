package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	_ "github.com/mattn/go-sqlite3"
)

var ErrNotFound = errors.New("record not found")

var schema = `
CREATE TABLE IF NOT EXISTS tasks (
  id TEXT PRIMARY KEY,
  owner_id TEXT NOT NULL DEFAULT '',
  filename TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  upload_time INTEGER NOT NULL,
  status TEXT NOT NULL,
  progress REAL NOT NULL DEFAULT 0,
  stage TEXT NOT NULL DEFAULT '',
  packet_total INTEGER NOT NULL DEFAULT 0,
  packet_skipped INTEGER NOT NULL DEFAULT 0,
  parse_duration_ms INTEGER NOT NULL DEFAULT 0,
  error_message TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS packet_index (
  task_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  ts_offset_us INTEGER NOT NULL,
  src_ip BLOB NOT NULL,
  dst_ip BLOB NOT NULL,
  src_port INTEGER NOT NULL,
  dst_port INTEGER NOT NULL,
  proto INTEGER NOT NULL,
  length INTEGER NOT NULL,
  flow_id INTEGER NOT NULL,
  file_offset INTEGER NOT NULL,
  PRIMARY KEY (task_id, seq)
);

CREATE TABLE IF NOT EXISTS flows (
  task_id TEXT NOT NULL,
  flow_id INTEGER NOT NULL,
  key_hash INTEGER NOT NULL,
  src_ip TEXT NOT NULL,
  dst_ip TEXT NOT NULL,
  src_port INTEGER NOT NULL,
  dst_port INTEGER NOT NULL,
  proto INTEGER NOT NULL,
  pkt_count INTEGER NOT NULL,
  byte_count INTEGER NOT NULL,
  first_ts INTEGER NOT NULL,
  last_ts INTEGER NOT NULL,
  PRIMARY KEY (task_id, flow_id)
);

CREATE TABLE IF NOT EXISTS http_events (
  task_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  flow_id INTEGER NOT NULL,
  method TEXT NOT NULL,
  host TEXT NOT NULL,
  path TEXT NOT NULL,
  query TEXT NOT NULL,
  req_len INTEGER NOT NULL,
  status_code INTEGER NOT NULL,
  resp_len INTEGER NOT NULL,
  ts_offset_us INTEGER NOT NULL,
  body_preview BLOB NOT NULL DEFAULT '',
  PRIMARY KEY (task_id, seq, flow_id)
);
CREATE INDEX IF NOT EXISTS idx_http_task ON http_events(task_id);

CREATE TABLE IF NOT EXISTS syn_events (
  task_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  src_ip BLOB NOT NULL,
  dst_ip BLOB NOT NULL,
  src_port INTEGER NOT NULL,
  dst_port INTEGER NOT NULL,
  kind TEXT NOT NULL,
  ts_offset_us INTEGER NOT NULL,
  PRIMARY KEY (task_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_syn_task_kind ON syn_events(task_id, kind);

CREATE TABLE IF NOT EXISTS dns_events (
  task_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  flow_id INTEGER NOT NULL,
  query_name TEXT NOT NULL,
  query_type INTEGER NOT NULL,
  query_len INTEGER NOT NULL,
  answer_count INTEGER NOT NULL,
  ts_offset_us INTEGER NOT NULL,
  PRIMARY KEY (task_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_dns_task ON dns_events(task_id);

CREATE TABLE IF NOT EXISTS arp_events (
  task_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  op INTEGER NOT NULL,
  sender_mac TEXT NOT NULL,
  sender_ip TEXT NOT NULL,
  ts_offset_us INTEGER NOT NULL,
  PRIMARY KEY (task_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_arp_task ON arp_events(task_id);

CREATE TABLE IF NOT EXISTS alerts (
  task_id TEXT NOT NULL,
  alert_id INTEGER NOT NULL,
  rule_name TEXT NOT NULL,
  category TEXT NOT NULL,
  severity TEXT NOT NULL,
  first_ts INTEGER NOT NULL,
  last_ts INTEGER NOT NULL,
  entities TEXT NOT NULL,
  event_count INTEGER NOT NULL,
  evidence TEXT NOT NULL,
  PRIMARY KEY (task_id, alert_id)
);
CREATE INDEX IF NOT EXISTS idx_alerts_task ON alerts(task_id, category, severity);

CREATE TABLE IF NOT EXISTS alert_events (
  task_id TEXT NOT NULL,
  alert_id INTEGER NOT NULL,
  seq INTEGER NOT NULL,
  ts_offset_us INTEGER NOT NULL,
  detail TEXT NOT NULL,
  PRIMARY KEY (task_id, alert_id, seq)
);
`

// deferredIndexes 包含 packet_index 的二级索引。大文件插入期间逐行维护
// 索引会造成数倍写放大，因此分析管线在数据落库完成后统一批量构建。
var deferredIndexes = `
CREATE INDEX IF NOT EXISTS idx_packet_task_flow ON packet_index(task_id, flow_id);
CREATE INDEX IF NOT EXISTS idx_packet_task_proto ON packet_index(task_id, proto);
`

type Store struct {
	db *sql.DB
}

func Open(path string) (*Store, error) {
	// 面向一次性分析任务优化写入吞吐（mattn/go-sqlite3，CGO 引擎）：
	//   journal_mode=MEMORY —— 回滚段放内存，消除 WAL 双写与 checkpoint 阶段；
	//     异常退出可能丢失或损坏分析数据；原始抓包可用于重新分析
	//   page_size=16384     —— 大页减少顺序插入的页镜像开销
	//   synchronous=OFF     —— 分析数据可重跑，换取写入吞吐
	//   busy_timeout=15000  —— journal 非 WAL 时写锁排他，兜底并发任务与 API 读
	dsn := fmt.Sprintf(
		"file:%s?_journal_mode=MEMORY&_page_size=16384&_busy_timeout=15000"+
			"&_synchronous=OFF&_cache_size=-65536", path)
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("init schema: %w", err)
	}
	// Upgrade existing databases without assigning historical tasks to an unverified account.
	var ownerColumns int
	if err := db.QueryRow("SELECT COUNT(*) FROM pragma_table_info('tasks') WHERE name='owner_id'").Scan(&ownerColumns); err != nil {
		db.Close(); return nil, err
	}
	if ownerColumns == 0 {
		if _, err := db.Exec("ALTER TABLE tasks ADD COLUMN owner_id TEXT NOT NULL DEFAULT ''"); err != nil { db.Close(); return nil, err }
	}
	if _, err := db.Exec("CREATE INDEX IF NOT EXISTS idx_tasks_owner ON tasks(owner_id, upload_time)"); err != nil { db.Close(); return nil, err }
	return &Store{db: db}, nil
}

// Checkpoint 保留接口兼容：非 WAL 模式下为空操作。
func (s *Store) Checkpoint() error { return nil }

// BuildIndexes 构建 packet_index 的二级索引（幂等）。
// 必须在数据插入完成后、规则引擎查询前调用。
func (s *Store) BuildIndexes() error {
	return s.BuildIndexesContext(context.Background())
}

func (s *Store) BuildIndexesContext(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, deferredIndexes)
	return err
}

func (s *Store) Close() error {
	return s.db.Close()
}

// DB 暴露底层连接供规则引擎执行只读统计查询。
func (s *Store) DB() *sql.DB { return s.db }
