package store

import (
	"context"
	"database/sql"
	"errors"
)

func (s *Store) InsertHTTPEvents(ctx context.Context, taskID string, rows []HTTPEventRow) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx,
		`INSERT OR REPLACE INTO http_events (task_id, seq, flow_id, method, host, path, query, req_len, status_code, resp_len, ts_offset_us, body_preview)
		 VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, e := range rows {
		if _, err := stmt.ExecContext(ctx, taskID, e.Seq, e.FlowID, e.Method, e.Host,
			e.Path, e.Query, e.ReqLen, e.StatusCode, e.RespLen, e.TsOffsetUs, e.BodyPreview); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) ListHTTPEvents(ctx context.Context, taskID string) ([]HTTPEventRow, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT seq, flow_id, method, host, path, query, req_len, status_code, resp_len, ts_offset_us, body_preview
		 FROM http_events WHERE task_id = ? ORDER BY seq`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HTTPEventRow
	for rows.Next() {
		var e HTTPEventRow
		if err := rows.Scan(&e.Seq, &e.FlowID, &e.Method, &e.Host, &e.Path, &e.Query,
			&e.ReqLen, &e.StatusCode, &e.RespLen, &e.TsOffsetUs, &e.BodyPreview); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// InsertSYNEvents 批量写入 TCP SYN/SYN-ACK 事件。
func (s *Store) InsertSYNEvents(ctx context.Context, taskID string, rows []SYNEventRow) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx,
		`INSERT OR REPLACE INTO syn_events (task_id, seq, src_ip, dst_ip, src_port, dst_port, kind, ts_offset_us)
		 VALUES (?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, e := range rows {
		if _, err := stmt.ExecContext(ctx, taskID, e.Seq, e.SrcIP, e.DstIP,
			e.SrcPort, e.DstPort, e.Kind, e.TsOffsetUs); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListSYNEvents 返回指定类型（syn / synack）的 SYN 事件，按 seq 排序。
func (s *Store) ListSYNEvents(ctx context.Context, taskID, kind string) ([]SYNEventRow, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT seq, src_ip, dst_ip, src_port, dst_port, kind, ts_offset_us
		 FROM syn_events WHERE task_id = ? AND kind = ? ORDER BY seq`, taskID, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SYNEventRow
	for rows.Next() {
		var e SYNEventRow
		if err := rows.Scan(&e.Seq, &e.SrcIP, &e.DstIP, &e.SrcPort, &e.DstPort, &e.Kind, &e.TsOffsetUs); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) InsertDNSEvents(ctx context.Context, taskID string, rows []DNSEventRow) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx,
		`INSERT OR REPLACE INTO dns_events (task_id, seq, flow_id, query_name, query_type, query_len, answer_count, ts_offset_us)
		 VALUES (?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, e := range rows {
		if _, err := stmt.ExecContext(ctx, taskID, e.Seq, e.FlowID, e.QueryName,
			e.QueryType, e.QueryLen, e.AnswerCount, e.TsOffsetUs); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) ListDNSEvents(ctx context.Context, taskID string) ([]DNSEventRow, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT seq, flow_id, query_name, query_type, query_len, answer_count, ts_offset_us
		 FROM dns_events WHERE task_id = ? ORDER BY seq`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DNSEventRow
	for rows.Next() {
		var e DNSEventRow
		if err := rows.Scan(&e.Seq, &e.FlowID, &e.QueryName, &e.QueryType,
			&e.QueryLen, &e.AnswerCount, &e.TsOffsetUs); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) InsertARPEvents(ctx context.Context, taskID string, rows []ARPEventRow) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx,
		`INSERT OR REPLACE INTO arp_events (task_id, seq, op, sender_mac, sender_ip, ts_offset_us)
		 VALUES (?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, e := range rows {
		if _, err := stmt.ExecContext(ctx, taskID, e.Seq, e.Op, e.SenderMAC, e.SenderIP, e.TsOffsetUs); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) ListARPEvents(ctx context.Context, taskID string) ([]ARPEventRow, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT seq, op, sender_mac, sender_ip, ts_offset_us
		 FROM arp_events WHERE task_id = ? ORDER BY seq`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ARPEventRow
	for rows.Next() {
		var e ARPEventRow
		if err := rows.Scan(&e.Seq, &e.Op, &e.SenderMAC, &e.SenderIP, &e.TsOffsetUs); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) TaskExists(ctx context.Context, taskID string) (bool, error) {
	var one int
	err := s.db.QueryRowContext(ctx,
		`SELECT 1 FROM tasks WHERE id = ?`, taskID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}
