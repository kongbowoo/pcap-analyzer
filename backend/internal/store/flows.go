package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

func (s *Store) InsertFlowsBatch(ctx context.Context, taskID string, rows []FlowRow) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx,
		`INSERT INTO flows (task_id, flow_id, key_hash, src_ip, dst_ip, src_port, dst_port, proto, pkt_count, byte_count, first_ts, last_ts)
		 VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, f := range rows {
		if _, err := stmt.ExecContext(ctx, taskID, f.FlowID, f.KeyHash, f.SrcIP, f.DstIP,
			f.SrcPort, f.DstPort, f.Proto, f.PktCount, f.ByteCount, f.FirstTsUs, f.LastTsUs); err != nil {
			return fmt.Errorf("insert flow %d: %w", f.FlowID, err)
		}
	}
	return tx.Commit()
}

func (s *Store) ListFlows(ctx context.Context, taskID string, limit, offset int64) ([]FlowRow, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT flow_id, key_hash, src_ip, dst_ip, src_port, dst_port, proto, pkt_count, byte_count, first_ts, last_ts
		 FROM flows WHERE task_id = ? ORDER BY byte_count DESC LIMIT ? OFFSET ?`,
		taskID, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FlowRow
	for rows.Next() {
		var f FlowRow
		if err := rows.Scan(&f.FlowID, &f.KeyHash, &f.SrcIP, &f.DstIP, &f.SrcPort,
			&f.DstPort, &f.Proto, &f.PktCount, &f.ByteCount, &f.FirstTsUs, &f.LastTsUs); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Store) GetFlow(ctx context.Context, taskID string, flowID int64) (FlowRow, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT flow_id, key_hash, src_ip, dst_ip, src_port, dst_port, proto, pkt_count, byte_count, first_ts, last_ts
		 FROM flows WHERE task_id = ? AND flow_id = ?`, taskID, flowID)
	var f FlowRow
	err := row.Scan(&f.FlowID, &f.KeyHash, &f.SrcIP, &f.DstIP, &f.SrcPort,
		&f.DstPort, &f.Proto, &f.PktCount, &f.ByteCount, &f.FirstTsUs, &f.LastTsUs)
	if errors.Is(err, sql.ErrNoRows) {
		return FlowRow{}, ErrNotFound
	}
	return f, err
}
