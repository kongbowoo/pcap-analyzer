package store

import (
	"context"
	"database/sql"
	"errors"
)

func (s *Store) InsertAlerts(ctx context.Context, taskID string, alerts []AlertRow, events map[int64][]AlertEventRow) error {
	if len(alerts) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	aStmt, err := tx.PrepareContext(ctx,
		`INSERT INTO alerts (task_id, alert_id, rule_name, category, severity, first_ts, last_ts, entities, event_count, evidence)
		 VALUES (?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer aStmt.Close()
	eStmt, err := tx.PrepareContext(ctx,
		`INSERT INTO alert_events (task_id, alert_id, seq, ts_offset_us, detail)
		 VALUES (?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer eStmt.Close()
	for _, a := range alerts {
		if _, err := aStmt.ExecContext(ctx, taskID, a.AlertID, a.RuleName, a.Category,
			a.Severity, a.FirstTsUs, a.LastTsUs, a.Entities, a.EventCount, a.Evidence); err != nil {
			return err
		}
		for _, e := range events[a.AlertID] {
			if _, err := eStmt.ExecContext(ctx, taskID, e.AlertID, e.Seq, e.TsOffsetUs, e.Detail); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

func (s *Store) ListAlerts(ctx context.Context, taskID, category, severity string) ([]AlertRow, error) {
	q := `SELECT alert_id, rule_name, category, severity, first_ts, last_ts, entities, event_count, evidence
	      FROM alerts WHERE task_id = ?`
	args := []any{taskID}
	if category != "" {
		q += ` AND category = ?`
		args = append(args, category)
	}
	if severity != "" {
		q += ` AND severity = ?`
		args = append(args, severity)
	}
	q += ` ORDER BY first_ts`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AlertRow
	for rows.Next() {
		var a AlertRow
		if err := rows.Scan(&a.AlertID, &a.RuleName, &a.Category, &a.Severity,
			&a.FirstTsUs, &a.LastTsUs, &a.Entities, &a.EventCount, &a.Evidence); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) GetAlert(ctx context.Context, taskID string, alertID int64) (AlertRow, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT alert_id, rule_name, category, severity, first_ts, last_ts, entities, event_count, evidence
		 FROM alerts WHERE task_id = ? AND alert_id = ?`, taskID, alertID)
	var a AlertRow
	err := row.Scan(&a.AlertID, &a.RuleName, &a.Category, &a.Severity,
		&a.FirstTsUs, &a.LastTsUs, &a.Entities, &a.EventCount, &a.Evidence)
	if errors.Is(err, sql.ErrNoRows) {
		return AlertRow{}, ErrNotFound
	}
	return a, err
}

func (s *Store) ListAlertEvents(ctx context.Context, taskID string, alertID int64) ([]AlertEventRow, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT alert_id, seq, ts_offset_us, detail
		 FROM alert_events WHERE task_id = ? AND alert_id = ? ORDER BY seq`, taskID, alertID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AlertEventRow
	for rows.Next() {
		var e AlertEventRow
		if err := rows.Scan(&e.AlertID, &e.Seq, &e.TsOffsetUs, &e.Detail); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) CountAlertsByCategory(ctx context.Context, taskID string) ([]CategoryCount, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT category, COUNT(*) FROM alerts WHERE task_id = ? GROUP BY category`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CategoryCount
	for rows.Next() {
		var c CategoryCount
		if err := rows.Scan(&c.Category, &c.Count); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

type CategoryCount struct {
	Category string `json:"category"`
	Count    int64  `json:"count"`
}
