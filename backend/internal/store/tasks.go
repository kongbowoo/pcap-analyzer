package store

import (
	"context"
	"database/sql"
	"errors"
)

func (s *Store) CreateTask(ctx context.Context, t Task) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO tasks (id, owner_id, filename, size_bytes, upload_time, status, progress, stage)
		 VALUES (?, ?, ?, ?, ?, ?, 0, 'queued')`,
		t.ID, t.OwnerID, t.Filename, t.SizeBytes, t.UploadTime, string(StatusQueued))
	return err
}

// CreateTaskWithinLimit inserts a queued task only when a slot is available.
func (s *Store) CreateTaskWithinLimit(ctx context.Context, t Task, limit int64) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO tasks (id, owner_id, filename, size_bytes, upload_time, status, progress, stage)
		 SELECT ?, ?, ?, ?, ?, ?, 0, 'queued'
		 WHERE (SELECT COUNT(*) FROM tasks WHERE status IN (?, ?)) < ?`,
		t.ID, t.OwnerID, t.Filename, t.SizeBytes, t.UploadTime, string(StatusQueued),
		string(StatusQueued), string(StatusRunning), limit)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (s *Store) GetTask(ctx context.Context, id string) (Task, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT id, filename, size_bytes, upload_time, status, progress, stage,
		        packet_total, packet_skipped, parse_duration_ms, error_message
		 FROM tasks WHERE id = ?`, id)
	var t Task
	var status string
	err := row.Scan(&t.ID, &t.Filename, &t.SizeBytes, &t.UploadTime, &status,
		&t.Progress, &t.Stage, &t.PacketTotal, &t.PacketSkipped,
		&t.ParseDurationMs, &t.ErrorMessage)
	if errors.Is(err, sql.ErrNoRows) {
		return Task{}, ErrNotFound
	}
	if err != nil {
		return Task{}, err
	}
	t.Status = TaskStatus(status)
	return t, nil
}

func (s *Store) ListTasks(ctx context.Context) ([]Task, error) {
	return s.listTasks(ctx, nil)
}
func (s *Store) ListOwnedTasks(ctx context.Context, owner string) ([]Task, error) {
	return s.listTasks(ctx, &owner)
}
func (s *Store) OwnsTask(ctx context.Context, id, owner string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM tasks WHERE id=? AND owner_id=?", id, owner).Scan(&n)
	return n == 1, err
}
func (s *Store) listTasks(ctx context.Context, owner *string) ([]Task, error) {
	where := ""
	args := []any{}
	if owner != nil { where = " WHERE owner_id = ?"; args = append(args, *owner) }
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, filename, size_bytes, upload_time, status, progress, stage,
		        packet_total, packet_skipped, parse_duration_ms, error_message
		 FROM tasks` + where + ` ORDER BY upload_time DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Task
	for rows.Next() {
		var t Task
		var status string
		if err := rows.Scan(&t.ID, &t.Filename, &t.SizeBytes, &t.UploadTime, &status,
			&t.Progress, &t.Stage, &t.PacketTotal, &t.PacketSkipped,
			&t.ParseDurationMs, &t.ErrorMessage); err != nil {
			return nil, err
		}
		t.Status = TaskStatus(status)
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) UpdateTaskProgress(ctx context.Context, id string, progress float64, stage string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE tasks SET progress = ?, stage = ?, status = ? WHERE id = ?`,
		progress, stage, string(StatusRunning), id)
	return err
}

func (s *Store) FinishTask(ctx context.Context, id string, packetTotal, packetSkipped, durationMs int64) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE tasks SET status = ?, progress = 1, stage = 'done',
		        packet_total = ?, packet_skipped = ?, parse_duration_ms = ?
		 WHERE id = ?`,
		string(StatusCompleted), packetTotal, packetSkipped, durationMs, id)
	if err != nil {
		return err
	}
	return requireAffected(res)
}

func (s *Store) FailTask(ctx context.Context, id string, msg string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE tasks SET status = ?, error_message = ? WHERE id = ?`,
		string(StatusFailed), msg, id)
	if err != nil {
		return err
	}
	return requireAffected(res)
}

func requireAffected(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DeleteTask(ctx context.Context, id string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	for _, stmt := range []string{
		`DELETE FROM packet_index WHERE task_id = ?`,
		`DELETE FROM flows WHERE task_id = ?`,
		`DELETE FROM http_events WHERE task_id = ?`,
		`DELETE FROM dns_events WHERE task_id = ?`,
		`DELETE FROM arp_events WHERE task_id = ?`,
		`DELETE FROM syn_events WHERE task_id = ?`,
		`DELETE FROM alert_events WHERE task_id = ?`,
		`DELETE FROM alerts WHERE task_id = ?`,
		`DELETE FROM tasks WHERE id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, stmt, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) CountRunningTasks(ctx context.Context) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM tasks WHERE status IN (?, ?)`,
		string(StatusQueued), string(StatusRunning)).Scan(&n)
	return n, err
}

// RecoverInterruptedTasks is called once at single-instance process startup, before
// accepting submissions. Preserve the capture, ownership and partial results; only
// release stale queued/running slots and explicitly mark the result incomplete.
func (s *Store) RecoverInterruptedTasks(ctx context.Context) (int64, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE tasks SET status = ?, stage = 'interrupted', error_message = ?
		  WHERE status IN (?, ?)`,
		string(StatusFailed),
		"上次分析因服务重启或异常退出而中断。系统未主动删除原始抓包，请重新上传分析。",
		string(StatusQueued), string(StatusRunning))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
