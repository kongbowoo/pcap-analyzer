package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// packetBatchSize 每次事务提交的行数；rowChunkSize 单条 INSERT 的行数，
// 受 SQLITE_MAX_VARIABLE_NUMBER 限制（11 列 × 2500 = 27500 < 32766）。
const (
	packetBatchSize = 50000
	rowChunkSize    = 2500
)

func (s *Store) InsertPacketsBatch(ctx context.Context, taskID string, rows []PacketRow) error {
	if len(rows) == 0 {
		return nil
	}
	var sb strings.Builder
	var args []any
	for i := 0; i < len(rows); i += packetBatchSize {
		end := i + packetBatchSize
		if end > len(rows) {
			end = len(rows)
		}
		batch := rows[i:end]
		// 一个事务覆盖整批，事务内分多条 INSERT 避开变量数上限
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		for k := 0; k < len(batch); k += rowChunkSize {
			chunkEnd := k + rowChunkSize
			if chunkEnd > len(batch) {
				chunkEnd = len(batch)
			}
			chunk := batch[k:chunkEnd]
			sb.Reset()
			sb.WriteString(`INSERT INTO packet_index
				(task_id, seq, ts_offset_us, src_ip, dst_ip, src_port, dst_port, proto, length, flow_id, file_offset)
				VALUES `)
			args = args[:0]
			for j, p := range chunk {
				if j > 0 {
					sb.WriteByte(',')
				}
				sb.WriteString("(?,?,?,?,?,?,?,?,?,?,?)")
				args = append(args, taskID, p.Seq, p.TsOffsetUs, p.SrcIP, p.DstIP,
					p.SrcPort, p.DstPort, p.Proto, p.Length, p.FlowID, p.FileOffset)
			}
			if _, err := tx.ExecContext(ctx, sb.String(), args...); err != nil {
				tx.Rollback()
				return fmt.Errorf("insert packet batch: %w", err)
			}
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit packet batch: %w", err)
		}
	}
	return nil
}

func buildPacketWhere(taskID string, f PacketFilter) (string, []any) {
	where := []string{"task_id = ?"}
	args := []any{taskID}
	if f.FlowID > 0 {
		where = append(where, "flow_id = ?")
		args = append(args, f.FlowID)
	}
	if f.Proto != 0 {
		where = append(where, "proto = ?")
		args = append(args, f.Proto)
	}
	if f.IP != "" {
		ip := net.ParseIP(f.IP)
		if ip == nil {
			return "task_id = ? AND 1 = 0", []any{taskID}
		}
		var ipBytes []byte
		if v4 := ip.To4(); v4 != nil {
			ipBytes = v4
		} else {
			ipBytes = ip.To16()
		}
		where = append(where, "(src_ip = ? OR dst_ip = ?)")
		args = append(args, ipBytes, ipBytes)
	}
	if f.Port != 0 {
		where = append(where, "(src_port = ? OR dst_port = ?)")
		args = append(args, f.Port, f.Port)
	}
	if f.After > 0 {
		where = append(where, "ts_offset_us >= ?")
		args = append(args, f.After)
	}
	if f.Before > 0 {
		where = append(where, "ts_offset_us <= ?")
		args = append(args, f.Before)
	}
	if f.Keyword != "" {
		where = append(where, "(src_port = ? OR dst_port = ?)")
		kw, _ := strconv.Atoi(f.Keyword)
		args = append(args, kw, kw)
	}
	return strings.Join(where, " AND "), args
}

func scanPacketRows(rows *sql.Rows) ([]PacketRow, error) {
	defer rows.Close()
	var out []PacketRow
	for rows.Next() {
		var p PacketRow
		if err := rows.Scan(&p.Seq, &p.TsOffsetUs, &p.SrcIP, &p.DstIP, &p.SrcPort,
			&p.DstPort, &p.Proto, &p.Length, &p.FlowID, &p.FileOffset); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) ListPackets(ctx context.Context, taskID string, f PacketFilter) ([]PacketRow, error) {
	if f.Limit <= 0 {
		f.Limit = 200
	}
	where, args := buildPacketWhere(taskID, f)
	q := `SELECT seq, ts_offset_us, src_ip, dst_ip, src_port, dst_port, proto, length, flow_id, file_offset
	      FROM packet_index WHERE ` + where + ` ORDER BY seq LIMIT ? OFFSET ?`
	args = append(args, f.Limit, f.Offset)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	return scanPacketRows(rows)
}

func (s *Store) CountPackets(ctx context.Context, taskID string, f PacketFilter) (int64, error) {
	where, args := buildPacketWhere(taskID, f)
	var n int64
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM packet_index WHERE `+where, args...).Scan(&n)
	return n, err
}

func (s *Store) GetPacket(ctx context.Context, taskID string, seq int64) (PacketRow, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT seq, ts_offset_us, src_ip, dst_ip, src_port, dst_port, proto, length, flow_id, file_offset
		 FROM packet_index WHERE task_id = ? AND seq = ?`, taskID, seq)
	var p PacketRow
	err := row.Scan(&p.Seq, &p.TsOffsetUs, &p.SrcIP, &p.DstIP, &p.SrcPort,
		&p.DstPort, &p.Proto, &p.Length, &p.FlowID, &p.FileOffset)
	if errors.Is(err, sql.ErrNoRows) {
		return PacketRow{}, ErrNotFound
	}
	return p, err
}

func (s *Store) GetPacketsBySeqs(ctx context.Context, taskID string, seqs []int64) ([]PacketRow, error) {
	if len(seqs) == 0 {
		return nil, nil
	}
	ph := make([]string, len(seqs))
	args := []any{taskID}
	for i, sq := range seqs {
		ph[i] = "?"
		args = append(args, sq)
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT seq, ts_offset_us, src_ip, dst_ip, src_port, dst_port, proto, length, flow_id, file_offset
		 FROM packet_index WHERE task_id = ? AND seq IN (`+strings.Join(ph, ",")+") ORDER BY seq", args...)
	if err != nil {
		return nil, err
	}
	return scanPacketRows(rows)
}
