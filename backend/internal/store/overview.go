package store

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"strconv"
)

const overviewBucketCount = 64

func ipToString(b []byte) string {
	if len(b) == 4 || len(b) == 16 {
		return net.IP(b).String()
	}
	return ""
}

func (s *Store) GetOverview(ctx context.Context, taskID string) (Overview, error) {
	var ov Overview
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*), COALESCE(SUM(length),0), COALESCE(MIN(ts_offset_us),0), COALESCE(MAX(ts_offset_us),0)
		 FROM packet_index WHERE task_id = ?`, taskID).
		Scan(&ov.PacketTotal, &ov.ByteTotal, &ov.FirstTsUs, &ov.LastTsUs)
	if errors.Is(err, sql.ErrNoRows) {
		return Overview{}, ErrNotFound
	}
	if err != nil {
		return Overview{}, err
	}
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM flows WHERE task_id = ?`, taskID).Scan(&ov.FlowCount); err != nil {
		return Overview{}, err
	}

	protoNames := map[uint8]string{
		1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6",
	}
	pRows, err := s.db.QueryContext(ctx,
		`SELECT proto, COUNT(*), COALESCE(SUM(length),0) FROM packet_index
		 WHERE task_id = ? GROUP BY proto ORDER BY COUNT(*) DESC`, taskID)
	if err != nil {
		return Overview{}, err
	}
	for pRows.Next() {
		var pc ProtoCount
		if err := pRows.Scan(&pc.Proto, &pc.Count, &pc.Bytes); err != nil {
			pRows.Close()
			return Overview{}, err
		}
		pc.Name = protoNames[pc.Proto]
		if pc.Name == "" {
			pc.Name = "Proto-" + strconv.Itoa(int(pc.Proto))
		}
		ov.ProtoDist = append(ov.ProtoDist, pc)
	}
	pRows.Close()

	if ov.PacketTotal > 0 && ov.LastTsUs > ov.FirstTsUs {
		span := ov.LastTsUs - ov.FirstTsUs
		bucketUs := span/overviewBucketCount + 1
		bRows, err := s.db.QueryContext(ctx,
			`SELECT (ts_offset_us - ?) / ?, COUNT(*), COALESCE(SUM(length),0)
			 FROM packet_index WHERE task_id = ? GROUP BY 1 ORDER BY 1`,
			ov.FirstTsUs, bucketUs, taskID)
		if err != nil {
			return Overview{}, err
		}
		for bRows.Next() {
			var idx, cnt, bytes int64
			if err := bRows.Scan(&idx, &cnt, &bytes); err != nil {
				bRows.Close()
				return Overview{}, err
			}
			ov.TimeBuckets = append(ov.TimeBuckets, TimeBucket{
				BucketUs: ov.FirstTsUs + idx*bucketUs,
				Count:    cnt,
				Bytes:    bytes,
			})
		}
		bRows.Close()
	}

	if ov.FlowCount > 0 {
		fRows, err := s.db.QueryContext(ctx,
			`SELECT flow_id, key_hash, src_ip, dst_ip, src_port, dst_port, proto, pkt_count, byte_count, first_ts, last_ts
			 FROM flows WHERE task_id = ? ORDER BY byte_count DESC LIMIT 10`, taskID)
		if err != nil {
			return Overview{}, err
		}
		for fRows.Next() {
			var f FlowRow
			if err := fRows.Scan(&f.FlowID, &f.KeyHash, &f.SrcIP, &f.DstIP, &f.SrcPort,
				&f.DstPort, &f.Proto, &f.PktCount, &f.ByteCount, &f.FirstTsUs, &f.LastTsUs); err != nil {
				fRows.Close()
				return Overview{}, err
			}
			ov.TopFlows = append(ov.TopFlows, f)
		}
		fRows.Close()
	}

	if ov.TopSrcs, err = s.topEndpoints(ctx, taskID, "src_ip"); err != nil {
		return Overview{}, err
	}
	if ov.TopDsts, err = s.topEndpoints(ctx, taskID, "dst_ip"); err != nil {
		return Overview{}, err
	}
	return ov, nil
}

func (s *Store) topEndpoints(ctx context.Context, taskID, col string) ([]EndpointCount, error) {
	q := `SELECT hex(` + col + `), COUNT(*), COALESCE(SUM(length),0)
	      FROM packet_index WHERE task_id = ? GROUP BY ` + col + ` ORDER BY COUNT(*) DESC LIMIT 10`
	rows, err := s.db.QueryContext(ctx, q, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EndpointCount
	for rows.Next() {
		var e EndpointCount
		var hexIP string
		if err := rows.Scan(&hexIP, &e.Count, &e.Bytes); err != nil {
			return nil, err
		}
		e.Endpoint = ipToString(hexToBytes(hexIP))
		out = append(out, e)
	}
	return out, rows.Err()
}

func hexToBytes(s string) []byte {
	if len(s)%2 != 0 {
		return nil
	}
	out := make([]byte, len(s)/2)
	for i := range out {
		v, err := strconv.ParseUint(s[i*2:i*2+2], 16, 8)
		if err != nil {
			return nil
		}
		out[i] = byte(v)
	}
	return out
}
