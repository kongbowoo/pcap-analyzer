package proto

import (
	"encoding/binary"
	"strings"
)

type DNSInfo struct {
	// Encoded first-question name span (including terminator/pointer).
	QuestionNameLen    int
	QuestionTypeOffset int

	IsResponse bool
	ID         uint16
	QueryName  string
	QueryType  uint16
	QueryLen   int
	Answers    int
	QRCount    int
}

func parseDNS(b []byte) *DNSInfo {
	if len(b) < 12 {
		return nil
	}
	d := &DNSInfo{
		ID:      binary.BigEndian.Uint16(b[0:2]),
		IsResponse: b[2]&0x80 != 0,
		QRCount: int(binary.BigEndian.Uint16(b[10:12])),
	}
	qd := binary.BigEndian.Uint16(b[4:6])
	an := binary.BigEndian.Uint16(b[6:8])
	d.Answers = int(an)

	if qd >= 1 {
		name, rest, ok := decodeName(b, 12)
		if ok {
			d.QuestionNameLen = len(b) - len(rest) - 12
			d.QueryName = strings.ToLower(strings.TrimSuffix(name, "."))
			d.QueryLen = len(d.QueryName)
			if len(rest) >= 4 {
				d.QuestionTypeOffset = len(b) - len(rest)
				d.QueryType = binary.BigEndian.Uint16(rest[0:2])
			}
		}
	}
	return d
}

func decodeName(msg []byte, offset int) (string, []byte, bool) {
	var sb strings.Builder
	jumps := 0
	pos := offset
	endPos := -1
	for {
		if jumps > 8 || pos >= len(msg) {
			return "", nil, false
		}
		l := int(msg[pos])
		if l == 0 {
			if endPos < 0 {
				endPos = pos + 1
			}
			break
		}
		if l&0xc0 == 0xc0 {
			if pos+1 >= len(msg) {
				return "", nil, false
			}
			ptr := (l&0x3f)<<8 | int(msg[pos+1])
			if ptr >= pos {
				return "", nil, false
			}
			if endPos < 0 {
				endPos = pos + 2
			}
			pos = ptr
			jumps++
			continue
		}
		if pos+1+l > len(msg) {
			return "", nil, false
		}
		if sb.Len() > 0 {
			sb.WriteByte('.')
		}
		sb.Write(msg[pos+1 : pos+1+l])
		pos += 1 + l
	}
	if endPos < 0 || endPos > len(msg) {
		return "", nil, false
	}
	return sb.String(), msg[endPos:], true
}
