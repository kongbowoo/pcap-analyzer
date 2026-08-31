package pcap

import (
	"encoding/binary"
	"io"
)

const (
	blockSHB = 0x0a0d0d0a
	blockIDB = 0x00000001
	blockEPB = 0x00000006
	blockSPB = 0x00000003

	optIfTsresol = 9
)

func (r *Reader) initPcapng() error {
	r.format = FormatPcapng
	r.snaplen = maxSnaplen
	r.buf = make([]byte, maxSnaplen)

	var head [12]byte
	if _, err := io.ReadFull(r.br, head[:]); err != nil {
		return ErrBadMagic
	}
	r.pos += 12
	switch bom := binary.LittleEndian.Uint32(head[8:12]); bom {
	case shbMagic:
		r.bo = binary.LittleEndian
	case 0x4d3c2b1a:
		r.bo = binary.BigEndian
	default:
		return ErrBadMagic
	}
	blockLen := r.bo.Uint32(head[0:4])
	if blockLen < 20 || blockLen > maxBlockLen {
		return ErrBadMagic
	}
	rest := make([]byte, int(blockLen)-16)
	if _, err := io.ReadFull(r.br, rest); err != nil {
		return ErrBadMagic
	}
	r.pos += int64(len(rest))
	if n := len(rest); n < 4 || r.bo.Uint32(rest[n-4:n]) != blockLen {
		return ErrBadMagic
	}
	return nil
}

func (r *Reader) readBlock() (uint32, []byte, error) {
	var bh [8]byte
	n, err := io.ReadFull(r.br, bh[:])
	if n == 0 && err == io.EOF {
		return 0, nil, io.EOF
	}
	if err != nil {
		return 0, nil, ErrCorrupt
	}
	r.pos += 8
	typ := r.bo.Uint32(bh[0:4])
	blockLen := r.bo.Uint32(bh[4:8])
	if blockLen < 12 || blockLen > maxBlockLen {
		return 0, nil, ErrCorrupt
	}
	bodyLen := int(blockLen) - 12
	body := make([]byte, bodyLen)
	if _, err := io.ReadFull(r.br, body); err != nil {
		return 0, nil, ErrCorrupt
	}
	var trailer [4]byte
	if _, err := io.ReadFull(r.br, trailer[:]); err != nil {
		return 0, nil, ErrCorrupt
	}
	if r.bo.Uint32(trailer[:]) != blockLen {
		return 0, nil, ErrCorrupt
	}
	r.pos += int64(bodyLen) + 4
	return typ, body, nil
}

func (r *Reader) parseIDB(body []byte) error {
	if len(body) < 8 {
		return ErrBadMagic
	}
	r.linkType = uint32(r.bo.Uint16(body[0:2]))
	snap := r.bo.Uint32(body[4:8])
	if snap != 0 && snap < maxSnaplen {
		r.snaplen = snap
	}

	opt := body[8:]
	for len(opt) >= 4 {
		code := r.bo.Uint16(opt[0:2])
		valLen := int(r.bo.Uint16(opt[2:4]))
		if code == 0 {
			break
		}
		padded := (valLen + 3) &^ 3
		if len(opt) < 4+padded {
			break
		}
		if code == optIfTsresol && valLen >= 1 {
			v := int(opt[4])
			if v&0x80 != 0 {
				pow := v & 0x7f
				if pow > 12 {
					pow = 12
				}
				r.ifResol = 1 << pow
			} else {
				pow := v
				if pow > 9 {
					pow = 9
				}
				r.ifResol = 1
				for i := 0; i < pow; i++ {
					r.ifResol *= 10
				}
			}
		}
		opt = opt[4+padded:]
	}
	return nil
}

func (r *Reader) nextPcapng() (*Packet, error) {
	for {
		typ, body, err := r.readBlock()
		if err == io.EOF {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		switch typ {
		case blockEPB:
			return r.parseEPB(body)
		case blockSPB:
			return r.parseSPB(body)
		case blockIDB:
			if err := r.parseIDB(body); err != nil {
				return nil, err
			}
		}
	}
}

func (r *Reader) parseEPB(body []byte) (*Packet, error) {
	if len(body) < 20 {
		return nil, ErrCorrupt
	}
	tsRaw := uint64(r.bo.Uint32(body[4:8]))<<32 | uint64(r.bo.Uint32(body[8:12]))
	capLen := r.bo.Uint32(body[12:16])
	origLen := r.bo.Uint32(body[16:20])
	if capLen == 0 || capLen > r.snaplen || int(capLen) > len(body)-20 {
		return nil, ErrCorrupt
	}
	recOff := r.pos - int64(len(body)) - 12 + 28
	data := r.buf[:capLen]
	copy(data, body[20:20+capLen])
	return &Packet{
		Data:       data,
		TsOffsetUs: r.tsToOffsetPcapng(tsRaw),
		FileOffset: recOff,
		OrigLen:    origLen,
		Truncated:  origLen > capLen,
	}, nil
}

func (r *Reader) parseSPB(body []byte) (*Packet, error) {
	if len(body) < 4 {
		return nil, ErrCorrupt
	}
	origLen := r.bo.Uint32(body[0:4])
	capLen := uint32(len(body) - 4)
	if capLen > r.snaplen {
		return nil, ErrCorrupt
	}
	recOff := r.pos - int64(len(body)) - 12 + 16
	data := r.buf[:capLen]
	copy(data, body[4:4+capLen])
	return &Packet{
		Data:       data,
		TsOffsetUs: r.tsToOffsetPcapng(0),
		FileOffset: recOff,
		OrigLen:    origLen,
		Truncated:  origLen > capLen,
	}, nil
}

func (r *Reader) tsToOffsetPcapng(raw uint64) int64 {
	res := r.ifResol
	sec := int64(raw / uint64(res))
	frac := int64(raw % uint64(res))
	ns := sec*1e9 + frac*1e9/res
	if !r.firstTsSet {
		r.firstTsSet = true
		r.firstTsNs = ns
	}
	return (ns - r.firstTsNs) / 1000
}
