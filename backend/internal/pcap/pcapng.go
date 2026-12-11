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

type pcapngInterface struct {
	linkType   uint32
	snaplen    uint32
	resolution int64
}

func pcapngByteOrder(bom []byte) binary.ByteOrder {
	switch binary.LittleEndian.Uint32(bom) {
	case shbMagic:
		return binary.LittleEndian
	case 0x4d3c2b1a:
		return binary.BigEndian
	default:
		return nil
	}
}

// readPcapngSectionHeader reads the section header after its block type.
func readPcapngSectionHeader(rd io.Reader) (binary.ByteOrder, int64, error) {
	var head [8]byte
	if _, err := io.ReadFull(rd, head[:]); err != nil {
		return nil, 0, ErrBadMagic
	}
	consumed := 12
	minLen := uint32(28)
	bo := pcapngByteOrder(head[4:8])
	if bo == nil {
		// Older capture fixtures placed an extra word before the byte-order magic.
		var bom [4]byte
		if _, err := io.ReadFull(rd, bom[:]); err != nil {
			return nil, 0, ErrBadMagic
		}
		bo = pcapngByteOrder(bom[:])
		consumed += 4
		minLen = 24
	}
	if bo == nil {
		return nil, 0, ErrBadMagic
	}
	blockLen := bo.Uint32(head[:4])
	if blockLen < minLen || blockLen > maxBlockLen {
		return nil, 0, ErrBadMagic
	}
	rest := make([]byte, int(blockLen)-consumed)
	if _, err := io.ReadFull(rd, rest); err != nil {
		return nil, 0, ErrBadMagic
	}
	if bo.Uint32(rest[len(rest)-4:]) != blockLen {
		return nil, 0, ErrBadMagic
	}
	return bo, int64(blockLen), nil
}

func (r *Reader) initPcapng() error {
	bo, length, err := readPcapngSectionHeader(r.br)
	if err != nil {
		return err
	}
	r.format = FormatPcapng
	r.buf = make([]byte, maxSnaplen)
	r.bo = bo
	r.pos = length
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
	iface := pcapngInterface{
		linkType:   uint32(r.bo.Uint16(body[0:2])),
		snaplen:    r.bo.Uint32(body[4:8]),
		resolution: 1000000,
	}
	if iface.snaplen == 0 || iface.snaplen > maxSnaplen {
		iface.snaplen = maxSnaplen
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
				iface.resolution = 1 << pow
			} else {
				pow := v
				if pow > 9 {
					pow = 9
				}
				iface.resolution = 1
				for i := 0; i < pow; i++ {
					iface.resolution *= 10
				}
			}
		}
		opt = opt[4+padded:]
	}
	r.interfaces = append(r.interfaces, iface)
	if len(r.interfaces) == 1 {
		r.linkType = iface.linkType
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
	interfaceID := r.bo.Uint32(body[:4])
	if uint64(interfaceID) >= uint64(len(r.interfaces)) {
		return nil, ErrCorrupt
	}
	iface := r.interfaces[interfaceID]
	tsRaw := uint64(r.bo.Uint32(body[4:8]))<<32 | uint64(r.bo.Uint32(body[8:12]))
	capLen := r.bo.Uint32(body[12:16])
	origLen := r.bo.Uint32(body[16:20])
	if capLen == 0 || capLen > iface.snaplen || int(capLen) > len(body)-20 {
		return nil, ErrCorrupt
	}
	recOff := r.pos - int64(len(body)) - 12 + 28
	data := r.buf[:capLen]
	copy(data, body[20:20+capLen])
	return &Packet{
		Data:       data,
		TsOffsetUs: r.tsToOffsetPcapng(tsRaw, iface.resolution),
		FileOffset: recOff,
		OrigLen:    origLen,
		Truncated:  origLen > capLen,
	}, nil
}

func (r *Reader) parseSPB(body []byte) (*Packet, error) {
	if len(body) < 4 || len(r.interfaces) == 0 {
		return nil, ErrCorrupt
	}
	iface := r.interfaces[0]
	origLen := r.bo.Uint32(body[0:4])
	capLen := min(origLen, iface.snaplen)
	if uint32(len(body)-4) != (capLen+3)&^3 {
		return nil, ErrCorrupt
	}
	recOff := r.pos - int64(len(body)) - 12 + 16
	data := r.buf[:capLen]
	copy(data, body[4:4+capLen])
	return &Packet{
		Data:       data,
		TsOffsetUs: r.tsToOffsetPcapng(0, iface.resolution),
		FileOffset: recOff,
		OrigLen:    origLen,
		Truncated:  origLen > capLen,
	}, nil
}

func (r *Reader) tsToOffsetPcapng(raw uint64, res int64) int64 {
	sec := int64(raw / uint64(res))
	frac := int64(raw % uint64(res))
	ns := sec*1e9 + frac*1e9/res
	if !r.firstTsSet {
		r.firstTsSet = true
		r.firstTsNs = ns
	}
	return (ns - r.firstTsNs) / 1000
}
