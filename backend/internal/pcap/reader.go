package pcap

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
)

const (
	magicLEus = 0xa1b2c3d4
	magicLEns = 0xa1b23c4d
	magicBEus = 0xd4c3b2a1
	magicBEns = 0x4d3cb2a1
	shbMagic  = 0x1a2b3c4d

	maxSnaplen = 4 << 20
	maxBlockLen = 8 << 20
)

var (
	ErrBadMagic = errors.New("pcap: unknown file magic")
	ErrCorrupt  = errors.New("pcap: corrupt record")
)

type Format int

const (
	FormatPcap Format = iota
	FormatPcapng
)

type Packet struct {
	Data       []byte
	TsOffsetUs int64
	FileOffset int64
	OrigLen    uint32
	Truncated  bool
}

type Reader struct {
	br         *bufio.Reader
	format     Format
	bo         binary.ByteOrder
	nsScale    bool
	linkType   uint32
	snaplen    uint32
	buf        []byte
	pos        int64
	firstTsSet bool
	firstTsNs  int64
	ifResol    int64
}

func NewReader(r io.Reader) (*Reader, error) {
	br := bufio.NewReaderSize(r, 1<<20)
	hdr := make([]byte, 24)
	if _, err := io.ReadFull(br, hdr[:4]); err != nil {
		return nil, ErrBadMagic
	}
	m := binary.BigEndian.Uint32(hdr[:4])
	rd := &Reader{br: br, ifResol: 1000000}
	switch m {
	case magicLEus:
		rd.bo, rd.nsScale, rd.format = binary.LittleEndian, false, FormatPcap
	case magicLEns:
		rd.bo, rd.nsScale, rd.format = binary.LittleEndian, true, FormatPcap
	case magicBEus:
		rd.bo, rd.nsScale, rd.format = binary.BigEndian, false, FormatPcap
	case magicBEns:
		rd.bo, rd.nsScale, rd.format = binary.BigEndian, true, FormatPcap
	default:
		if m == 0x0a0d0d0a {
			rd.pos = 4
			if err := rd.initPcapng(); err != nil {
				return nil, err
			}
			return rd, nil
		}
		return nil, ErrBadMagic
	}
	rd.pos = 4
	if _, err := io.ReadFull(br, hdr[4:]); err != nil {
		return nil, ErrBadMagic
	}
	rd.pos += 20
	rd.snaplen = rd.bo.Uint32(hdr[16:20])
	rd.linkType = rd.bo.Uint32(hdr[20:24])
	if rd.snaplen == 0 || rd.snaplen > maxSnaplen {
		rd.snaplen = maxSnaplen
	}
	rd.buf = make([]byte, rd.snaplen)
	return rd, nil
}

func (r *Reader) Format() Format   { return r.format }
func (r *Reader) LinkType() uint32 { return r.linkType }
func (r *Reader) Pos() int64       { return r.pos }

func (r *Reader) Next() (*Packet, error) {
	if r.format == FormatPcapng {
		return r.nextPcapng()
	}

	var rh [16]byte
	n, err := io.ReadFull(r.br, rh[:])
	if n == 0 && err == io.EOF {
		return nil, nil
	}
	if err != nil {
		return nil, ErrCorrupt
	}
	recOff := r.pos
	r.pos += 16

	tsSec := uint64(r.bo.Uint32(rh[0:4]))
	tsFrac := uint64(r.bo.Uint32(rh[4:8]))
	capLen := r.bo.Uint32(rh[8:12])
	origLen := r.bo.Uint32(rh[12:16])

	if capLen == 0 || capLen > r.snaplen {
		return nil, ErrCorrupt
	}
	data := r.buf[:capLen]
	if _, err := io.ReadFull(r.br, data); err != nil {
		return nil, ErrCorrupt
	}
	r.pos += int64(capLen)

	return &Packet{
		Data:       data,
		TsOffsetUs: r.tsToOffsetUs(tsSec, tsFrac, r.nsScale),
		FileOffset: recOff,
		OrigLen:    origLen,
		Truncated:  origLen > capLen,
	}, nil
}

func (r *Reader) tsToOffsetUs(sec, frac uint64, nsScale bool) int64 {
	var ns int64
	if nsScale {
		ns = int64(sec)*1e9 + int64(frac)
	} else {
		ns = int64(sec)*1e9 + int64(frac)*1000
	}
	if !r.firstTsSet {
		r.firstTsSet = true
		r.firstTsNs = ns
	}
	return (ns - r.firstTsNs) / 1000
}
