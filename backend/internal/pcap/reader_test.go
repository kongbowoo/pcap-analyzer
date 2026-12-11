package pcap

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

func buildPcap(t *testing.T, byteOrder binary.ByteOrder, ns bool, pktLens []int, truncateTail int) []byte {
	t.Helper()
	magic := uint32(magicLEus)
	if byteOrder == binary.BigEndian {
		magic = magicBEus
	}
	if ns {
		if byteOrder == binary.BigEndian {
			magic = magicBEns
		} else {
			magic = magicLEns
		}
	}
	var buf bytes.Buffer
	binary.Write(&buf, binary.BigEndian, magic)
	hdr := make([]byte, 20)
	byteOrder.PutUint16(hdr[0:2], 2)
	byteOrder.PutUint16(hdr[2:4], 4)
	byteOrder.PutUint32(hdr[12:16], 65535)
	byteOrder.PutUint32(hdr[16:20], 1)
	buf.Write(hdr)

	for i, l := range pktLens {
		var rh [16]byte
		byteOrder.PutUint32(rh[0:4], 1000)
		byteOrder.PutUint32(rh[4:8], uint32(i*1000))
		byteOrder.PutUint32(rh[8:12], uint32(l))
		byteOrder.PutUint32(rh[12:16], uint32(l))
		buf.Write(rh[:])
		data := make([]byte, l)
		for j := range data {
			data[j] = byte(i*7 + j)
		}
		buf.Write(data)
	}
	out := buf.Bytes()
	if truncateTail > 0 {
		out = out[:len(out)-truncateTail]
	}
	return out
}

func TestPcapReaderLittleEndian(t *testing.T) {
	raw := buildPcap(t, binary.LittleEndian, false, []int{60, 100, 40}, 0)
	r, err := NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("new reader: %v", err)
	}
	if r.Format() != FormatPcap || r.LinkType() != 1 {
		t.Fatalf("unexpected header: format=%d linktype=%d", r.Format(), r.LinkType())
	}

	wantLens := []int{60, 100, 40}
	wantOffset := []int64{24, 24 + 16 + 60, 24 + 16 + 60 + 16 + 100}
	for i, wl := range wantLens {
		p, err := r.Next()
		if err != nil {
			t.Fatalf("packet %d: %v", i, err)
		}
		if len(p.Data) != wl || p.OrigLen != uint32(wl) {
			t.Fatalf("packet %d: len=%d want=%d", i, len(p.Data), wl)
		}
		if p.FileOffset != wantOffset[i] {
			t.Fatalf("packet %d: offset=%d want=%d", i, p.FileOffset, wantOffset[i])
		}
		if p.TsOffsetUs != int64(i)*1000 {
			t.Fatalf("packet %d: ts offset=%d want=%d", i, p.TsOffsetUs, int64(i)*1000)
		}
		if p.Truncated {
			t.Fatalf("packet %d: unexpected truncated flag", i)
		}
	}
	if p, err := r.Next(); p != nil || err != nil {
		t.Fatalf("expected clean EOF, got %v %v", p, err)
	}
}

func TestPcapReaderBigEndianNano(t *testing.T) {
	raw := buildPcap(t, binary.BigEndian, true, []int{50, 50}, 0)
	r, err := NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("new reader: %v", err)
	}
	p0, _ := r.Next()
	p1, _ := r.Next()
	if p0.TsOffsetUs != 0 || p1.TsOffsetUs != 1 {
		t.Fatalf("ns ts offsets: %d %d (1000ns delta should be 1us)", p0.TsOffsetUs, p1.TsOffsetUs)
	}
}

func TestPcapTruncatedTail(t *testing.T) {
	raw := buildPcap(t, binary.LittleEndian, false, []int{60, 100}, 30)
	r, err := NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if p, err := r.Next(); err != nil || p == nil {
		t.Fatalf("first packet should parse: %v", err)
	}
	if _, err := r.Next(); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("expected ErrCorrupt on truncated tail, got %v", err)
	}
}

func TestPcapBadCaplen(t *testing.T) {
	raw := buildPcap(t, binary.LittleEndian, false, []int{60}, 0)
	binary.LittleEndian.PutUint32(raw[24+8:24+12], 99999999)
	r, err := NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Next(); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("expected ErrCorrupt on bad caplen, got %v", err)
	}
}

func TestBadMagic(t *testing.T) {
	if _, err := NewReader(bytes.NewReader([]byte("not a pcap file at all"))); !errors.Is(err, ErrBadMagic) {
		t.Fatalf("expected ErrBadMagic, got %v", err)
	}
	if _, err := NewReader(bytes.NewReader(nil)); !errors.Is(err, ErrBadMagic) {
		t.Fatalf("expected ErrBadMagic on empty, got %v", err)
	}
}

func buildPcapng(t *testing.T, byteOrder binary.ByteOrder, tsresol int, epbs [][]byte, tsTicks []uint64) ([]byte, []int64) {
	t.Helper()
	put := func(b []byte, off int, v uint32) { byteOrder.PutUint32(b[off:off+4], v) }
	var buf bytes.Buffer
	var offsets []int64

	shbBody := make([]byte, 12)
	byteOrder.PutUint32(shbBody[4:8], shbMagic)
	byteOrder.PutUint16(shbBody[8:10], 1)
	byteOrder.PutUint16(shbBody[10:12], 0)
	writeBlock := func(typ uint32, body []byte) {
		block := make([]byte, 12+len(body))
		put(block, 0, typ)
		put(block, 4, uint32(len(block)))
		copy(block[8:], body)
		put(block, len(block)-4, uint32(len(block)))
		buf.Write(block)
	}
	writeBlock(blockSHB, shbBody)

	idbBody := make([]byte, 8)
	byteOrder.PutUint16(idbBody[0:2], 1)
	byteOrder.PutUint32(idbBody[4:8], 65535)
	if tsresol > 0 {
		opt := make([]byte, 8)
		byteOrder.PutUint16(opt[0:2], optIfTsresol)
		byteOrder.PutUint16(opt[2:4], 1)
		opt[4] = byte(tsresol)
		idbBody = append(idbBody, opt...)
	}
	writeBlock(blockIDB, idbBody)

	for i, data := range epbs {
		epb := make([]byte, 20)
		put(epb, 0, 0)
		ts := uint64(0)
		if i < len(tsTicks) {
			ts = tsTicks[i]
		}
		put(epb, 4, uint32(ts>>32))
		put(epb, 8, uint32(ts&0xffffffff))
		put(epb, 12, uint32(len(data)))
		put(epb, 16, uint32(len(data)))
		body := append(epb, data...)
		for len(body)%4 != 0 {
			body = append(body, 0)
		}
		offsets = append(offsets, int64(buf.Len())+28)
		writeBlock(blockEPB, body)
	}
	return buf.Bytes(), offsets
}

func TestPcapngMultipleInterfaces(t *testing.T) {
	bo := binary.LittleEndian
	first, offsets := buildPcapng(t, bo, 9, [][]byte{make([]byte, 64)}, []uint64{1000000000})
	second, _ := buildPcapng(t, bo, 0, [][]byte{make([]byte, 16)}, []uint64{1001000})
	// Replace the legacy fixture header with a standard section header.
	header := make([]byte, 28)
	bo.PutUint32(header[:4], blockSHB)
	bo.PutUint32(header[4:8], uint32(len(header)))
	bo.PutUint32(header[8:12], shbMagic)
	bo.PutUint16(header[12:14], 1)
	bo.PutUint64(header[16:24], ^uint64(0))
	bo.PutUint32(header[24:], uint32(len(header)))

	const legacyHeaderLen = 24
	firstPacket := int(offsets[0]) - 28
	secondIDB := second[legacyHeaderLen : legacyHeaderLen+20]
	bo.PutUint32(secondIDB[12:16], 16)
	secondPacket := second[legacyHeaderLen+20:]
	bo.PutUint32(secondPacket[8:12], 1)

	raw := append(header, first[legacyHeaderLen:firstPacket]...)
	raw = append(raw, secondIDB...)
	raw = append(raw, first[firstPacket:]...)
	raw = append(raw, secondPacket...)

	r, err := NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []struct {
		length int
		offset int64
	}{{64, 0}, {16, 1000}} {
		pkt, err := r.Next()
		if err != nil || pkt == nil {
			t.Fatalf("Next() = %v, %v", pkt, err)
		}
		if len(pkt.Data) != want.length || pkt.TsOffsetUs != want.offset {
			t.Fatalf("length = %d, timestamp = %d, want %+v", len(pkt.Data), pkt.TsOffsetUs, want)
		}
		frame, _, err := ReadFrameAt(bytes.NewReader(raw), FormatPcapng, pkt.FileOffset)
		if err != nil || !bytes.Equal(frame, pkt.Data) {
			t.Fatalf("ReadFrameAt() length = %d, err = %v", len(frame), err)
		}
	}
}

func TestPcapngReader(t *testing.T) {
	pkts := [][]byte{make([]byte, 64), make([]byte, 100), make([]byte, 10)}
	ticks := []uint64{0, 1000, 2000}
	raw, offsets := buildPcapng(t, binary.LittleEndian, 0, pkts, ticks)
	r, err := NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("new pcapng reader: %v", err)
	}
	if r.Format() != FormatPcapng {
		t.Fatalf("expected pcapng format, got %d", r.Format())
	}
	wantLens := []int{64, 100, 10}
	for i := range pkts {
		p, err := r.Next()
		if err != nil {
			t.Fatalf("epb %d: %v", i, err)
		}
		if len(p.Data) != wantLens[i] {
			t.Fatalf("epb %d: len=%d want=%d", i, len(p.Data), wantLens[i])
		}
		if p.FileOffset != offsets[i] {
			t.Fatalf("epb %d: offset=%d want=%d", i, p.FileOffset, offsets[i])
		}
		if p.TsOffsetUs != int64(ticks[i]) {
			t.Fatalf("epb %d: ts=%d want=%d", i, p.TsOffsetUs, ticks[i])
		}
	}
	if p, err := r.Next(); p != nil || err != nil {
		t.Fatalf("expected clean EOF, got %v %v", p, err)
	}
}

func TestPcapngTsresolNano(t *testing.T) {
	raw, _ := buildPcapng(t, binary.BigEndian, 9, [][]byte{make([]byte, 10), make([]byte, 10)}, []uint64{0, 1000000})
	r, err := NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	p0, _ := r.Next()
	p1, _ := r.Next()
	if p0.TsOffsetUs != 0 || p1.TsOffsetUs != 1000 {
		t.Fatalf("ns tsresol: %d %d (1000000ns delta should be 1000us)", p0.TsOffsetUs, p1.TsOffsetUs)
	}
}

func TestPcapngBadBlockLen(t *testing.T) {
	raw, _ := buildPcapng(t, binary.LittleEndian, 0, [][]byte{make([]byte, 10)}, nil)
	binary.LittleEndian.PutUint32(raw[4:8], 0xffffffff)
	if _, err := NewReader(bytes.NewReader(raw)); !errors.Is(err, ErrBadMagic) {
		t.Fatalf("expected ErrBadMagic on bad block len, got %v", err)
	}
}

func TestPropertyTotalCount(t *testing.T) {
	// design.md P1: parsed + skipped(=ErrCorrupt 终止时未读) 与构造包数的关系
	// 正常文件: parsed == 构造数, skipped == 0
	for _, n := range []int{0, 1, 2, 10, 1000} {
		lens := make([]int, n)
		for i := range lens {
			lens[i] = 14 + (i % 100)
		}
		raw := buildPcap(t, binary.LittleEndian, false, lens, 0)
		r, err := NewReader(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("n=%d: %v", n, err)
		}
		parsed := 0
		for {
			p, err := r.Next()
			if err != nil {
				t.Fatalf("n=%d: unexpected error at %d: %v", n, parsed, err)
			}
			if p == nil {
				break
			}
			parsed++
		}
		if parsed != n {
			t.Fatalf("n=%d: parsed=%d", n, parsed)
		}
	}
}

func TestPacketDataReuse(t *testing.T) {
	raw := buildPcap(t, binary.LittleEndian, false, []int{16, 16, 16}, 0)
	r, err := NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	p0, _ := r.Next()
	p1, _ := r.Next()
	if p0 == nil || p1 == nil {
		t.Fatal("expected two packets")
	}
	if &p0.Data[0] != &p1.Data[0] {
		t.Fatal("expected internal buffer reuse across Next calls")
	}
	want := make([]byte, 16)
	for j := range want {
		want[j] = byte(1*7 + j)
	}
	if !bytes.Equal(p1.Data, want) {
		t.Fatalf("p1 data corrupted: %v", p1.Data)
	}
}

var _ = io.EOF
