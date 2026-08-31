package pcap

import (
	"encoding/binary"
	"fmt"
	"io"
)

func detectByteOrder(f io.ReadSeeker) (binary.ByteOrder, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	var hdr [4]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return nil, ErrBadMagic
	}
	switch binary.BigEndian.Uint32(hdr[:]) {
	case magicLEus, magicLEns:
		return binary.LittleEndian, nil
	case magicBEus, magicBEns:
		return binary.BigEndian, nil
	}
	if _, err := f.Seek(12, io.SeekStart); err != nil {
		return nil, err
	}
	var bom [4]byte
	if _, err := io.ReadFull(f, bom[:]); err != nil {
		return nil, ErrBadMagic
	}
	switch binary.LittleEndian.Uint32(bom[:]) {
	case shbMagic:
		return binary.LittleEndian, nil
	case 0x4d3c2b1a:
		return binary.BigEndian, nil
	}
	return nil, ErrBadMagic
}

// ReadFrameAt 读取指定偏移处的原始帧数据。
// pcap 格式下 offset 指向记录头；pcapng 格式下 offset 指向帧数据起点。
func ReadFrameAt(f io.ReadSeeker, format Format, offset int64) ([]byte, uint32, error) {
	bo, err := detectByteOrder(f)
	if err != nil {
		return nil, 0, err
	}

	if format == FormatPcap {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return nil, 0, fmt.Errorf("seek: %w", err)
		}
		var rh [16]byte
		if _, err := io.ReadFull(f, rh[:]); err != nil {
			return nil, 0, fmt.Errorf("record header: %w", err)
		}
		capLen := bo.Uint32(rh[8:12])
		origLen := bo.Uint32(rh[12:16])
		if capLen == 0 || capLen > maxSnaplen {
			return nil, 0, ErrCorrupt
		}
		data := make([]byte, capLen)
		if _, err := io.ReadFull(f, data); err != nil {
			return nil, 0, fmt.Errorf("frame data: %w", err)
		}
		return data, origLen, nil
	}

	if _, err := f.Seek(offset-8, io.SeekStart); err != nil {
		return nil, 0, fmt.Errorf("seek: %w", err)
	}
	var pre [8]byte
	if _, err := io.ReadFull(f, pre[:]); err != nil {
		return nil, 0, fmt.Errorf("epb prefix: %w", err)
	}
	capLen := bo.Uint32(pre[0:4])
	origLen := bo.Uint32(pre[4:8])
	if capLen == 0 || capLen > maxSnaplen {
		return nil, 0, ErrCorrupt
	}
	data := make([]byte, capLen)
	if _, err := io.ReadFull(f, data); err != nil {
		return nil, 0, fmt.Errorf("frame data: %w", err)
	}
	return data, origLen, nil
}
