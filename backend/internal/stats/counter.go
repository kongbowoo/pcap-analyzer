package stats

import "time"

type protoStat struct {
	Count int64
	Bytes int64
}

type Counter struct {
	start        time.Time
	proto        map[uint8]*protoStat
	Seq          int64
	Skipped      int64
	TotalPackets int64
	TotalBytes   int64
}

func NewCounter() *Counter {
	return &Counter{start: time.Now(), proto: make(map[uint8]*protoStat)}
}

func (c *Counter) NextSeq() int64 {
	seq := c.Seq
	c.Seq++
	return seq
}

func (c *Counter) AddPacket(protoNum uint8, length int32) {
	c.TotalPackets++
	c.TotalBytes += int64(length)
	st := c.proto[protoNum]
	if st == nil {
		st = &protoStat{}
		c.proto[protoNum] = st
	}
	st.Count++
	st.Bytes += int64(length)
}

func (c *Counter) AddSkipped() {
	c.Skipped++
}

func (c *Counter) ElapsedMs() int64 {
	return time.Since(c.start).Milliseconds()
}
