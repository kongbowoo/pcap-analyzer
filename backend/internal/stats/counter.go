package stats

type protoStat struct {
	Count int64
	Bytes int64
}

type Counter struct {
	TotalPackets int64
	TotalBytes   int64
	Skipped      int64
	proto        map[uint8]*protoStat
}

func NewCounter() *Counter {
	return &Counter{proto: make(map[uint8]*protoStat)}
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

func (c *Counter) ProtoDistribution() map[uint8]protoStat {
	out := make(map[uint8]protoStat, len(c.proto))
	for k, v := range c.proto {
		out[k] = *v
	}
	return out
}

func (c *Counter) Progress(ratio float64) float64 {
	if c.TotalPackets == 0 {
		return 0
	}
	return ratio
}
