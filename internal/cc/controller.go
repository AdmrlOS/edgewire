package cc

import (
	"sync/atomic"
	"time"

	quic "github.com/AdmrlOS/quic-go"
)

type ackedPacket struct {
	PacketNumber, BytesAcked int64
	ReceivedTime             time.Time
}
type lostPacket struct{ PacketNumber, BytesLost int64 }

// Estimate publishes the serialized controller model without reading its RTT
// provider from application goroutines. Rates are bytes per second.
type Estimate struct {
	bandwidth  atomic.Int64
	pacing     atomic.Uint64
	queueDelay atomic.Int64
	sampled    atomic.Bool
	largeACKs  atomic.Uint64
}

func (e *Estimate) AvailableBandwidth() (int64, bool) {
	if !e.sampled.Load() {
		return 0, false
	}
	rate := e.bandwidth.Load()
	if pace := e.pacing.Load(); pace > 0 {
		rate = min(rate, int64(pace))
	}
	// Reserve 10% for QUIC framing and control traffic.
	return rate * 9 / 10, rate > 0
}
func (e *Estimate) PacingRate() uint64 { return e.pacing.Load() }
func (e *Estimate) Factory(rtt quic.CongestionRTTStats, mtu int64) quic.CongestionController {
	b := NewBbrSender(DefaultClock{}, mtu, ProfileStandard)
	b.SetRTTStatsProvider(rtt)
	return &controller{bbrSender: b, estimate: e, rtt: rtt}
}

type controller struct {
	*bbrSender
	estimate *Estimate
	rtt      quic.CongestionRTTStats
}

var _ quic.CongestionController = (*controller)(nil)

func (c *controller) publish() {
	c.estimate.queueDelay.Store(int64(max(0, c.rtt.SmoothedRTT()-c.rtt.MinRTT())))
	c.estimate.bandwidth.Store(int64(c.bandwidthEstimate()) / 8)
	c.estimate.pacing.Store(c.PacingRate())
}
func (c *controller) OnPacketAcked(n, bytes, flight int64, at time.Time) {
	if bytes >= 256 {
		if c.estimate.largeACKs.Add(1) >= 128 {
			c.estimate.sampled.Store(true)
		}
	}
	c.OnCongestionEventEx(flight, at, []ackedPacket{{PacketNumber: n, BytesAcked: bytes, ReceivedTime: at}}, nil)
	c.publish()
}
func (c *controller) OnCongestionEvent(n, bytes, flight int64) {
	c.OnCongestionEventEx(flight, c.clock.Now(), nil, []lostPacket{{PacketNumber: n, BytesLost: bytes}})
	c.publish()
}
func (c *controller) OnSpuriousLoss(int64) {}
func (c *controller) OnAppLimited(int64)   { c.sampler.OnAppLimited() }
func (c *controller) PacingRate() uint64 {
	rate := c.bbrSender.PacingRate()
	// Startup's monotone rate can outlive its app-limited bandwidth samples.
	// Preserve bounded probing, but never pace at an obsolete startup maximum.
	if estimate := c.bandwidthEstimate(); estimate > 0 && c.estimate.sampled.Load() {
		rate = min(rate, estimate*5/4)
	}
	return uint64(max(1, rate/8))
}

// AdmissionRate probes conservatively and drains excess queue delay before
// handing bulk and deadline payload to QUIC. QUIC retains its own BBR pacer.
func (e *Estimate) AdmissionRate() int64 {
	if !e.sampled.Load() {
		return 0
	}
	rate := e.bandwidth.Load()
	if rate <= 0 {
		return 0
	}
	if time.Duration(e.queueDelay.Load()) > 10*time.Millisecond {
		return rate * 8 / 10
	}
	return min(rate*11/10, int64(e.pacing.Load()))
}
