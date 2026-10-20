package testkit

import (
	"fmt"
	"math/rand"
	"sync"
	"time"
)

// LossModel is a two-state Gilbert-Elliott erasure channel (bad drops all,
// good drops none). MeanBurst=1 uses independent Bernoulli erasures.
type LossModel struct {
	mu              sync.Mutex
	rng             *rand.Rand
	p, enter, leave float64
	bad             bool
	random          bool
}

func NewLossModel(p, meanBurst float64, seed int64) (*LossModel, error) {
	if p < 0 || p >= 1 || meanBurst < 1 {
		return nil, fmt.Errorf("invalid loss or burst length")
	}
	enter := p / ((1 - p) * meanBurst)
	if enter > 1 {
		return nil, fmt.Errorf("infeasible stationary loss/burst")
	}
	r := rand.New(rand.NewSource(seed))
	return &LossModel{rng: r, p: p, enter: enter, leave: 1 / meanBurst, bad: r.Float64() < p, random: meanBurst == 1}, nil
}
func (m *LossModel) Drop() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.random {
		return m.rng.Float64() < m.p
	}
	drop := m.bad
	if m.bad {
		if m.rng.Float64() < m.leave {
			m.bad = false
		}
	} else if m.rng.Float64() < m.enter {
		m.bad = true
	}
	return drop
}

type LossProfile struct {
	Name            string
	Loss, MeanBurst float64
	RTT, Jitter     time.Duration
}

func LossProfiles() []LossProfile {
	var out []LossProfile
	for _, rtt := range []time.Duration{40, 150, 300, 600} {
		for _, p := range []struct {
			name string
			p, b float64
		}{{"random05", .05, 1}, {"random10", .10, 1}, {"random18", .18, 1}, {"burst18", .18, 3}} {
			out = append(out, LossProfile{fmt.Sprintf("%s-rtt%d", p.name, rtt), p.p, p.b, rtt * time.Millisecond, 5 * time.Millisecond})
		}
	}
	return out
}
