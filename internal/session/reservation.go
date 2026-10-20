package session

import (
	"net"
	"os"
	"time"
)

type reservation struct {
	last      time.Time
	start     time.Time
	offered   int
	rate      int64
	next      time.Time
	admitNext time.Time
	deadline  bool
}

// Deadline source admission and retransmissions debit wire-sized credit.
// Do not wait on one timer per small packet: QUIC already owns wire pacing.
// Bulk consumes the remainder of the same reservation estimate.
func deadlineWireBytes(payload int) int { return payload + 80 }

func (s *sched) offer(e *schedEntry, n int) bool {
	if s == nil || s.bandwidth == nil {
		return true
	}
	s.paceMu.Lock()
	defer s.paceMu.Unlock()
	if s.reservations == nil {
		s.reservations = make(map[*schedEntry]*reservation)
	}
	r := s.reservations[e]
	now := time.Now()
	if r == nil {
		r = &reservation{start: now}
		s.reservations[e] = r
	}
	if now.Sub(r.start) >= 100*time.Millisecond {
		r.rate = int64(r.offered) * int64(time.Second) / int64(now.Sub(r.start))
		r.start = now
		r.offered = 0
	}
	r.deadline = true
	r.last = now
	r.offered += n
	rate, ok := s.bandwidth.AvailableBandwidth()
	if est, yes := s.bandwidth.(interface{ AdmissionRate() int64 }); yes && ok {
		rate = min(rate, est.AdmissionRate())
	}
	if !ok {
		rate = 600000
	}
	weights := e.w
	bulk := false
	for x, v := range s.reservations {
		if x != e && (v.deadline || x.active.Load() > 0) && now.Sub(v.last) < schedIdle {
			weights += x.w
			if !v.deadline {
				bulk = true
			}
		}
	}
	if !bulk {
		return true
	}
	share := max(1, rate*int64(e.w)/int64(weights))
	if r.admitNext.After(now.Add(2 * time.Millisecond)) {
		return false
	}
	r.admitNext = maxTime(now, r.admitNext).Add(time.Duration(n) * time.Second / time.Duration(share))
	return true
}

// reserve paces each contender within its allocation. Bulk receives only the
// remainder after deadline demand (capped at its weighted share) is reserved.
func (s *sched) reserve(e *schedEntry, n int, done <-chan struct{}, deadline time.Time) error {
	if e.control {
		return nil
	}
	if s.bandwidth == nil {
		return nil
	}
	rate, ok := s.bandwidth.AvailableBandwidth()
	if e, yes := s.bandwidth.(interface{ AdmissionRate() int64 }); yes && ok {
		rate = min(rate, e.AdmissionRate())
	}
	if !ok || rate <= 0 {
		rate = 600000 // bounded bootstrap until data-sized ACKs establish capacity
	}
	s.paceMu.Lock()
	if s.reservations == nil {
		s.reservations = make(map[*schedEntry]*reservation)
	}
	now := time.Now()
	r := s.reservations[e]
	if r == nil {
		r = &reservation{}
		s.reservations[e] = r
	}
	r.last = now
	sum, bulkWeights := 0, 0
	for x, v := range s.reservations {
		idle := schedIdle
		if v.deadline {
			idle = 100 * time.Millisecond
		}
		if x != e && now.Sub(v.last) >= idle {
			delete(s.reservations, x)
			continue
		}
		sum += x.w
		if !v.deadline {
			bulkWeights += x.w
		}
	}
	remaining := rate
	allocation := rate
	if r.deadline {
		// Source-only traffic is already bounded by QUIC; a second admission
		// clock would lock an application-limited estimate below offered load.
		if bulkWeights == 0 {
			s.paceMu.Unlock()
			return nil
		}
		allocation = rate * int64(e.w) / int64(max(1, sum))
		if r.next.After(now.Add(2 * time.Millisecond)) {
			s.paceMu.Unlock()
			return errBudget
		}
		r.next = maxTime(now, r.next).Add(time.Duration(n) * time.Second / time.Duration(max(1, allocation)))
		s.paceMu.Unlock()
		return nil
	} else {
		for x, v := range s.reservations {
			if !v.deadline {
				continue
			}
			demand := max(v.rate, int64(v.offered)*10, 120000)
			share := min(demand, rate*int64(x.w)/int64(max(1, sum)))
			remaining -= share

		}
		allocation = remaining * int64(e.w) / int64(max(1, bulkWeights))
	}
	allocation = max(1, allocation)
	due := maxTime(now.Add(-2*time.Millisecond), r.next)
	duration := time.Duration(n) * time.Second / time.Duration(allocation)
	if !deadline.IsZero() && !due.Add(duration).Before(deadline) {
		s.paceMu.Unlock()
		return os.ErrDeadlineExceeded
	}
	r.next = due.Add(duration)
	s.paceMu.Unlock()
	timer := time.NewTimer(time.Until(due))
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-done:
		return net.ErrClosed
	case <-s.quit:
		return net.ErrClosed
	}
}
