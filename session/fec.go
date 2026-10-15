package session

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"
)

// FECParams enables forward error correction on a datagram flow: after
// every Group data datagrams the sender emits one parity datagram, and the
// receiver rebuilds one lost datagram per group.
type FECParams struct {
	// Group is the number of data datagrams per parity datagram, 2..16.
	// Overhead is 1/Group extra datagrams.
	Group int
	// Coder names a registered Coder; empty means "xor". Both ends must
	// have it registered, otherwise the flow runs without FEC.
	Coder string
	// Window is how long the receiver holds a gap open waiting for a
	// late datagram or the parity datagram before giving up on it and
	// delivering the rest. Local setting, not negotiated. Default 20 ms.
	Window time.Duration
}

const (
	minFECGroup = 2
	maxFECGroup = 16
	// fecHdr is kind(1) + group(4) + index(1); the flow id varint precedes it.
	fecHdr = 6
	// fecMaxAhead bounds receiver state: a datagram this many groups past
	// the head makes the receiver give up on older gaps.
	fecMaxAhead = 32
)

// Datagram kinds inside an FEC flow (wire.md section 8a).
const (
	fecKindData   = 0
	fecKindParity = 1
)

// FECSpec is the negotiated form of FECParams carried in flow_open and
// echoed in flow_result.
type FECSpec struct {
	K     int    `cbor:"k"`
	Coder string `cbor:"coder,omitempty"`
}

func (p *FECParams) validate() error {
	if p.Group < minFECGroup || p.Group > maxFECGroup {
		return fmt.Errorf("session: FEC group %d outside %d..%d", p.Group, minFECGroup, maxFECGroup)
	}
	if p.Coder == "" {
		p.Coder = "xor"
	}
	if _, err := newCoder(p.Coder, p.Group); err != nil {
		return err
	}
	return nil
}

// ErrUnrecoverable is returned by a Coder when too many shards are missing.
var ErrUnrecoverable = errors.New("session: fec: too many shards missing")

// Coder is the erasure code behind an FEC flow. All shards passed to one
// call have the same length; the framing layer pads and length-prefixes the
// datagrams. The built-in "xor" coder produces one parity shard and so
// repairs one loss per group. A Reed-Solomon implementation (several parity
// shards) plugs in through RegisterCoder without wire changes: parity
// datagrams already carry their shard index.
type Coder interface {
	// Parity is the number of parity shards produced for one group.
	Parity() int
	// Encode returns Parity() shards for the data shards.
	Encode(data [][]byte) ([][]byte, error)
	// Reconstruct fills the nil entries of data. parity has Parity()
	// entries, nil where the parity shard was not received. It returns
	// ErrUnrecoverable if the missing shards exceed what parity covers.
	Reconstruct(data, parity [][]byte) error
}

// CoderFactory builds a Coder for groups of k data shards.
type CoderFactory func(k int) (Coder, error)

var (
	coderMu sync.RWMutex
	coders  = map[string]CoderFactory{"xor": func(int) (Coder, error) { return xorCoder{}, nil }}
)

// RegisterCoder makes a Coder available to FECParams.Coder. Names must match
// on both ends. It panics on a duplicate name, like database/sql.Register.
func RegisterCoder(name string, f CoderFactory) {
	coderMu.Lock()
	defer coderMu.Unlock()
	if _, dup := coders[name]; dup || name == "" || f == nil {
		panic("session: bad or duplicate fec coder " + name)
	}
	coders[name] = f
}

func newCoder(name string, k int) (Coder, error) {
	coderMu.RLock()
	f := coders[name]
	coderMu.RUnlock()
	if f == nil {
		return nil, fmt.Errorf("session: unknown fec coder %q", name)
	}
	return f(k)
}

type xorCoder struct{}

func (xorCoder) Parity() int { return 1 }

func (xorCoder) Encode(data [][]byte) ([][]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("session: fec: no shards")
	}
	p := make([]byte, len(data[0]))
	for _, d := range data {
		if len(d) != len(p) {
			return nil, errors.New("session: fec: unequal shards")
		}
		for i, b := range d {
			p[i] ^= b
		}
	}
	return [][]byte{p}, nil
}

func (xorCoder) Reconstruct(data, parity [][]byte) error {
	missing := -1
	for i, d := range data {
		if d != nil {
			continue
		}
		if missing >= 0 {
			return ErrUnrecoverable
		}
		missing = i
	}
	if missing < 0 {
		return nil
	}
	if len(parity) == 0 || parity[0] == nil {
		return ErrUnrecoverable
	}
	out := append([]byte(nil), parity[0]...)
	for i, d := range data {
		if i == missing {
			continue
		}
		if len(d) != len(out) {
			return errors.New("session: fec: unequal shards")
		}
		for j, b := range d {
			out[j] ^= b
		}
	}
	data[missing] = out
	return nil
}

// shard frames a payload for the coder: 2-byte length then the bytes.
func shard(p []byte) []byte {
	s := make([]byte, 2+len(p))
	binary.BigEndian.PutUint16(s, uint16(len(p))) // #nosec G115 -- datagrams are far below 64 KiB
	copy(s[2:], p)
	return s
}

func pad(s []byte, n int) []byte {
	if len(s) >= n {
		return s
	}
	out := make([]byte, n)
	copy(out, s)
	return out
}

// payload extracts the datagram from a (possibly padded) shard.
func payload(s []byte) ([]byte, bool) {
	if len(s) < 2 {
		return nil, false
	}
	n := int(binary.BigEndian.Uint16(s))
	if 2+n > len(s) {
		return nil, false
	}
	return s[2 : 2+n], true
}

// fecTx is the sending half of an FEC flow.
type fecTx struct {
	mu     sync.Mutex
	k      int
	coder  Coder
	group  uint32
	shards [][]byte
}

func newFECTx(k int, c Coder) *fecTx { return &fecTx{k: k, coder: c, shards: make([][]byte, 0, k)} }

// send transmits p as a data datagram through tx, then, when the group is
// complete, its parity datagrams. The data datagram goes out immediately so
// FEC adds no latency to it.
func (t *fecTx) send(id uint64, p []byte, tx func([]byte) error, parityTx func()) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	b := appendVarint(make([]byte, 0, len(p)+12), id)
	b = append(b, fecKindData)
	b = binary.BigEndian.AppendUint32(b, t.group)
	b = append(b, byte(len(t.shards)))
	if err := tx(append(b, p...)); err != nil {
		return err
	}
	t.shards = append(t.shards, shard(p))
	if len(t.shards) < t.k {
		return nil
	}
	size := 0
	for _, s := range t.shards {
		size = max(size, len(s))
	}
	for i := range t.shards {
		t.shards[i] = pad(t.shards[i], size)
	}
	par, err := t.coder.Encode(t.shards)
	g := t.group
	t.group++
	t.shards = t.shards[:0]
	if err != nil {
		return nil // data already sent; a missing parity only costs protection
	}
	for j, s := range par {
		pb := appendVarint(make([]byte, 0, len(s)+12), id)
		pb = append(pb, fecKindParity)
		pb = binary.BigEndian.AppendUint32(pb, g)
		pb = append(pb, byte(j))
		if tx(append(pb, s...)) == nil {
			parityTx()
		}
	}
	return nil
}

// fecRx is the receiving half. It delivers datagrams in sequence, rebuilds
// a single missing datagram per group from parity, and gives up on a gap
// after the reorder window.
type fecRx struct {
	mu        sync.Mutex
	k         int
	coder     Coder
	window    time.Duration
	out       func([]byte)
	onRecover func()
	onLost    func(n int)

	groups map[uint32]*fecGroup
	nextG  uint32
	nextI  int
	timer  *time.Timer
	armed  bool
	armG   uint32
	armI   int
	closed bool
}

type fecGroup struct {
	data   [][]byte
	parity [][]byte
}

func newFECRx(k int, c Coder, window time.Duration, out func([]byte), onRecover func(), onLost func(int)) *fecRx {
	if window <= 0 {
		window = defaultFECWindow
	}
	return &fecRx{k: k, coder: c, window: window, out: out, onRecover: onRecover, onLost: onLost, groups: map[uint32]*fecGroup{}}
}

func (r *fecRx) close() {
	r.mu.Lock()
	r.closed = true
	if r.timer != nil {
		r.timer.Stop()
	}
	r.mu.Unlock()
}

func (r *fecRx) group(g uint32) *fecGroup {
	x := r.groups[g]
	if x == nil {
		x = &fecGroup{data: make([][]byte, r.k), parity: make([][]byte, r.coder.Parity())}
		r.groups[g] = x
	}
	return x
}

// admit reports whether group g can be stored, resynchronising if the
// sender is far ahead of us (a long outage).
func (r *fecRx) admit(g uint32) bool {
	d := int32(g - r.nextG) // wrap-safe distance
	if d < 0 {
		return false // already delivered or skipped
	}
	if d > fecMaxAhead {
		r.resync(g - fecMaxAhead)
	}
	return true
}

// resync gives up on everything before group to in O(len(groups)). A peer
// can send any 32-bit group number, so skipping group by group would let one
// datagram pin a CPU for billions of iterations under mu.
func (r *fecRx) resync(to uint32) {
	span := int64(int32(to - r.nextG)) // groups being abandoned, > 0
	lost := span*int64(r.k) - int64(r.nextI)
	for g, x := range r.groups {
		if int64(int32(g-r.nextG)) >= span {
			continue // stays
		}
		from := 0
		if g == r.nextG {
			from = r.nextI
		}
		for _, d := range x.data[from:] {
			if d != nil {
				lost-- // present but abandoned: not counted as lost, as skip() did
			}
		}
		delete(r.groups, g)
	}
	r.onLost(int(lost))
	r.nextG, r.nextI = to, 0
}

// frame handles one datagram body (after the flow id).
func (r *fecRx) frame(b []byte) {
	if len(b) < fecHdr {
		return
	}
	kind, g, idx := b[0], binary.BigEndian.Uint32(b[1:5]), int(b[5])
	body := b[fecHdr:]
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || !r.admit(g) {
		return
	}
	x := r.group(g)
	switch kind {
	case fecKindData:
		if idx >= r.k || x.data[idx] != nil {
			return
		}
		x.data[idx] = shard(body)
	case fecKindParity:
		if idx >= len(x.parity) || x.parity[idx] != nil {
			return
		}
		x.parity[idx] = append([]byte(nil), body...)
	default:
		return
	}
	r.drain()
}

// drain delivers everything deliverable and arms or stops the gap timer.
// Caller holds mu.
func (r *fecRx) drain() {
	for {
		x := r.groups[r.nextG]
		if x == nil || x.data[r.nextI] == nil {
			if x != nil && r.recover(x) {
				continue
			}
			break
		}
		if p, ok := payload(x.data[r.nextI]); ok {
			r.out(append([]byte(nil), p...))
		}
		r.advance()
	}
	r.rearm()
}

func (r *fecRx) advance() {
	r.nextI++
	if r.nextI == r.k {
		delete(r.groups, r.nextG)
		r.nextG++
		r.nextI = 0
	}
}

// recover tries to rebuild the missing data shards of x from parity.
func (r *fecRx) recover(x *fecGroup) bool {
	size, have := 0, 0
	for _, p := range x.parity {
		if p != nil {
			size = len(p)
			have++
		}
	}
	if have == 0 {
		return false
	}
	missing := 0
	data := make([][]byte, r.k)
	for i, d := range x.data {
		if d == nil {
			missing++
			continue
		}
		data[i] = pad(d, size)
	}
	if missing == 0 || missing > r.coder.Parity() {
		return false
	}
	if err := r.coder.Reconstruct(data, x.parity); err != nil {
		return false
	}
	n := 0
	for i := range x.data {
		if x.data[i] == nil && data[i] != nil {
			x.data[i] = data[i]
			n++
			r.onRecover()
		}
	}
	return n > 0
}

// skip gives up on the datagram at the head position.
func (r *fecRx) skip() {
	x := r.groups[r.nextG]
	if x == nil {
		// Nothing of this group ever arrived: all its remaining datagrams are lost.
		r.onLost(r.k - r.nextI)
		r.nextG++
		r.nextI = 0
		return
	}
	if x.data[r.nextI] == nil {
		r.onLost(1)
	}
	r.advance()
}

// rearm manages the gap timer: it runs while delivery is blocked behind a
// missing datagram that later datagrams prove was sent.
func (r *fecRx) rearm() {
	blocked := false
	for g := range r.groups {
		if x := r.groups[g]; g != r.nextG || x.anyAfter(r.nextI) {
			blocked = true
			break
		}
	}
	if !blocked {
		if r.armed && r.timer != nil {
			r.timer.Stop()
		}
		r.armed = false
		return
	}
	if r.armed && r.armG == r.nextG && r.armI == r.nextI {
		return
	}
	r.armed, r.armG, r.armI = true, r.nextG, r.nextI
	if r.timer == nil {
		r.timer = time.AfterFunc(r.window, r.expire)
	} else {
		r.timer.Reset(r.window)
	}
}

// anyAfter reports evidence, from datagrams after position i or from a
// parity datagram, that the group's datagram at i was sent.
func (x *fecGroup) anyAfter(i int) bool {
	for _, d := range x.data[i:] {
		if d != nil {
			return true
		}
	}
	for _, p := range x.parity {
		if p != nil {
			return true
		}
	}
	return false
}

func (r *fecRx) expire() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || !r.armed {
		return
	}
	if r.armG != r.nextG || r.armI != r.nextI {
		r.armed = false
		r.rearm()
		return
	}
	r.armed = false
	r.skip()
	// Groups wholly missing in front of the next one seen are gone too;
	// waiting a window for each would make a long outage recover slowly.
	for len(r.groups) > 0 && r.groups[r.nextG] == nil {
		r.skip()
	}
	r.drain()
}
