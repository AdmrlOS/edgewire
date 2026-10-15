// Package meter produces per-session usage records for billing.
package meter

import (
	"errors"
	"sync"
	"time"

	"github.com/AdmrlOS/edgewire/identity"
	"github.com/fxamacker/cbor/v2"
)

// Domain separates usage signatures from every other signature the device
// identity makes.
const Domain = "edgewire-usage-v1"

var encMode, _ = cbor.CoreDetEncOptions().EncMode()

// Count is bytes for one path kind and direction ("tx"/"rx" from the
// emitting side's view).
type Count struct {
	Kind string `cbor:"kind" json:"kind"`
	Dir  string `cbor:"dir" json:"dir"`
	N    uint64 `cbor:"n" json:"n"`
}

// UsageRecord is published to edge.<dev>.ew.usage with
// Nats-Msg-Id "<sid>:<seq>".
type UsageRecord struct {
	SID         string  `cbor:"sid" json:"sid"`
	Org         string  `cbor:"org" json:"org"`
	Dev         string  `cbor:"dev" json:"dev"`
	Seq         uint64  `cbor:"seq" json:"seq"`
	WindowStart int64   `cbor:"window_start" json:"window_start"` // unix seconds
	WindowEnd   int64   `cbor:"window_end" json:"window_end"`
	Bytes       []Count `cbor:"bytes" json:"bytes"`
	Final       bool    `cbor:"final" json:"final"`
	// Sig is the device's hybrid signature over Domain || deterministic CBOR
	// of the record without Sig (see SigningBytes). JSON carries the halves
	// as sig_ed25519 / sig_mldsa65, standard base64 as encoding/json does
	// for byte strings.
	Sig *identity.Signature `cbor:"sig,omitempty" json:"sig,omitempty"`
}

// SigningBytes is the message the device signs: Domain followed by the
// deterministic CBOR (RFC 8949 4.2 core) of the record with Sig removed.
// bytes is always encoded as an array, never null.
func (r UsageRecord) SigningBytes() ([]byte, error) {
	r.Sig = nil
	if r.Bytes == nil {
		r.Bytes = []Count{}
	}
	b, err := encMode.Marshal(r)
	if err != nil {
		return nil, err
	}
	return append([]byte(Domain), b...), nil
}

// Sign signs the record with the device identity.
func Sign(k *identity.Keypair, r *UsageRecord) error {
	msg, err := r.SigningBytes()
	if err != nil {
		return err
	}
	sig, err := k.Sign(msg)
	if err != nil {
		return err
	}
	r.Sig = &sig
	return nil
}

// Verify checks the record's signature against the device's public key (both
// halves must verify). An unsigned record never verifies.
func Verify(pub identity.PublicKey, r UsageRecord) error {
	if r.Sig == nil {
		return errors.New("meter: record is not signed")
	}
	msg, err := r.SigningBytes()
	if err != nil {
		return err
	}
	return identity.Verify(pub, msg, *r.Sig)
}

// MsgID is the JetStream de-duplication id.
func (r UsageRecord) MsgID() string { return r.SID + ":" + itoa(r.Seq) }

func itoa(n uint64) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for ; n > 0; n /= 10 {
		i--
		b[i] = byte('0' + n%10)
	}
	return string(b[i:])
}

// Config configures an Emitter.
type Config struct {
	SID, Org, Dev string
	Interval      time.Duration // default 60s
	// Source returns cumulative counters; the emitter reports deltas.
	Source func() []Count
	// Emit receives each record. It must not block for long.
	Emit func(UsageRecord)
	// Key, if set, signs every record (the device identity).
	Key *identity.Keypair
	Now func() time.Time
}

// Emitter publishes a record every Interval and a final one on Stop.
type Emitter struct {
	cfg    Config
	mu     sync.Mutex
	seq    uint64
	last   map[[2]string]uint64
	start  time.Time
	stop   chan struct{}
	done   chan struct{}
	closed bool
}

// Start begins periodic emission.
func Start(cfg Config) *Emitter {
	if cfg.Interval <= 0 {
		cfg.Interval = 60 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	e := &Emitter{cfg: cfg, last: map[[2]string]uint64{}, start: cfg.Now(), stop: make(chan struct{}), done: make(chan struct{})}
	go e.run()
	return e
}

func (e *Emitter) run() {
	defer close(e.done)
	t := time.NewTicker(e.cfg.Interval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			e.emit(false)
		case <-e.stop:
			return
		}
	}
}

func (e *Emitter) emit(final bool) {
	e.mu.Lock()
	now := e.cfg.Now()
	rec := UsageRecord{SID: e.cfg.SID, Org: e.cfg.Org, Dev: e.cfg.Dev, Seq: e.seq,
		WindowStart: e.start.Unix(), WindowEnd: now.Unix(), Final: final, Bytes: []Count{}}
	for _, c := range e.cfg.Source() {
		k := [2]string{c.Kind, c.Dir}
		if d := c.N - e.last[k]; d > 0 {
			rec.Bytes = append(rec.Bytes, Count{Kind: c.Kind, Dir: c.Dir, N: d})
		}
		e.last[k] = c.N
	}
	e.seq++
	e.start = now
	e.mu.Unlock()
	if e.cfg.Key != nil {
		// A signing failure cannot happen with a valid key; the record is
		// still emitted so usage is not lost, and the ingestor rejects it.
		_ = Sign(e.cfg.Key, &rec)
	}
	e.cfg.Emit(rec)
}

// Stop emits the final record (even if empty, so billing sees the close) and
// is idempotent.
func (e *Emitter) Stop() {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return
	}
	e.closed = true
	e.mu.Unlock()
	close(e.stop)
	<-e.done
	e.emit(true)
}
