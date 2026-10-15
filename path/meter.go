package path

import (
	"net"
	"sync/atomic"

	"github.com/AdmrlOS/edgewire/meter"
)

// MeterConn counts wire bytes per path kind and direction. The kind is the
// one in force when the packet crossed, so a path change splits the totals.
type MeterConn struct {
	PathConn
	n [numKinds][2]atomic.Uint64 // [kind][0=tx,1=rx]
}

// NewMeter wraps c.
func NewMeter(c PathConn) *MeterConn { return &MeterConn{PathConn: c} }

func (m *MeterConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, a, err := m.PathConn.ReadFrom(b)
	if n > 0 {
		m.n[m.PathConn.Path().Kind][1].Add(uint64(n))
	}
	return n, a, err
}

func (m *MeterConn) WriteTo(b []byte, a net.Addr) (int, error) {
	n, err := m.PathConn.WriteTo(b, a)
	if n > 0 {
		m.n[m.PathConn.Path().Kind][0].Add(uint64(n))
	}
	return n, err
}

// Bytes returns the cumulative count for one kind and direction.
func (m *MeterConn) Bytes(k Kind, tx bool) uint64 {
	d := 1
	if tx {
		d = 0
	}
	return m.n[k][d].Load()
}

// Snapshot returns cumulative non-zero counters for the meter package.
func (m *MeterConn) Snapshot() []meter.Count {
	var out []meter.Count
	for _, k := range Kinds {
		if v := m.n[k][0].Load(); v > 0 {
			out = append(out, meter.Count{Kind: k.String(), Dir: "tx", N: v})
		}
		if v := m.n[k][1].Load(); v > 0 {
			out = append(out, meter.Count{Kind: k.String(), Dir: "rx", N: v})
		}
	}
	return out
}
