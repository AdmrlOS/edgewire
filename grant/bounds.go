package grant

import "time"

// Hard maxima from RFC section 7.4.
const (
	MaxStreamWindow = 16 << 20
	MaxConnWindow   = 64 << 20
	MaxStreams      = 4096
	DefaultStreams  = 256
)

// Preset names.
const (
	PresetDefault    = "default"
	PresetLowLatency = "low-latency"
	PresetBulk       = "bulk"
	PresetRescue     = "rescue"
)

var presets = map[string]TransportParams{
	PresetDefault:    {MaxIdleTimeoutMs: 30000, KeepAliveMs: 10000, StreamWindowInit: 512 << 10, StreamWindowMax: 6 << 20, ConnWindowMax: 15 << 20, MaxIncomingStream: 256},
	PresetLowLatency: {MaxIdleTimeoutMs: 15000, KeepAliveMs: 5000, StreamWindowInit: 256 << 10, StreamWindowMax: 2 << 20, ConnWindowMax: 6 << 20, MaxIncomingStream: 256},
	PresetBulk:       {MaxIdleTimeoutMs: 60000, KeepAliveMs: 15000, StreamWindowInit: 1 << 20, StreamWindowMax: 16 << 20, ConnWindowMax: 48 << 20, MaxIncomingStream: 64},
	// Rescue must survive an ICE restart (>= 30s) and is not tunable.
	PresetRescue: {MaxIdleTimeoutMs: 30000, KeepAliveMs: 10000, StreamWindowInit: 256 << 10, StreamWindowMax: 2 << 20, ConnWindowMax: 6 << 20, MaxIncomingStream: 64},
}

// Params is the resolved transport configuration.
type Params struct {
	MaxIdleTimeout     time.Duration
	KeepAlive          time.Duration
	StreamWindowInit   uint64
	StreamWindowMax    uint64
	ConnWindowMax      uint64
	MaxIncomingStreams int64
	Mbps               int
}

// Params resolves preset + overrides + limits and enforces the section 7.4
// ranges. The backend calls it at issue time and the device calls it again.
func (g *Grant) Params() (Params, error) { return Resolve(g.Preset, g.Overrides, g.Limits, g.Scope) }

// Resolve is Params without a Grant, for the backend to validate requests.
func Resolve(preset string, o TransportParams, lim Limits, scope string) (Params, error) {
	base, ok := presets[preset]
	if !ok {
		return Params{}, bad("unknown preset %q", preset)
	}
	if (preset == PresetRescue) != (scope == ScopeRescue) {
		return Params{}, bad("preset %q does not match scope %q", preset, scope)
	}
	if preset == PresetRescue && o != (TransportParams{}) {
		return Params{}, bad("rescue preset takes no overrides")
	}
	capStreams := uint32(DefaultStreams)
	if lim.Streams > 0 && lim.Streams <= MaxStreams {
		capStreams = uint32(lim.Streams) // #nosec G115 -- bounded by MaxStreams above
	}
	if base.MaxIncomingStream > capStreams {
		base.MaxIncomingStream = capStreams // preset clamps; only explicit overrides error
	}
	pick := func(v, d uint32) uint32 {
		if v != 0 {
			return v
		}
		return d
	}
	p := TransportParams{
		MaxIdleTimeoutMs:  pick(o.MaxIdleTimeoutMs, base.MaxIdleTimeoutMs),
		KeepAliveMs:       pick(o.KeepAliveMs, base.KeepAliveMs),
		StreamWindowInit:  pick(o.StreamWindowInit, base.StreamWindowInit),
		StreamWindowMax:   pick(o.StreamWindowMax, base.StreamWindowMax),
		ConnWindowMax:     pick(o.ConnWindowMax, base.ConnWindowMax),
		MaxIncomingStream: pick(o.MaxIncomingStream, base.MaxIncomingStream),
	}
	switch {
	case p.MaxIdleTimeoutMs < 10_000 || p.MaxIdleTimeoutMs > 300_000:
		return Params{}, bad("max idle timeout out of range")
	case p.KeepAliveMs < 2_000 || p.KeepAliveMs > 60_000:
		return Params{}, bad("keepalive out of range")
	case p.KeepAliveMs >= p.MaxIdleTimeoutMs:
		return Params{}, bad("keepalive must be below idle timeout")
	case p.StreamWindowMax > MaxStreamWindow || p.StreamWindowMax == 0:
		return Params{}, bad("stream window max out of range")
	case p.StreamWindowInit > p.StreamWindowMax || p.StreamWindowInit < 16<<10:
		return Params{}, bad("stream window init out of range")
	case p.ConnWindowMax > MaxConnWindow || p.ConnWindowMax < p.StreamWindowMax:
		return Params{}, bad("connection window max out of range")
	case p.MaxIncomingStream < 1 || p.MaxIncomingStream > capStreams:
		return Params{}, bad("max streams out of range")
	}
	return Params{
		MaxIdleTimeout:     time.Duration(p.MaxIdleTimeoutMs) * time.Millisecond,
		KeepAlive:          time.Duration(p.KeepAliveMs) * time.Millisecond,
		StreamWindowInit:   uint64(p.StreamWindowInit),
		StreamWindowMax:    uint64(p.StreamWindowMax),
		ConnWindowMax:      uint64(p.ConnWindowMax),
		MaxIncomingStreams: int64(p.MaxIncomingStream),
		Mbps:               lim.Mbps,
	}, nil
}
