// Package grant defines the signed EdgeWire grant: CBOR format, hybrid
// Ed25519 + ML-DSA-65 signing, the issuer trust store and bounds validation.
package grant

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/AdmrlOS/edgewire/identity"
	"github.com/fxamacker/cbor/v2"
)

// Domain separates grant signatures from every other EdgeWire signature.
const Domain = "edgewire-grant-v1"

const (
	VersionApplication         = 2
	ApplicationWorkloadForward = "workload-forward"
	ApplicationAdminSSH        = "admin-ssh"
	ApplicationWorkloadExec    = "workload-exec"
	ApplicationAdminDebug      = "admin-debug"
)

// CompatibilityPolicy is a per-handler opt-in for pre-application rescue
// grants. Select it from trusted handler configuration, never unsigned input.
// The zero value accepts only application-bound v2 grants.
type CompatibilityPolicy struct {
	LegacyRescueApplication string
}

// Scope selects the issuer class that must have signed the grant.
const (
	ScopeStandard = "standard"
	ScopeRescue   = "rescue"
)

// MaxLifetime caps exp-nbf. The RFC default is 15 minutes; one hour leaves
// room for long-lived service sessions without allowing day-long grants.
const MaxLifetime = time.Hour

// MaxSkew is the clock skew tolerated on nbf/exp.
const MaxSkew = 30 * time.Second

var (
	sidRe    = regexp.MustCompile(`^(ew|ssh|wx|wd)_[0-9a-f]{20}$`)
	targetRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
	uuidRe   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// ValidSID reports whether sid matches ^(ew|ssh|wx|wd)_[0-9a-f]{20}$. The
// shape is also what makes the sid safe to splice into NATS subjects.
func ValidSID(sid string) bool { return sidRe.MatchString(sid) }

// NewSID returns a random session ID with the given prefix (ew, ssh, wx, wd).
func NewSID(prefix string) (string, error) {
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	sid := prefix + "_" + hex.EncodeToString(b)
	if !ValidSID(sid) {
		return "", fmt.Errorf("grant: bad sid prefix %q", prefix)
	}
	return sid, nil
}

// ICEServer is a STUN or TURN server the peers may use.
type ICEServer struct {
	URLs       []string `cbor:"urls" json:"urls"`
	Username   string   `cbor:"username,omitempty" json:"username,omitempty"`
	Credential string   `cbor:"credential,omitempty" json:"credential,omitempty"`
}

// Paths states which path classes the grant allows.
type Paths struct {
	Relay bool `cbor:"relay" json:"relay"`
	NATS  bool `cbor:"nats" json:"nats"`
}

// Limits are enforced by the device.
type Limits struct {
	Mbps    int `cbor:"mbps" json:"mbps"`
	Streams int `cbor:"streams" json:"streams"`
}

// TransportParams are the tunable QUIC parameters. Zero means "preset value".
// Durations are milliseconds, windows are bytes.
type TransportParams struct {
	MaxIdleTimeoutMs  uint32 `cbor:"max_idle_ms,omitempty" json:"max_idle_ms,omitempty"`
	KeepAliveMs       uint32 `cbor:"keepalive_ms,omitempty" json:"keepalive_ms,omitempty"`
	StreamWindowInit  uint32 `cbor:"stream_win_init,omitempty" json:"stream_win_init,omitempty"`
	StreamWindowMax   uint32 `cbor:"stream_win_max,omitempty" json:"stream_win_max,omitempty"`
	ConnWindowMax     uint32 `cbor:"conn_win_max,omitempty" json:"conn_win_max,omitempty"`
	MaxIncomingStream uint32 `cbor:"max_streams,omitempty" json:"max_streams,omitempty"`
}

// Grant is the signed payload.
type Grant struct {
	V           int                `cbor:"v" json:"v"`
	SID         string             `cbor:"sid" json:"sid"`
	Org         string             `cbor:"org" json:"org"`
	Dev         string             `cbor:"dev" json:"dev"`
	Principal   string             `cbor:"principal" json:"principal"`
	Scope       string             `cbor:"scope" json:"scope"`
	Application string             `cbor:"application,omitempty" json:"application,omitempty"`
	ClientPub   identity.PublicKey `cbor:"client_pub" json:"client_pub"`
	DevicePub   identity.PublicKey `cbor:"device_pub" json:"device_pub"`
	Targets     []string           `cbor:"targets" json:"targets"`
	Paths       Paths              `cbor:"paths" json:"paths"`
	ICEServers  []ICEServer        `cbor:"ice_servers" json:"ice_servers"`
	Preset      string             `cbor:"preset" json:"preset"`
	Overrides   TransportParams    `cbor:"overrides" json:"overrides"`
	Limits      Limits             `cbor:"limits" json:"limits"`
	NBF         int64              `cbor:"nbf" json:"nbf"`
	EXP         int64              `cbor:"exp" json:"exp"`
}

// SignedGrant is the wire form. Grant holds the exact bytes that were signed.
type SignedGrant struct {
	KID      string `cbor:"kid" json:"kid"`
	Grant    []byte `cbor:"grant" json:"grant"`
	SigEd    []byte `cbor:"sig_ed25519" json:"sig_ed25519"`
	SigMLDSA []byte `cbor:"sig_mldsa65" json:"sig_mldsa65"`
}

var (
	encMode, _ = cbor.CoreDetEncOptions().EncMode()
	decMode, _ = cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF, MaxNestedLevels: 8, MaxArrayElements: 1024, MaxMapPairs: 64}.DecMode()
)

// Marshal encodes v with the deterministic CBOR mode used throughout.
func Marshal(v any) ([]byte, error) { return encMode.Marshal(v) }

// Unmarshal decodes CBOR with duplicate-key and size limits. Unknown map
// keys are ignored so that the format can only gain keys.
func Unmarshal(b []byte, v any) error { return decMode.Unmarshal(b, v) }

// Issuer signs grants.
type Issuer struct {
	KID string
	Key *identity.Keypair
}

// KID derives the key id from the public key: first 8 bytes of
// sha256(ed25519 || mldsa65), hex.
func KID(pub identity.PublicKey) string {
	h := sha256.New()
	h.Write(pub.Ed25519)
	h.Write(pub.MLDSA65)
	return hex.EncodeToString(h.Sum(nil)[:8])
}

// NewIssuer wraps a key with its derived kid.
func NewIssuer(k *identity.Keypair) *Issuer { return &Issuer{KID: KID(k.Public()), Key: k} }

// Sign validates the grant structure (not time) and signs it.
func (i *Issuer) Sign(g *Grant) (SignedGrant, error) {
	if err := g.validate(); err != nil {
		return SignedGrant{}, err
	}
	b, err := Marshal(g)
	if err != nil {
		return SignedGrant{}, err
	}
	sig, err := i.Key.Sign(signedBytes(b))
	if err != nil {
		return SignedGrant{}, err
	}
	return SignedGrant{KID: i.KID, Grant: b, SigEd: sig.Ed25519, SigMLDSA: sig.MLDSA65}, nil
}

func signedBytes(grantBytes []byte) []byte { return append([]byte(Domain), grantBytes...) }

// Decode parses the grant bytes and validates structure and bounds WITHOUT
// checking signatures. Use TrustStore.Verify on the device.
func (s SignedGrant) Decode() (*Grant, error) {
	return s.DecodeWithPolicy(CompatibilityPolicy{})
}

// DecodeWithPolicy validates structure, not signatures. Legacy payloads are
// returned unchanged; Application is never inferred into the signed payload.
func (s SignedGrant) DecodeWithPolicy(policy CompatibilityPolicy) (*Grant, error) {
	var g Grant
	if err := Unmarshal(s.Grant, &g); err != nil {
		return nil, fmt.Errorf("grant: decode: %w", err)
	}
	if g.V == 1 {
		var fields map[string]cbor.RawMessage
		if err := Unmarshal(s.Grant, &fields); err != nil {
			return nil, bad("legacy grant map: %v", err)
		}
		if _, present := fields["application"]; present {
			return nil, bad("application field on v1")
		}
	}
	if err := g.validateWithPolicy(policy); err != nil {
		return nil, err
	}
	return &g, nil
}

// Err values for callers that map failures to wire codes.
var (
	ErrInvalid = errors.New("grant invalid")
	ErrExpired = errors.New("grant expired")
	ErrUnknown = errors.New("grant issuer unknown")
)

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

func (g *Grant) validate() error {
	return g.validateWithPolicy(CompatibilityPolicy{})
}

func (g *Grant) validateWithPolicy(policy CompatibilityPolicy) error {
	switch {
	case g.V != VersionApplication && g.V != 1:
		return bad("unsupported version %d", g.V)
	case !ValidSID(g.SID):
		return bad("bad sid")
	case !uuidRe.MatchString(g.Org):
		return bad("bad org")
	case !uuidRe.MatchString(g.Dev):
		return bad("bad dev")
	case !validPrincipal(g.Principal):
		return bad("bad principal")
	case g.Scope != ScopeStandard && g.Scope != ScopeRescue:
		return bad("bad scope")
	case g.ClientPub.Validate() != nil:
		return bad("bad client_pub")
	case g.DevicePub.Validate() != nil:
		return bad("bad device_pub")
	case len(g.Targets) == 0 || len(g.Targets) > 32:
		return bad("targets count")
	case g.NBF <= 0 || g.EXP <= g.NBF:
		return bad("bad validity window")
	// Compared in seconds: converting a huge difference to a Duration wraps
	// (2^55 s * 1e9 overflows to 0) and would pass.
	case g.EXP-g.NBF > int64(MaxLifetime/time.Second):
		return bad("lifetime exceeds %v", MaxLifetime)
	}
	seen := map[string]bool{}
	for _, t := range g.Targets {
		if !targetRe.MatchString(t) || seen[t] {
			return bad("bad or duplicate target %q", t)
		}
		seen[t] = true
	}
	application := g.Application
	if g.V == 1 {
		if application != "" || policy.LegacyRescueApplication == "" || policy.LegacyRescueApplication == ApplicationWorkloadForward {
			return bad("v1 requires explicit rescue compatibility and no application field")
		}
		application = policy.LegacyRescueApplication
	}
	if err := g.checkApplication(application); err != nil {
		return err
	}
	if len(g.ICEServers) > 8 {
		return bad("too many ice servers")
	}
	for _, s := range g.ICEServers {
		if len(s.URLs) == 0 || len(s.URLs) > 8 {
			return bad("ice server urls")
		}
		for _, u := range s.URLs {
			if !validICEURL(u) {
				return bad("bad ice url %q", u)
			}
		}
		if strings.HasPrefix(s.URLs[0], "turn") && (s.Username == "" || s.Credential == "") {
			return bad("turn server without credentials")
		}
	}
	if g.Limits.Mbps < 0 || g.Limits.Streams < 0 || g.Limits.Streams > MaxStreams {
		return bad("bad limits")
	}
	if !g.Paths.Relay && hasTURN(g.ICEServers) {
		return bad("turn credentials present but paths.relay is false")
	}
	if _, err := g.Params(); err != nil {
		return err
	}
	return nil
}

func (g *Grant) checkApplication(application string) error {
	var scope, prefix, target string
	switch application {
	case ApplicationWorkloadForward:
		scope, prefix = ScopeStandard, "ew_"
		for _, t := range g.Targets {
			if t == "ssh" || t == "exec" || t == "debug" {
				return bad("reserved target %q in workload-forward", t)
			}
		}
	case ApplicationAdminSSH:
		scope, prefix, target = ScopeRescue, "ssh_", "ssh"
	case ApplicationWorkloadExec:
		scope, prefix, target = ScopeRescue, "wx_", "exec"
	case ApplicationAdminDebug:
		scope, prefix, target = ScopeRescue, "wd_", "debug"
	default:
		return bad("unknown application %q", application)
	}
	if g.Scope != scope || !strings.HasPrefix(g.SID, prefix) {
		return bad("application/scope/sid mismatch")
	}
	if target != "" && (len(g.Targets) != 1 || g.Targets[0] != target) {
		return bad("application/target mismatch")
	}
	return nil
}

// CheckApplication checks a trusted handler's expected application after
// verification. A v1 grant requires the same explicit rescue policy.
func (g *Grant) CheckApplication(expected string, policy CompatibilityPolicy) error {
	actual := g.Application
	if g.V == 1 {
		actual = policy.LegacyRescueApplication
	}
	if expected != "" && expected != actual {
		return bad("application %q, expected %q", actual, expected)
	}
	return nil
}

func hasTURN(s []ICEServer) bool {
	for _, x := range s {
		for _, u := range x.URLs {
			if strings.HasPrefix(u, "turn:") || strings.HasPrefix(u, "turns:") {
				return true
			}
		}
	}
	return false
}

func validICEURL(u string) bool {
	for _, p := range []string{"stun:", "stuns:", "turn:", "turns:"} {
		if strings.HasPrefix(u, p) && len(u) > len(p) && len(u) < 256 {
			return true
		}
	}
	return false
}

func validPrincipal(p string) bool {
	for _, pre := range []string{"user:", "service_account:"} {
		if strings.HasPrefix(p, pre) && len(p) > len(pre) && len(p) < 256 {
			return true
		}
	}
	return false
}

// CheckRenewal verifies that a renewed grant only moves the validity window.
func CheckRenewal(old, nu *Grant) error {
	a, b := *old, *nu
	a.NBF, a.EXP, b.NBF, b.EXP = 0, 0, 0, 0
	ab, _ := Marshal(&a)
	bb, _ := Marshal(&b)
	if string(ab) != string(bb) {
		return bad("renewal changes grant contents")
	}
	if nu.EXP < old.EXP {
		return bad("renewal shortens grant")
	}
	return nil
}
