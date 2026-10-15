// Package backend holds what the Admiral backend needs from EdgeWire: grant
// minting, TURN REST credentials and the NATS session-role shape. It imports
// no Admiral code; the NATS JWT minter is an interface the backend satisfies.
package backend

import (
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- coturn's TURN REST scheme mandates HMAC-SHA1
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/AdmrlOS/edgewire/grant"
	"github.com/AdmrlOS/edgewire/identity"
	"github.com/AdmrlOS/edgewire/signal"
)

// DefaultTTL is the grant lifetime (RFC 4.4).
const DefaultTTL = 15 * time.Minute

// TURNExtra is the minimum amount by which the TURN credential outlives the
// grant (RFC section 6).
const TURNExtra = 5 * time.Minute

// DefaultTURNTTL is the TURN credential lifetime when MintParams.TURNTTL is
// zero. grant.CheckRenewal forbids changing ice_servers, so the relay
// credential must outlive every renewal; the grant and revocation bound the
// session, the credential only bounds relay allocation.
const DefaultTURNTTL = 24 * time.Hour

// MintParams is everything the backend decided after FGA, entitlement and
// billing checks.
type MintParams struct {
	SIDPrefix   string // "ew" (default), "ssh", "wd", "wx"
	Application string // required; one of grant.Application*; never inferred
	Org, Dev    string
	Principal   string
	Scope       string // default standard
	ClientPub   identity.PublicKey
	DevicePub   identity.PublicKey
	Targets     []string

	// Entitlements.
	Relay    bool // org has relay; false strips TURN servers
	Internal bool // org is internal: may use the NATS packet path
	NATS     bool // request the NATS packet path

	// STUNURLs are always included. TURNURLs are only used when Relay is true
	// and TURNSecret is set.
	STUNURLs   []string
	TURNURLs   []string
	TURNSecret []byte

	Preset    string // default "default" (standard) or "rescue"
	Overrides grant.TransportParams
	Limits    grant.Limits
	TTL       time.Duration
	// TURNTTL is the TURN credential lifetime (default DefaultTURNTTL, never
	// less than TTL + TURNExtra).
	TURNTTL time.Duration
	Now     time.Time
}

// MintGrant builds, validates (bounds included) and signs a grant.
func MintGrant(iss *grant.Issuer, p MintParams) (grant.SignedGrant, *grant.Grant, error) {
	if iss == nil {
		return grant.SignedGrant{}, nil, errors.New("backend: no issuer")
	}
	if p.Scope == "" {
		p.Scope = grant.ScopeStandard
	}
	if p.SIDPrefix == "" {
		p.SIDPrefix = "ew"
	}
	if p.Preset == "" {
		p.Preset = grant.PresetDefault
		if p.Scope == grant.ScopeRescue {
			p.Preset = grant.PresetRescue
		}
	}
	if p.TTL == 0 {
		p.TTL = DefaultTTL
	}
	if p.Now.IsZero() {
		p.Now = time.Now()
	}
	if p.NATS && p.Scope != grant.ScopeRescue && !p.Internal {
		return grant.SignedGrant{}, nil, errors.New("backend: nats path only for rescue scope or internal orgs")
	}
	sid, err := grant.NewSID(p.SIDPrefix)
	if err != nil {
		return grant.SignedGrant{}, nil, err
	}
	exp := p.Now.Add(p.TTL)
	var servers []grant.ICEServer
	if len(p.STUNURLs) > 0 {
		servers = append(servers, grant.ICEServer{URLs: p.STUNURLs})
	}
	if p.Relay && len(p.TURNURLs) > 0 {
		if len(p.TURNSecret) == 0 {
			return grant.SignedGrant{}, nil, errors.New("backend: relay requested without TURN secret")
		}
		turnTTL := p.TURNTTL
		if turnTTL == 0 {
			turnTTL = DefaultTURNTTL
		}
		if min := p.TTL + TURNExtra; turnTTL < min {
			turnTTL = min
		}
		user, cred := TURNCredentials(p.TURNSecret, sid, p.Now.Add(turnTTL))
		servers = append(servers, grant.ICEServer{URLs: p.TURNURLs, Username: user, Credential: cred})
	}
	if servers == nil {
		servers = []grant.ICEServer{}
	}
	g := &grant.Grant{
		V: grant.VersionApplication, Application: p.Application, SID: sid, Org: p.Org, Dev: p.Dev, Principal: p.Principal, Scope: p.Scope,
		ClientPub: p.ClientPub, DevicePub: p.DevicePub, Targets: p.Targets,
		Paths:      grant.Paths{Relay: p.Relay && len(p.TURNURLs) > 0, NATS: p.NATS},
		ICEServers: servers, Preset: p.Preset, Overrides: p.Overrides, Limits: p.Limits,
		NBF: p.Now.Unix(), EXP: exp.Unix(),
	}
	sg, err := iss.Sign(g)
	if err != nil {
		return grant.SignedGrant{}, nil, err
	}
	return sg, g, nil
}

// TURNCredentials implements the TURN REST scheme coturn's use-auth-secret
// expects: username "<exp>:<sid>", credential base64(HMAC-SHA1(secret, username)).
func TURNCredentials(secret []byte, sid string, exp time.Time) (username, credential string) {
	username = strconv.FormatInt(exp.Unix(), 10) + ":" + sid
	m := hmac.New(sha1.New, secret)
	m.Write([]byte(username))
	return username, base64.StdEncoding.EncodeToString(m.Sum(nil))
}

// RoleEdgeWireSession is the natsauth role name for client signalling.
const RoleEdgeWireSession = "edgewire-session"

// SessionPermissions mirrors RFC section 5 for a given device and session.
type SessionPermissions struct {
	PubAllow []string
	SubAllow []string
	PubDeny  []string
	MaxSubs  int
}

// SessionPerms returns the permissions the edgewire-session JWT must carry.
func SessionPerms(dev, sid string) (SessionPermissions, error) {
	pub, sub, err := signal.Subjects(signal.SideClient, dev, sid)
	if err != nil {
		return SessionPermissions{}, err
	}
	return SessionPermissions{
		PubAllow: []string{pub},
		SubAllow: []string{sub, InboxPrefix(sid) + ".>"},
		PubDeny:  []string{"edge.>", "backend.>", "$JS.>"},
		MaxSubs:  16,
	}, nil
}

// InboxPrefix is the per-session inbox prefix the JWT allows.
func InboxPrefix(sid string) string { return "_INBOX." + sid }

// JWTMinter is satisfied by an adapter over the backend's natsauth.Minter.
type JWTMinter interface {
	CanMint(role string) bool
	// MintSession returns a user JWT for userPub carrying SessionPerms(dev, sid).
	MintSession(role, dev, sid, userPub string, ttl time.Duration) (string, error)
}

// ErrCannotMint maps to HTTP 503: no signing key for the role (fail closed).
var ErrCannotMint = errors.New("backend: edgewire-session role cannot be minted")

// SessionResponse is the body of POST /cli/edgewire/session.
type SessionResponse struct {
	SignedGrant grant.SignedGrant `json:"signed_grant"`
	DeviceICE   signal.ICEInfo    `json:"device_ice"`
	NATSURLs    []string          `json:"nats_urls"`
	NATSJWT     string            `json:"nats_jwt"`
	InboxPrefix string            `json:"inbox_prefix"`
}

// NewSessionResponse assembles the response once the device has answered.
func NewSessionResponse(m JWTMinter, g *grant.Grant, sg grant.SignedGrant, dev signal.ICEInfo, natsURLs []string, userPub string) (SessionResponse, error) {
	if m == nil || !m.CanMint(RoleEdgeWireSession) {
		return SessionResponse{}, ErrCannotMint
	}
	ttl := time.Until(time.Unix(g.EXP, 0))
	jwt, err := m.MintSession(RoleEdgeWireSession, g.Dev, g.SID, userPub, ttl)
	if err != nil {
		return SessionResponse{}, fmt.Errorf("backend: mint session jwt: %w", err)
	}
	return SessionResponse{SignedGrant: sg, DeviceICE: dev, NATSURLs: natsURLs, NATSJWT: jwt, InboxPrefix: InboxPrefix(g.SID)}, nil
}
