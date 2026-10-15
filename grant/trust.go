package grant

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/AdmrlOS/edgewire/identity"
)

// TrustedKey is an issuer public key and the scope it may sign for.
type TrustedKey struct {
	Scope string
	Pub   identity.PublicKey
}

// TrustStore maps kid to issuer keys. It is safe for concurrent use and can
// be updated while sessions are being accepted.
type TrustStore struct {
	mu   sync.RWMutex
	keys map[string]TrustedKey
	// Now is overridable for tests.
	Now func() time.Time
}

// NewTrustStore returns an empty store.
func NewTrustStore() *TrustStore { return &TrustStore{keys: map[string]TrustedKey{}} }

// Add registers a key under the kid derived from its public half; a kid that
// does not match the key is refused so a mislabelled key cannot be installed.
func (t *TrustStore) Add(kid, scope string, pub identity.PublicKey) error {
	if scope != ScopeStandard && scope != ScopeRescue {
		return fmt.Errorf("grant: bad trust scope %q", scope)
	}
	if err := pub.Validate(); err != nil {
		return err
	}
	if kid != KID(pub) {
		return fmt.Errorf("grant: kid does not match public key")
	}
	t.mu.Lock()
	t.keys[kid] = TrustedKey{Scope: scope, Pub: pub}
	t.mu.Unlock()
	return nil
}

// Remove drops a kid (key rotation, compromise).
func (t *TrustStore) Remove(kid string) {
	t.mu.Lock()
	delete(t.keys, kid)
	t.mu.Unlock()
}

func (t *TrustStore) now() time.Time {
	if t.Now != nil {
		return t.Now()
	}
	return time.Now()
}

// Verify checks kid, both signatures, scope match, structure, bounds and the
// validity window, and returns the decoded grant. Errors wrap ErrInvalid,
// ErrExpired or ErrUnknown.
func (t *TrustStore) Verify(s SignedGrant) (*Grant, error) {
	return t.VerifyWithPolicy(s, CompatibilityPolicy{})
}

// VerifyWithPolicy retains all signature, issuer-scope and time checks while
// permitting only the explicitly selected legacy rescue application.
func (t *TrustStore) VerifyWithPolicy(s SignedGrant, policy CompatibilityPolicy) (*Grant, error) {
	t.mu.RLock()
	k, ok := t.keys[s.KID]
	t.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: kid %q", ErrUnknown, s.KID)
	}
	sig := identity.Signature{Ed25519: s.SigEd, MLDSA65: s.SigMLDSA}
	if err := identity.Verify(k.Pub, signedBytes(s.Grant), sig); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	g, err := s.DecodeWithPolicy(policy)
	if err != nil {
		return nil, err
	}
	if g.Scope != k.Scope {
		return nil, bad("scope %q signed by %q key", g.Scope, k.Scope)
	}
	now := t.now()
	if now.Add(MaxSkew).Unix() < g.NBF {
		return nil, bad("not yet valid")
	}
	if now.Add(-MaxSkew).Unix() >= g.EXP {
		return nil, ErrExpired
	}
	return g, nil
}

// TrustEntry is one issuer key in the trust-file format, the same JSON the
// Admiral backend serves: a list of {kid, scope, ed25519, mldsa65} objects
// with the key halves in padded URL-safe base64 (identity.ParseB64).
type TrustEntry struct {
	KID     string `json:"kid"`
	Scope   string `json:"scope"`
	Ed25519 string `json:"ed25519"`
	MLDSA65 string `json:"mldsa65"`
}

// NewTrustEntry encodes an issuer key for a trust file.
func NewTrustEntry(scope string, pub identity.PublicKey) TrustEntry {
	ed, ml := pub.B64()
	return TrustEntry{KID: KID(pub), Scope: scope, Ed25519: ed, MLDSA65: ml}
}

// ParseTrustJSON builds a TrustStore from the trust-file JSON. An empty list
// is an error: a store that trusts nothing would fail every grant later with
// a less useful message. Each kid must match its key (see Add).
func ParseTrustJSON(b []byte) (*TrustStore, error) {
	var entries []TrustEntry
	if err := json.Unmarshal(b, &entries); err != nil {
		return nil, fmt.Errorf("grant: trust file: %w", err)
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("grant: trust file lists no issuer keys")
	}
	t := NewTrustStore()
	for i, e := range entries {
		pub, err := identity.ParseB64(e.Ed25519, e.MLDSA65)
		if err != nil {
			return nil, fmt.Errorf("grant: trust file entry %d: %w", i, err)
		}
		if err := t.Add(e.KID, e.Scope, pub); err != nil {
			return nil, fmt.Errorf("grant: trust file entry %d: %w", i, err)
		}
	}
	return t, nil
}

// LoadTrustFile reads a trust file (see ParseTrustJSON).
func LoadTrustFile(path string) (*TrustStore, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- operator-supplied path
	if err != nil {
		return nil, err
	}
	return ParseTrustJSON(b)
}
