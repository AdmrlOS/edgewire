// Package demo formats public-only session diagnostics for the customer examples.
package demo

import (
	"encoding/base64"
	"fmt"
	"github.com/AdmrlOS/edgewire"
	"io"
)

func WriteIdentity(w io.Writer, s edgewire.IdentityInfo, show bool) error {
	if !s.Verified {
		_, err := fmt.Fprintln(w, "session identity verified=false (no current authenticated binding)")
		return err
	}
	if _, err := fmt.Fprintf(w, "session identity verified=true sid=%s issuer_kid=%s\nSigning identity keys only; not TLS ephemeral certificates, KEM keys or signalling nkeys.\n", s.SID, s.IssuerKID); err != nil {
		return err
	}
	for _, role := range []struct {
		name string
		key  edgewire.PublicIdentity
	}{{"local-client", s.Client}, {"peer-device", s.Device}, {"grant-issuer", s.Issuer}} {
		if _, err := fmt.Fprintf(w, "%s hybrid_sha256=%s\n", role.name, role.key.SHA256); err != nil {
			return err
		}
		pq := role.key.MLDSA65
		if pq.Algorithm == "" { // ML-DSA-87 identity
			pq = role.key.PQ
		}
		for _, key := range []edgewire.PublicKeyInfo{role.key.Ed25519, pq} {
			if _, err := fmt.Fprintf(w, "  %s sha256=%s\n", key.Algorithm, key.SHA256); err != nil {
				return err
			}
			if show {
				if _, err := fmt.Fprintf(w, "  %s public_key=%s (base64url padded)\n", key.Algorithm, base64.URLEncoding.EncodeToString(key.Bytes)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
