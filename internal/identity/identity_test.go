package identity

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func rnd(n int) []byte { b := make([]byte, n); rand.Read(b); return b }

func TestSignVerifyAndBothRequired(t *testing.T) {
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("hello")
	sig, err := k.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(k.Public(), msg, sig); err != nil {
		t.Fatal(err)
	}
	if Verify(k.Public(), []byte("other"), sig) == nil {
		t.Fatal("wrong message verified")
	}
	bad := sig
	bad.Ed25519 = append([]byte(nil), sig.Ed25519...)
	bad.Ed25519[0] ^= 1
	if Verify(k.Public(), msg, bad) == nil {
		t.Fatal("bad ed25519 verified")
	}
	bad = sig
	bad.MLDSA65 = append([]byte(nil), sig.MLDSA65...)
	bad.MLDSA65[10] ^= 1
	if Verify(k.Public(), msg, bad) == nil {
		t.Fatal("bad mldsa verified")
	}
	k2, _ := Generate()
	if Verify(k2.Public(), msg, sig) == nil {
		t.Fatal("wrong key verified")
	}
	// Ed25519 half from one key, ML-DSA half from another.
	s2, _ := k2.Sign(msg)
	if Verify(k.Public(), msg, Signature{Ed25519: sig.Ed25519, MLDSA65: s2.MLDSA65}) == nil {
		t.Fatal("mixed signatures verified")
	}
	if Verify(PublicKey{}, msg, sig) == nil {
		t.Fatal("empty key verified")
	}
}

func TestDeterministicFromSeeds(t *testing.T) {
	a, _ := FromSeeds(bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
	b, _ := FromSeeds(bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
	if !a.Public().Equal(b.Public()) {
		t.Fatal("seeds not deterministic")
	}
	sa, _ := a.Sign([]byte("x"))
	sb, _ := b.Sign([]byte("x"))
	if !bytes.Equal(sa.Ed25519, sb.Ed25519) || !bytes.Equal(sa.MLDSA65, sb.MLDSA65) {
		t.Fatal("signatures not deterministic")
	}
	if len(a.Public().MLDSA65) != 1952 || len(sa.MLDSA65) != 3309 {
		t.Fatalf("ML-DSA-65 sizes: pub %d sig %d", len(a.Public().MLDSA65), len(sa.MLDSA65))
	}
	if _, err := FromSeeds(nil, nil); err == nil {
		t.Fatal("empty seeds accepted")
	}
	if _, err := FromSeeds(make([]byte, 32), make([]byte, 5)); err == nil {
		t.Fatal("short mldsa seed accepted")
	}
}

func TestSaveLoad(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "id")
	k, _ := Generate()
	if err := k.Save(dir, "k"); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(filepath.Join(dir, "k"))
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", st.Mode().Perm())
		}
		if d, _ := os.Stat(dir); d.Mode().Perm() != 0o700 {
			t.Fatalf("dir mode %v", d.Mode().Perm())
		}
	}
	l, err := Load(dir, "k")
	if err != nil || !l.Public().Equal(k.Public()) {
		t.Fatalf("%v", err)
	}
	if runtime.GOOS != "windows" {
		os.Chmod(filepath.Join(dir, "k"), 0o644)
		if _, err := Load(dir, "k"); err == nil {
			t.Fatal("world-readable key loaded")
		}
		os.Chmod(filepath.Join(dir, "k"), 0o600)
	}
	os.WriteFile(filepath.Join(dir, "junk"), []byte("not cbor"), 0o600)
	if _, err := Load(dir, "junk"); err == nil {
		t.Fatal("junk loaded")
	}
	if _, err := Load(dir, "missing"); !os.IsNotExist(err) {
		t.Fatalf("missing: %v", err)
	}
	lc1, err := LoadOrCreate(dir, "new")
	if err != nil {
		t.Fatal(err)
	}
	lc2, err := LoadOrCreate(dir, "new")
	if err != nil || !lc1.Public().Equal(lc2.Public()) {
		t.Fatal("LoadOrCreate not stable")
	}
	// Save overwrites atomically without leaving temp files.
	k.Save(dir, "k")
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if bytes.Contains([]byte(e.Name()), []byte(".tmp")) {
			t.Fatalf("temp file left: %s", e.Name())
		}
	}
}

type conn struct {
	local, peer, exp []byte
}

func newConn() conn { return conn{rnd(91), rnd(91), rnd(64)} }

func input(c conn, sid string, grant []byte) AuthInput {
	return AuthInput{SID: sid, Grant: grant, LocalSPKI: c.local, PeerSPKI: c.peer, Exporter: c.exp}
}

// mirror is the peer's view of the same connection.
func mirror(c conn) conn { return conn{local: c.peer, peer: c.local, exp: c.exp} }

func TestAuthRoundTripAndTamper(t *testing.T) {
	dev, _ := Generate()
	cli, _ := Generate()
	grant := rnd(300)
	sid := "ew_0123456789abcdef0123"
	c := newConn() // device's view
	in := input(c, sid, grant)
	in.Role = RoleDevice
	a, err := BuildAuth(dev, in)
	if err != nil {
		t.Fatal(err)
	}
	// client's view of the device's Auth
	cv := input(mirror(c), sid, grant)
	if err := VerifyAuth(a, RoleDevice, dev.Public(), cv); err != nil {
		t.Fatalf("valid auth rejected: %v", err)
	}
	type mut struct {
		name string
		f    func(*Auth, *AuthInput, *PublicKey, *Role)
	}
	muts := []mut{
		{"wrong key", func(_ *Auth, _ *AuthInput, p *PublicKey, _ *Role) { *p = cli.Public() }},
		{"sid", func(_ *Auth, i *AuthInput, _ *PublicKey, _ *Role) { i.SID = "ew_ffffffffffffffffffff" }},
		{"grant", func(_ *Auth, i *AuthInput, _ *PublicKey, _ *Role) { i.Grant = rnd(300) }},
		{"local spki", func(_ *Auth, i *AuthInput, _ *PublicKey, _ *Role) { i.LocalSPKI = rnd(91) }},
		{"peer spki", func(_ *Auth, i *AuthInput, _ *PublicKey, _ *Role) { i.PeerSPKI = rnd(91) }},
		{"exporter (other connection)", func(_ *Auth, i *AuthInput, _ *PublicKey, _ *Role) { i.Exporter = rnd(64) }},
		{"swapped spki (no mirror)", func(_ *Auth, i *AuthInput, _ *PublicKey, _ *Role) { i.LocalSPKI, i.PeerSPKI = i.PeerSPKI, i.LocalSPKI }},
		{"expected role", func(_ *Auth, _ *AuthInput, _ *PublicKey, r *Role) { *r = RoleClient }},
		{"relabelled role", func(a *Auth, _ *AuthInput, _ *PublicKey, _ *Role) { a.Role = RoleClient }},
		{"ed sig", func(a *Auth, _ *AuthInput, _ *PublicKey, _ *Role) { a.Ed25519 = rnd(64) }},
		{"mldsa sig", func(a *Auth, _ *AuthInput, _ *PublicKey, _ *Role) { a.MLDSA65 = rnd(3309) }},
		{"empty sigs", func(a *Auth, _ *AuthInput, _ *PublicKey, _ *Role) { a.Signature = Signature{} }},
	}
	for _, m := range muts {
		t.Run(m.name, func(t *testing.T) {
			aa, ii, pub, role := a, cv, dev.Public(), RoleDevice
			m.f(&aa, &ii, &pub, &role)
			if VerifyAuth(aa, role, pub, ii) == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestAuthReplayAcrossConnections(t *testing.T) {
	dev, _ := Generate()
	grant, sid := rnd(100), "ew_0123456789abcdef0123"
	c1, c2 := newConn(), newConn()
	in := input(c1, sid, grant)
	in.Role = RoleDevice
	a, _ := BuildAuth(dev, in)
	if VerifyAuth(a, RoleDevice, dev.Public(), input(mirror(c1), sid, grant)) != nil {
		t.Fatal("original connection failed")
	}
	if VerifyAuth(a, RoleDevice, dev.Public(), input(mirror(c2), sid, grant)) == nil {
		t.Fatal("Auth replayed on a different connection verified")
	}
	// Same exporter and SPKIs but a different TLS certificate pair on one side
	// (a MITM terminating TLS) also fails.
	m := mirror(c1)
	m.local = rnd(91)
	if VerifyAuth(a, RoleDevice, dev.Public(), input(m, sid, grant)) == nil {
		t.Fatal("MITM certificate accepted")
	}
}

func TestAuthRoleReflection(t *testing.T) {
	cli, _ := Generate()
	c := newConn()
	in := input(c, "ew_0123456789abcdef0123", rnd(50))
	in.Role = RoleClient
	a, _ := BuildAuth(cli, in)
	// A reflected client Auth must not pass as the device's, even relabelled
	// and even if the verifier mirrors correctly.
	a.Role = RoleDevice
	if VerifyAuth(a, RoleDevice, cli.Public(), input(mirror(c), in.SID, in.Grant)) == nil {
		t.Fatal("reflected auth accepted")
	}
}

func TestAuthInputValidation(t *testing.T) {
	if _, err := (AuthInput{Role: "root", Exporter: make([]byte, 64)}).Bytes(); err == nil {
		t.Fatal("bad role accepted")
	}
	if _, err := (AuthInput{Role: RoleClient, Exporter: make([]byte, 10)}).Bytes(); err == nil {
		t.Fatal("short exporter accepted")
	}
	k, _ := Generate()
	if _, err := BuildAuth(k, AuthInput{}); err == nil {
		t.Fatal("empty input accepted")
	}
}

func TestEd25519Only(t *testing.T) {
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("bind")
	sig := k.SignEd25519(msg)
	pub := k.Public().Ed25519
	if !VerifyEd25519(pub, msg, sig) {
		t.Fatal("valid signature rejected")
	}
	if VerifyEd25519(pub, []byte("other"), sig) {
		t.Fatal("wrong message accepted")
	}
	bad := append([]byte(nil), sig...)
	bad[0] ^= 1
	if VerifyEd25519(pub, msg, bad) || VerifyEd25519(pub[:5], msg, sig) || VerifyEd25519(pub, msg, sig[:5]) {
		t.Fatal("invalid input accepted")
	}
	// The classical half must equal the Ed25519 part of the hybrid signature.
	h, err := k.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(h.Ed25519, sig) {
		t.Fatal("hybrid Ed25519 half differs from SignEd25519")
	}
}

func TestPublicKeyB64RoundTrip(t *testing.T) {
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	ed, ml := k.Public().B64()
	if ed[len(ed)-1] != '=' {
		t.Fatalf("expected padded base64, got %q", ed)
	}
	got, err := ParseB64(ed, ml)
	if err != nil || !got.Equal(k.Public()) {
		t.Fatalf("round trip: %v", err)
	}
	if _, err := ParseB64("!!", ml); err == nil {
		t.Fatal("bad ed25519 accepted")
	}
	if _, err := ParseB64(ed, "!!"); err == nil {
		t.Fatal("bad mldsa65 accepted")
	}
	if _, err := ParseB64(ed, ed); err == nil {
		t.Fatal("wrong-length mldsa65 accepted")
	}
	if _, err := ParseB64(strings.TrimRight(ed, "="), ml); err == nil {
		t.Fatal("unpadded accepted")
	}
}

// L14: fsync of file and directory, directory tightening, no symlinks.
func TestSaveDurabilityAndPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("posix permissions")
	}
	var synced []string
	orig := syncFile
	syncFile = func(f *os.File) error { synced = append(synced, f.Name()); return f.Sync() }
	defer func() { syncFile = orig }()

	// A pre-existing, too-open directory is tightened.
	dir := filepath.Join(t.TempDir(), "keys")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	os.Chmod(dir, 0o755)
	k, _ := Generate()
	if err := k.Save(dir, "k"); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(dir); st.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v, want 0700", st.Mode().Perm())
	}
	if len(synced) != 1 || !strings.Contains(synced[0], ".tmp") {
		t.Fatalf("file fsync calls: %v", synced)
	}
	if err := syncDir(dir); err != nil {
		t.Fatalf("directory fsync: %v", err)
	}
}

func TestLoadRefusesSymlinkAndNonRegular(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	dir := t.TempDir()
	k, _ := Generate()
	if err := k.Save(dir, "real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "real"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir, "link"); err == nil {
		t.Fatal("symlinked key loaded")
	}
	if l, err := Load(dir, "real"); err != nil || !l.Public().Equal(k.Public()) {
		t.Fatalf("regular key: %v", err)
	}
	os.Mkdir(filepath.Join(dir, "d"), 0o700)
	if _, err := Load(dir, "d"); err == nil {
		t.Fatal("directory loaded as key")
	}
	// LoadOrCreate must not paper over a symlink by generating a key.
	if _, err := LoadOrCreate(dir, "link"); err == nil {
		t.Fatal("LoadOrCreate replaced a symlink")
	}
}
