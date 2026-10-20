package session

import (
	"context"
	"github.com/AdmrlOS/edgewire/internal/grant"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/identity"
	"github.com/AdmrlOS/edgewire/internal/testkit"
	"github.com/AdmrlOS/quic-go"
)

// noClose lets a throwaway QUIC transport share a PathConn without closing it.
type noClose struct{ net.PacketConn }

func (noClose) Close() error { return nil }

// A bogus connection that reaches the listener first must not consume the
// session: the device drops it alone and the real client still gets in (L2).
// The close reason it sees is the fixed string for the code (L10).
func TestListenSurvivesBogusConnection(t *testing.T) {
	env := testkit.NewEnv([]string{"echo"}, nil)
	cp, dp := udpPair(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	type res struct {
		c   *Conn
		err error
	}
	devCh := make(chan res, 1)
	go func() {
		c, err := Listen(ctx, Config{Key: env.DeviceKey, Policy: grant.NewSessionPolicy(env.Trust, env.Signed, func(string) (string, bool) { return ProtoTCP, true }), ALPN: ALPNStandard, Path: dp,
			Services: func(string) (string, bool) { return ProtoTCP, true }, HandshakeTimeout: 15 * time.Second})
		devCh <- res{c, err}
	}()

	// Bogus peer: valid QUIC, wrong Auth.
	tc, _, err := newTLS(false, ALPNStandard, nil)
	if err != nil {
		t.Fatal(err)
	}
	tr := &quic.Transport{Conn: noClose{cp}}
	q, err := tr.Dial(ctx, net.UDPAddrFromAddrPort(mustAddrPort("127.0.0.1:1")), tc, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	st, err := q.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	bad := identity.Auth{Role: identity.RoleClient}
	if err := WriteFrame(st, Msg{T: MsgAuth, Auth: &bad}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-q.Context().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("device did not drop the bogus connection")
	}
	var ae *quic.ApplicationError
	if !asApp(context.Cause(q.Context()), &ae) || ae.ErrorCode != quic.ApplicationErrorCode(AuthFailed) {
		t.Fatalf("close cause = %v", context.Cause(q.Context()))
	}
	if ae.ErrorMessage != "auth_failed" || strings.Contains(ae.ErrorMessage, "signature") {
		t.Fatalf("reason %q is not the fixed string", ae.ErrorMessage)
	}
	_ = tr.Close()
	_ = cp.SetReadDeadline(time.Time{})

	select {
	case r := <-devCh:
		t.Fatalf("device Listen returned after a bogus connection: %v", r.err)
	default:
	}

	cli, err := Dial(ctx, Config{Key: env.ClientKey, Policy: grant.NewSessionPolicy(env.Trust, env.Signed, nil), ALPN: ALPNStandard, Path: cp})
	if err != nil {
		t.Fatalf("real client: %v", err)
	}
	defer cli.Close(OK, "")
	r := <-devCh
	if r.err != nil {
		t.Fatalf("device: %v", r.err)
	}
	defer r.c.Close(OK, "")
}

func asApp(err error, ae **quic.ApplicationError) bool {
	e, ok := err.(*quic.ApplicationError)
	if ok {
		*ae = e
	}
	return ok
}

func mustAddrPort(s string) (ap netip.AddrPort) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		panic(err)
	}
	return
}
