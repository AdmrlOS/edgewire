package path

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/stun/v4"
)

func TestPreparedHostSocketSurvivesTransfer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	pre := PrepareCandidates(ctx, ICEConfig{IncludeLoopback: true})
	defer pre.Close()
	<-pre.done
	old := pre.Candidates()
	if len(old) == 0 {
		t.Fatal("no host candidates")
	}
	dst, err := NewICE(ICEConfig{IncludeLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	if err := pre.Transfer(ctx, dst); err != nil {
		t.Fatal(err)
	}
	pre.Close()
	got, err := dst.Local()
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Candidates) != len(old) {
		t.Fatalf("transferred %d/%d", len(got.Candidates), len(old))
	}
	for _, raw := range got.Candidates {
		c, err := ice.UnmarshalCandidate(raw)
		if err != nil {
			t.Fatal(err)
		}
		a, err := net.ResolveUDPAddr("udp", net.JoinHostPort(c.Address(), "0"))
		if err != nil {
			t.Fatal(err)
		}
		a.Port = c.Port()
		sock, err := net.ListenUDP("udp", a)
		if err == nil {
			sock.Close()
			t.Fatal("transferred socket closed by preparation cleanup")
		}
	}
}

func TestPreparedServerReflexiveCandidate(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, a, e := srv.ReadFromUDP(buf)
			if e != nil {
				return
			}
			m := &stun.Message{Raw: append([]byte(nil), buf[:n]...)}
			if m.Decode() != nil {
				continue
			}
			r := stun.MustBuild(stun.NewTransactionIDSetter(m.TransactionID), stun.BindingSuccess, &stun.XORMappedAddress{IP: net.IPv4(198, 51, 100, 9), Port: a.Port})
			_, _ = srv.WriteToUDP(r.Raw, a)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	pre := PrepareCandidates(ctx, ICEConfig{IncludeLoopback: true}, "stun:"+srv.LocalAddr().String())
	defer pre.Close()
	<-pre.done
	for _, raw := range pre.Candidates() {
		c, e := ice.UnmarshalCandidate(raw)
		if e == nil && c.Type() == ice.CandidateTypeServerReflexive {
			return
		}
	}
	t.Fatal("no pre-POST server-reflexive candidate")
}
