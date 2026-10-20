package path

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/AdmrlOS/edgewire/internal/signal"
)

func selfSigned(t testing.TB) tls.Certificate {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "t"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

// icePair connects a controlling and a controlled ICE path over loopback.
func icePair(t testing.TB) (cli, dev *ICEPath) {
	t.Helper()
	cs, ds := signal.NewMemPair()
	var err error
	dev, err = NewICE(ICEConfig{IncludeLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	cli, err = NewICE(ICEConfig{IncludeLoopback: true, Controlling: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cli.Close(); dev.Close() })
	ctx := context.Background()
	dev.WaitGathered(ctx, GatherWait)
	if err := dev.Start(ctx, ds, nil); err != nil {
		t.Fatal(err)
	}
	info, _ := dev.Local()
	if err := cli.Start(ctx, cs, &info); err != nil {
		t.Fatal(err)
	}
	for _, p := range []*ICEPath{cli, dev} {
		if err := p.Wait(ctx, 10*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	return cli, dev
}
