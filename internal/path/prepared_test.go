package path

import (
	"github.com/AdmrlOS/edgewire/internal/signal"
	"testing"
)

func TestICEUsesPreparedCredentials(t *testing.T) {
	info := signal.ICEInfo{Ufrag: "preparedclientufrag", Pwd: "preparedclientpassword0123456789"}
	p, err := NewICE(ICEConfig{LocalICE: &info})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	got, err := p.Local()
	if err != nil {
		t.Fatal(err)
	}
	if got.Ufrag != info.Ufrag || got.Pwd != info.Pwd {
		t.Fatalf("credentials changed: %+v", got)
	}
}
