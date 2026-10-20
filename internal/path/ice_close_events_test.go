package path

import (
	"testing"
	"time"

	"github.com/pion/ice/v4"
)

func drainICEEvents(t *testing.T, p *ICEPath) {
	t.Helper()
	timeout := time.After(3 * time.Second)
	for {
		select {
		case _, ok := <-p.Events():
			if !ok {
				return
			}
		case <-timeout:
			t.Fatal("ICE event channel did not complete")
		}
	}
}

// Use Pion's actual notifier: Close originates inside the callback, which
// remains in flight past ordinary Agent.Close and emits only when released.
func TestICECloseJoinsDelayedCallback(t *testing.T) {
	p, err := NewICE(ICEConfig{IncludeLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	entered, release, returned := make(chan struct{}), make(chan struct{}), make(chan any, 1)
	if err := p.agent.OnConnectionStateChange(func(s ice.ConnectionState) {
		if s != ice.ConnectionStateChecking {
			return
		}
		defer func() { returned <- recover() }()
		p.Close()
		close(entered)
		<-release
		p.onState(ice.ConnectionStateDisconnected)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.agent.StartDial("remote", "remote-password"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("callback Close blocked")
	}
	// Ordinary Close explicitly does not join notifier callbacks.
	if err := p.agent.Close(); err != nil {
		t.Fatal(err)
	}
	early := false
	timer := time.NewTimer(100 * time.Millisecond)
wait:
	for {
		select {
		case _, ok := <-p.Events():
			if !ok {
				early = true
				break wait
			}
		case <-timer.C:
			break wait
		}
	}
	timer.Stop()
	close(release)
	select {
	case panicValue := <-returned:
		if panicValue != nil {
			t.Errorf("delayed callback panicked: %v", panicValue)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("callback did not return")
	}
	if early {
		t.Error("events closed before delayed notifier returned")
	}
	drainICEEvents(t, p)
}

// Recovery samples valid pairs independently of Pion's callback notifiers.
func TestICECloseRejectsLateValidPairObservation(t *testing.T) {
	p, err := NewICE(ICEConfig{IncludeLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	p.Close()
	drainICEEvents(t, p)
	p.observeValidPairs([]ice.CandidatePairStats{{State: ice.CandidatePairStateSucceeded}})
	if !p.Recovery().FirstValidPair.IsZero() {
		t.Fatal("closed path recorded a new valid pair")
	}
}
