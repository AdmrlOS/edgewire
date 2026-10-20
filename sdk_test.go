package edgewire

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestOpenRejectsInvalidBeforeNetwork(t *testing.T) {
	c := NewClient(ClientOptions{})
	defer c.Close()
	for _, o := range []Options{{}, {DeviceID: "bad", OrgID: "org", Service: "web"}, {DeviceID: "11111111-1111-1111-1111-111111111111", OrgID: "22222222-2222-2222-2222-222222222222", Service: "web", Reliability: Deadline(time.Millisecond)}} {
		if _, err := c.Open(context.Background(), o); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("got %v", err)
		}
	}
}
