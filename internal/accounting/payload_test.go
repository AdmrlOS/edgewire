package accounting

import (
	"sync"
	"testing"
)

func TestCounterConcurrentDirections(t *testing.T) {
	var c Counters
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				c.Add("direct", true, 3)
				c.Add("relay_tls", false, 2)
			}
		}()
	}
	wg.Wait()
	c.Add("direct", true, 0)
	c.Add("direct", true, -1)
	if c.Total(true) != 6000 || c.Total(false) != 4000 || c.Bytes("missing", true) != 0 {
		t.Fatal("incorrect cumulative counters")
	}
	var none *Counters
	none.Add("direct", true, 1)
	if none.Total(true) != 0 || none.Bytes("direct", false) != 0 {
		t.Fatal("nil counter")
	}
}
