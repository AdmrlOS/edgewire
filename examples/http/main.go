// Example: reach an HTTP server on the device through EdgeWire, the way
// `curl localhost:PORT` would after `ewproxy forward`.
package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/AdmrlOS/edgewire/examples/internal/demo"
	"github.com/AdmrlOS/edgewire/forward"
)

func main() {
	// Device side: an app listening on loopback only.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "hello from the device")
	})}
	go srv.Serve(ln)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	targets := forward.Targets{"http": {ID: "http", Kind: forward.KindTCP, Address: ln.Addr().String()}}
	cli, dev, err := demo.Start(ctx, []string{"http"}, targets)
	if err != nil {
		log.Fatal(err)
	}
	defer dev.Close(0, "")
	defer cli.Close(0, "")

	// Client side: a local listener that tunnels to the "http" target.
	local, err := forward.Listen(ctx, cli, "127.0.0.1:0", "http")
	if err != nil {
		log.Fatal(err)
	}
	defer local.Close()
	resp, err := http.Get("http://" + local.Addr().String())
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	fmt.Printf("via %s: %s", cli.Path().Kind, body)
}
