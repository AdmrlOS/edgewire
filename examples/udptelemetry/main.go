// Example: send UDP telemetry to a device-side collector over a datagram flow.
package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"time"

	"github.com/AdmrlOS/edgewire/examples/internal/demo"
	"github.com/AdmrlOS/edgewire/forward"
)

func main() {
	sink, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	defer sink.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	targets := forward.Targets{"telemetry": {ID: "telemetry", Kind: forward.KindUDP, Address: sink.LocalAddr().String()}}
	cli, dev, err := demo.Start(ctx, []string{"telemetry"}, targets)
	if err != nil {
		log.Fatal(err)
	}
	defer dev.Close(0, "")
	defer cli.Close(0, "")

	flow, err := cli.OpenFlow(ctx, "telemetry")
	if err != nil {
		log.Fatal(err)
	}
	defer flow.Close()
	for i := 0; i < 3; i++ {
		if err := flow.Send([]byte(fmt.Sprintf("temp=%d", 20+i))); err != nil {
			log.Fatal(err)
		}
	}
	buf := make([]byte, 64)
	_ = sink.SetReadDeadline(time.Now().Add(5 * time.Second))
	for i := 0; i < 3; i++ {
		n, _, err := sink.ReadFrom(buf)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("collector got %q\n", buf[:n])
	}
}
