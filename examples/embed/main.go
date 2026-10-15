// Example: embed EdgeWire in an app. The device side passes no Targets and
// serves the accepted streams itself, so the app speaks its own protocol.
package main

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"time"

	"github.com/AdmrlOS/edgewire/examples/internal/demo"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cli, dev, err := demo.Start(ctx, []string{"greeter"}, nil)
	if err != nil {
		log.Fatal(err)
	}
	defer dev.Close(0, "")
	defer cli.Close(0, "")

	// Device app: answer each stream with a greeting.
	go func() {
		for {
			c, target, err := dev.AcceptStream(ctx) // already limited to grant targets
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				name, _ := bufio.NewReader(c).ReadString('\n')
				fmt.Fprintf(c, "hello %s(target %s)\n", name[:len(name)-1], target)
			}()
		}
	}()

	c, err := cli.OpenStream(ctx, "greeter")
	if err != nil {
		log.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintln(c, "world")
	line, _ := bufio.NewReader(c).ReadString('\n')
	fmt.Print(line)
}
