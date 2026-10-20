package main

import (
	"context"
	"flag"
	"github.com/AdmrlOS/edgewire"
	"github.com/AdmrlOS/edgewire/internal/demo"
	"log"
	"os"
	"os/signal"
)

func main() {
	showKeys := flag.Bool("show-public-keys", false, "display full classical and PQC public signing keys (default: SHA-256 fingerprints only)")
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	opt := edgewire.Options{
		DeviceID: os.Getenv("DEVICE"), OrgID: os.Getenv("ADMRL_ORG"),
		Service: os.Getenv("SERVICE"), Credential: os.Getenv("ADMRL_TOKEN"),
		APIURL: os.Getenv("ADMRL_API"),
	}
	if opt.DeviceID == "" || opt.OrgID == "" || opt.Service == "" || opt.Credential == "" {
		log.Fatal("set DEVICE, ADMRL_ORG, SERVICE and ADMRL_TOKEN for your configured workload service")
	}
	// Authenticate once before listening; Forward uses the same pooled session.
	conn, err := edgewire.Open(ctx, opt)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	if err := demo.WriteIdentity(os.Stderr, conn.Identity(), *showKeys); err != nil {
		log.Fatal(err)
	}
	listen := os.Getenv("LISTEN")
	if listen == "" {
		listen = "127.0.0.1:18080"
	}
	if err := edgewire.Forward(ctx, listen, opt); err != nil && ctx.Err() == nil {
		log.Fatal(err)
	}
}
