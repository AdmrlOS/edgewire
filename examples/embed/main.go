package main

import (
	"context"
	"flag"
	"github.com/AdmrlOS/edgewire"
	"github.com/AdmrlOS/edgewire/internal/demo"
	"io"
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
	conn, err := edgewire.Open(ctx, opt)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	if err := demo.WriteIdentity(os.Stderr, conn.Identity(), *showKeys); err != nil {
		log.Fatal(err)
	}
	go func() { <-ctx.Done(); conn.Close() }()
	go func() { _, _ = io.Copy(conn, os.Stdin); _ = conn.CloseWrite() }()
	if _, err := io.Copy(os.Stdout, conn); err != nil && ctx.Err() == nil {
		log.Print(err)
	}
}
