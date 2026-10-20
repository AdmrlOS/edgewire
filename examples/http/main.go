package main

import (
	"context"
	"flag"
	"github.com/AdmrlOS/edgewire"
	"github.com/AdmrlOS/edgewire/internal/demo"
	"io"
	"log"
	"net"
	"net/http"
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
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			conn, err := edgewire.Open(ctx, opt)
			if err == nil {
				err = demo.WriteIdentity(os.Stderr, conn.Identity(), *showKeys)
				if err != nil {
					conn.Close()
				}
			}
			return conn, err
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://workload/", nil)
	if err != nil {
		log.Fatal(err)
	}
	res, err := client.Do(req)
	if err != nil {
		log.Fatal(err)
	}
	defer res.Body.Close()
	if _, err := io.Copy(os.Stdout, res.Body); err != nil {
		log.Fatal(err)
	}
}
