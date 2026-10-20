// Render a verified public-only interop snapshot for diagnostic-output review.
package main

import (
	"encoding/json"
	"flag"
	"github.com/AdmrlOS/edgewire"
	"github.com/AdmrlOS/edgewire/internal/demo"
	"os"
)

func main() {
	show := flag.Bool("show-public-keys", false, "include full public keys")
	flag.Parse()
	var s edgewire.IdentityInfo
	if err := json.NewDecoder(os.Stdin).Decode(&s); err != nil {
		panic(err)
	}
	if err := demo.WriteIdentity(os.Stdout, s, *show); err != nil {
		panic(err)
	}
}
