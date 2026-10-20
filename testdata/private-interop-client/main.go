package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	edgewire "github.com/AdmrlOS/edgewire"
	"io"
	"os"
	"reflect"
	"time"
)

func main() {
	var input struct {
		API   string          `json:"api"`
		Trust json.RawMessage `json:"trust"`
	}
	if err := json.NewDecoder(os.Stdin).Decode(&input); err != nil {
		panic(err)
	}
	c := edgewire.NewClient(edgewire.ClientOptions{TrustJSON: input.Trust, IncludeLoopback: true})
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var conns []*edgewire.Conn
	var binding edgewire.IdentityInfo
	var roots []struct{ KID, Ed25519, MLDSA65 string }
	if err := json.Unmarshal(input.Trust, &roots); err != nil {
		panic(err)
	}
	for _, name := range []string{"web", "other", "udp"} {
		conn, err := c.Open(ctx, edgewire.Options{DeviceID: "11111111-1111-1111-1111-111111111111", OrgID: "22222222-2222-2222-2222-222222222222", Service: name, Credential: "principal", APIURL: input.API, Reliability: edgewire.Reliable})
		if err != nil {
			panic(err)
		}
		id := conn.Identity()
		if !id.Verified || len(id.Client.Ed25519.Bytes) != 32 || len(id.Client.MLDSA65.Bytes) != 1952 || len(id.Device.MLDSA65.Bytes) != 1952 {
			panic("missing verified hybrid identities")
		}
		found := false
		for _, root := range roots {
			ed, _ := base64.URLEncoding.DecodeString(root.Ed25519)
			ml, _ := base64.URLEncoding.DecodeString(root.MLDSA65)
			if root.KID == id.IssuerKID && bytes.Equal(ed, id.Issuer.Ed25519.Bytes) && bytes.Equal(ml, id.Issuer.MLDSA65.Bytes) {
				found = true
			}
		}
		if !found {
			panic("issuer differs from trusted verified key")
		}
		if len(conns) == 0 {
			binding = id
			encoded, _ := json.Marshal(id)
			fmt.Println("PUBLIC_IDENTITY_FIXTURE=" + string(encoded))
		} else if !reflect.DeepEqual(binding, id) {
			panic("pool upgrade changed binding")
		}
		conns = append(conns, conn)
		echo(conn, []byte("boundary-"+name))
	}
	// The issuer TTL is four seconds: retain real payload across renewal.
	time.Sleep(4 * time.Second)
	for _, conn := range conns {
		echo(conn, []byte("after-renew"))
		if !reflect.DeepEqual(binding, conn.Identity()) {
			panic("renewal changed binding")
		}
		if err := conn.Close(); err != nil {
			panic(err)
		}
	}
	fmt.Println("public-root/private-device: tcp udp upgrade renewal payload OK")
}
func echo(conn *edgewire.Conn, want []byte) {
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(want); err != nil {
		panic(err)
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil {
		panic(err)
	}
	if string(got) != string(want) {
		panic("payload mismatch")
	}
}
