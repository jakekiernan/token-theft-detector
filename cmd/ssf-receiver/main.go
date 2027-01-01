// Command ssf-receiver verifies and records CAEP Security Event Tokens.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/jakekiernan/token-theft-detector/internal/ssf"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8787", "loopback listen address")
	pub := flag.String("pub", "", "path to PKIX public key PEM")
	issuer := flag.String("iss", "https://token-theft-detector.example/demo", "expected SET issuer")
	audience := flag.String("aud", "https://token-theft-detector.example/receiver", "expected SET audience")
	allowNonLoopback := flag.Bool("allow-non-loopback", false, "permit binding outside loopback (not for demo)")
	flag.Parse()

	if *pub == "" {
		fmt.Fprintln(os.Stderr, "ssf-receiver: -pub is required")
		os.Exit(2)
	}
	key, err := ssf.LoadPublicKey(*pub)
	if err != nil {
		log.Fatalf("load public key: %v", err)
	}
	rx := ssf.NewReceiver(ssf.ReceiverConfig{
		Issuer:   *issuer,
		Audience: *audience,
		Key:      key,
	})
	log.Printf("ssf-receiver listening on %s", *listen)
	if err := ssf.ListenAndServe(*listen, rx.Handler(), *allowNonLoopback); err != nil {
		log.Fatal(err)
	}
}
