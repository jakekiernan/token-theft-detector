// ssf-receiver verifies CAEP SETs on a loopback listener.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/jakekiernan/token-theft-detector/internal/ssf"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8787", "loopback listen address")
	pub := flag.String("pub", "", "path to PKIX public key PEM")
	jwksURL := flag.String("jwks", "", "JWKS URL; used when -pub is empty")
	issuer := flag.String("iss", "https://token-theft-detector.example/demo", "expected SET issuer")
	audience := flag.String("aud", "https://token-theft-detector.example/receiver", "expected SET audience")
	transmitter := flag.String("transmitter", "", "SSF transmitter base URL")
	token := flag.String("token", "", "bearer token for the transmitter")
	allowNonLoopback := flag.Bool("allow-non-loopback", false, "permit binding outside loopback (not for demo)")
	flag.Parse()

	pubKey, iss, aud, err := loadVerifyKey(*pub, *jwksURL, *transmitter, *issuer, *audience)
	if err != nil {
		log.Fatalf("load verification key: %v", err)
	}
	rx := ssf.NewReceiver(ssf.ReceiverConfig{
		Issuer:   iss,
		Audience: aud,
		Key:      pubKey,
	})

	errCh := make(chan error, 1)
	go func() {
		errCh <- ssf.ListenAndServe(*listen, rx.Handler(), *allowNonLoopback)
	}()
	if err := waitHealth(*listen); err != nil {
		log.Fatal(err)
	}
	if *transmitter != "" {
		if *token == "" {
			fmt.Fprintln(os.Stderr, "ssf-receiver: -token is required with -transmitter")
			os.Exit(2)
		}
		if err := registerPush(*transmitter, *token, "http://"+*listen+"/events"); err != nil {
			log.Fatalf("stream registration: %v", err)
		}
	}
	log.Printf("ssf-receiver listening on %s", *listen)
	if err := <-errCh; err != nil {
		log.Fatal(err)
	}
}

func waitHealth(listen string) error {
	client := &http.Client{Timeout: time.Second}
	var last error
	for i := 0; i < 25; i++ {
		resp, err := client.Get("http://" + listen + "/healthz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
			last = fmt.Errorf("health status %d", resp.StatusCode)
		} else {
			last = err
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("receiver did not become ready: %w", last)
}

func loadVerifyKey(pubPath, jwksURL, transmitter, issuer, audience string) (*ecdsa.PublicKey, string, string, error) {
	if pubPath != "" {
		key, err := ssf.LoadPublicKey(pubPath)
		return key, issuer, audience, err
	}
	if jwksURL == "" && transmitter != "" {
		meta, err := fetchMetadata(transmitter)
		if err != nil {
			return nil, "", "", err
		}
		if iss, ok := meta["issuer"].(string); ok && iss != "" {
			issuer = iss
		}
		if uri, ok := meta["jwks_uri"].(string); ok {
			jwksURL = uri
		}
	}
	if jwksURL == "" {
		return nil, "", "", fmt.Errorf("-pub or -jwks or -transmitter is required")
	}
	key, err := fetchJWKS(jwksURL)
	return key, issuer, audience, err
}

func fetchMetadata(base string) (map[string]any, error) {
	resp, err := http.Get(trimSlash(base) + "/.well-known/ssf-configuration") //nolint:gosec,noctx // demo transmitter URL
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("metadata status %d", resp.StatusCode)
	}
	var meta map[string]any
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&meta); err != nil {
		return nil, err
	}
	return meta, nil
}

func fetchJWKS(jwksURL string) (*ecdsa.PublicKey, error) {
	resp, err := http.Get(jwksURL) //nolint:gosec,noctx // demo JWKS URL
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks status %d", resp.StatusCode)
	}
	var set ssf.JWKS
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&set); err != nil {
		return nil, err
	}
	if len(set.Keys) == 0 {
		return nil, fmt.Errorf("jwks has no keys")
	}
	return ssf.ParseJWK(set.Keys[0])
}

func registerPush(base, token, endpoint string) error {
	client := &http.Client{Timeout: 5 * time.Second}
	var last error
	for i := 0; i < 25; i++ {
		last = tryRegister(client, base, token, endpoint)
		if last == nil {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return last
}

func tryRegister(client *http.Client, base, token, endpoint string) error {
	body, err := json.Marshal(map[string]any{
		"delivery": map[string]string{
			"method":       ssf.MethodPush,
			"endpoint_url": endpoint,
		},
		"events_requested": []string{ssf.EventSessionRevoked, ssf.EventTokenClaimsChange},
		"description":      "loopback demo receiver",
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, trimSlash(base)+"/ssf/stream", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("create stream status %d: %s", resp.StatusCode, raw)
	}
	var created struct {
		StreamID string `json:"stream_id"`
	}
	if err := json.Unmarshal(raw, &created); err != nil {
		return err
	}
	verify, err := json.Marshal(map[string]string{"stream_id": created.StreamID, "state": "demo"})
	if err != nil {
		return err
	}
	req, err = http.NewRequest(http.MethodPost, trimSlash(base)+"/ssf/verify", bytes.NewReader(verify))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err = client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("verify status %d", resp.StatusCode)
	}
	log.Printf("registered stream %s", created.StreamID)
	return nil
}

func trimSlash(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}
