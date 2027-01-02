// ttd detects session and refresh-token theft in IdP logs.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/jakekiernan/token-theft-detector/internal/adapter"
	"github.com/jakekiernan/token-theft-detector/internal/detect"
	"github.com/jakekiernan/token-theft-detector/internal/eval"
	"github.com/jakekiernan/token-theft-detector/internal/ingest"
	"github.com/jakekiernan/token-theft-detector/internal/redact"
	"github.com/jakekiernan/token-theft-detector/internal/ssf"
	"github.com/jakekiernan/token-theft-detector/internal/state"
	"github.com/jakekiernan/token-theft-detector/internal/synth"
)

// pushRetryInterval is how often serve retries SETs a receiver did not accept.
const pushRetryInterval = 10 * time.Second

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "detect":
		err = cmdDetect(os.Args[2:], false)
	case "stream":
		err = cmdDetect(os.Args[2:], true)
	case "synth":
		err = cmdSynth(os.Args[2:])
	case "eval":
		err = cmdEval(os.Args[2:])
	case "keygen":
		err = cmdKeygen(os.Args[2:])
	case "serve":
		err = cmdServe(os.Args[2:])
	case "rules":
		err = cmdRules()
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "ttd: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `ttd — session and refresh-token theft detector

Usage:
  ttd synth   --out DIR [--format normalized|okta|entra] [--seed N]
  ttd detect  --in FILE --format FMT [--state FILE] [--key PEM] [--receiver URL] [--ssf URL --token TOKEN] [--json]
  ttd stream  --format FMT [--in FILE] [--state FILE] [--key PEM] [--receiver URL] [--ssf URL --token TOKEN]
  ttd eval    --in FILE --labels FILE --format FMT
  ttd serve   --listen ADDR --key PEM --token TOKEN [--iss URL] [--aud URL] [--stream-state FILE]
  ttd keygen  --out DIR
  ttd rules
`)
}

func cmdSynth(args []string) error {
	fs := flag.NewFlagSet("synth", flag.ContinueOnError)
	out := fs.String("out", "", "output directory")
	format := fs.String("format", "normalized", "normalized, okta, or entra")
	seed := fs.Uint64("seed", 42, "RNG seed")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return fmt.Errorf("--out is required")
	}
	opts := synth.DefaultOptions()
	opts.Seed = *seed
	ds := synth.Generate(opts)
	if err := synth.WriteJSONL(*out, *format, ds); err != nil {
		return err
	}
	fmt.Printf("wrote %d events and %d labels to %s (%s)\n", len(ds.Events), len(ds.Labels), *out, *format)
	return nil
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("out", "", "output directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return fmt.Errorf("--out is required")
	}
	kp, err := ssf.GenerateKey("ttd-demo")
	if err != nil {
		return err
	}
	if err := ssf.WriteKeyPair(*out, kp); err != nil {
		return err
	}
	fmt.Printf("wrote %s and %s\n", filepath.Join(*out, "set-signer.pem"), filepath.Join(*out, "set-signer.pub.pem"))
	return nil
}

func cmdRules() error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(detect.Catalog())
}

func cmdDetect(args []string, stream bool) (retErr error) {
	fs := flag.NewFlagSet("detect", flag.ContinueOnError)
	in := fs.String("in", "", "input JSONL file (stream defaults to stdin)")
	format := fs.String("format", "normalized", "normalized, okta, or entra")
	keyPath := fs.String("key", "", "PKCS#8 private key for SET signing")
	receiver := fs.String("receiver", "", "SET receiver URL")
	ssfURL := fs.String("ssf", "", "SSF transmitter base URL")
	token := fs.String("token", "", "bearer token for --ssf")
	statePath := fs.String("state", "", "SQLite state file")
	sessionTTL := fs.Duration("session-ttl", 0, "session and family TTL; default 24h, or 168h with --state")
	issuer := fs.String("iss", "https://token-theft-detector.example/demo", "SET issuer")
	audience := fs.String("aud", "https://token-theft-detector.example/receiver", "SET audience")
	asJSON := fs.Bool("json", false, "print detections as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	fmtSel := adapter.Format(*format)
	cfg := detect.DefaultConfig()
	if *sessionTTL > 0 {
		cfg.State.SessionTTL = *sessionTTL
		cfg.State.FamilyTTL = *sessionTTL
	} else if *statePath != "" {
		cfg.State.SessionTTL = 168 * time.Hour
		cfg.State.FamilyTTL = 168 * time.Hour
	}
	var engine *detect.Engine
	if *statePath != "" {
		store, err := state.OpenSQLite(*statePath, cfg.State)
		if err != nil {
			return err
		}
		engine = detect.NewEngineWithStore(cfg, store)
	} else {
		engine = detect.NewEngine(cfg)
	}
	defer func() {
		// A failed final write means a restart loses lineage, so it is an error.
		if closeErr := engine.Close(); closeErr != nil && retErr == nil {
			retErr = fmt.Errorf("save state: %w", closeErr)
		}
	}()

	var signer *ssf.TransmitterConfig
	if *keyPath != "" {
		key, err := ssf.LoadPrivateKey(*keyPath)
		if err != nil {
			return err
		}
		signer = &ssf.TransmitterConfig{Issuer: *issuer, Audience: *audience, KID: "ttd-demo", Key: key}
	}
	if *receiver != "" && signer == nil {
		return fmt.Errorf("--receiver requires --key")
	}
	if *ssfURL != "" && *token == "" {
		return fmt.Errorf("--ssf requires --token")
	}

	emit := func(d detect.Detection) error {
		if err := printDetection(d, *asJSON); err != nil {
			return err
		}
		if *ssfURL != "" {
			return publishDetection(*ssfURL, *token, d)
		}
		if signer == nil || *receiver == "" {
			return nil
		}
		tok, err := ssf.SignDetection(*signer, d)
		if err != nil {
			return err
		}
		return ssf.Push(&http.Client{Timeout: 5 * time.Second}, *receiver, tok)
	}

	var result ingest.RunResult
	var err error
	if stream {
		var r io.Reader = os.Stdin
		if *in != "" {
			f, openErr := os.Open(*in)
			if openErr != nil {
				return openErr
			}
			defer func() { _ = f.Close() }()
			r = f
		}
		result, err = ingest.Stream(r, fmtSel, engine, emit)
	} else {
		if *in == "" {
			return fmt.Errorf("--in is required")
		}
		result, err = ingest.Batch(*in, fmtSel, engine)
		if err == nil {
			for _, d := range result.Detections {
				if emitErr := emit(d); emitErr != nil {
					return emitErr
				}
			}
		}
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "events=%d detections=%d parse_errors=%d skew_rejects=%d duplicate_ids=%d evicted_sessions=%d\n",
		result.Events, len(result.Detections), len(result.Errors), result.Stats.RejectedSkew, result.Stats.DuplicateIDs, result.Stats.EvictedSessions)
	if n := result.Stats.FlushErrors; n > 0 {
		fmt.Fprintf(os.Stderr, "warning: %d state writes failed during the run; last error: %v\n", n, engine.FlushErr())
	}
	return nil
}

func cmdEval(args []string) error {
	fs := flag.NewFlagSet("eval", flag.ContinueOnError)
	in := fs.String("in", "", "input JSONL file")
	labelsPath := fs.String("labels", "", "labels.json")
	format := fs.String("format", "normalized", "normalized, okta, or entra")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *in == "" || *labelsPath == "" {
		return fmt.Errorf("--in and --labels are required")
	}
	engine := detect.NewEngine(detect.DefaultConfig())
	result, err := ingest.Batch(*in, adapter.Format(*format), engine)
	if err != nil {
		return err
	}
	labels, err := eval.LoadLabels(*labelsPath)
	if err != nil {
		return err
	}
	report := eval.Score(labels, result.Detections)
	fmt.Print(eval.FormatReport(report))
	fmt.Fprintf(os.Stderr, "events=%d detections=%d parse_errors=%d\n", result.Events, len(result.Detections), len(result.Errors))
	return nil
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:8788", "loopback listen address")
	keyPath := fs.String("key", "", "PKCS#8 private key for SET signing")
	token := fs.String("token", "", "bearer token for stream management")
	issuer := fs.String("iss", "", "issuer URL; default is http://LISTEN")
	audience := fs.String("aud", "https://token-theft-detector.example/receiver", "SET audience")
	allowNonLoopback := fs.Bool("allow-non-loopback", false, "permit binding outside loopback")
	streamState := fs.String("stream-state", "", "file that keeps streams and undelivered SETs across restarts")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyPath == "" || *token == "" {
		return fmt.Errorf("--key and --token are required")
	}
	key, err := ssf.LoadPrivateKey(*keyPath)
	if err != nil {
		return err
	}
	iss := *issuer
	if iss == "" {
		iss = "http://" + *listen
	}
	tr, err := ssf.NewTransmitter(ssf.ServerConfig{
		Issuer:      iss,
		Audience:    *audience,
		KID:         "ttd-demo",
		Key:         key,
		BearerToken: *token,
		StatePath:   *streamState,
	})
	if err != nil {
		return err
	}
	go func() {
		for range time.Tick(pushRetryInterval) {
			tr.RetryPending()
		}
	}()
	fmt.Fprintf(os.Stderr, "ssf transmitter listening on %s issuer=%s\n", *listen, iss)
	return ssf.ListenAndServeTransmitter(*listen, tr.Handler(), *allowNonLoopback)
}

func publishDetection(base, token string, d detect.Detection) error {
	body, err := json.Marshal(d)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, stringsTrimRight(base)+"/ssf/publish", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ssf publish status %d", resp.StatusCode)
	}
	return nil
}

func stringsTrimRight(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}

func printDetection(d detect.Detection, asJSON bool) error {
	if asJSON {
		redacted := d
		redacted.ActorID = redact.ID(d.ActorID)
		redacted.SessionID = redact.ID(d.SessionID)
		redacted.FamilyID = redact.ID(d.FamilyID)
		redacted.SubjectID = redact.ID(d.SubjectID)
		return json.NewEncoder(os.Stdout).Encode(redacted)
	}
	fmt.Printf("%s %s severity=%s subject=%s/%s event=%s %s\n",
		d.Timestamp.UTC().Format(time.RFC3339), d.RuleID, d.Severity, d.SubjectType, redact.ID(d.SubjectID), d.EventID, d.Summary)
	return nil
}
