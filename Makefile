GO ?= go
BIN := bin
DEMO := .demo
SEED ?= 42

.PHONY: all build test cover lint vuln demo eval synth clean fmt

all: test build

build:
	mkdir -p $(BIN)
	$(GO) build -trimpath -o $(BIN)/ttd ./cmd/ttd
	$(GO) build -trimpath -o $(BIN)/ssf-receiver ./cmd/ssf-receiver

test:
	$(GO) test -race ./...

cover:
	$(GO) test -race -coverprofile=coverage.out ./...
	$(GO) tool cover -func=coverage.out | tail -n 1

lint:
	golangci-lint run ./...

vuln:
	govulncheck ./...

fmt:
	gofmt -w $$(find . -name '*.go' -not -path './vendor/*')

synth: build
	$(BIN)/ttd synth --out $(DEMO)/normalized --format normalized --seed $(SEED)
	$(BIN)/ttd synth --out $(DEMO)/okta --format okta --seed $(SEED)
	$(BIN)/ttd synth --out $(DEMO)/entra --format entra --seed $(SEED)

eval: synth
	$(BIN)/ttd eval --in $(DEMO)/normalized/events.jsonl --labels $(DEMO)/normalized/labels.json --format normalized
	$(BIN)/ttd eval --in $(DEMO)/okta/events.jsonl --labels $(DEMO)/okta/labels.json --format okta
	$(BIN)/ttd eval --in $(DEMO)/entra/events.jsonl --labels $(DEMO)/entra/labels.json --format entra

demo: build
	rm -rf $(DEMO)
	mkdir -p $(DEMO)/keys
	$(BIN)/ttd keygen --out $(DEMO)/keys
	$(BIN)/ssf-receiver --listen 127.0.0.1:8787 --pub $(DEMO)/keys/set-signer.pub.pem >$(DEMO)/receiver.log 2>&1 & echo $$! >$(DEMO)/receiver.pid
	@for i in 1 2 3 4 5 6 7 8 9 10; do \
		if curl -sf http://127.0.0.1:8787/healthz >/dev/null; then break; fi; \
		sleep 0.2; \
	done
	$(BIN)/ttd synth --out $(DEMO)/okta --format okta --seed $(SEED)
	$(BIN)/ttd detect --in $(DEMO)/okta/events.jsonl --format okta --key $(DEMO)/keys/set-signer.pem --receiver http://127.0.0.1:8787/events
	@echo
	@echo "=== precision / recall (Okta-style synthetic) ==="
	$(BIN)/ttd eval --in $(DEMO)/okta/events.jsonl --labels $(DEMO)/okta/labels.json --format okta
	@echo
	@echo "=== stream mode (normalized) ==="
	$(BIN)/ttd synth --out $(DEMO)/normalized --format normalized --seed $(SEED)
	$(BIN)/ttd stream --in $(DEMO)/normalized/events.jsonl --format normalized >/dev/null
	@echo
	@echo "=== receiver accepted SETs ==="
	@curl -sf http://127.0.0.1:8787/events | python3 -c 'import json,sys; ev=json.load(sys.stdin); print(f"{len(ev)} verified SETs")'
	@kill $$(cat $(DEMO)/receiver.pid) 2>/dev/null || true
	@echo "demo complete (offline, synthetic data only)"

clean:
	rm -rf $(BIN) $(DEMO) coverage.out coverage.html
