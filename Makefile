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
	@if [ -f $(DEMO)/receiver.pid ]; then kill $$(cat $(DEMO)/receiver.pid) 2>/dev/null || true; fi
	@if [ -f $(DEMO)/transmitter.pid ]; then kill $$(cat $(DEMO)/transmitter.pid) 2>/dev/null || true; sleep 0.1; fi
	rm -rf $(DEMO)
	mkdir -p $(DEMO)/keys
	$(BIN)/ttd keygen --out $(DEMO)/keys
	@printf '%s' 'demo-ssf-token' >$(DEMO)/ssf.token
	@if curl -sf http://127.0.0.1:8787/healthz >/dev/null || curl -sf http://127.0.0.1:8788/healthz >/dev/null; then \
		echo "127.0.0.1:8787 or 8788 is already in use" >&2; \
		exit 1; \
	fi
	$(BIN)/ttd serve --listen 127.0.0.1:8788 --key $(DEMO)/keys/set-signer.pem --token demo-ssf-token --iss http://127.0.0.1:8788 >$(DEMO)/transmitter.log 2>&1 & echo $$! >$(DEMO)/transmitter.pid
	@pid=$$(cat $(DEMO)/transmitter.pid); \
	ready=0; \
	for i in 1 2 3 4 5 6 7 8 9 10; do \
		if ! kill -0 $$pid 2>/dev/null; then \
			echo "transmitter exited before becoming ready" >&2; \
			cat $(DEMO)/transmitter.log >&2; \
			exit 1; \
		fi; \
		if curl -sf http://127.0.0.1:8788/healthz >/dev/null; then ready=1; break; fi; \
		sleep 0.2; \
	done; \
	if [ $$ready -ne 1 ]; then \
		echo "transmitter did not become ready" >&2; \
		cat $(DEMO)/transmitter.log >&2; \
		kill $$pid 2>/dev/null || true; \
		exit 1; \
	fi
	$(BIN)/ssf-receiver --listen 127.0.0.1:8787 --pub $(DEMO)/keys/set-signer.pub.pem --iss http://127.0.0.1:8788 --transmitter http://127.0.0.1:8788 --token demo-ssf-token >$(DEMO)/receiver.log 2>&1 & echo $$! >$(DEMO)/receiver.pid
	@pid=$$(cat $(DEMO)/receiver.pid); \
	ready=0; \
	for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do \
		if ! kill -0 $$pid 2>/dev/null; then \
			echo "ssf-receiver exited before becoming ready" >&2; \
			cat $(DEMO)/receiver.log >&2; \
			exit 1; \
		fi; \
		if curl -sf http://127.0.0.1:8787/healthz >/dev/null && grep -q "registered stream" $(DEMO)/receiver.log; then ready=1; break; fi; \
		sleep 0.2; \
	done; \
	if [ $$ready -ne 1 ]; then \
		echo "ssf-receiver did not become ready" >&2; \
		cat $(DEMO)/receiver.log >&2; \
		kill $$pid 2>/dev/null || true; \
		exit 1; \
	fi
	$(BIN)/ttd synth --out $(DEMO)/okta --format okta --seed $(SEED)
	$(BIN)/ttd detect --in $(DEMO)/okta/events.jsonl --format okta --state $(DEMO)/state.db --ssf http://127.0.0.1:8788 --token demo-ssf-token
	@echo
	@echo "=== precision / recall (Okta-style synthetic) ==="
	$(BIN)/ttd eval --in $(DEMO)/okta/events.jsonl --labels $(DEMO)/okta/labels.json --format okta
	@echo
	@echo "=== restart detect with persisted family state ==="
	$(BIN)/ttd detect --in $(DEMO)/okta/events.jsonl --format okta --state $(DEMO)/state.db >/dev/null
	@echo "reopened $(DEMO)/state.db"
	@echo
	@echo "=== stream mode (normalized) ==="
	$(BIN)/ttd synth --out $(DEMO)/normalized --format normalized --seed $(SEED)
	$(BIN)/ttd stream --in $(DEMO)/normalized/events.jsonl --format normalized --state $(DEMO)/stream-state.db >/dev/null
	@echo
	@echo "=== receiver accepted SETs ==="
	@curl -sf http://127.0.0.1:8787/events | python3 -c 'import json,sys; ev=json.load(sys.stdin); print(f"{len(ev)} verified SETs")'
	@kill $$(cat $(DEMO)/receiver.pid) 2>/dev/null || true
	@kill $$(cat $(DEMO)/transmitter.pid) 2>/dev/null || true
	@echo "demo complete (offline, synthetic data only)"

clean:
	rm -rf $(BIN) $(DEMO) coverage.out coverage.html
