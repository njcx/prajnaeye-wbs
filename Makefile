# PrajnaEye-WBS build automation.
# `make build` compiles the CLI binary into this directory (./prajnaeye-wbs).

BIN      := prajnaeye-wbs
PKG      := ./cmd/prajnaeye-wbs
VERSION  ?= 0.1.0
LDFLAGS  := -s -w -X main.version=$(VERSION)
GO       ?= go

# Optional arguments for convenience targets, e.g. `make audit REPO=./testdata/vulnapp`
REPO     ?= ./testdata/vulnapp
ADDR     ?= :8080

.DEFAULT_GOAL := build

.PHONY: build run test test-race test-joern test-e2e vet fmt fmt-check tidy clean clean-data \
        doctor serve audit help

## build: compile the binary to ./prajnaeye-wbs (default target)
build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o ./$(BIN) $(PKG)

## run: build and print the version
run: build
	./$(BIN) version

## test: run all tests (includes real Joern integration + end-to-end loop)
test:
	$(GO) test ./... -count=1

## test-race: run all tests with the race detector
test-race:
	$(GO) test -race ./... -count=1

## test-joern: Joern evidence layer against a real CPG
test-joern:
	$(GO) test ./internal/joern -run TestEvidence -v -count=1

## test-e2e: scripted-LLM + real Joern end-to-end audit loop
test-e2e:
	$(GO) test ./internal/audit -run TestAuditEndToEnd -v -count=1

## vet: run go vet on every package
vet:
	$(GO) vet ./...

## fmt: format all Go sources
fmt:
	gofmt -w ./cmd ./internal ./testdata

## fmt-check: fail if any Go source needs formatting
fmt-check:
	@out="$$(gofmt -l ./cmd ./internal ./testdata)"; \
	if [ -n "$$out" ]; then echo "gofmt needed for:"; echo "$$out"; exit 1; fi

## tidy: tidy go.mod / go.sum
tidy:
	$(GO) mod tidy

## doctor: check workspace, Joern and LLM configuration
doctor: build
	./$(BIN) doctor

## serve: build and start the HTTP API (ADDR=:8080)
serve: build
	./$(BIN) serve --addr $(ADDR)

## audit: build and audit a repository (REPO=./testdata/vulnapp OUT=report.json)
audit: build
	./$(BIN) audit --repo $(REPO) $(if $(OUT),--out $(OUT),)

## clean: remove the built binary from this directory
clean:
	rm -f ./$(BIN)

## clean-data: remove the ./data workspace (audit artifacts, cached CPGs, cloned repos)
clean-data:
	rm -rf ./data

## help: list available targets
help:
	@echo "prajnaeye-wbs targets:"
	@awk '/^## /{desc=substr($$0,4); getline tgt; sub(/:.*/,"",tgt); printf "  %-12s %s\n", tgt, desc}' $(MAKEFILE_LIST)
