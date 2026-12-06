SHELL := /bin/sh
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
GO ?= go

.PHONY: all build test race bench fuzz vet fmt check clean archive docker docker-run

all: check build

build:
	$(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/wafapi ./cmd/wafapi
	$(GO) build -trimpath -ldflags '$(LDFLAGS)' -o bin/wafcli ./cmd/wafcli

test:
	$(GO) test ./...

race:
	$(GO) test -race ./...

# No network, no fixtures needed: the benchmarks build the same signal the
# solver sends, so the numbers track the real hot path.
bench:
	$(GO) test ./waf/ -run '^$$' -bench . -benchmem

# FUZZTIME is a Go duration. The default keeps CI sane; bump it locally.
FUZZTIME ?= 30s
fuzz:
	$(GO) test ./waf/ -run '^$$' -fuzz FuzzOpen -fuzztime $(FUZZTIME)
	$(GO) test ./waf/ -run '^$$' -fuzz FuzzParseInputs -fuzztime $(FUZZTIME)
	$(GO) test ./waf/ -run '^$$' -fuzz FuzzParseGoku -fuzztime $(FUZZTIME)

vet:
	$(GO) vet ./...

fmt:
	gofmt -w .

check:
	@test -z "$$(gofmt -l .)" || { echo "gofmt is required:"; gofmt -l .; exit 1; }
	$(GO) vet ./...
	$(GO) test ./...

clean:
	rm -rf bin dist

# One file, every branch and tag, restorable on any host without the network.
# Do this before the repo gets popular, not after it disappears.
archive:
	@mkdir -p dist
	git bundle create dist/aws-waf-full-reverse-$$(git rev-parse --short HEAD).bundle --all
	@ls -lh dist/*.bundle

docker:
	docker build --build-arg VERSION=$(VERSION) -t aws-waf-full-reverse:$(VERSION) .

docker-run: docker
	docker run --rm -p 127.0.0.1:8090:8090 aws-waf-full-reverse:$(VERSION)
