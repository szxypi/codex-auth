.PHONY: build test vet fmt install clean

VERSION ?= 0.1.0
LDFLAGS := -s -w -X github.com/szxypi/codex-auth/internal/cli.Version=$(VERSION)
PREFIX ?= $(HOME)/.local
BINARY := bin/codex-auth

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/codex-auth

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

install:
	mkdir -p $(PREFIX)/bin
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(PREFIX)/bin/codex-auth ./cmd/codex-auth

clean:
	rm -rf bin dist
