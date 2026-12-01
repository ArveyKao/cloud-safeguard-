# Cloud Safeguard — build/test/demo entry points.
#
# make build   build the web console and the single Go binary (build/csg)
# make test    run the full Go test suite
# make demo    run the end-to-end demo against the built-in mock cloud
# make qa      every automated check: format, vet, tests, race, console, demo, smoke
# make web     rebuild only the web console into web/dist
# make fmt     gofmt the Go tree
# make clean   remove build artifacts

SHELL := /bin/bash
BINARY := build/csg
GO ?= go
NPM ?= npm
DATA_DIR ?= .demo/data
DEMO_PORT ?= 18787
WEB_DIR := web

.PHONY: all build test demo web fmt vet qa clean help catalog

all: build

help:
	@echo "make build   build web console + build/csg"
	@echo "make test    go test ./..."
	@echo "make demo    end-to-end demo (mock cloud, port $(DEMO_PORT))"
	@echo "make qa      full QA run (QA_FLAGS=--docker adds the image check)"
	@echo "make web     build web console only"
	@echo "make catalog regenerate AWS/Alibaba action catalogs (needs network)"
	@echo "make fmt     gofmt -w ."
	@echo "make clean   remove build/ .demo/"

build: web
	mkdir -p build
	$(GO) build -trimpath -ldflags "-s -w" -o $(BINARY) ./cmd/csg

web:
	cd $(WEB_DIR) && $(NPM) install --no-audit --no-fund
	cd $(WEB_DIR) && $(NPM) run build

test:
	$(GO) test ./...

# Regenerates checked-in action catalogs. Needs network; not part of build or CI.
catalog:
	$(GO) run ./cmd/catgen -out internal/capcatalog/catalogdata

fmt:
	$(GO) fmt ./...

vet:
	$(GO) vet ./...

demo: build
	./scripts/demo.sh --port $(DEMO_PORT) --data-dir $(DATA_DIR)

qa:
	./scripts/qa.sh $(QA_FLAGS)

clean:
	rm -rf build .demo
