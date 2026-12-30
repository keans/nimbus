VERSION ?= $(shell ./scripts/version.sh)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
VERSION_PKG := github.com/keans/nimbus/internal/version
LDFLAGS := -s -w -X $(VERSION_PKG).Version=$(VERSION) -X $(VERSION_PKG).Commit=$(COMMIT) -X $(VERSION_PKG).BuildDate=$(BUILD_DATE)

.PHONY: build build-linux dist apple-lib apple-zip release-snapshot fmt fmt-check test vet check e2e docs docs-serve clean

build:
	CGO_ENABLED=0 go build -ldflags '$(LDFLAGS)' -o bin/nimbus ./cmd/nimbus

build-linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags '$(LDFLAGS)' -o bin/nimbus-linux-amd64 ./cmd/nimbus
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags '$(LDFLAGS)' -o bin/nimbus-linux-arm64 ./cmd/nimbus

# The core as an XCFramework for the macOS and iOS apps' Network
# Extensions (ADR-0047); needs Xcode.
apple-lib:
	NIMBUS_LDFLAGS='$(LDFLAGS)' ./apple/build-lib.sh

# The XCFramework zipped as a release asset, with the checksum that
# Package.swift needs for it (ADR-0059).
apple-zip: apple-lib
	rm -f bin/NimbusCore.xcframework.zip
	mkdir -p bin
	cd apple/build && ditto -c -k --keepParent NimbusCore.xcframework ../../bin/NimbusCore.xcframework.zip
	swift package compute-checksum bin/NimbusCore.xcframework.zip > bin/NimbusCore.xcframework.zip.checksum

# A release build in dist/ as the release workflow makes it, unsigned and
# unpublished (ADR-0059); needs goreleaser and Xcode.
release-snapshot: apple-zip
	NIMBUS_VERSION=$(VERSION) goreleaser release --snapshot --clean --skip=sign,publish

# Binaries for every platform the install script knows, for
# 'nimbus server --downloads bin/dist' (ADR-0044).
dist:
	@mkdir -p bin/dist
	for p in linux-amd64 linux-arm64 darwin-amd64 darwin-arm64; do \
		CGO_ENABLED=0 GOOS=$${p%-*} GOARCH=$${p#*-} go build -ldflags '$(LDFLAGS)' -o bin/dist/nimbus-$$p ./cmd/nimbus || exit 1; \
	done

fmt:
	gofmt -w $$(find . -name '*.go' -not -path './site/*')

# Fails if any Go file is not gofmt-formatted.
fmt-check:
	@out=$$(gofmt -l $$(find . -name '*.go' -not -path './site/*')); \
	if [ -n "$$out" ]; then echo "not gofmt-formatted (run 'make fmt'):"; echo "$$out"; exit 1; fi

vet:
	go vet ./...
	GOOS=linux go vet ./...
	GOOS=darwin go vet ./...

test:
	./scripts/version_test.sh
	go test -race -timeout 120s ./...

check: fmt-check vet test

e2e:
	./test/e2e/run.sh

# Documentation site (ADR-0024), built from README.md and docs/
# with the hugo-geekdoc theme. The theme is a pinned release bundle,
# verified against its checksum; its repository lacks the built assets.
GEEKDOC_VERSION := v5.0.1
GEEKDOC_SHA256  := c970078e53e506b0ff4b8810b761325ea7150d7e2a4c326a34d411b15423f9c3
GEEKDOC_DIR     := site/themes/hugo-geekdoc

$(GEEKDOC_DIR)/VERSION:
	rm -rf $(GEEKDOC_DIR) && mkdir -p $(GEEKDOC_DIR)
	curl -fsSL -o $(GEEKDOC_DIR).tar.gz https://github.com/thegeeklab/hugo-geekdoc/releases/download/$(GEEKDOC_VERSION)/hugo-geekdoc.tar.gz
	echo "$(GEEKDOC_SHA256)  $(GEEKDOC_DIR).tar.gz" | shasum -a 256 -c -
	tar -xzf $(GEEKDOC_DIR).tar.gz -C $(GEEKDOC_DIR) && rm $(GEEKDOC_DIR).tar.gz

docs: $(GEEKDOC_DIR)/VERSION
	hugo --source site --minify --panicOnWarning --destination $(CURDIR)/bin/site

docs-serve: $(GEEKDOC_DIR)/VERSION
	hugo server --source site

clean:
	rm -rf bin dist test/e2e/e2e.log site/resources site/.hugo_build.lock site/themes
