GO ?= go
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: all gr8 test release packages clean help
all: gr8

gr8:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="-s -w -X main.version=$(VERSION)" -o build/gr8 ./cmd/gr8

test:
	$(GO) vet ./...
	$(GO) test ./...

# Release binaries for both architectures, with checksums, in build/release.
release:
	mkdir -p build/release
	for arch in amd64 arm64; do \
	  CGO_ENABLED=0 GOOS=linux GOARCH=$$arch $(GO) build -trimpath \
	    -ldflags="-s -w -X main.version=$(VERSION)" -o build/release/gr8-linux-$$arch ./cmd/gr8 && \
	  (cd build/release && sha256sum gr8-linux-$$arch > gr8-linux-$$arch.sha256) || exit 1; \
	done

# RPM and DEB packages from the release binaries; needs nfpm.
packages: release
	RELEASE_TAG=$(VERSION) releng/build-packages.sh

clean:
	rm -rf build

help:
	@echo "gr8 targets:"
	@echo "  gr8       Build build/gr8"
	@echo "  test      Run go vet and the Go tests"
	@echo "  release   Build build/release/gr8-linux-{amd64,arm64} with checksums"
	@echo "  packages  Build the RPM and DEB packages (needs nfpm; VERSION=v0.1.0)"
	@echo "  clean     Remove build/"
