GO ?= go

.PHONY: all gr8 test clean help
all: gr8

gr8:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags="-s -w" -o build/gr8 ./cmd/gr8

test:
	$(GO) vet ./...
	$(GO) test ./...

clean:
	rm -rf build

help:
	@echo "gr8 targets:"
	@echo "  gr8    Build build/gr8"
	@echo "  test   Run go vet and the Go tests"
	@echo "  clean  Remove build/"
