# Builds the release binaries in dist/ (no dependencies beyond Go 1.21+).
VERSION := $(shell sed -n 's/^const version = "\(.*\)"/\1/p' main.go)

.PHONY: dist test clean
dist:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags "-s -w" -o dist/cisotk-mdr-linux-amd64 .
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags "-s -w" -o dist/cisotk-mdr-linux-arm64 .
	cd dist && sha256sum cisotk-mdr-linux-* > SHA256SUMS
	@echo "built $(VERSION)"

test:
	go vet ./... && go test ./...

clean:
	rm -rf dist
