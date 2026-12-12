#!/bin/sh
set -eu
export GOTOOLCHAIN=go1.27.5
unformatted=$(gofmt -l cmd internal)
if [ -n "$unformatted" ]; then
  printf 'Run gofmt on:\n%s\n' "$unformatted" >&2
  exit 1
fi
go mod verify
go vet ./...
go test -count=1 -v ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
