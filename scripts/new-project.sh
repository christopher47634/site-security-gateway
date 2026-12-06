#!/bin/sh
# Create an independent, offline-buildable module in a new directory.
set -eu
if [ "$#" -ne 2 ]; then echo "Usage: $0 NEW_DIRECTORY GO_MODULE" >&2; exit 2; fi
src=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
mkdir -- "$1"
cd -- "$1"
export GOWORK=off
cp "$src/starter/main.go" "$src/starter/main_test.go" "$src/starter/integration_test.go" "$src/starter/sites.json" "$src/starter/README.md" .
go mod init "$2"
go mod edit -go=1.26.0
go mod edit -require=github.com/christopher47634/site-security-gateway@v0.2.0
relative=$(realpath --relative-to=. "$src")
go mod edit "-replace=github.com/christopher47634/site-security-gateway=./$relative"
go mod tidy
go mod vendor
go test -mod=vendor ./...
