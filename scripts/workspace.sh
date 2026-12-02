#!/bin/sh
# Verify the working copies together in addition to the standalone module gates.
set -eu
root=$(pwd -P)
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
cd "$scratch"
go work init "$root" "$root/providers/aliyun" "$root/cli"
export GOWORK="$scratch/go.work"
cd "$root"
case "$1" in
    integration)
        go test -race -shuffle=on -count=1 ./... ./providers/aliyun/... ./cli/...
        go -C cli build -o "$scratch/cloudnet" ./cmd/cloudnet
        python3 tools/verify_cli.py "$scratch/cloudnet"
        ;;
    catalog)
        mkdir -p bin
        go -C cli build -o "$root/bin/cloudnet" ./cmd/cloudnet
        python3 tools/update_catalog.py
        go -C cli build -o "$root/bin/cloudnet" ./cmd/cloudnet
        ;;
    *) exit 2 ;;
esac
