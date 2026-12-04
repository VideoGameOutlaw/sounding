#!/bin/sh
# Builds the page into web/dist: the WebAssembly lab, Go's loader and the
# static files.
set -eu
cd "$(dirname "$0")/.."
mkdir -p web/dist
GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o web/dist/sounding.wasm ./cmd/wasm
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" web/dist/wasm_exec.js
cp web/index.html web/app.js web/chart.js web/style.css web/dist/
ls -l web/dist/sounding.wasm
