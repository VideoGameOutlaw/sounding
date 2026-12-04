#!/bin/sh
# Runs every fuzz target for the given time each (default 10s).
set -eu
cd "$(dirname "$0")/.."
t="${1:-10s}"
go test -run XXX -fuzz '^FuzzUnpack$' -fuzztime "$t" ./dns
go test -run XXX -fuzz '^FuzzParse$' -fuzztime "$t" ./zone
go test -run XXX -fuzz '^FuzzResolver$' -fuzztime "$t" ./lab
