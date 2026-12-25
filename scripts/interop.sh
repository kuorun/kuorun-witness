#!/bin/sh
# Test the witness with the programs that Tessera and Sigsum publish.
#   sh scripts/interop.sh
# The first time it downloads their source, and a newer Go for Sigsum.
set -eu
cd "$(dirname "$0")/.."
tools=$(mktemp -d)
trap 'rm -r "$tools"' EXIT

install() { GOBIN=$tools go install "$1"; }
install github.com/transparency-dev/tessera/cmd/examples/posix-oneshot@v1.0.4
install sigsum.org/log-go/cmd/sigsum-log-primary@v0.17.0
for tool in key submit verify; do
	install "sigsum.org/sigsum-go/cmd/sigsum-$tool@v1.0.0"
done

KUO_INTEROP=$tools go test -count=1 -run '^(TestTessera|TestSigsum)$' -v ./cmd/kuorun
