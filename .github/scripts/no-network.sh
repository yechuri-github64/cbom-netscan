#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 contributors to cbom-netscan
# SPDX-License-Identifier: Apache-2.0
#
# no-network.sh BINARY
#
# Runs cbom-netscan on every FortiOS test backup, and assesses every golden
# CBOM, under strace, and fails if any run makes a network system call
# (socket, connect, bind, sendto, and the rest of strace's %network class;
# signals, such as the Go runtime's SIGURG, are not logged).
# The tool only reads files; this shows it. It does not claim that the
# binary leaves out Go's net package: crypto/x509 imports it.
#
# A control run first checks that strace does catch a network call here, so
# a tracer that silently fails cannot make the check pass.
set -euo pipefail

bin=${1:?usage: no-network.sh BINARY}
command -v strace >/dev/null || { echo "no-network.sh: strace is required" >&2; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
log=$tmp/trace.log

# Control: bash opening a TCP connection to a closed local port must show up.
strace -f -qq -e trace=%network -e signal=none -o "$log" -- bash -c 'exec 3<>/dev/tcp/127.0.0.1/9' >/dev/null 2>&1 || true
if ! grep -q 'connect(' "$log"; then
	echo "::error::the control run shows no connect call: strace is not tracing here" >&2
	exit 1
fi

runs=0
bad=0
trace() {
	strace -f -qq -e trace=%network -e signal=none -o "$log" -- "$bin" "$@" >/dev/null 2>&1 || true
	runs=$((runs + 1))
	if [ -s "$log" ]; then
		echo "::error::network system calls from: cbom-netscan $*"
		cat "$log"
		bad=$((bad + 1))
	fi
}

trace version
while IFS= read -r -d '' f; do
	trace fortios "$f" -o "$tmp/out.cdx.json"
done < <(find pkg -path '*/testdata/*' -name '*.conf' -print0 | sort -z)
while IFS= read -r -d '' f; do
	trace assess "$f" -o "$tmp/out.md"
	trace assess -f json "$f" -o "$tmp/out.json"
done < <(find pkg/testdata/golden -name '*.cdx.json' -print0 | sort -z)

echo "$runs runs of cbom-netscan, $bad with network system calls"
if [ "$bad" -ne 0 ] || [ "$runs" -lt 10 ]; then
	exit 1
fi
