#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 contributors to cbom-netscan
# SPDX-License-Identifier: Apache-2.0
#
# no-network.sh BINARY
#
# Runs cbom-netscan on every FortiOS and PAN-OS test backup and assesses every
# golden CBOM, under strace, and fails if any run makes a network system call
# (socket, connect, bind, sendto, and the rest of strace's %network class).
# The tool only reads files; this shows it on the test inputs. It does not
# claim that the binary leaves out Go's net package: crypto/x509 imports it.
#
# A check that passes without testing anything is worse than none, so:
# - a control run shows that strace catches a connection made by a forked
#   child, so the tracer works here and follows children (-f);
# - every run must show its own successful execve in the trace, and runs
#   that should succeed must exit 0 and write their output, each to a new
#   file (the tool refuses to overwrite one);
# - every subcommand in "cbom-netscan --help" must be exercised below, so a
#   new command fails this check until a run of it is added.
set -euo pipefail

bin=${1:?usage: no-network.sh BINARY}
command -v strace >/dev/null || { echo "no-network.sh: strace is required" >&2; exit 1; }
[ -x "$bin" ] || { echo "no-network.sh: $bin is not an executable file" >&2; exit 1; }
"$bin" version >/dev/null || { echo "no-network.sh: $bin version failed" >&2; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
log=$tmp/trace.log

# Control: a forked subshell opening a TCP connection to a closed local port
# must show up as a connect call.
strace -f -qq -e trace=%network -e signal=none -o "$log" -- bash -c '(exec 3<>/dev/tcp/127.0.0.1/9) 2>/dev/null; true' >/dev/null 2>&1 || true
if ! grep -q 'connect(' "$log"; then
	echo "::error::the control run shows no connect call from a child: strace is not tracing here" >&2
	exit 1
fi

runs=0
ok=0
bad=0
k=0

calls() {
	grep -v 'execve(' "$1" | grep -Ev '^[0-9]+ +\?\?\?\( <detached \.\.\.>$' || true
}
# trace EXPECT ARGS...: run the binary under strace. EXPECT is "ok" (must
# exit 0) or "any" (a fixture that is meant to be refused). Standard input
# comes from $stdin when set. next sets $out to a new output file name.
trace() {
	local expect=$1
	shift
	local status=0
	strace -f -qq -e trace=%network,execve -e signal=none -o "$log" -- "$bin" "$@" <"${stdin:-/dev/null}" >/dev/null 2>&1 || status=$?
	runs=$((runs + 1))
	if ! grep -q 'execve(.* = 0$' "$log"; then
		echo "::error::cbom-netscan $* did not run under strace" >&2
		exit 1
	fi
	# Any line but the execve is a network call, except strace's marker for a
	# call it could not name because the thread exited during it.
	if calls "$log" | grep -q .; then
		echo "::error::network system calls from: cbom-netscan $*"
		calls "$log"
		bad=$((bad + 1))
	fi
	if [ "$status" -eq 0 ]; then
		ok=$((ok + 1))
	elif [ "$expect" = ok ]; then
		echo "::error::cbom-netscan $* exited with status $status" >&2
		exit 1
	fi
}

next() {
	k=$((k + 1))
	out=$tmp/out-$k.$1
}

declare -A done=()
trace ok version
done[version]=1
trace ok completion bash
done[completion]=1
done[help]=1

fortios_ok=0
while IFS= read -r -d '' f; do
	before=$ok
	next cdx.json
	trace any fortios "$f" -o "$out"
	if [ "$ok" -gt "$before" ]; then
		fortios_ok=$((fortios_ok + 1))
		[ -s "$out" ] || { echo "::error::fortios $f exited 0 but wrote no CBOM" >&2; exit 1; }
	fi
done < <(find pkg -path '*/testdata/*' -name '*.conf' -print0 | sort -z)
golden=$(find pkg/testdata/golden -name 'fortios-*.cdx.json' | wc -l)
if [ "$fortios_ok" -lt "$golden" ]; then
	echo "::error::only $fortios_ok test backups gave a CBOM; the $golden golden CBOMs come from at least as many" >&2
	exit 1
fi
first=$(find pkg -path '*/testdata/*' -name '*.conf' -print | sort | head -n 1)
next cdx.json
trace ok fortios --reproducible "$first" -o "$out"
next cdx.json
stdin=$first
trace ok fortios - -o "$out"
unset stdin
# --no-header: the same backup without its leading header lines.
awk 'body || !/^#/ {body = 1; print}' "$first" >"$tmp/headerless.txt"
next cdx.json
trace ok fortios --no-header "$tmp/headerless.txt" -o "$out"
[ -s "$out" ] || { echo "::error::fortios --no-header wrote no CBOM" >&2; exit 1; }
done[fortios]=1

panos_ok=0
while IFS= read -r -d '' f; do
	next cdx.json
	trace ok panos "$f" -o "$out"
	[ -s "$out" ] || { echo "::error::panos $f wrote no CBOM" >&2; exit 1; }
	panos_ok=$((panos_ok + 1))
done < <(find pkg/panos -path '*/testdata/*' -name '*.xml' -print0 | sort -z)
golden=$(find pkg/testdata/golden -name 'panos-*.cdx.json' | wc -l)
if [ "$panos_ok" -eq 0 ] || [ "$panos_ok" -lt "$golden" ]; then
	echo "::error::only $panos_ok PAN-OS test files gave a CBOM; the $golden golden CBOMs come from at least as many" >&2
	exit 1
fi
first=$(find pkg/panos -path '*/testdata/*' -name '*.xml' -print | sort | head -n 1)
next cdx.json
stdin=$first
trace ok panos --reproducible - -o "$out"
unset stdin
done[panos]=1

# check: the example backup, one with certificates and warnings, and a PAN-OS
# one, to a file and to the default file name in the current folder.
example=docs/example/branch-fw01.conf
for f in "$example" pkg/fortios/extract/sslvpn/testdata/certs-sslvpn-7.6.conf "$first"; do
	next html
	trace ok check "$f" -o "$out"
	[ -s "$out" ] || { echo "::error::check $f wrote no report" >&2; exit 1; }
	next txt
	trace ok check --text "$f" -o "$out"
	[ -s "$out" ] || { echo "::error::check --text $f wrote no report" >&2; exit 1; }
done
abs_bin=$(realpath "$bin")
abs_example=$(realpath "$example")
(
	cd "$tmp"
	bin=$abs_bin
	trace ok check "$abs_example"
	[ "$bad" -eq 0 ]
)
runs=$((runs + 1))
ok=$((ok + 1))
[ -s "$tmp/branch-fw01-report.html" ] || { echo "::error::check wrote no report to its default file name" >&2; exit 1; }
done[check]=1

while IFS= read -r -d '' f; do
	next md
	trace ok assess "$f" -o "$out"
	[ -s "$out" ] || { echo "::error::assess $f wrote no report" >&2; exit 1; }
	next json
	trace ok assess -f json "$f" -o "$out"
	[ -s "$out" ] || { echo "::error::assess -f json $f wrote no report" >&2; exit 1; }
	for format in html text; do
		next "$format"
		trace ok assess -f "$format" "$f" -o "$out"
		[ -s "$out" ] || { echo "::error::assess -f $format $f wrote no report" >&2; exit 1; }
	done
done < <(find pkg/testdata/golden -name '*.cdx.json' -print0 | sort -z)
done[assess]=1

# fleet: the golden CBOMs as one fleet, in both formats.
next md
trace ok fleet pkg/testdata/golden -o "$out"
[ -s "$out" ] || { echo "::error::fleet wrote no summary" >&2; exit 1; }
next csv
trace ok fleet -f csv pkg/testdata/golden -o "$out"
[ -s "$out" ] || { echo "::error::fleet -f csv wrote no summary" >&2; exit 1; }
done[fleet]=1

# diff: two golden CBOMs, in both formats.
mapfile -t pair < <(find pkg/testdata/golden -name 'fortios-*.cdx.json' | sort | head -n 2)
next md
trace ok diff "${pair[0]}" "${pair[1]}" -o "$out"
[ -s "$out" ] || { echo "::error::diff wrote no comparison" >&2; exit 1; }
next json
trace ok diff -f json "${pair[0]}" "${pair[1]}" -o "$out"
[ -s "$out" ] || { echo "::error::diff -f json wrote no comparison" >&2; exit 1; }
done[diff]=1

# Every subcommand must have been exercised.
for cmd in $("$bin" --help | awk '/^Available Commands:/{on=1; next} on && /^$/{exit} on {print $1}'); do
	if [ -z "${done[$cmd]:-}" ]; then
		echo "::error::cbom-netscan $cmd is not exercised by .github/scripts/no-network.sh; add a run of it" >&2
		exit 1
	fi
done

echo "$runs runs of cbom-netscan ($ok exited 0, $((fortios_ok + panos_ok)) test backups gave a CBOM), $bad with network system calls"
[ "$bad" -eq 0 ]
