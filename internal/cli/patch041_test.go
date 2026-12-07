// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"os"
	"path/filepath"
	"testing"
)

// -o - writes to stdout in every command, and no file named "-" appears.
func TestOutputDashIsStdout(t *testing.T) {
	dir := t.TempDir()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	abs := func(p string) string { return filepath.Join(wd, p) }
	t.Chdir(dir)
	golden := abs("../../pkg/testdata/golden/fortios-certs-sslvpn-7.6.cdx.json")
	for _, args := range [][]string{
		{"fortios", abs(fixture), "-o", "-"},
		{"assess", golden, "-o", "-"},
		{"fleet", golden, "-o", "-"},
		{"diff", golden, golden, "-o", "-"},
	} {
		stdout, stderr, err := run(t, args...)
		if err != nil {
			t.Fatalf("%s: %v\n%s", args[0], err, stderr)
		}
		if len(stdout) < 100 {
			t.Errorf("%s -o -: stdout has %d bytes, want the output", args[0], len(stdout))
		}
		if _, err := os.Stat(filepath.Join(dir, "-")); err == nil {
			t.Fatalf("%s -o -: wrote a file named \"-\"", args[0])
		}
	}
}
