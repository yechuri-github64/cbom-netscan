// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"os"
	"path/filepath"
	"strings"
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

// A backup with none of the inventoried sections still gives a CBOM, but
// says that every value in it is a firmware default.
func TestFortiOS_NoInventoriedSection(t *testing.T) {
	in := filepath.Join(t.TempDir(), "policy-only.conf")
	writeFile(t, in, "#config-version=FGVMH6-7.6.7-FW-build3704-260601:opmode=0:vdom=0:user=admin\nconfig firewall policy\n    edit 1\n        set name \"allow\"\n    next\nend\n")
	_, stderr, err := run(t, "fortios", in)
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	if !strings.Contains(stderr, "[no-inventoried-section]") || !strings.Contains(stderr, "firmware default") {
		t.Errorf("stderr = %s, want a no-inventoried-section warning", stderr)
	}
	_, stderr, err = run(t, "fortios", fixture)
	if err != nil || strings.Contains(stderr, "no-inventoried-section") {
		t.Errorf("a normal backup: err %v, stderr %s; want no no-inventoried-section warning", err, stderr)
	}
}
