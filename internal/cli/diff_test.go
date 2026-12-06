// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The command compares two files and writes Markdown or JSON; the same CBOM
// twice has no change.
func TestDiff(t *testing.T) {
	a := "../../pkg/testdata/golden/fortios-certs-sslvpn-7.6.cdx.json"
	b := "../../pkg/testdata/golden/fortios-ipsec-7.6.cdx.json"

	stdout, stderr, err := run(t, "diff", a, a)
	if err != nil || stderr != "" {
		t.Fatalf("%v\n%s", err, stderr)
	}
	if !strings.Contains(stdout, "No protocol's verdict changed.") || !strings.Contains(stdout, "## Added (0)") {
		t.Errorf("a CBOM compared with itself:\n%s", stdout)
	}

	out := filepath.Join(t.TempDir(), "diff.json")
	if _, stderr, err := run(t, "diff", "-f", "json", a, b, "-o", out); err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		Format  string `json:"diffFormat"`
		Removed []any  `json:"removed"`
		Added   []any  `json:"added"`
	}
	if err := json.Unmarshal(data, &d); err != nil {
		t.Fatal(err)
	}
	if d.Format != "cbom-netscan/diff/v1" || len(d.Removed) == 0 || len(d.Added) == 0 {
		t.Errorf("diff of two different fixtures = %+v", d)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(out); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("mode = %v (%v), want 0600", info.Mode().Perm(), err)
		}
	}
}

func TestDiff_Refusals(t *testing.T) {
	a := "../../pkg/testdata/golden/fortios-certs-sslvpn-7.6.cdx.json"
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"diff", a}, "accepts 2 arg"},
		{[]string{"diff", "-", a}, "not standard input"},
		{[]string{"diff", "-f", "csv", a, a}, "--format must be markdown or json"},
		{[]string{"diff", a, filepath.Join(t.TempDir(), "missing.cdx.json")}, "missing.cdx.json"},
		{[]string{"diff", a, a, "-o", a}, "is the input"},
	} {
		if _, _, err := run(t, c.args...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: err = %v, want %q", c.args, err, c.want)
		}
	}
}
