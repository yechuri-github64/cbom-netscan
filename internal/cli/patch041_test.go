// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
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

// On firmware with no defaults table, a tunnel with a pre-shared key and no
// authmethod line is assessed as pre-shared-key authentication.
func TestPSKInferredEndToEnd(t *testing.T) {
	dir := t.TempDir()
	in, cbom := filepath.Join(dir, "fw72.conf"), filepath.Join(dir, "fw72.cdx.json")
	writeFile(t, in, "#config-version=FGVM64-7.2.7-FW-build1577-240131:opmode=0:vdom=0:user=admin\nconfig vpn ipsec phase1-interface\n    edit \"t1\"\n        set ike-version 2\n        set proposal aes256-sha256\n        set dhgrp 14\n        set psksecret ENC c3ludGhldGljLXBzaw==\n    next\nend\n")
	if _, stderr, err := run(t, "fortios", in, "-o", cbom); err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	stdout, stderr, err := run(t, "assess", "-f", "json", cbom)
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	var r struct {
		Protocols []struct {
			Name           string `json:"name"`
			Authentication struct {
				Verdict string `json:"verdict"`
			} `json:"authentication"`
		} `json:"protocols"`
	}
	if err := json.Unmarshal([]byte(stdout), &r); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range r.Protocols {
		if p.Name == "FortiOS IPsec phase1-interface t1" {
			found = true
			if p.Authentication.Verdict != "psk" {
				t.Errorf("t1 authentication = %s, want psk", p.Authentication.Verdict)
			}
		}
	}
	if !found {
		t.Errorf("no protocol t1 in %s", stdout)
	}
}

// Comment lines before the header, as Oxidized writes them, are skipped and
// the header is read, so its defaults table applies. With --no-header, a
// comment holding quotes is skipped.
func TestFortiOS_CommentsBeforeHeader(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "oxidized.conf")
	writeFile(t, in, "# Version: FortiGate-VM64 v7.6.5,build3651\n# Serial-Number: FGVMXXXX\n\n#config-version=FGVM64-7.6.5-FW-build3651-251002:opmode=0:vdom=0:user=oxidized\nconfig system global\n    set strong-crypto enable\nend\n")
	stdout, stderr, err := run(t, "fortios", in)
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	if !strings.Contains(stdout, `"cbom-netscan:fortios:defaults-table"`) || strings.Contains(stderr, "no-header") {
		t.Errorf("the header after the comment lines was not read; stderr: %s", stderr)
	}
	cli := filepath.Join(dir, "cli.txt")
	writeFile(t, cli, "# show full-configuration of \"fw1\"\nconfig system global\n    set hostname \"fw1\"\nend\n")
	if _, stderr, err := run(t, "fortios", "--no-header", cli); err != nil {
		t.Errorf("--no-header with a quoted comment: %v\n%s", err, stderr)
	}
}
