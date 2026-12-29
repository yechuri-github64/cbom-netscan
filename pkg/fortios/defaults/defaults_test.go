// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package defaults_test

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/defaults"
)

// requiredFields are the fields every table must define, so an extractor
// never silently falls back to "unknown" because a table forgot one.
var requiredFields = map[string][]string{
	"system global": {
		"admin-https-ssl-versions", "admin-https-ssl-ciphersuites", "admin-https-ssl-banned-ciphers",
		"admin-server-cert", "strong-crypto", "ssl-static-key-ciphers",
	},
	// Under system global in the 7.0 and 7.2 tables (sshSections).
	"system ssh-config":          {"ssh-enc-algo", "ssh-kex-algo", "ssh-mac-algo", "ssh-hsk-algo"},
	"vpn ipsec phase1-interface": {"ike-version", "proposal", "dhgrp", "authmethod", "ppk", "signature-hash-alg"},
	"vpn ipsec phase1":           {"ike-version", "proposal", "dhgrp", "authmethod", "ppk", "signature-hash-alg"},
	"vpn ipsec phase2-interface": {"proposal", "pfs", "dhgrp"},
	"vpn ipsec phase2":           {"proposal", "pfs", "dhgrp"},
	"vpn ssl settings":           {"algorithm", "banned-cipher", "ciphersuite", "ssl-min-proto-ver", "ssl-max-proto-ver", "tls-groups", "servercert"},
	// FIPS-CC mode decides whether post-quantum TLS groups are available
	// (fortios-facts.json), so every line must say its default.
	"system fips-cc": {"status"},
}

// sshSections says where each release line keeps its SSH algorithm settings:
// system global in 7.0 and 7.2 (no ssh-config page in their CLI references),
// system ssh-config from 7.4.4.
var sshSections = map[string]string{
	"7.0": "system global",
	"7.2": "system global",
	"7.4": "system ssh-config",
	"7.6": "system ssh-config",
	"8.0": "system ssh-config",
}

func TestTables_WellFormed(t *testing.T) {
	versionRE := regexp.MustCompile(`^\d+\.\d+\.\d+$`)
	ts := defaults.Tables()
	if len(ts) == 0 {
		t.Fatal("no embedded tables")
	}
	for _, tb := range ts {
		if tb.Name == "" || len(tb.Versions) == 0 {
			t.Errorf("table %q: missing name or versions", tb.Name)
		}
		for _, v := range tb.Versions {
			if !versionRE.MatchString(v) {
				t.Errorf("table %s: version %q is not maj.min.patch", tb.Name, v)
			}
		}
		sshAt, known := sshSections[tb.Name]
		if !known {
			t.Errorf("table %s: not in sshSections; say where its SSH settings live", tb.Name)
		}
		for section, fields := range requiredFields {
			for _, f := range fields {
				lookIn, other := section, ""
				if section == "system ssh-config" {
					lookIn, other = sshAt, "system ssh-config"
					if sshAt == other {
						other = "system global"
					}
					// The extractor reads the section the table names, so a
					// field in both, or in the wrong one, is a defect.
					if _, dup := tb.Field(other, f); dup {
						t.Errorf("table %s: %s is under %s, but this line keeps it under %s", tb.Name, f, other, sshAt)
					}
				}
				got, ok := tb.Field(lookIn, f)
				if !ok {
					t.Errorf("table %s: missing %s / %s", tb.Name, section, f)
					continue
				}
				checkField(t, tb.Name+": "+section+" / "+f, got)
				for v, o := range got.ByVersion {
					checkField(t, tb.Name+": "+section+" / "+f+" @"+v, o)
				}
			}
		}
	}
}

// checkField: a default has a source, and either a value list or is marked
// undocumented (never both).
func checkField(t *testing.T, where string, f defaults.Field) {
	t.Helper()
	switch {
	case f.Source == "":
		t.Errorf("%s: no source", where)
	case f.Undocumented && f.Value != nil:
		t.Errorf("%s: undocumented but has a value", where)
	case !f.Undocumented && f.Value == nil:
		t.Errorf("%s: no value list (use [] for an empty default, or undocumented)", where)
	}
}

// TestIPsecDefaultsByVersion pins the per-version IPsec defaults from the
// research notes (§3.3, §3.4, §9).
func TestIPsecDefaultsByVersion(t *testing.T) {
	cases := []struct {
		version, section, field, want string // want "undocumented" for no default
		noteHas                       string
	}{
		{"7.4.12", "vpn ipsec phase1-interface", "dhgrp", "14", "20 and 21"},
		{"7.6.4", "vpn ipsec phase1-interface", "dhgrp", "14", "20 and 21"},
		{"7.6.5", "vpn ipsec phase1-interface", "dhgrp", "20", "Model-dependent"},
		{"7.6.6", "vpn ipsec phase1", "dhgrp", "20", "Model-dependent"},
		{"7.6.7", "vpn ipsec phase1-interface", "dhgrp", "20", "20 and 21"},
		{"7.6.8", "vpn ipsec phase1-interface", "dhgrp", "20", "20 and 21"},
		{"7.6.8", "vpn ipsec phase2", "dhgrp", "20", ""},
		{"7.6.9", "vpn ipsec phase1-interface", "dhgrp", "20", "20 and 21"},
		{"7.6.9", "vpn ipsec phase1", "dhgrp", "20", "20 and 21"},
		{"7.6.9", "vpn ipsec phase2-interface", "dhgrp", "20", ""},
		{"7.6.9", "vpn ssl settings", "tls-groups", "P-521 P-384 ML-KEM768 ML-KEM1024 P-384-MLKEM1024 P-256-MLKEM768 X25519-MLKEM768 X448 FFDHE4096 FFDHE6144 FFDHE8192", ""},
		{"8.0.3", "vpn ipsec phase1-interface", "ike-version", "2", "upgrading does not change"},
		{"7.6.1", "vpn ipsec phase1-interface", "dhgrp", "14", "20 and 21"},
		{"7.4.4", "vpn ipsec phase1-interface", "dhgrp", "14", "20 and 21"},
		{"8.0.0", "vpn ipsec phase2", "dhgrp", "20", ""},
		{"7.6.7", "vpn ipsec phase2-interface", "dhgrp", "20", ""},
		{"8.0.1", "vpn ipsec phase2", "dhgrp", "20", ""},
		{"7.6.7", "vpn ipsec phase1-interface", "ike-version", "1", ""},
		{"8.0.1", "vpn ipsec phase1-interface", "ike-version", "2", "upgrading does not change"},
		{"7.6.7", "vpn ipsec phase1-interface", "signature-hash-alg", "sha2-512", ""},
		{"7.4.12", "vpn ipsec phase1-interface", "ppk", "disable", ""},
		{"7.6.7", "vpn ipsec phase1", "ppk", "disable", ""},
		{"8.0.1", "vpn ipsec phase1-interface", "ppk", "disable", ""},
		{"8.0.1", "vpn ipsec phase1-interface", "signature-hash-alg", "identity", ""},
		{"7.6.7", "vpn ipsec phase2-interface", "pfs", "enable", ""},
		{"7.6.7", "vpn ipsec phase1-interface", "addke1", "", ""},
		{"7.6.7", "vpn ipsec phase1-interface", "proposal", "undocumented", ""},
		{"8.0.1", "vpn ipsec phase2", "proposal", "undocumented", ""},
		{"7.4.12", "vpn ssl settings", "tls-groups", "undocumented", ""},
		{"7.6.4", "vpn ssl settings", "tls-groups", "undocumented", ""},
		{"7.6.5", "vpn ssl settings", "tls-groups", "P-521 P-384 ML-KEM768 ML-KEM1024 P-384-MLKEM1024 P-256-MLKEM768 X25519-MLKEM768 X448 FFDHE4096 FFDHE6144 FFDHE8192", ""},
		{"8.0.1", "vpn ssl settings", "tls-groups", "P-521 P-384 ML-KEM768 ML-KEM1024 P-384-MLKEM1024 P-256-MLKEM768 X25519-MLKEM768 X448 FFDHE4096 FFDHE6144 FFDHE8192", ""},
		{"7.6.7", "vpn ssl settings", "ssl-min-proto-ver", "tls1-2", ""},
		{"7.6.7", "vpn ssl settings", "banned-cipher", "SHA1 SHA256 SHA384", ""},
		{"7.4.12", "vpn ssl settings", "dtls-tunnel", "enable", ""},
	}
	for _, tc := range cases {
		d := defaults.ForVersion(tc.version)
		f, ok := d.Field(tc.section, tc.field)
		if !ok {
			t.Errorf("%s %s / %s: missing", tc.version, tc.section, tc.field)
			continue
		}
		got := strings.Join(f.Value, " ")
		if f.Undocumented {
			got = "undocumented"
		}
		if got != tc.want {
			t.Errorf("%s %s / %s = %q, want %q", tc.version, tc.section, tc.field, got, tc.want)
		}
		if tc.noteHas != "" && !strings.Contains(f.Note, tc.noteHas) {
			t.Errorf("%s %s / %s note %q lacks %q", tc.version, tc.section, tc.field, f.Note, tc.noteHas)
		}
		if f.ByVersion != nil {
			t.Errorf("%s %s / %s: resolved field still carries ByVersion", tc.version, tc.section, tc.field)
		}
	}
	// IKEv1 tunnels use main mode by default in every table.
	for _, v := range []string{"7.0.14", "7.2.8", "7.4.4", "7.6.0", "8.0.3"} {
		for _, section := range []string{"vpn ipsec phase1-interface", "vpn ipsec phase1"} {
			if f, ok := defaults.ForVersion(v).Field(section, "mode"); !ok || strings.Join(f.Value, " ") != "main" {
				t.Errorf("%s %s / mode = %q (present %v), want main", v, section, f.Value, ok)
			}
		}
	}
	// DTLS settings are documented up to 7.6.2 and not from 7.6.3.
	for v, want := range map[string]string{"7.0.19": "enable", "7.2.14": "enable", "7.4.12": "enable", "7.6.2": "enable", "7.6.3": "", "7.6.9": "", "8.0.3": ""} {
		f, ok := defaults.ForVersion(v).Field("vpn ssl settings", "dtls-tunnel")
		if got := strings.Join(f.Value, " "); (want == "" && ok && !f.Undocumented) || (want != "" && got != want) {
			t.Errorf("%s dtls-tunnel = %q (present %v, undocumented %v), want %q", v, got, ok, f.Undocumented, want)
		}
	}
	if _, ok := defaults.ForVersion("7.4.12").Field("vpn ipsec phase1-interface", "addke1"); ok {
		t.Errorf("7.4.12 has an addke1 default, but addke is absent before 7.6.3")
	}
}

func TestForVersion(t *testing.T) {
	cases := []struct {
		version, want string // want "" means no table
	}{
		{"7.4.12", "7.4"},
		{"7.4.3", ""}, // its SSH settings are laid out differently; not covered
		{"7.4.4", "7.4"},
		{"7.4.8", "7.4"},
		{"7.4.14", "7.4"},
		{"7.4.15", ""},
		{"7.6.0", "7.6"},
		{"7.6.2", "7.6"},
		{"7.6.8", "7.6"},
		{"7.6.9", "7.6"},
		{"7.6.10", ""},
		{"7.6.3", "7.6"},
		{"7.6.7", "7.6"},
		{"8.0.0", "8.0"},
		{"8.0.1", "8.0"},
		{"8.0.2", "8.0"},
		{"8.0.3", "8.0"},
		{"8.0.4", ""},
		{"7.0.8", ""},
		{"7.0.13", ""},
		{"7.0.14", "7.0"},
		{"7.0.19", "7.0"},
		{"7.0.20", ""},
		{"7.2.7", ""},
		{"7.2.8", "7.2"},
		{"7.2.14", "7.2"},
		{"7.2.15", ""},
	}
	for _, tc := range cases {
		got := defaults.ForVersion(tc.version)
		switch {
		case tc.want == "" && got != nil:
			t.Errorf("ForVersion(%s) = table %s, want none", tc.version, got.Name)
		case tc.want != "" && (got == nil || got.Name != tc.want):
			t.Errorf("ForVersion(%s) = %v, want table %s", tc.version, got, tc.want)
		}
	}
}

// TestKexDefaults pins which release lines' SSH key-exchange default includes
// the ML-KEM hybrid (only 8.0). Values within a line can also differ by patch
// (byVersion, for example 7.2.8); TestSSHInSystemGlobalBefore74 covers those.
func TestKexDefaults(t *testing.T) {
	const pq = "mlkem768x25519-sha256"
	for version, wantPQ := range map[string]bool{"7.0.19": false, "7.2.14": false, "7.4.12": false, "7.6.9": false, "8.0.1": true, "8.0.3": true} {
		d := defaults.ForVersion(version)
		f, ok := d.Field("system ssh-config", "ssh-kex-algo")
		if !ok {
			f, ok = d.Field("system global", "ssh-kex-algo") // 7.2 and earlier
		}
		if !ok {
			t.Fatalf("%s: no ssh-kex-algo default", version)
		}
		if got := slices.Contains(f.Value, pq); got != wantPQ {
			t.Errorf("%s: ssh-kex-algo default contains %s = %v, want %v", version, pq, got, wantPQ)
		}
	}
}
