// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"strings"
	"testing"
)

// pinnedChanges records the change table's SHA-256 per version, as pinned
// does for rule sets: an edit without a version bump fails here.
var pinnedChanges = map[int]string{
	1: "9f5dfd5502d26d015d1df08dfa014df87af56405c5735f5be5de2165aaad55b7",
	2: "8949b09500049e32b6b16f6bf98e4e940614ff3f22d610204c3767cf2b33a7c9",
}

func TestFortiOSChanges(t *testing.T) {
	cs, err := FortiOSChanges()
	if err != nil {
		t.Fatal(err)
	}
	want, ok := pinnedChanges[cs.Version]
	if !ok || want == "" {
		t.Fatalf("fortios-changes version %d has no pinned hash; pin %s", cs.Version, cs.SHA256)
	}
	if cs.SHA256 != want {
		t.Errorf("fortios-changes.json changed (SHA-256 %s) but is still version %d; bump its version and date, and pin the new hash", cs.SHA256, cs.Version)
	}
	// The ML-KEM change gives the numeric token up to 7.6.6 and the name from
	// 7.6.7, as the CLI references do.
	for _, c := range cs.Changes {
		// Going back to a default can bring back what an administrator
		// removed, so no command does it.
		for _, cmd := range c.Commands {
			if strings.Contains(strings.Join(cmd.Lines, "\n"), "unset ") {
				t.Errorf("%s has a command that goes back to a default: %q", c.ID, cmd.Lines)
			}
		}
		// IKEv2 alone would drop the protection a strong preshared key gives
		// in IKEv1, so no command sets it without a post-quantum option.
		if c.ID == "ipsec-ikev2" {
			for v, want := range map[string]string{"7.0.14": "set ppk require", "7.4.12": "set ppk require", "7.6.0": "set ppk require", "7.6.1": "set addke1 37", "7.6.7": "set addke1 ml-kem-1024", "7.6.9": "set addke1 ml-kem-1024", "8.0.3": "set addke1 ml-kem-1024"} {
				cmds := c.CommandsFor(v)
				if len(cmds) != 1 || !strings.Contains(strings.Join(cmds[0].Lines, "\n"), want) {
					t.Errorf("ipsec-ikev2 CommandsFor(%s) = %v, want one block with %q", v, cmds, want)
				}
			}
			for _, cmd := range c.CommandsFor("") {
				if s := strings.Join(cmd.Lines, "\n"); len(cmd.Firmware) == 0 || !strings.Contains(s, "set addke1 ") && !strings.Contains(s, "set ppk require") {
					t.Errorf("ipsec-ikev2 gives IKEv2 without a post-quantum option, or for no firmware in particular: %q", s)
				}
			}
			if !c.Applies("7.0.5") || len(c.CommandsFor("7.0.5")) != 0 {
				t.Error("on a firmware no command is documented for, ipsec-ikev2 applies without commands")
			}
		}
		if c.ID != "ipsec-mlkem-addke" {
			continue
		}
		for v, want := range map[string]string{"7.6.1": "set addke1 37", "7.6.6": "set addke1 37", "7.6.7": "set addke1 ml-kem-1024", "8.0.0": "set addke1 ml-kem-1024", "7.6.9": "set addke1 ml-kem-1024", "8.0.3": "set addke1 ml-kem-1024"} {
			cmds := c.CommandsFor(v)
			if len(cmds) != 1 || !strings.Contains(strings.Join(cmds[0].Lines, "\n"), want) {
				t.Errorf("CommandsFor(%s) = %v, want one block with %q", v, cmds, want)
			}
		}
		if len(c.CommandsFor("")) != 2 {
			t.Error("on an unknown firmware, both variants are shown")
		}
		if c.Applies("7.6.0") || c.Applies("7.4.12") || !c.Applies("7.6.1") || c.Applies("") {
			t.Error("ipsec-mlkem-addke applies from 7.6.1 only, never on an unknown firmware")
		}
	}
}

// validChanges is a minimal change table that ParseChanges accepts; each case
// below breaks it in one way.
const validChanges = `{
  "id": "x", "version": 1, "date": "2026-12-17", "title": "T", "about": "A.",
  "changes": [{
    "id": "c", "group": "exposed-now", "title": "T", "change": "C.", "needs": "N.",
    "when": {"findings": ["dtls-1.0"], "service": "ssl-vpn-tls"},
    "firmware": [{"from": "7.4.4", "to": "7.4.14"}],
    "commands": [{"lines": ["config vpn ssl settings", "end"]}],
    "sources": [{"cite": "C", "url": "https://example.org/", "quote": "Q.", "checked": "2026-12-17"}]
  }]
}`

func TestParseChangesRefuses(t *testing.T) {
	findings := []string{"dtls-1.0"}
	if _, err := ParseChanges([]byte(validChanges), findings); err != nil {
		t.Fatalf("valid change table refused: %v", err)
	}
	cases := []struct{ name, from, to, want string }{
		{"unknown field", `"needs": "N."`, `"needs": "N.", "need": "N."`, "unknown field"},
		{"unknown group", `"group": "exposed-now"`, `"group": "later"`, "group"},
		{"no needs", `"needs": "N."`, `"needs": ""`, "required"},
		{"both selectors", `"findings": ["dtls-1.0"]`, `"findings": ["dtls-1.0"], "keyExchange": ["classical"], "protocol": "tls"`, "exactly one"},
		{"no selector", `"findings": ["dtls-1.0"], `, ``, "exactly one"},
		{"unknown finding", `["dtls-1.0"]`, `["dtls-9"]`, "not a classical rule"},
		{"unknown verdict", `"findings": ["dtls-1.0"]`, `"keyExchange": ["broken"], "protocol": "tls"`, "not a pqc verdict"},
		{"verdict without protocol", `"findings": ["dtls-1.0"]`, `"keyExchange": ["classical"]`, "protocol"},
		{"unknown service", `"service": "ssl-vpn-tls"`, `"service": "web"`, "service"},
		{"bad FIPS-CC", `"service": "ssl-vpn-tls"`, `"service": "ssl-vpn-tls", "fipsCC": "yes"`, "fipsCC"},
		{"EAP on another protocol", `"service": "ssl-vpn-tls"`, `"service": "ssl-vpn-tls", "eap": "off"`, "eap"},
		{"range across branches", `"to": "7.4.14"`, `"to": "7.6.1"`, "crosses release branches"},
		{"commands outside the change's firmware", `"commands": [{"lines"`, `"commands": [{"firmware": [{"from": "7.6.0", "to": "7.6.1"}], "lines"`, "outside the change's firmware"},
		{"no command lines", `"lines": ["config vpn ssl settings", "end"]`, `"lines": []`, "no lines"},
		{"backtick in a command", `"config vpn ssl settings"`, "\"config `x`\"", "backtick"},
		{"non-ASCII in a command", `"config vpn ssl settings"`, `"config vpn ssl settings "`, "printable ASCII"},
		{"markup in a text", `"change": "C."`, `"change": "[C](https://evil.example)"`, "markup"},
		{"no sources", `"sources": [{"cite": "C", "url": "https://example.org/", "quote": "Q.", "checked": "2026-12-17"}]`, `"sources": []`, "cites one"},
		{"duplicate change", `"changes": [{`, `"changes": [{"id": "c", "group": "exposed-now", "title": "T", "change": "C.", "needs": "N.", "when": {"findings": ["dtls-1.0"]}, "sources": [{"cite": "C", "url": "https://example.org/", "quote": "Q.", "checked": "2026-12-17"}]}, {`, "used twice"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if !strings.Contains(validChanges, c.from) {
				t.Fatalf("case does not apply: %q not in the valid change table", c.from)
			}
			_, err := ParseChanges([]byte(strings.Replace(validChanges, c.from, c.to, 1)), findings)
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %q, want it to mention %q", err, c.want)
			}
		})
	}
}
