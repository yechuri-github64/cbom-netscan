// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"strings"
	"testing"
)

// pinnedFacts records the fact table's SHA-256 per version, as pinned does
// for rule sets: an edit without a version bump fails here. When you change
// the table, bump its version and date, add the new hash, keep the old ones,
// and note the change in the CHANGELOG.
var pinnedFacts = map[int]string{
	1: "fb6415800b8fa37bdc6f912cc8fe2ea6406fdef1de2c7a98c24999af8ffcd299",
}

func TestFortiOSFacts(t *testing.T) {
	fs, err := FortiOSFacts()
	if err != nil {
		t.Fatal(err)
	}
	want, ok := pinnedFacts[fs.Version]
	if !ok || want == "" {
		t.Fatalf("fortios-facts version %d has no pinned hash; pin %s", fs.Version, fs.SHA256)
	}
	if fs.SHA256 != want {
		t.Errorf("fortios-facts.json changed (SHA-256 %s) but is still version %d; bump its version and date, and pin the new hash", fs.SHA256, fs.Version)
	}
}

// TestFortiOSFactsHold pins what the built-in table says, so a change to it
// shows up as a test change too.
func TestFortiOSFactsHold(t *testing.T) {
	fs, err := FortiOSFacts()
	if err != nil {
		t.Fatal(err)
	}
	holds := func(service, version, fipsCC string) []string {
		var ids []string
		for i := range fs.Facts {
			if fs.Facts[i].Holds(service, version, fipsCC) {
				ids = append(ids, fs.Facts[i].KeyExchange)
			}
		}
		return ids
	}
	cases := []struct {
		service, version, fipsCC string
		want                     string // the key exchange, or "" when no fact holds
	}{
		// Before 7.6.5 neither service has a post-quantum option, in any
		// FIPS-CC mode.
		{"ssl-vpn-tls", "7.6.0", "", "classical"},
		{"ssl-vpn-tls", "7.6.4", "off", "classical"},
		{"admin-https-tls", "7.6.4", "on", "classical"},
		// From 7.6.5 the SSL VPN follows its configuration, so no fact
		// holds outside FIPS-CC mode.
		{"ssl-vpn-tls", "7.6.5", "off", ""},
		{"ssl-vpn-tls", "7.6.5", "on", "classical"},
		{"admin-https-tls", "7.6.5", "off", "pq-optional"},
		{"admin-https-tls", "8.0.1", "off", "pq-optional"},
		{"admin-https-tls", "8.0.1", "on", "classical"},
		// A fact limited to one FIPS-CC mode needs that mode to be known.
		{"admin-https-tls", "7.6.5", "", ""},
		// 7.4 has no documented answer, and versions past the documented
		// ranges are not guessed.
		{"ssl-vpn-tls", "7.4.12", "off", ""},
		{"admin-https-tls", "7.4.12", "off", ""},
		{"admin-https-tls", "7.6.9", "off", "pq-optional"},
		{"admin-https-tls", "8.0.3", "off", "pq-optional"},
		{"admin-https-tls", "8.0.3", "on", "classical"},
		{"admin-https-tls", "7.6.10", "off", ""},
		{"admin-https-tls", "8.0.4", "off", ""},
		{"admin-https-tls", "not a version", "off", ""},
		{"admin-ssh", "7.6.4", "off", ""},
	}
	for _, c := range cases {
		got := holds(c.service, c.version, c.fipsCC)
		switch {
		case c.want == "" && len(got) != 0:
			t.Errorf("%s %s fipsCC=%q: facts %v hold, want none", c.service, c.version, c.fipsCC, got)
		case c.want != "" && (len(got) != 1 || got[0] != c.want):
			t.Errorf("%s %s fipsCC=%q: got %v, want exactly [%s]", c.service, c.version, c.fipsCC, got, c.want)
		}
	}
}

// validFacts is a minimal fact table that ParseFacts accepts; each case below
// breaks it in one way.
const validFacts = `{
  "id": "x", "version": 1, "date": "2026-12-17", "title": "T", "about": "A.",
  "facts": [{
    "id": "f", "services": ["admin-https-tls"], "keyExchange": "classical",
    "firmware": [{"from": "7.6.0", "to": "7.6.4"}],
    "summary": "S.",
    "sources": [{"cite": "C", "url": "https://example.org/", "quote": "Q.", "checked": "2026-12-17"}]
  }]
}`

const secondFact = `, {
    "id": "g", "services": ["admin-https-tls"], "keyExchange": "pq-optional", "offersAtLeast": ["X25519MLKEM768"],
    "firmware": [{"from": "7.6.4", "to": "7.6.8"}],
    "summary": "S.",
    "sources": [{"cite": "C", "url": "https://example.org/", "quote": "Q.", "checked": "2026-12-17"}]
  }]`

func TestParseFactsRefuses(t *testing.T) {
	if _, err := ParseFacts([]byte(validFacts)); err != nil {
		t.Fatalf("valid fact table refused: %v", err)
	}
	cases := []struct{ name, from, to, want string }{
		{"unknown field", `"summary": "S."`, `"summary": "S.", "fips": "on"`, "unknown field"},
		{"version 0", `"version": 1`, `"version": 0`, "version"},
		{"no facts", `"facts": [{`, `"facts": [], "x": [{`, ""},
		{"unknown service", `["admin-https-tls"]`, `["admin-ssh"]`, "not one of"},
		{"unknown key exchange", `"keyExchange": "classical"`, `"keyExchange": "pq"`, "not one of"},
		{"pq-optional without offers", `"keyExchange": "classical"`, `"keyExchange": "pq-optional"`, "at least one option"},
		{"offers on a classical fact", `"keyExchange": "classical"`, `"keyExchange": "classical", "offersAtLeast": ["X"]`, "only a pq-optional"},
		{"bad FIPS-CC", `"keyExchange": "classical"`, `"keyExchange": "classical", "fipsCC": "maybe"`, "fipsCC"},
		{"no firmware", `[{"from": "7.6.0", "to": "7.6.4"}]`, `[]`, "no firmware"},
		{"not a version", `"to": "7.6.4"`, `"to": "7.6"`, "major.minor.patch"},
		{"leading zero", `"to": "7.6.4"`, `"to": "7.6.04"`, "major.minor.patch"},
		{"crosses branches", `"to": "7.6.4"`, `"to": "8.0.1"`, "crosses release branches"},
		{"backwards", `"from": "7.6.0"`, `"from": "7.6.5"`, "ends before it starts"},
		{"overlapping ranges", `{"from": "7.6.0", "to": "7.6.4"}`, `{"from": "7.6.0", "to": "7.6.4"}, {"from": "7.6.3", "to": "7.6.6"}`, "overlap"},
		{"contradiction", `}]
}`, `}` + secondFact + `
}`, "contradict"},
		{"no sources", `"sources": [{"cite": "C", "url": "https://example.org/", "quote": "Q.", "checked": "2026-12-17"}]`, `"sources": []`, "cites one"},
		{"checked after date", `"checked": "2026-12-17"`, `"checked": "2026-12-18"`, "checked after"},
		{"markup in summary", `"summary": "S."`, "\"summary\": \"`S`\"", "markup"},
		{"duplicate fact", `"facts": [{`, `"facts": [{"id": "f", "services": ["ssl-vpn-tls"], "keyExchange": "classical", "firmware": [{"from": "7.4.0", "to": "7.4.1"}], "summary": "S.", "sources": [{"cite": "C", "url": "https://example.org/", "quote": "Q.", "checked": "2026-12-17"}]}, {`, "used twice"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if !strings.Contains(validFacts, c.from) {
				t.Fatalf("case does not apply: %q not in the valid fact table", c.from)
			}
			_, err := ParseFacts([]byte(strings.Replace(validFacts, c.from, c.to, 1)))
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %q, want it to mention %q", err, c.want)
			}
		})
	}
	// The same pair of facts is no contradiction when their FIPS-CC
	// conditions exclude each other.
	ok := strings.Replace(validFacts, `"keyExchange": "classical"`, `"keyExchange": "classical", "fipsCC": "on"`, 1)
	ok = strings.Replace(ok, `}]
}`, `}`+strings.Replace(secondFact, `"keyExchange": "pq-optional"`, `"keyExchange": "pq-optional", "fipsCC": "off"`, 1)+`
}`, 1)
	if _, err := ParseFacts([]byte(ok)); err != nil {
		t.Errorf("facts with exclusive FIPS-CC conditions refused: %v", err)
	}
}
