// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package assess

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

// goldenWith reads a golden FortiOS CBOM and sets (or, for "", removes)
// metadata properties, so one real configuration can stand for several
// firmware versions and FIPS-CC modes.
func goldenWith(t *testing.T, name string, meta map[string]string) *CBOM {
	t.Helper()
	data, err := os.ReadFile("../testdata/golden/" + name + ".cdx.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	m := doc["metadata"].(map[string]any)
	var props []any
	if ps, ok := m["properties"].([]any); ok {
		for _, p := range ps {
			if _, override := meta[p.(map[string]any)["name"].(string)]; !override {
				props = append(props, p)
			}
		}
	}
	for k, v := range meta {
		if v != "" {
			props = append(props, map[string]any{"name": k, "value": v})
		}
	}
	m["properties"] = props
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Read(out)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// The changes for one real configuration (the synthetic SSL VPN and IPsec
// backup) depend on the firmware and FIPS-CC mode: which change applies,
// with which commands, and what is left with no change, and why.
func TestChanges(t *testing.T) {
	const (
		fw   = "cbom-netscan:fortios:firmware"
		fips = "cbom-netscan:fortios:fips-cc:value"
	)
	type want struct {
		changes  []string            // IDs, in report order
		commands map[string]string   // change ID: a line its commands contain
		affects  map[string][]string // change ID: protocol names
		noChange map[string]string   // protocol name: part of the reason
	}
	cases := []struct {
		name string
		meta map[string]string
		want want
	}{
		{"7.6.7 as recorded", map[string]string{}, want{
			changes:  []string{"ipsec-mlkem-addke", "sslvpn-hybrid-groups-only", "sslvpn-tls-1.3-only", "admin-https-tls-1.3-only"},
			commands: map[string]string{"ipsec-mlkem-addke": "set addke1 ml-kem-768", "sslvpn-tls-1.3-only": "set ssl-min-proto-ver tls1-3"},
			affects:  map[string][]string{"ipsec-mlkem-addke": {"FortiOS IPsec phase1-interface partner-sig"}},
			noChange: map[string]string{
				"FortiOS admin HTTPS TLS 1.3": "no setting makes post-quantum required",
				"FortiOS admin SSH":           "no sourced change",
				"Authentication":              "the step after key exchange",
			},
		}},
		{"7.6.3: numeric addke token, admin HTTPS upgrade", map[string]string{fw: "7.6.3"}, want{
			changes:  []string{"ipsec-mlkem-addke", "admin-https-upgrade-7.6.5"},
			commands: map[string]string{"ipsec-mlkem-addke": "set addke1 36"},
			noChange: map[string]string{
				// Post-quantum groups recorded where 7.6.3 has none.
				"FortiOS SSL VPN TLS 1.3": "the key exchange is unknown",
				"FortiOS SSL VPN TLS 1.2": "no sourced change for this protocol on FortiOS 7.6.3",
			},
		}},
		{"7.4.12: a post-quantum preshared key until ML-KEM", map[string]string{fw: "7.4.12"}, want{
			changes:  []string{"ipsec-ppk"},
			commands: map[string]string{"ipsec-ppk": "set ppk require"},
			noChange: map[string]string{"FortiOS admin HTTPS TLS 1.3": "no firmware fact covers FortiOS 7.4.12"},
		}},
		{"7.6.7 in FIPS-CC mode", map[string]string{fips: "enable"}, want{
			changes:  []string{"ipsec-mlkem-addke"},
			noChange: map[string]string{"FortiOS SSL VPN TLS 1.3": "FIPS-CC mode makes the post-quantum TLS groups unavailable"},
		}},
		{"no firmware recorded", map[string]string{fw: ""}, want{
			changes:  nil,
			noChange: map[string]string{"FortiOS IPsec phase1-interface partner-sig": "does not record the firmware"},
		}},
	}
	sets, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		r := Run(goldenWith(t, "fortios-certs-sslvpn-7.6", c.meta), sets, Meta{})
		var ids []string
		byID := map[string]ChangeResult{}
		for _, ch := range r.Changes {
			ids = append(ids, ch.ID)
			byID[ch.ID] = ch
		}
		if !slices.Equal(ids, c.want.changes) {
			t.Errorf("%s: changes %q, want %q", c.name, ids, c.want.changes)
		}
		for id, line := range c.want.commands {
			var all []string
			for _, cmd := range byID[id].Commands {
				all = append(all, cmd.Lines...)
			}
			if !slices.ContainsFunc(all, func(l string) bool { return strings.Contains(l, line) }) {
				t.Errorf("%s: %s commands %q lack %q", c.name, id, all, line)
			}
		}
		for id, names := range c.want.affects {
			var got []string
			for _, a := range byID[id].Affected {
				got = append(got, a.Name)
			}
			if !slices.Equal(got, names) {
				t.Errorf("%s: %s affects %q, want %q", c.name, id, got, names)
			}
		}
		for name, reason := range c.want.noChange {
			i := slices.IndexFunc(r.NoChange, func(n NoChange) bool { return n.Name == name })
			if i < 0 || !strings.Contains(r.NoChange[i].Reason, reason) {
				t.Errorf("%s: no-change for %s = %+v, want a reason with %q", c.name, name, r.NoChange, reason)
			}
		}
		// Nothing is both changed and left without a change.
		for _, ch := range r.Changes {
			for _, a := range ch.Affected {
				if slices.ContainsFunc(r.NoChange, func(n NoChange) bool { return n.Name == a.Name }) {
					t.Errorf("%s: %s is both in %s and without a change", c.name, a.Name, ch.ID)
				}
			}
		}
		if r.ChangeTable == nil || r.ChangeTable.ID != "fortios-changes" {
			t.Errorf("%s: ChangeTable = %+v", c.name, r.ChangeTable)
		}
	}
}

// A classical finding with a sourced change is listed under exposed now,
// before the post-quantum changes; the golden multi-VDOM VM backup allows
// TLS 1.1 for admin HTTPS.
func TestChangesExposedNowFirst(t *testing.T) {
	sets, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	r := Run(goldenWith(t, "fortios-fgvm-multivdom-7.6", map[string]string{}), sets, Meta{})
	if len(r.Changes) == 0 || r.Changes[0].ID != "admin-https-tls-min-1.2" || r.Changes[0].Group != "exposed-now" {
		t.Fatalf("changes = %+v, want admin-https-tls-min-1.2 first", r.Changes)
	}
	if a := r.Changes[0].Affected; len(a) != 1 || a[0].Name != "FortiOS admin HTTPS TLS 1.1" {
		t.Errorf("affected = %+v, want the TLS 1.1 protocol", a)
	}
}
