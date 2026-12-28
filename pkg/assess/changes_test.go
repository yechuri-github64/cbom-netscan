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
			changes: []string{"ipsec-mlkem-addke", "sslvpn-hybrid-groups-only", "sslvpn-tls-1.3-only", "admin-https-tls-1.3-only",
				"sslvpn-longer-groups", "admin-ssh-longer-keys", "certificate-longer-key"},
			commands: map[string]string{"ipsec-mlkem-addke": "set addke1 ml-kem-1024", "sslvpn-tls-1.3-only": "set ssl-min-proto-ver tls1-3",
				"sslvpn-longer-groups": "set tls-groups X25519-MLKEM768 ", "admin-ssh-longer-keys": "set ssh-hsk-algo ecdsa-sha2-nistp384 "},
			affects: map[string][]string{
				"ipsec-mlkem-addke":    {"FortiOS IPsec phase1-interface partner-sig"},
				"sslvpn-longer-groups": {"FortiOS SSL VPN TLS 1.2", "FortiOS SSL VPN TLS 1.3"},
				// Two findings, one service.
				"admin-ssh-longer-keys": {"FortiOS admin SSH"},
			},
			noChange: map[string]string{
				"FortiOS admin HTTPS TLS 1.3": "no setting makes post-quantum required",
				"FortiOS admin SSH":           "no sourced post-quantum change",
				"Authentication":              "the step after key exchange",
			},
		}},
		{"7.6.3: numeric addke token, admin HTTPS upgrade", map[string]string{fw: "7.6.3"}, want{
			changes:  []string{"ipsec-mlkem-addke", "admin-https-upgrade-7.6.5", "admin-ssh-longer-keys", "certificate-longer-key"},
			commands: map[string]string{"ipsec-mlkem-addke": "set addke1 37"},
			noChange: map[string]string{
				// Post-quantum groups recorded where 7.6.3 has none.
				"FortiOS SSL VPN TLS 1.3": "the key exchange is unknown",
				"FortiOS SSL VPN TLS 1.2": "no sourced post-quantum change for this protocol on FortiOS 7.6.3",
			},
		}},
		{"7.4.12: a post-quantum preshared key until ML-KEM", map[string]string{fw: "7.4.12"}, want{
			changes:  []string{"ipsec-ppk", "admin-ssh-longer-keys", "certificate-longer-key"},
			commands: map[string]string{"ipsec-ppk": "set ppk require", "admin-ssh-longer-keys": "config system ssh-config"},
			noChange: map[string]string{"FortiOS admin HTTPS TLS 1.3": "no firmware fact covers FortiOS 7.4.12"},
		}},
		{"7.2.14: no setting for the host key", map[string]string{fw: "7.2.14"}, want{
			changes:  []string{"ipsec-ppk", "admin-ssh-longer-keys", "certificate-longer-key"},
			commands: map[string]string{"admin-ssh-longer-keys": "config system global"},
			noChange: map[string]string{"FortiOS SSL VPN TLS 1.3": "no sourced"},
		}},
		{"7.6.7 in FIPS-CC mode", map[string]string{fips: "enable"}, want{
			changes:  []string{"ipsec-mlkem-addke", "admin-ssh-longer-keys", "certificate-longer-key"},
			noChange: map[string]string{"FortiOS SSL VPN TLS 1.3": "FIPS-CC mode makes the post-quantum TLS groups unavailable"},
		}},
		{"no firmware recorded", map[string]string{fw: ""}, want{
			changes:  []string{"certificate-longer-key"},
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
		// Nothing is both changed and left without a change, except that a
		// longer key is not yet a post-quantum one.
		for _, ch := range r.Changes {
			if ch.Group == rules.GroupPrecaution {
				continue
			}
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

// protocolsCBOM is a CBOM with the given metadata properties and one
// protocol per entry.
func protocolsCBOM(t *testing.T, meta map[string]string, protocols ...map[string]any) *CBOM {
	t.Helper()
	properties := func(m map[string]string) []any {
		out := []any{}
		for k, v := range m {
			out = append(out, map[string]any{"name": k, "value": v})
		}
		return out
	}
	comps := []any{map[string]any{"bom-ref": "alg", "type": "cryptographic-asset", "name": "ECP-256",
		"cryptoProperties": map[string]any{"assetType": "algorithm", "algorithmProperties": map[string]any{"primitive": "key-agree"}}}}
	for _, p := range protocols {
		c := map[string]any{"type": "cryptographic-asset", "name": p["name"], "properties": properties(p["props"].(map[string]string)),
			"cryptoProperties": map[string]any{"assetType": "protocol", "protocolProperties": map[string]any{
				"type": p["type"], "version": p["version"], "cryptoRefArray": []string{"alg"}}}}
		if ref, ok := p["ref"]; ok {
			c["bom-ref"] = ref
		}
		comps = append(comps, c)
	}
	data, err := json.Marshal(map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.6",
		"metadata": map[string]any{"properties": properties(meta)}, "components": comps})
	if err != nil {
		t.Fatal(err)
	}
	c, err := Read(data)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// The IPsec changes by firmware and by what the tunnel has: a post-quantum
// preshared key only where it does something, and never IKEv2 alone.
func TestIPsecChanges(t *testing.T) {
	sets, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, firmware, version string
		props                   map[string]string
		change                  string            // the one change, or "" for none
		commands                map[string]string // firmware label: a line of its commands
		reason                  string            // part of the reason when there is no change
	}{
		{name: "optional PPK", firmware: "7.4.12", version: "2", props: map[string]string{"cbom-netscan:kex:ppk": "optional"},
			change: "ipsec-ppk", commands: map[string]string{"": "set ppk require"}},
		{name: "EAP before ML-KEM", firmware: "7.4.12", version: "2", props: map[string]string{"cbom-netscan:fortios:eap": "enable"},
			reason: "FortiOS 7.4.12 silently does not apply a post-quantum preshared key; FortiOS 7.6.1 and later can add an ML-KEM key exchange"},
		{name: "EAP with a PPK that does nothing", firmware: "7.6.0", version: "2", props: map[string]string{"cbom-netscan:fortios:eap": "enable", "cbom-netscan:kex:ppk": "required"},
			reason: "the tunnel uses EAP"},
		{name: "EAP with ML-KEM", firmware: "7.6.7", version: "2", props: map[string]string{"cbom-netscan:fortios:eap": "enable"},
			change: "ipsec-mlkem-addke", commands: map[string]string{"": "set addke1 ml-kem-1024"}},
		{name: "IKEv1 on 7.4", firmware: "7.4.12", version: "1", change: "ipsec-ikev2", commands: map[string]string{"": "set ppk require"}},
		{name: "IKEv1 on 7.6.3", firmware: "7.6.3", version: "1", change: "ipsec-ikev2", commands: map[string]string{"": "set addke1 37"}},
		{name: "IKEv1 on a firmware without either", firmware: "7.0.5", version: "1", change: "ipsec-ikev2", commands: map[string]string{}},
		// Every variant, each with the firmware it is for.
		{name: "IKEv1 on an unknown firmware", version: "1", change: "ipsec-ikev2", commands: map[string]string{
			"7.0.14–7.0.19, 7.2.8–7.2.14, 7.4.4–7.4.14, 7.6.0": "set ppk require", "7.6.1–7.6.6": "set addke1 37", "7.6.7–7.6.9, 8.0.0–8.0.3": "set addke1 ml-kem-1024"}},
	}
	for _, c := range cases {
		props := map[string]string{"cbom-netscan:fortios:interface": "wan1", "cbom-netscan:kex:options": "ECP-256"}
		for k, v := range c.props {
			props[k] = v
		}
		meta := map[string]string{}
		if c.firmware != "" {
			meta["cbom-netscan:fortios:firmware"] = c.firmware
		}
		r := Run(protocolsCBOM(t, meta, map[string]any{"name": "tunnel", "ref": "f", "type": "ike", "version": c.version, "props": props}), sets, Meta{})
		if c.change == "" {
			if len(r.Changes) != 0 || len(r.NoChange) == 0 || r.NoChange[0].Name != "tunnel" || !strings.Contains(r.NoChange[0].Reason, c.reason) {
				t.Errorf("%s: changes %+v, without a change %+v; want none, and a reason with %q", c.name, r.Changes, r.NoChange, c.reason)
			}
			continue
		}
		if len(r.Changes) != 1 || r.Changes[0].ID != c.change || len(r.Changes[0].Commands) != len(c.commands) {
			t.Errorf("%s: changes %+v, want %s with %d blocks of commands", c.name, r.Changes, c.change, len(c.commands))
			continue
		}
		for _, cmd := range r.Changes[0].Commands {
			want, ok := c.commands[cmd.Firmware]
			if !ok || !slices.ContainsFunc(cmd.Lines, func(l string) bool { return strings.Contains(l, want) }) {
				t.Errorf("%s: commands for %q are %q, want %q", c.name, cmd.Firmware, cmd.Lines, c.commands)
			}
		}
	}
}

// Every protocol that is not post-quantum or hybrid is either changed or
// listed without a change, whatever its bom-ref: missing and shared bom-refs
// must not hide one protocol behind another. A phase 2 is left out only when
// its phase 1, which has the change, is there.
func TestChangesLeaveNothingOut(t *testing.T) {
	sets, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	set := map[string]string{"cbom-netscan:fortios:x": "y", "cbom-netscan:kex:options": "ECP-256"}
	admin := map[string]string{"cbom-netscan:fortios:admin-server-cert:value": "x", "cbom-netscan:kex:options": "ECP-256"}
	c := protocolsCBOM(t, map[string]string{"cbom-netscan:fortios:firmware": "7.4.12"},
		map[string]any{"name": "no ref, IKEv1", "type": "ike", "version": "1", "props": set},
		map[string]any{"name": "no ref, admin HTTPS", "type": "tls", "version": "1.2", "props": admin},
		map[string]any{"name": "shared ref, IKEv1", "ref": "same", "type": "ike", "version": "1", "props": set},
		map[string]any{"name": "shared ref, admin HTTPS", "ref": "same", "type": "tls", "version": "1.2", "props": admin},
		map[string]any{"name": "phase 2 without phase 1", "ref": "p2", "type": "ipsec", "props": set},
	)
	r := Run(c, sets, Meta{})
	listed := map[string]int{}
	for _, ch := range r.Changes {
		for _, a := range ch.Affected {
			listed[a.Name]++
		}
	}
	changed := len(listed)
	for _, n := range r.NoChange {
		listed[n.Name]++
	}
	if changed == 0 {
		t.Fatal("no change applies; this test needs one")
	}
	for _, p := range r.Protocols {
		if listed[p.Name] != 1 {
			t.Errorf("%s (%s) is listed %d times under What to change, want 1; changes %+v, without a change %+v", p.Name, p.KeyExchange.Verdict, listed[p.Name], r.Changes, r.NoChange)
		}
	}
}

// The commands are for FortiOS, so another device's protocols get none, with
// the reason; and the report says changes [], not null. A FortiOS tunnel in a
// CBOM without device metadata, such as a merged one, still gets its change,
// however the CBOM writes the IKE version.
func TestChangesOnlyForFortiOS(t *testing.T) {
	sets, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	other := map[string]any{"name": "other vendor", "ref": "o", "type": "ike", "version": "1", "props": map[string]string{}}
	oldTLS := map[string]any{"name": "other vendor TLS", "ref": "t", "type": "tls", "version": "1.0", "props": map[string]string{}}
	r := Run(protocolsCBOM(t, nil, other, oldTLS), sets, Meta{})
	out, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"changes":[]`) {
		t.Errorf("changes = %+v, want an empty list", r.Changes)
	}
	reasons := 0
	for _, n := range r.NoChange {
		if strings.HasPrefix(n.Name, "other vendor") {
			reasons++
			if !strings.Contains(n.Reason, "the change table covers FortiOS only") {
				t.Errorf("%s: reason %q", n.Name, n.Reason)
			}
		}
	}
	if reasons != 3 { // two protocols and one finding
		t.Errorf("no change for %+v, want both protocols and the TLS 1.0 finding", r.NoChange)
	}

	for _, version := range []string{"1", "1.0", "IKEv1"} {
		tunnel := map[string]any{"name": "tunnel", "ref": "f", "type": "ike", "version": version, "props": map[string]string{"cbom-netscan:fortios:interface": "wan1", "cbom-netscan:kex:options": "ECP-256"}}
		r := Run(protocolsCBOM(t, nil, other, tunnel), sets, Meta{})
		if len(r.Changes) != 1 || r.Changes[0].ID != "ipsec-ikev2" || len(r.Changes[0].Affected) != 1 || r.Changes[0].Affected[0].Name != "tunnel" {
			t.Errorf("IKE version %q: changes %+v, want ipsec-ikev2 for the FortiOS tunnel only", version, r.Changes)
		}
	}
}
