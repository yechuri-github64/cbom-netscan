// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package assess

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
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
		{name: "IKEv1 where only the branch is known", firmware: "8.0", version: "1", change: "ipsec-ikev2", commands: map[string]string{
			"7.6.7–7.6.9, 8.0.0–8.0.3": "set addke1 ml-kem-1024"}},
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

// The change for IKEv1 aggressive mode with a preshared key comes first, and
// the move to IKEv2 that its text points to follows for the same tunnel, on
// every firmware. With certificates, the change for the mode comes after the
// move. A tunnel in main mode has only the move.
func TestAggressiveModeChange(t *testing.T) {
	sets, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	for _, firmware := range []string{"", "6.4.9", "7.0.5", "7.0.14", "7.2.14", "7.4.12", "7.6.0", "7.6.6", "7.6.9", "8.0.3"} {
		meta := map[string]string{}
		if firmware != "" {
			meta["cbom-netscan:fortios:firmware"] = firmware
		}
		for _, c := range []struct{ version, mode, auth, want string }{
			{"1", "aggressive", "psk", "ipsec-aggressive-mode ipsec-ikev2"},
			{"1", "main", "psk", "ipsec-ikev2"},
			{"1", "aggressive", "signature", "ipsec-ikev2 ipsec-main-mode"},
			{"1", "main", "signature", "ipsec-ikev2"},
			{"1", "", "psk", "ipsec-ikev2"},
		} {
			props := map[string]string{"cbom-netscan:fortios:interface": "wan1", "cbom-netscan:kex:options": "ECP-384", "cbom-netscan:fortios:authmethod:value": c.auth}
			if c.mode != "" {
				props["cbom-netscan:fortios:mode:value"] = c.mode
			}
			r := Run(protocolsCBOM(t, meta, map[string]any{"name": "tunnel", "ref": "f", "type": "ike", "version": c.version, "props": props}), sets, Meta{})
			var got []string
			for _, ch := range r.Changes {
				got = append(got, ch.ID)
				if len(ch.Affected) != 1 || ch.Affected[0].Name != "tunnel" {
					t.Errorf("FortiOS %q, %+v: %s is for %+v, want the tunnel", firmware, c, ch.ID, ch.Affected)
				}
				if ch.ID == "ipsec-aggressive-mode" && (ch.Group != rules.GroupExposed || len(ch.Commands) != 1 || !strings.Contains(strings.Join(ch.Commands[0].Lines, "\n"), "set mode main\n        set psksecret SECRET\n")) {
					t.Errorf("FortiOS %q: group %s, commands %+v", firmware, ch.Group, ch.Commands)
				}
			}
			if strings.Join(got, " ") != c.want {
				t.Errorf("FortiOS %q, %+v: changes %q, want %q", firmware, c, got, c.want)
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

// The commands are for FortiOS and PAN-OS, so another device's protocols get
// none, with the reason; and the report says changes [], not null. A FortiOS
// tunnel in a CBOM without device metadata, such as a merged one, still gets its
// change, however the CBOM writes the IKE version.
func TestChangesOnlyForKnownDevices(t *testing.T) {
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
			if !strings.Contains(n.Reason, "there are changes for FortiOS and PAN-OS only, and the CBOM does not say that this comes from such a device") {
				t.Errorf("%s: reason %q", n.Name, n.Reason)
			}
		}
	}
	if reasons != 4 { // two protocols, each with a finding
		t.Errorf("no change for %+v, want both protocols, and the findings IKEv1 and TLS 1.0", r.NoChange)
	}

	// Next to a known device's protocol, the reason names that device's system.
	tunnel := func(name, property string) map[string]any {
		return map[string]any{"name": name, "ref": name, "type": "ike", "version": "1", "props": map[string]string{property: "y", "cbom-netscan:kex:options": "ECP-256"}}
	}
	fromFortiOS, fromPANOS, unnamed := tunnel("FortiOS", "cbom-netscan:fortios:x"), tunnel("PAN-OS", "cbom-netscan:panos:x"), tunnel("unnamed", "x")
	for _, pair := range [][2]map[string]any{{fromFortiOS, unnamed}, {fromPANOS, unnamed}, {fromFortiOS, fromPANOS}, {fromPANOS, fromFortiOS}} {
		r := Run(protocolsCBOM(t, nil, pair[0], pair[1]), sets, Meta{})
		known, foreign := pair[0]["name"].(string), pair[1]["name"].(string)
		why := "the change table covers " + known + " only, and the CBOM does not say that this comes from a " + known + " device"
		var got []NoChange
		for _, n := range r.NoChange {
			if n.Name == foreign {
				got = append(got, n)
			}
		}
		if want := []NoChange{{foreign, why}, {foreign, "finding ikev1: " + why}}; !slices.Equal(got, want) {
			t.Errorf("%s next to %s: without a change %+v, want %+v", foreign, known, got, want)
		}
		for _, ch := range r.Changes {
			if len(ch.Affected) != 1 || ch.Affected[0].Name != known {
				t.Errorf("%s next to %s: the change %s is for %+v", foreign, known, ch.ID, ch.Affected)
			}
		}
	}

	// By the verdict, by the finding, or by both, it is one change.
	for _, version := range []string{"1", "1.0", "IKEv1"} {
		tunnel := map[string]any{"name": "tunnel", "ref": "f", "type": "ike", "version": version, "props": map[string]string{"cbom-netscan:fortios:interface": "wan1", "cbom-netscan:kex:options": "ECP-256"}}
		for i, chosen := range [][]*rules.RuleSet{sets, sets[:1], sets[1:]} {
			r := Run(protocolsCBOM(t, nil, other, tunnel), chosen, Meta{})
			if len(r.Changes) != 1 || r.Changes[0].ID != "ipsec-ikev2" || len(r.Changes[0].Affected) != 1 || r.Changes[0].Affected[0].Name != "tunnel" {
				t.Errorf("IKE version %q, rule sets %d: changes %+v, want ipsec-ikev2 for the FortiOS tunnel only", version, i, r.Changes)
			}
		}
	}
}

// A change that quotes a document more than once lists it once.
func TestChangeSources(t *testing.T) {
	c := goldenWith(t, "panos-branch-10.2", nil)
	r := Run(c, []*rules.RuleSet{classical(t)}, Meta{})
	set := &rules.ChangeSet{Changes: []rules.Change{{ID: "x", Group: rules.GroupExposed, When: rules.ChangeWhen{Findings: []string{"ikev1"}},
		Sources: []rules.Source{{Cite: "a", Quote: "1"}, {Cite: "b", Quote: "2"}, {Cite: "a", Quote: "3"}}}}}
	changes, _ := changesFor(c, r, originOf(c), set, targetsOf(c, r.Findings))
	if len(changes) != 1 || !slices.Equal(changes[0].Sources, []string{"a", "b"}) {
		t.Errorf("changes %+v, want one with the sources a and b", changes)
	}
}

// changesOf lists a report's changes, each with what it applies to and the
// sections its commands are for.
func changesOf(r *Report) []string {
	var out []string
	for _, ch := range r.Changes {
		var on, sections []string
		for _, a := range ch.Affected {
			name := a.Name
			if a.Lines != nil {
				name += fmt.Sprintf(" %d-%d", a.Lines.First, a.Lines.Last)
			}
			on = append(on, name+a.Defaults)
		}
		for _, cmd := range ch.Commands {
			sections = append(sections, strings.TrimPrefix(cmd.Lines[0], "config "))
		}
		out = append(out, fmt.Sprintf("%s: %s: %s", ch.ID, strings.Join(on, ", "), strings.Join(sections, ", ")))
	}
	return out
}

// ikev2Asset is an IKEv2 tunnel, which names its algorithms by transform.
func ikev2Asset(name string, options string, transforms map[string]any) map[string]any {
	a := protoAsset(name, "ike", options)
	a["cryptoProperties"].(map[string]any)["protocolProperties"] = map[string]any{"type": "ike", "version": "2", "ikev2TransformTypes": transforms}
	return a
}

// Many tunnels share the component of a weak algorithm. The change names each
// one that uses it, with the line that sets it, and gives commands for the
// phases it names only. What a change removes on the way is not listed again:
// tunnel a's SHA-1 is in the proposals that its 3DES goes with, its group 14
// in the list that its group 5 goes with, and all that is weak in f goes with
// its DES.
func TestChangesNameWhatUsesTheAlgorithm(t *testing.T) {
	comps := []map[string]any{
		at(algAsset("DES-CBC", "block-cipher", "", ""), 60),
		at(algAsset("3DES-CBC", "block-cipher", "", ""), 10, 20, 60, 80),
		at(algAsset("HMAC-MD5", "mac", "", ""), 10, 40, 60, 70, 80),
		at(algAsset("PRF-HMAC-MD5", "kdf", "", ""), 10, 60),
		at(algAsset("HMAC-SHA1", "mac", "", ""), 10, 20, 30, 40, 60),
		at(algAsset("PRF-HMAC-SHA1", "kdf", "", ""), 10, 30, 50, 60),
		at(algAsset("MODP-1536", "key-agree", "", "1536"), 11),
		at(algAsset("MODP-2048", "key-agree", "", "2048"), 11, 31),
		at(ikev2Asset("c", "MODP-2048", map[string]any{"integ": []string{"HMAC-SHA1"}, "prf": []string{"PRF-HMAC-SHA1"}, "ke": []string{"MODP-2048"}}), 29, 30, 31),
		at(protoAsset("d", "ssh", "", "HMAC-SHA1", "HMAC-MD5"), 39, 40),
		at(protoAsset("h", "ssh", "", "3DES-CBC", "HMAC-MD5"), 79, 80),
		at(protoAsset("g", "ipsec", "", "HMAC-MD5"), 69, 70),
		at(protoAsset("f", "ike", "", "DES-CBC", "3DES-CBC", "HMAC-MD5", "PRF-HMAC-MD5", "HMAC-SHA1", "PRF-HMAC-SHA1"), 59, 60),
		at(ikev2Asset("e", "", map[string]any{"prf": []string{"PRF-HMAC-SHA1"}}), 49, 50),
		at(protoAsset("b", "ipsec", "", "3DES-CBC", "HMAC-SHA1"), 19, 20, 21),
		at(protoAsset("a", "ike", "MODP-2048 MODP-1536", "3DES-CBC", "HMAC-MD5", "PRF-HMAC-MD5", "HMAC-SHA1", "PRF-HMAC-SHA1", "MODP-1536", "MODP-2048"), 9, 10, 11),
	}
	want := []string{
		"ipsec-replace-des: f 60-60: vpn ipsec phase1-interface",
		"ipsec-replace-3des: a 10-10, b 20-20: vpn ipsec phase1-interface, vpn ipsec phase2-interface",
		"ipsec-replace-small-groups: a 11-11: vpn ipsec phase1-interface",
		"admin-ssh-replace-weak: h 80-80: system ssh-config",
		"ipsec-replace-md5-sha1: c 30-30, e 50-50, g 70-70: vpn ipsec phase1-interface, vpn ipsec phase2-interface",
		"admin-ssh-replace-md5-sha1: d 40-40: system ssh-config",
		"ipsec-dh-group-20: c 31-31: vpn ipsec phase1-interface",
	}
	r := Run(assetsCBOM(t, "cbom-netscan", comps...), []*rules.RuleSet{classical(t), precaution(t)}, Meta{})
	if got := changesOf(r); !slices.Equal(got, want) {
		t.Errorf("changes:\n got %s\nwant %s", strings.Join(got, "\n     "), strings.Join(want, "\n     "))
	}
	if len(r.NoChange) != 0 {
		t.Errorf("without a change: %+v, want none", r.NoChange)
	}

	// A CBOM can be made to give one tunnel any number of weak algorithms;
	// past the limit it is named with all of its lines.
	for n, want := range map[int]LineRange{maxPlaced: {First: 1, Last: maxPlaced}, maxPlaced + 1: {First: 1, Last: 1000}} {
		var comps []map[string]any
		var names []string
		var lines []int
		for i := range n {
			names, lines = append(names, fmt.Sprintf("MODP-%d", 1000+i)), append(lines, i+1)
			comps = append(comps, at(algAsset(names[i], "key-agree", "", fmt.Sprint(1000+i)), i+1))
		}
		tunnel := at(protoAsset("p", "ike", "", names...), append(lines, 1000)...)
		r := Run(assetsCBOM(t, "cbom-netscan", append(comps, tunnel)...), []*rules.RuleSet{classical(t)}, Meta{})
		if len(r.Changes) != 1 || len(r.Changes[0].Affected) != 1 || r.Changes[0].Affected[0].Lines == nil || *r.Changes[0].Affected[0].Lines != want {
			t.Errorf("%d weak groups: changes %q, want one tunnel with lines %v", n, changesOf(r), want)
		}
	}
}

// A tunnel that does not encrypt, or does not check what arrives, has a change
// of its own. On FortiOS it sets the whole list of proposals, so nothing else
// that is weak in the old one is listed again, and neither are the other weak
// algorithms of an SSH list with RC4. On PAN-OS each list keeps its other
// entries, and only ESP in place of AH takes the old hashes away.
func TestChangesOfUnencryptedTunnels(t *testing.T) {
	algorithms := []map[string]any{
		at(algAsset("NULL", "other", "", ""), 10, 20),
		at(algAsset("NULL-MAC", "mac", "", ""), 30),
		at(algAsset("DES-CBC", "block-cipher", "", ""), 20, 40),
		at(algAsset("HMAC-MD5", "mac", "", ""), 20, 51, 60, 70),
		at(algAsset("RC4-128-drop1536", "stream-cipher", "", ""), 50, 80),
		at(algAsset("Blowfish-CBC", "block-cipher", "", ""), 50, 60),
	}
	a := at(protoAsset("a", "ipsec", "", "NULL"), 9, 10)
	b := at(protoAsset("b", "ipsec", "", "NULL", "DES-CBC", "HMAC-MD5"), 19, 20)
	c := at(protoAsset("c", "ipsec", "", "NULL-MAC"), 29, 30)
	d := at(protoAsset("d", "ipsec", "", "DES-CBC"), 39, 40)
	e := at(protoAsset("e", "ssh", "", "RC4-128-drop1536", "Blowfish-CBC", "HMAC-MD5"), 49, 50, 51)
	f := at(protoAsset("f", "ssh", "", "Blowfish-CBC", "HMAC-MD5"), 59, 60)
	ah := at(protoAsset("ah", "ipsec", "", "HMAC-MD5"), 69, 70)
	ah["evidence"].(map[string]any)["occurrences"].([]any)[1].(map[string]any)["symbol"] = "profile/ah"
	tls := at(protoAsset("tls", "tls", "", "RC4-128-drop1536"), 79, 80)
	profile := "network ike crypto-profiles ipsec-crypto-profiles PROFILE "
	for _, tc := range []struct {
		system, firmware string
		tunnels          []map[string]any
		want             []string
	}{
		{"fortios", "7.6.7", []map[string]any{a, b, c, d, e, f}, []string{
			"ipsec-replace-null: a 10-10, b 20-20, c 30-30: vpn ipsec phase2-interface",
			"ipsec-replace-des: d 40-40: vpn ipsec phase2-interface",
			"admin-ssh-replace-weak: e 50-50: system ssh-config",
			"admin-ssh-replace-md5-sha1: f 60-60: system ssh-config",
		}},
		{"panos", "11.1.4", []map[string]any{a, b, c, d, ah, tls}, []string{
			"ipsec-replace-null: a 10-10, b 20-20: set " + profile + "esp encryption aes-256-cbc",
			"ipsec-replace-ah: ah 70-70: delete " + profile + "ah",
			"ipsec-replace-none: c 30-30: set " + profile + "esp authentication sha256",
			"ipsec-replace-des: b 20-20, d 40-40: set " + profile + "esp encryption aes-256-cbc",
			"tls-replace-rc4: tls 80-80: set shared ssl-tls-service-profile PROFILE protocol-settings enc-algo-rc4 no",
			"ipsec-replace-md5-sha1: b 20-20: set " + profile + "esp authentication sha256",
		}},
	} {
		for _, p := range tc.tunnels {
			p["properties"] = []any{map[string]any{"name": "cbom-netscan:" + tc.system + ":ipsec-protocol:value", "value": p["name"]}}
		}
		cbom := assetsCBOM(t, "cbom-netscan", slices.Concat(algorithms, tc.tunnels)...)
		cbom.Properties = map[string]string{"cbom-netscan:" + tc.system + ":firmware": tc.firmware}
		r := Run(cbom, []*rules.RuleSet{classical(t)}, Meta{})
		if got := changesOf(r); !slices.Equal(got, tc.want) {
			t.Errorf("%s: changes:\n got %s\nwant %s", tc.system, strings.Join(got, "\n     "), strings.Join(tc.want, "\n     "))
		}
	}
}

// The verdict on a tunnel without encryption comes from the rule set pqc, and its
// change from a finding of classical. A report without classical lists the tunnel
// without a change and says why, so that none is passed over.
func TestUnencryptedTunnelWithoutClassical(t *testing.T) {
	cbom := assetsCBOM(t, "cbom-netscan",
		at(algAsset("NULL", "other", "", ""), 10, 20), at(algAsset("AES-256-CBC", "block-cipher", "", ""), 20, 30),
		at(protoAsset("clear", "ipsec", "none", "NULL"), 9, 10),
		at(protoAsset("either", "ipsec", "none", "NULL", "AES-256-CBC"), 19, 20),
		at(protoAsset("encrypted", "ipsec", "none", "AES-256-CBC"), 29, 30),
	)
	const why = "the tunnel can run without encryption; the rule set classical, which this report does not apply, finds that and has the change"
	for _, tc := range []struct {
		name string
		sets []*rules.RuleSet
		want map[string]string // the tunnels without a change, and why
		has  []string          // the changes
	}{
		{"pqc", []*rules.RuleSet{pqcRuleSet(t)}, map[string]string{"clear": why, "either": why}, nil},
		{"pqc and classical", []*rules.RuleSet{pqcRuleSet(t), classical(t)}, map[string]string{},
			[]string{"ipsec-replace-null: clear 10-10, either 20-20: vpn ipsec phase2-interface"}},
	} {
		r := Run(cbom, tc.sets, Meta{})
		got := map[string]string{}
		for _, n := range r.NoChange {
			if n.Name != "encrypted" && n.Name != "Authentication" {
				got[n.Name] = n.Reason
			}
		}
		if !maps.Equal(got, tc.want) || !slices.Equal(changesOf(r), tc.has) {
			t.Errorf("%s: without a change %q, changes %q; want %q and %q", tc.name, got, changesOf(r), tc.want, tc.has)
		}
	}
}

// A certificate is replaced as a whole, so the tunnel that signs with its key
// needs no change of its own, and neither does a key that is only a precaution.
func TestChangesOfCertificates(t *testing.T) {
	cert := func(name, key, signature string, line int) []map[string]any {
		cs := certAssets(name, key)
		cs[0]["cryptoProperties"].(map[string]any)["certificateProperties"].(map[string]any)["signatureAlgorithmRef"] = signature
		at(cs[0], line)
		return cs
	}
	comps := slices.Concat([]map[string]any{
		at(algAsset("RSA-1024", "pke", "", "1024"), 50), at(algAsset("RSA-2048", "pke", "", "2048"), 60, 70),
		at(algAsset("SHA1-RSA", "signature", "", ""), 60), at(algAsset("SHA256-RSA", "signature", "", ""), 50, 70), at(algAsset("MD5-RSA", "signature", "", ""), 80),
		at(protoAsset("tunnel", "ike", "", "RSA-1024"), 9, 10),
	}, cert("short", "RSA-1024", "SHA256-RSA", 50), cert("sha1", "RSA-2048", "SHA1-RSA", 60), cert("md5", "RSA-2048", "MD5-RSA", 80), cert("fine", "RSA-2048", "SHA256-RSA", 70))
	want := []string{"certificate-replace-weak: md5 80-80, sha1 60-60, short 50-50: ", "certificate-longer-key: fine 70-70: "}
	r := Run(assetsCBOM(t, "cbom-netscan", comps...), []*rules.RuleSet{classical(t), precaution(t)}, Meta{})
	if got := changesOf(r); !slices.Equal(got, want) || len(r.NoChange) != 0 {
		t.Errorf("changes %q, without a change %+v; want %q and none", got, r.NoChange, want)
	}
}

// Every FortiGate has built-in certificates, some with a short key, that an
// administrator cannot give another one. A change names such a certificate
// only where a tunnel or service is set to use it, or to trust it as the
// peer's CA; for the others the report says why there is none.
func TestChangesOfBuiltInCertificates(t *testing.T) {
	comps := []map[string]any{algAsset("RSA-1024", "pke", "", "1024"), algAsset("RSA-2048", "pke", "", "2048"),
		protoAsset("sslvpn", "tls", ""), protoAsset("tunnel", "ike", "")}
	for i, c := range []struct{ name, key, source string }{
		{"own", "RSA-1024", "user"}, {"no-source", "RSA-1024", ""}, {"served", "RSA-1024", "factory"}, {"peer-ca", "RSA-1024", "bundle"},
		{"unused", "RSA-1024", "factory"}, {"unused-ca", "RSA-1024", "bundle"},
		{"served-2048", "RSA-2048", "factory"}, {"unused-2048", "RSA-2048", "factory"},
	} {
		cert := certAssets(c.name, c.key)
		at(cert[0], 10*i+10)["properties"] = []any{map[string]any{"name": "cbom-netscan:fortios:source:value", "value": c.source}}
		comps = append(comps, cert...)
	}
	cbom := assetsCBOM(t, "cbom-netscan", comps...)
	cbom.Get("sslvpn").DependsOn = []string{"served", "served-2048"}
	cbom.Get("tunnel").Properties[model.PropAuthRemoteRefs] = "peer-ca"
	r := Run(cbom, []*rules.RuleSet{classical(t), precaution(t)}, Meta{})
	want := []string{"certificate-replace-weak: no-source 20-20, own 10-10, peer-ca 40-40, served 30-30: ", "certificate-longer-key: served-2048 70-70: "}
	if got := changesOf(r); !slices.Equal(got, want) {
		t.Errorf("changes %q, want %q", got, want)
	}
	const why = ": built in, and not set for any tunnel or service in this report"
	wantOpen := []NoChange{{"unused", "finding rsa-below-2048" + why}, {"unused-ca", "finding rsa-below-2048" + why}, {"unused-2048", "finding rsa-below-3072" + why}}
	if !slices.Equal(r.NoChange, wantOpen) {
		t.Errorf("without a change %+v, want %+v", r.NoChange, wantOpen)
	}
}

// What no change covers is listed: under the algorithm's name when nothing is
// changed, and under the names of what is left when only some of it is.
func TestChangesLeaveNoFindingOut(t *testing.T) {
	fortiOS := func(a map[string]any) map[string]any {
		a["properties"] = []any{map[string]any{"name": "cbom-netscan:fortios:interface", "value": "wan1"}}
		return a
	}
	des := algAsset("3DES-CBC", "block-cipher", "", "")
	const foreign, unsourced = "the change table covers FortiOS only", "no sourced change in this version"
	for _, c := range []struct {
		name    string
		comps   []map[string]any
		changed string // what the change applies to
		left    string // name and reason of what is listed without a change
	}{
		{"all changed", []map[string]any{des, fortiOS(protoAsset("a", "ike", "", "3DES-CBC"))}, "a", ""},
		{"one of another vendor", []map[string]any{des, fortiOS(protoAsset("a", "ike", "", "3DES-CBC")), protoAsset("b", "ike", "", "3DES-CBC"), protoAsset("c", "tls", "", "3DES-CBC")}, "a", "b: " + foreign + "; c: " + foreign},
		{"one with no change", []map[string]any{des, fortiOS(protoAsset("a", "ike", "", "3DES-CBC")), fortiOS(protoAsset("b", "tls", "", "3DES-CBC"))}, "a", "b: " + unsourced},
		{"all of another vendor", []map[string]any{des, protoAsset("b", "ike", "", "3DES-CBC"), fortiOS(protoAsset("c", "ike", ""))}, "", "3DES-CBC: " + foreign},
		{"used by nothing", []map[string]any{des, fortiOS(protoAsset("a", "ike", ""))}, "", "3DES-CBC: " + unsourced},
		{"two with the same bom-ref", []map[string]any{des, des, fortiOS(protoAsset("a", "ike", "", "3DES-CBC"))}, "", "3DES-CBC: " + unsourced + "; 3DES-CBC: " + unsourced},
	} {
		cbom := assetsCBOM(t, "cbom-netscan", c.comps...)
		cbom.Properties = map[string]string{} // a merged CBOM says no device
		r := Run(cbom, []*rules.RuleSet{classical(t)}, Meta{})
		var changed, left []string
		for _, ch := range r.Changes {
			for _, a := range ch.Affected {
				changed = append(changed, a.Name)
			}
		}
		for _, n := range r.NoChange {
			reason := n.Reason
			for _, known := range []string{foreign, unsourced} {
				if strings.HasPrefix(n.Reason, "finding tdea: "+known) {
					reason = known
				}
			}
			left = append(left, n.Name+": "+reason)
		}
		if got := strings.Join(changed, "; "); got != c.changed {
			t.Errorf("%s: changed %q, want %q", c.name, got, c.changed)
		}
		if got := strings.Join(left, "; "); got != c.left {
			t.Errorf("%s: without a change %q, want %q", c.name, got, c.left)
		}
	}
}

// Only a change that removes a whole version of TLS answers for its key
// exchange. A longer group or another cipher leaves that open, so the service
// is still listed when nothing makes it post-quantum.
func TestChangesLeaveKeyExchangeOpen(t *testing.T) {
	vpn := protoAsset("vpn", "tls", "X25519 unheard-of", "X25519", "3DES-CBC")
	vpn["cryptoProperties"].(map[string]any)["protocolProperties"].(map[string]any)["version"] = "1.3"
	vpn["properties"] = append(vpn["properties"].([]any), map[string]any{"name": "cbom-netscan:fortios:servercert:value", "value": "own"})
	c := assetsCBOM(t, "cbom-netscan", algAsset("X25519", "key-agree", "x25519", ""), algAsset("3DES-CBC", "block-cipher", "", ""), vpn)
	c.Properties["cbom-netscan:fortios:fips-cc:value"] = "disable"
	pqc, err := rules.Get("pqc")
	if err != nil {
		t.Fatal(err)
	}
	r := Run(c, []*rules.RuleSet{pqc, classical(t), precaution(t)}, Meta{})
	cipher := &rules.ChangeSet{Changes: []rules.Change{{ID: "cipher", Group: rules.GroupExposed, When: rules.ChangeWhen{Findings: []string{"tdea"}, FindingOn: []string{"tls"}}}}}
	if r.Changes, _ = changesFor(c, r, originOf(c), cipher, targetsOf(c, r.Findings)); !slices.Equal(changesOf(r), []string{"cipher: vpn: "}) {
		t.Fatalf("changes %q, want the one for the cipher", changesOf(r))
	}
	table, err := rules.FortiOSChanges()
	if err != nil {
		t.Fatal(err)
	}
	for _, set := range []*rules.ChangeSet{cipher, table} {
		changes, open := changesFor(c, r, originOf(c), set, targetsOf(c, r.Findings))
		if len(changes) != 1 || len(open) == 0 || open[0].Name != "vpn" || !strings.HasPrefix(open[0].Reason, "the key exchange is unknown") {
			t.Errorf("changes %+v, without a change %+v; want one change, and the key exchange still open", changes, open)
		}
	}
}

// A change that adds ML-KEM is not for a tunnel that offers it already, whatever
// its verdict, or that may do so, and one for a TLS service whose versions are
// unknown is for no other.
func TestChangeConditions(t *testing.T) {
	version := func(a map[string]any, v string) map[string]any {
		a["cryptoProperties"].(map[string]any)["protocolProperties"].(map[string]any)["version"] = v
		return a
	}
	tunnel := func(name, kem string) map[string]any {
		a := protoAsset(name, "ike", "ECP-384", "ECP-384")
		if kem != "" {
			a = protoAsset(name, "ike", "ECP-384", "ECP-384", kem)
			a["properties"] = append(a["properties"].([]any), map[string]any{"name": model.PropKexAdditional(1), "value": kem + " none"})
		}
		return version(a, "2")
	}
	// Of a required preshared key comes a verdict, whatever the options are.
	keyed := func(name, options string) map[string]any {
		a := version(protoAsset(name, "ike", options, "ECP-384"), "2")
		setProperty(a, model.PropKexPPK, "required")
		return a
	}
	c := assetsCBOM(t, "cbom-netscan", algAsset("ECP-384", "key-agree", "secp384r1", ""), algAsset("ML-KEM-1024", "kem", "", "1024"), algAsset("Kyber768", "kem", "", "768"),
		tunnel("optional", "ML-KEM-1024"), tunnel("plain", ""), tunnel("other", "Kyber768"),
		keyed("keyed", "ECP-384"), keyed("keyed, no options", ""), keyed("keyed, an unknown option", "ECP-384 "+model.KexUnknown),
		version(protoAsset("newest", "tls", ""), "1.3"), version(protoAsset("older", "tls", ""), "1.2"), protoAsset("some", "tls", ""))
	pqc, err := rules.Get("pqc")
	if err != nil {
		t.Fatal(err)
	}
	r := Run(c, []*rules.RuleSet{pqc}, Meta{})
	for name, class := range map[string]string{"optional": ClassHybrid, "other": ClassOtherKEM, "plain": ClassClassical, "keyed": ClassClassical} {
		if k := protocolNamed(t, r, name).KeyExchange; k.Options[0].Class != class {
			t.Fatalf("%s has the options %+v, want %s", name, k.Options, class)
		}
	}
	set := &rules.ChangeSet{Changes: []rules.Change{
		{ID: "all", Group: rules.GroupPostQuantum, When: rules.ChangeWhen{Protocol: "ike", KeyExchange: rules.KeyExchangeVerdicts}},
		{ID: "add", Group: rules.GroupPostQuantum, When: rules.ChangeWhen{Protocol: "ike", KeyExchange: rules.KeyExchangeVerdicts, KEM: "none"}},
		{ID: "unknown", Group: rules.GroupPostQuantum, When: rules.ChangeWhen{Protocol: "tls", KeyExchange: rules.KeyExchangeVerdicts, TLSVersions: []string{rules.VersionUnknown}}},
		{ID: "tls-1.3", Group: rules.GroupPostQuantum, When: rules.ChangeWhen{Protocol: "tls", KeyExchange: rules.KeyExchangeVerdicts, TLSVersions: []string{"1.3"}}},
	}}
	r.Changes, _ = changesFor(c, r, origin{fortiOS, true}, set, targetsOf(c, r.Findings))
	var got []string
	for _, ch := range r.Changes {
		for _, a := range ch.Affected {
			got = append(got, ch.ID+" "+a.Name)
		}
	}
	slices.Sort(got)
	if want := []string{"add keyed", "add other", "add plain", "all keyed", "all keyed, an unknown option", "all keyed, no options", "all optional", "all other", "all plain", "tls-1.3 newest", "unknown some"}; !slices.Equal(got, want) {
		t.Errorf("changes for %q, want %q", got, want)
	}
}

// A change can ask for what the CBOM says about settings, whether it is for a
// verdict or for a finding. The value "" is for what the CBOM does not have.
func TestChangeSettings(t *testing.T) {
	const profile, mode = "ssl-tls-service-profile:source", "tls-mode:value"
	service := func(name, prefix string, props ...string) map[string]any {
		a := protoAsset(name, "tls", "")
		a["cryptoProperties"].(map[string]any)["protocolProperties"].(map[string]any)["version"] = "1.0"
		setProperty(a, prefix+"service", "admin-https-tls")
		for i := 0; i < len(props); i += 2 {
			setProperty(a, prefix+props[i], props[i+1])
		}
		return a
	}
	const pan, forti = "cbom-netscan:panos:", "cbom-netscan:fortios:"
	c := assetsCBOM(t, "cbom-netscan", service("default", pan, profile, "default"), service("mixed", pan, profile, "configured", mode, "mixed-mode"),
		service("both", pan, profile, "default", mode, "mixed-mode"), service("silent", pan), service("another system", forti, profile, "default"))
	c.Properties = map[string]string{} // a merged CBOM says no device
	for what, tc := range map[string]struct {
		settings map[string][]string
		want     string
	}{
		"no condition":  {nil, "both default mixed silent"},
		"one value":     {map[string][]string{profile: {"default"}}, "both default"},
		"two values":    {map[string][]string{profile: {"default", "configured"}}, "both default mixed"},
		"not recorded":  {map[string][]string{mode: {""}}, "default silent"},
		"that or none":  {map[string][]string{profile: {"", "configured"}}, "mixed silent"},
		"two settings":  {map[string][]string{profile: {"default"}, mode: {"mixed-mode"}}, "both"},
		"nothing meets": {map[string][]string{mode: {"exclude-tlsv1.3"}}, ""},
	} {
		for kind, when := range map[string]rules.ChangeWhen{
			"verdict": {Protocol: "tls", KeyExchange: []string{rules.VerdictClassical}, Settings: tc.settings},
			"finding": {Findings: []string{"tls-1.0"}, Settings: tc.settings},
		} {
			r := Run(c, []*rules.RuleSet{pqcRuleSet(t), classical(t)}, Meta{})
			set := &rules.ChangeSet{Changes: []rules.Change{{ID: "x", Group: rules.GroupExposed, When: when}}}
			changes, _ := changesFor(c, r, origin{panOS, false}, set, targetsOf(c, r.Findings))
			var got []string
			for _, ch := range changes {
				for _, a := range ch.Affected {
					got = append(got, a.Name)
				}
			}
			slices.Sort(got)
			if strings.Join(got, " ") != tc.want {
				t.Errorf("%s, by %s: for %q, want %q", what, kind, got, tc.want)
			}
		}
	}
}

// Taking SHA-1 out of a tunnel's signature hashes leaves its key exchange as
// it is, so a tunnel without a post-quantum change is still listed as such.
func TestSignatureHashIsNotKeyExchange(t *testing.T) {
	sets, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	r := Run(protocolsCBOM(t, map[string]string{"cbom-netscan:fortios:firmware": "7.4.12"}, map[string]any{"name": "tunnel", "ref": "f", "type": "ike", "version": "2",
		"props": map[string]string{"cbom-netscan:fortios:signature-hash-alg:value": "sha2-256 sha1", "cbom-netscan:fortios:eap": "enable", "cbom-netscan:kex:options": "ECP-256"}}), sets, Meta{})
	if got := changesOf(r); !slices.Equal(got, []string{"ipsec-replace-sha1-signatures: tunnel: vpn ipsec phase1-interface"}) {
		t.Errorf("changes %q, want the one for the signature hash", got)
	}
	if len(r.NoChange) == 0 || r.NoChange[0].Name != "tunnel" || !strings.Contains(r.NoChange[0].Reason, "EAP") {
		t.Errorf("without a change: %+v, want the tunnel's key exchange first", r.NoChange)
	}
}
