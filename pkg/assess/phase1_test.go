// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package assess

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

// A tunnel whose keys any one of several phase 1s can create is no better than
// all their options together, and is authenticated no better than the weakest of
// them.
func TestPhase2WithAChoiceOfPhase1s(t *testing.T) {
	const (
		quantum = "PAN-OS IKE gateway shared-key"   // ML-KEM if the peer has it, and a required preshared key
		signed  = "PAN-OS IKE gateway certificates" // ML-KEM if the peer has it, and certificates
		older   = "PAN-OS IKE gateway backup-line"  // ECP-384 only
		tunnel  = "PAN-OS IPsec tunnel two-lines"
		round   = "cbom-netscan:kex:additional-1"
		always  = "ML-KEM-1024"
	)
	cases := []struct {
		name    string
		phase1s []string
		edit    func(c func(string) map[string]any)
		want    KexResult
		auth    string
		remote  string // the peer's side of the authentication
		reason  string // part of the reason
	}{
		{name: "a required preshared key, or nothing", phase1s: []string{quantum, older}, auth: "psk", remote: "psk",
			want: KexResult{Verdict: "pq-optional", NISTCategory: 3, PPK: "optional", Notes: []string{"ppk"}}},
		{name: "ML-KEM only where the peer has it", phase1s: []string{signed, older}, auth: "classical", remote: "classical",
			want: KexResult{Verdict: "pq-optional", NISTCategory: 3, Notes: []string{"addke-fallback"}}},
		{name: "certificates, or preshared keys", phase1s: []string{quantum, signed}, auth: "classical", remote: "classical",
			want: KexResult{Verdict: "pq-optional", NISTCategory: 3, PPK: "optional", Notes: []string{"addke-fallback", "ppk"}}},
		{name: "ML-KEM always, or a required preshared key", phase1s: []string{quantum, older}, auth: "psk", remote: "psk",
			edit: func(c func(string) map[string]any) { setProperty(c(older), round, always) },
			want: KexResult{Verdict: "unknown", Notes: []string{}}, reason: "that of " + older + " is unknown: option ML-KEM-1024 matches 0"},
		{name: "ML-KEM always, on one of the two", phase1s: []string{signed, older}, auth: "classical", remote: "classical",
			edit: func(c func(string) map[string]any) { setProperty(c(signed), round, always) },
			want: KexResult{Verdict: "pq-optional", NISTCategory: 5, Notes: []string{}}},
		{name: "ML-KEM always, on both", phase1s: []string{quantum, signed}, auth: "classical", remote: "classical",
			edit: func(c func(string) map[string]any) {
				setProperty(c(signed), round, always)
				setProperty(c(quantum), round, "ML-KEM-1024 ML-KEM-768")
			},
			want: KexResult{Verdict: "hybrid", NISTCategory: 3, PPK: "optional", Notes: []string{"addke-responder", "ppk"}}},
	}
	for _, c := range cases {
		cbom := editedCBOM(t, "../testdata/golden/panos-mlkem-12.1.cdx.json", func(bom map[string]any) {
			named := func(name string) map[string]any { return component(t, bom, name) }
			if c.edit != nil {
				c.edit(named)
			}
			var refs []any
			for _, name := range c.phase1s {
				refs = append(refs, named(name)["bom-ref"])
			}
			for _, d := range bom["dependencies"].([]any) {
				if m := d.(map[string]any); m["ref"] == named(tunnel)["bom-ref"] {
					m["dependsOn"] = refs
				}
			}
		})
		r := Run(cbom, []*rules.RuleSet{pqcRuleSet(t)}, Meta{})
		i := slices.IndexFunc(r.Protocols, func(p ProtocolResult) bool { return p.Name == tunnel })
		p := r.Protocols[i]
		k := p.KeyExchange
		if k.Verdict != c.want.Verdict || k.NISTCategory != c.want.NISTCategory || k.PPK != c.want.PPK || !slices.Equal(k.Notes, c.want.Notes) || !strings.Contains(k.Reason, c.reason) || (k.Reason == "") != (c.reason == "") {
			t.Errorf("%s: got %s, category %d, preshared key %q, notes %q, reason %q; want %+v, reason %q", c.name, k.Verdict, k.NISTCategory, k.PPK, k.Notes, k.Reason, c.want, c.reason)
		}
		if a := p.Authentication; a.Verdict != c.auth || a.Remote == nil || a.Remote.Verdict != c.remote {
			t.Errorf("%s: authentication %+v, want %s, and %s of the peer", c.name, a, c.auth, c.remote)
		}
		slices.Sort(c.phase1s)
		if got := p.Phase1s(); !slices.Equal(got, c.phase1s) || p.FromPhase1Ref == "" || len(p.OrPhase1) != 1 || p.OrPhase1[0].Name != c.phase1s[1] {
			t.Errorf("%s: from phase 1 %q (%q), or %+v; want %q", c.name, p.FromPhase1, p.FromPhase1Ref, p.OrPhase1, c.phase1s)
		}
		// The options shown are its own.
		if !slices.Equal(k.Offered, []string{"ECP-384"}) || len(k.Rounds) != 0 {
			t.Errorf("%s: options %q, rounds %q, want those of the phase 2", c.name, k.Offered, k.Rounds)
		}
	}
}

// Additional key exchanges in the phase 2 of an IKEv2 tunnel that may fall back
// to IKEv1 are no contradiction; with IKEv1 alone they are. Without the property
// that says any one of the phase 1s can create the keys, they must agree.
func TestPhase2WithAFallback(t *testing.T) {
	const tunnel, ikev2 = "PAN-OS IPsec tunnel any-peer", "PAN-OS IKE gateway any-peer"
	read := func(edit func(bom map[string]any)) ProtocolResult {
		r := Run(editedCBOM(t, "../testdata/golden/panos-kyber-11.2.cdx.json", edit), []*rules.RuleSet{pqcRuleSet(t)}, Meta{})
		return r.Protocols[slices.IndexFunc(r.Protocols, func(p ProtocolResult) bool { return p.Name == tunnel })]
	}
	p := read(func(map[string]any) {})
	if k := p.KeyExchange; k.Verdict != "classical" || !slices.Equal(k.Notes, []string{"other-kem", "ikev1-psk"}) || !slices.Equal(p.Phase1s(), []string{ikev2, ikev2 + " (IKEv1 fallback)"}) {
		t.Errorf("got %s, notes %q, from phase 1 %q; want classical only, by either phase 1", k.Verdict, k.Notes, p.Phase1s())
	}
	// Whichever comes first.
	p = read(func(bom map[string]any) { component(t, bom, ikev2)["name"] = "PAN-OS IKE gateway the last" })
	if k := p.KeyExchange; k.Verdict != "classical" || !slices.Equal(p.Phase1s(), []string{ikev2 + " (IKEv1 fallback)", "PAN-OS IKE gateway the last"}) {
		t.Errorf("with the fallback first: %s (%s), from phase 1 %q", k.Verdict, k.Reason, p.Phase1s())
	}
	p = read(func(bom map[string]any) {
		c := component(t, bom, ikev2)
		c["cryptoProperties"].(map[string]any)["protocolProperties"].(map[string]any)["version"] = "1"
		for _, prop := range c["properties"].([]any) {
			if m := prop.(map[string]any); strings.HasPrefix(m["name"].(string), "cbom-netscan:kex:additional-") {
				m["name"] = "cbom-netscan:panos:left-out"
			}
		}
	})
	if k := p.KeyExchange; k.Verdict != "unknown" || !strings.Contains(k.Reason, "an IKEv1 phase 2 records an RFC 9370 round") || len(p.Phase1s()) != 0 {
		t.Errorf("with IKEv1 alone: %s (%s), from phase 1 %q; want a contradiction", k.Verdict, k.Reason, p.Phase1s())
	}
	p = read(func(bom map[string]any) { setProperty(component(t, bom, tunnel), model.PropIPsecPhase1, "all") })
	if k := p.KeyExchange; k.Verdict != "unknown" || !strings.Contains(k.Reason, "more than one phase 1, and they differ") {
		t.Errorf("without a choice: %s (%s); want unknown, since the phase 1s differ", k.Verdict, k.Reason)
	}
}

// A tunnel that may use a phase 1 that is not in the CBOM has no verdict,
// however good the others are.
func TestPhase2WithAMissingPhase1(t *testing.T) {
	const reason = "one of the phase 1s that can create its keys is not in the CBOM"
	for _, tunnel := range []string{"PAN-OS IPsec tunnel two-lines", "PAN-OS IPsec tunnel shared-key"} {
		for value, want := range map[string]string{model.UnknownPhase1: "unknown", model.AnyPhase1: "ppk"} {
			cbom := editedCBOM(t, "../testdata/golden/panos-mlkem-12.1.cdx.json", func(bom map[string]any) {
				phase1 := component(t, bom, "PAN-OS IKE gateway shared-key")
				for _, d := range bom["dependencies"].([]any) {
					if m := d.(map[string]any); m["ref"] == component(t, bom, tunnel)["bom-ref"] {
						m["dependsOn"] = []any{phase1["bom-ref"]}
					}
				}
				setProperty(component(t, bom, tunnel), model.PropIPsecPhase1, value)
			})
			r := Run(cbom, []*rules.RuleSet{pqcRuleSet(t)}, Meta{})
			p := r.Protocols[slices.IndexFunc(r.Protocols, func(p ProtocolResult) bool { return p.Name == tunnel })]
			k, a := p.KeyExchange, p.Authentication
			if k.Verdict != want {
				t.Errorf("%s, %s: %s (%s), want %s", tunnel, value, k.Verdict, k.Reason, want)
			}
			if value == model.UnknownPhase1 && (k.Reason != reason || k.NISTCategory != 0 || k.PPK != "" || len(k.Notes) > 0 || a.Verdict != "unknown" || a.Reason != reason || p.FromPhase1 != "" || len(p.OrPhase1) > 0) {
				t.Errorf("%s: %+v, authentication %+v, from %q; want nothing but the reason", tunnel, k, a, p.Phase1s())
			}
		}
	}
}

// The other phase 1s are in the JSON report, and only where there are some.
func TestOrPhase1InJSON(t *testing.T) {
	data, err := json.Marshal(ProtocolResult{FromPhase1: "a", FromPhase1Ref: "ref-a", OrPhase1: []ComponentRef{{BOMRef: "ref-b", Name: "b", Type: "protocol"}}})
	if err != nil {
		t.Fatal(err)
	}
	if want := `"fromPhase1":"a","fromPhase1Ref":"ref-a","orPhase1":[{"bomRef":"ref-b","name":"b","type":"protocol"}]`; !strings.Contains(string(data), want) {
		t.Errorf("%s, want %s", data, want)
	}
	if data, err = json.Marshal(ProtocolResult{FromPhase1: "a", FromPhase1Ref: "ref-a"}); err != nil || strings.Contains(string(data), "orPhase1") {
		t.Errorf("%s, %v: want no orPhase1", data, err)
	}
}
