// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package assess

import (
	"slices"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

// With childless-ike enabled on the phase 1, a phase 2 with a stronger key
// exchange of its own gets a note. Nothing else changes: the verdict and the
// category stay the phase 1's, since the peer must do it too.
func TestChildlessIKE(t *testing.T) {
	const childless = "cbom-netscan:fortios:childless-ike"
	phase1s := []string{"p1 classical", "ike mandatory round", "ike frodo round", "ike ppk required", "p1v1 classical cert", "ikev1 psk", "ike optional round"}
	run := func(value string) map[string]ProtocolResult {
		props := map[string]map[string]string{}
		if value != "" {
			for _, name := range phase1s {
				props[name] = map[string]string{childless: value}
			}
		}
		got := map[string]ProtocolResult{}
		for _, p := range Run(factsCBOM(t, nil, props), []*rules.RuleSet{pqcRuleSet(t)}, Meta{}).Protocols {
			got[p.Name] = p
		}
		return got
	}
	without := run("")
	noted := []string{"p2 hybrid pfs under classical", "p2 optional round under classical"}
	for _, value := range []string{"enable", "disable"} {
		for name, p := range run(value) {
			before, after := without[name].KeyExchange, p.KeyExchange
			want := slices.Clone(before.Notes)
			if value == "enable" && slices.Contains(noted, name) {
				want = append(want, rules.NoteChildlessIKE)
			}
			if !slices.Equal(after.Notes, want) {
				t.Errorf("childless-ike %s: %s: notes %q, want %q", value, name, after.Notes, want)
			}
			if after.Verdict != before.Verdict || after.NISTCategory != before.NISTCategory || after.Reason != before.Reason {
				t.Errorf("childless-ike %s: %s: %s, category %d (%s); without it %s, category %d (%s)", value, name,
					after.Verdict, after.NISTCategory, after.Reason, before.Verdict, before.NISTCategory, before.Reason)
			}
		}
	}
}

// The note needs a post-quantum option in the phase 2 and a verdict better
// than the phase 1's; an unknown phase 1 counts as worse, an IKEv1 or
// unknown IKE version never gets it.
func TestChildlessMayHelp(t *testing.T) {
	for _, c := range []struct {
		version, value, own, phase1 string
		want                        bool
	}{
		{"2", "enable", rules.VerdictHybrid, rules.VerdictClassical, true},
		{"2", "enable", rules.VerdictPQOptional, rules.VerdictClassical, true},
		{"2", "enable", rules.VerdictHybrid, rules.VerdictPQOptional, true},
		{"2", "enable", rules.VerdictHybrid, rules.VerdictUnknown, true},
		{"2", "enable", rules.VerdictHybrid, rules.VerdictHybrid, false},
		{"2", "enable", rules.VerdictPQOptional, rules.VerdictHybrid, false},
		{"2", "enable", rules.VerdictClassical, rules.VerdictClassical, false},
		{"2", "enable", rules.VerdictClassical, rules.VerdictUnknown, false},
		{"2", "enable", rules.VerdictUnknown, rules.VerdictClassical, false},
		{"2", "disable", rules.VerdictHybrid, rules.VerdictClassical, false},
		{"2", "", rules.VerdictHybrid, rules.VerdictClassical, false},
		{"1", "enable", rules.VerdictHybrid, rules.VerdictClassical, false},
		{"", "enable", rules.VerdictHybrid, rules.VerdictClassical, false},
	} {
		phase1 := &Component{ProtoVer: c.version, Properties: map[string]string{"cbom-netscan:fortios:childless-ike": c.value}}
		if got := childlessMayHelp(phase1, c.own, c.phase1); got != c.want {
			t.Errorf("IKE version %q, childless-ike %q, own %s, phase 1 %s: %v, want %v", c.version, c.value, c.own, c.phase1, got, c.want)
		}
	}
}
