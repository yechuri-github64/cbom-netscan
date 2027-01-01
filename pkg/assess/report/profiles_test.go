// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess"
	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

// A profile can be far from the tunnel that uses it, and serve others too, so
// every format gives its name and its lines next to the tunnel's own.
func TestReportsNameProfiles(t *testing.T) {
	sets := []*rules.RuleSet{}
	r := &assess.Report{OS: "PAN-OS", ChangeTable: &assess.RuleSetInfo{ID: "panos-changes"}}
	for _, id := range []string{"pqc", "precaution"} {
		rs, err := rules.Get(id)
		if err != nil {
			t.Fatal(err)
		}
		sets = append(sets, rs)
		r.RuleSets = append(r.RuleSets, assess.RuleSetInfo{ID: rs.ID, Advice: rs.Advice})
	}
	const profile = "IKE crypto profile old"
	span := func(first, last int) *assess.LineRange { return &assess.LineRange{First: first, Last: last} }
	place := assess.Place{Lines: span(120, 135), Profiles: []assess.Profile{{Name: profile, Lines: span(45, 52)}}, Defaults: "10.2"}
	r.Protocols = []assess.ProtocolResult{{
		Name: "PAN-OS IKE gateway hq", Type: "ike", Place: place,
		KeyExchange: assess.KexResult{Verdict: "classical", Label: "Classical only", Offered: []string{"MODP-2048"}, Notes: []string{"ikev1-psk"}},
	}}
	r.Findings = []assess.Finding{{
		RuleSet: "precaution", Rule: "ffc-below-3072", Status: "precaution",
		Component:  assess.ComponentRef{Name: "PAN-OS IKE gateway hq"},
		Algorithms: []string{"MODP-2048"},
		Occurrences: []assess.Occurrence{
			{Line: 45, Symbol: "a", Context: profile}, {Line: 45, Symbol: "b", Context: profile}, {Line: 47, Context: profile},
			{Line: 48, Context: "IKE crypto profile new"}, {Line: 130}, {Symbol: "dh-group"}, {Symbol: "dh-group"},
		},
	}}
	r.Changes = []assess.ChangeResult{{Group: "exposed-now", Affected: []assess.Affected{
		{Name: "PAN-OS IKE gateway hq", Place: place},
		{Name: "PAN-OS IKE gateway branch", Place: assess.Place{Profiles: []assess.Profile{{Name: profile, Lines: span(45, 45)}}}},
	}}}
	const use = "IKE gateway hq: MODP-2048, dh-group, lines 45, 47 (IKE crypto profile old), line 48 (IKE crypto profile new), line 130"
	html := render(t, r, sets, Backup{})
	for _, c := range []struct {
		format, text string
		want         []string
	}{
		{"HTML", html, []string{
			`class="lines">120–135<small class="profile">IKE crypto profile old: <span>lines 45–52</span></small><small>10.2 defaults</small></td>`,
			"IKE gateway hq (lines 120–135; IKE crypto profile old: lines 45–52; defaults 10.2)",
			"IKE gateway branch (IKE crypto profile old: line 45)",
			use,
		}},
		{"Markdown", string(Markdown(r, sets)), []string{
			"| 120–135; IKE crypto profile old: lines 45–52; defaults (10.2) |",
			"PAN-OS IKE gateway hq (lines 120–135; IKE crypto profile old: lines 45–52; defaults 10.2)",
			"PAN-OS IKE gateway branch (IKE crypto profile old: line 45)",
		}},
		{"text", oneLine(string(Text(r, sets, Backup{}))), []string{
			"MODP-2048 (DH group 14) lines 120-135 [1] IKE crypto profile old: lines 45-52 Authentication:",
			"IKE gateway hq (lines 120-135; IKE crypto profile old: lines 45-52; defaults 10.2)",
			use,
		}},
		{"CSV", string(FleetCSV([]FleetDevice{{Name: "fw", Report: r}}, sets[0])), []string{
			`"120 to 135; IKE crypto profile old: lines 45 to 52; defaults 10.2"`,
		}},
	} {
		for _, want := range c.want {
			if !strings.Contains(c.text, want) {
				t.Errorf("%s lacks %q:\n%s", c.format, want, c.text)
			}
		}
	}
}
