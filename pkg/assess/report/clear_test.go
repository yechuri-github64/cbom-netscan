// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess"
	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

// The text report says whose phase 2 a tunnel is, whatever its own name is: a name
// that has the kind in it is not followed by the kind once more.
func TestTextRowsOfPhase2(t *testing.T) {
	for _, tc := range []struct{ name, verdict, want string }{
		{"PAN-OS IPsec tunnel branch", rules.VerdictUnencrypted, "IPsec phase 2 of IKE gateway gw: "},
		{"PAN-OS IPsec tunnel branch", rules.VerdictHybrid, "IPsec phase 2, from phase 1 IKE gateway gw: "},
		{"PAN-OS IPsec tunnel IPsec phase 2", rules.VerdictEncryptionOptional, "Phase 2 of IKE gateway gw: "},
		{"PAN-OS IPsec tunnel IPsec phase 2", rules.VerdictHybrid, "from phase 1 IKE gateway gw: "},
		{"FortiOS IPsec phase2-interface branch", rules.VerdictUnencrypted, "Phase 2 of IKE gateway gw: "},
	} {
		system, _, _ := strings.Cut(tc.name, " ")
		p := assess.ProtocolResult{Name: tc.name, Type: "ipsec", FromPhase1: system + " IKE gateway gw", FromPhase1Ref: "gw",
			KeyExchange: assess.KexResult{Verdict: tc.verdict, Offered: []string{"none"}}}
		if got := textRow(newHTMLRow(term.forReport(&assess.Report{OS: system}), p))[1]; !strings.HasPrefix(got, tc.want) {
			t.Errorf("%s, %s: %q, want it to begin with %q", tc.name, tc.verdict, got, tc.want)
		}
	}
}

// A tunnel that can send its traffic without encryption has a verdict of its own.
// Every format says whose phase 2 it is, and none that the verdict comes from
// there; its authentication does.
func TestReportsOfATunnelWithoutEncryption(t *testing.T) {
	data, err := os.ReadFile("../testdata/pqc/verdicts.cdx.json")
	if err != nil {
		t.Fatal(err)
	}
	c, err := assess.Read(data)
	if err != nil {
		t.Fatal(err)
	}
	rs, err := rules.Get("pqc")
	if err != nil {
		t.Fatal(err)
	}
	sets := []*rules.RuleSet{rs}
	r := assess.Run(c, sets, assess.Meta{})
	dev := NewFleetDevice("fw", c, r)
	// Compared with a CBOM that has none of it, every protocol is a change.
	none, err := assess.Read([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	const phase1 = "ike mandatory round"
	for _, f := range []struct {
		format, page string
		want         []string
	}{
		{"Markdown", string(Markdown(r, sets)), []string{
			"| p2 null under hybrid | No key exchange of its own (no PFS) | Not encrypted, phase 2 of " + phase1 + " | — | Classical, from phase 1",
			"| p2 aes or null under hybrid | No key exchange of its own (no PFS) | Encryption optional, phase 2 of " + phase1 + " | — | Classical, from phase 1",
			"| p2 aes under hybrid | No key exchange of its own (no PFS) | Hybrid, from phase 1 " + phase1 + " (note ",
			" 3 are not encrypted. 4 can run without encryption. ",
		}},
		{"HTML", render(t, r, sets, Backup{}), []string{
			"Not encrypted</span><small>phase 2 of " + phase1 + "</small></td>",
			"Encryption optional</span><small>phase 2 of " + phase1 + "</small></td>",
			"Hybrid</span><small>from phase 1 " + phase1 + "</small><small>NIST category 3</small>",
			" 3 are not encrypted. 4 can run without encryption. ",
		}},
		{"text", string(Text(r, sets, Backup{})), []string{
			"NOT ENCRYPTED (3)\n" + shortMeaning[rules.VerdictUnencrypted] + "\n",
			"ENCRYPTION OPTIONAL (4)\n",
		}},
		{"fleet", string(FleetMarkdown([]FleetDevice{dev}, rs, FleetMeta{})), []string{
			"| fw | p2 null under hybrid | — | Not encrypted, phase 2 of " + phase1 + " | — | — | Classical, from phase 1 |",
			"| fw | p2 aes under hybrid | — | Hybrid, from phase 1 " + phase1 + " | 3 | ",
			" Unknown | Encryption optional | Not encrypted |\n",
		}},
		{"comparison", string(DiffMarkdown(assess.Compare(none, c, rs, assess.Meta{}, assess.Meta{}))), []string{
			"| p2 null under hybrid | not in this CBOM → Not encrypted, phase 2 of " + phase1 + " |",
			"| p2 aes under hybrid | not in this CBOM → Hybrid, category 3, from phase 1 " + phase1 + " |",
			"| tls hybrid only | not in this CBOM → Hybrid, category 3 |",
		}},
	} {
		for _, want := range f.want {
			if !strings.Contains(f.page, want) {
				t.Errorf("the %s lacks %q", f.format, want)
			}
		}
		for _, bad := range []string{"Not encrypted, from", "Encryption optional, from"} {
			if strings.Contains(f.page, bad) {
				t.Errorf("the %s says %q", f.format, bad)
			}
		}
	}
	// The fleet table counts them among the weak ones.
	weak := 0
	for _, p := range r.Protocols {
		switch p.KeyExchange.Verdict {
		case "classical", "unknown", "encryption-optional", "unencrypted":
			weak++
		}
	}
	if want := fmt.Sprintf("| fw | %d | %d | Read |", len(r.Protocols), weak); !strings.Contains(string(FleetMarkdown([]FleetDevice{dev}, rs, FleetMeta{})), want) {
		t.Errorf("the fleet lacks %q", want)
	}
}
