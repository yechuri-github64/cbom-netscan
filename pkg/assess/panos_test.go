// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package assess

import (
	"fmt"
	"slices"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

// The rules on IKEv1 read the exchange mode and the authentication that a
// PAN-OS CBOM records, and give the lines of the settings they are about.
func TestPANOSExchangeModes(t *testing.T) {
	for file, want := range map[string][]string{
		"branch-10.2": {
			"ikev1 PAN-OS IKE gateway head-office [119 120 123 126 234]",
			"ikev1 PAN-OS IKE gateway partner [272]",
			"ikev1-aggressive-psk PAN-OS IKE gateway partner [274]",
			"ikev1-auto-psk PAN-OS IKE gateway head-office [119 120 123 126 234]",
		},
		"kyber-11.2": {
			"ikev1 PAN-OS IKE gateway any-peer (IKEv1 fallback) [162]",
		},
		"mlkem-12.1": nil,
	} {
		var got []string
		for _, f := range Run(readFile(t, "../testdata/golden/panos-"+file+".cdx.json"), []*rules.RuleSet{classical(t)}, Meta{}).Findings {
			if f.Protocol() != "ike" {
				continue
			}
			lines := []int{}
			for _, o := range f.Occurrences {
				lines = append(lines, o.Line)
			}
			got = append(got, fmt.Sprint(f.Rule, " ", f.Component.Name, " ", lines))
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", file, got, want)
		}
	}
}
