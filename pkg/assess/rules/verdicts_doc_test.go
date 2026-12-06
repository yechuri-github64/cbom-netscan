// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

// docs/verdicts.md is the one-page decision table that outside reviewers
// check. It must name the rule set's version and date, the verdict order,
// and every verdict, label and note, so that a change to pqc.json cannot
// leave it behind.
func TestVerdictsDocMatchesRuleSet(t *testing.T) {
	data, err := os.ReadFile("../../../docs/verdicts.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.Join(strings.Fields(string(data)), " ")
	rs, err := Get("pqc")
	if err != nil {
		t.Fatal(err)
	}
	d := rs.PQC
	want := []string{
		fmt.Sprintf("`pqc` version %d (%s)", rs.Version, rs.Date),
		"`" + strings.Join(slices.DeleteFunc(slices.Clone(KeyExchangeVerdicts), func(v string) bool { return v == "unknown" }), " > ") + "`",
	}
	for _, v := range d.KeyExchange {
		want = append(want, fmt.Sprintf("| `%s` | %s |", v.ID, v.Label))
	}
	for _, v := range d.Authentication {
		want = append(want, fmt.Sprintf("`%s` %s", v.ID, v.Label))
	}
	for _, n := range d.Notes {
		want = append(want, fmt.Sprintf("| `%s` |", n.ID))
	}
	for _, w := range want {
		if !strings.Contains(doc, w) {
			t.Errorf("docs/verdicts.md does not contain %q", w)
		}
	}
}
