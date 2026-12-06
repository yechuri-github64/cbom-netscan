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
	for i, v := range d.Authentication {
		end := ","
		if i == len(d.Authentication)-1 {
			end = "."
		}
		want = append(want, fmt.Sprintf("`%s` %s%s", v.ID, v.Label, end))
	}
	for _, w := range want {
		if !strings.Contains(doc, w) {
			t.Errorf("docs/verdicts.md does not contain %q", w)
		}
	}

	// Every note has a row in the notes table, and the table has no other.
	start, end := strings.Index(doc, "**Notes**"), strings.Index(doc, "## 3.")
	if start < 0 || end < start {
		t.Fatal("docs/verdicts.md has no notes table before section 3")
	}
	var rows []string
	for _, cell := range strings.Split(doc[start:end], "| `")[1:] {
		rows = append(rows, cell[:strings.Index(cell, "`")])
	}
	var ids []string
	for _, n := range d.Notes {
		ids = append(ids, n.ID)
	}
	if !slices.Equal(rows, ids) {
		t.Errorf("notes table rows = %q, want the rule set's notes %q", rows, ids)
	}
}
