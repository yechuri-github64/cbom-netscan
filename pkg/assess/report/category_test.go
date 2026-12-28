// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess"
	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

// Every report writes the NIST category the same way: a plain number only
// where every option has a NIST KEM, "if chosen" where a peer may also pick
// an option without one.
func TestCategoryText(t *testing.T) {
	for _, c := range []struct {
		verdict          string
		nist             int
		text, cell, diff string
	}{
		{rules.VerdictPQ, 5, "5", "5", "L, category 5"},
		{rules.VerdictHybrid, 3, "3", "3", "L, category 3"},
		{rules.VerdictPQOptional, 3, "3 if chosen", "3 if chosen", "L, category 3 if chosen"},
		{rules.VerdictPPK, 1, "1 if chosen", "1 if chosen", "L, category 1 if chosen"},
		{rules.VerdictPQOptional, 0, "", "—", "L"}, // an optional preshared key
		{rules.VerdictClassical, 0, "", "—", "L"},
		{rules.VerdictUnknown, 0, "", "—", "L"},
	} {
		diff := verdictKex(&assess.VerdictDetail{KeyExchange: c.verdict, KeyExchangeLabel: "L", NISTCategory: c.nist})
		if text, cell := categoryText(c.verdict, c.nist), categoryCell(c.verdict, c.nist); text != c.text || cell != c.cell || diff != c.diff {
			t.Errorf("%s, category %d: text %q, cell %q, diff %q; want %q, %q, %q", c.verdict, c.nist, text, cell, diff, c.text, c.cell, c.diff)
		}
	}
}
