// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess"
	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

// Every word in capitals in a command of the change table is a placeholder
// that a report explains, and the list has no other.
func TestPlaceholdersAreThoseOfTheChangeTable(t *testing.T) {
	cs, err := rules.FortiOSChanges()
	if err != nil {
		t.Fatal(err)
	}
	capitals := regexp.MustCompile(`^[A-Z][A-Z0-9]+$`) // not P-384 or X25519-MLKEM768
	var inTable, known []string
	for _, c := range cs.Changes {
		for _, cmd := range c.Commands {
			for _, line := range cmd.Lines {
				if strings.HasPrefix(line, "#") {
					continue
				}
				for _, word := range strings.Fields(line) {
					if capitals.MatchString(word) {
						inTable = append(inTable, word)
					}
				}
			}
		}
	}
	for _, p := range placeholders {
		known = append(known, p[0])
	}
	slices.Sort(inTable)
	slices.Sort(known)
	if got := slices.Compact(inTable); !slices.Equal(got, known) {
		t.Errorf("the commands have the placeholders %q, and a report explains %q", got, known)
	}
}

func TestReplaceText(t *testing.T) {
	change := func(lines ...string) assess.ChangeResult {
		return assess.ChangeResult{Commands: []assess.CommandResult{{Lines: []string{"config x"}}, {Lines: lines}}}
	}
	for _, tc := range []struct {
		name    string
		changes []assess.ChangeResult
		want    string
	}{
		{"no change", nil, ""},
		{"no commands", []assess.ChangeResult{{}}, ""},
		{"no placeholder", []assess.ChangeResult{change("    set admin-https-ssl-versions tlsv1-3")}, ""},
		{"in a comment only", []assess.ChangeResult{change("# SECRET: at least 256 bits of entropy")}, ""},
		{"one", []assess.ChangeResult{change("    edit TUNNEL", "        set dhgrp 20")}, "In the commands, replace TUNNEL with the tunnel's name."},
		{"two changes", []assess.ChangeResult{change("        set ppk-secret SECRET"), change("    edit TUNNEL")},
			"In the commands, replace TUNNEL with the tunnel's name and SECRET with a secret you choose."},
		{"all", []assess.ChangeResult{change("edit USER", "edit TUNNEL", "set ppk-secret SECRET", "edit PHASE2", "edit TUNNEL")},
			"In the commands, replace TUNNEL with the tunnel's name, PHASE2 with the name of each of its phase 2s, USER with each user's name and SECRET with a secret you choose."},
	} {
		if got := replaceText(tc.changes); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// Each format explains the placeholders, and only in a report that has some.
func TestReportsExplainPlaceholders(t *testing.T) {
	with, without := 0, 0
	htmlPages(t, func(t *testing.T, r *assess.Report, sets []*rules.RuleSet, _ string) {
		some := *r
		none := *r
		none.Changes = nil
		for _, c := range r.Changes {
			if replaceText([]assess.ChangeResult{c}) == "" {
				none.Changes = append(none.Changes, c)
			}
		}
		for _, r := range []*assess.Report{&some, &none} {
			want := replaceText(r.Changes)
			if want == "" {
				without++
			} else {
				with++
			}
			for format, text := range map[string]string{
				"HTML": pageText(render(t, r, sets, Backup{})), "Markdown": string(Markdown(r, sets)), "text": string(Text(r, sets, Backup{})),
			} {
				if flat := oneLine(text); !strings.Contains(flat, want) || want == "" && strings.Contains(flat, "In the commands") {
					t.Errorf("%s does not have %q, or explains placeholders it does not have", format, want)
				}
			}
		}
	})
	if with == 0 || without == 0 {
		t.Errorf("%d reports with placeholders and %d without; want some of each", with, without)
	}
}
