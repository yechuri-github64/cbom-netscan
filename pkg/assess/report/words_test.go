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
func TestPlaceholdersAreThoseOfTheChangeTables(t *testing.T) {
	capitals := regexp.MustCompile(`^[A-Z][A-Z0-9]+$`) // not P-384 or X25519-MLKEM768
	var inTable, known []string
	for _, table := range []func() (*rules.ChangeSet, error){rules.FortiOSChanges, rules.PANOSChanges} {
		cs, err := table()
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cs.Changes {
			for _, cmd := range c.Commands {
				for _, line := range cmd.Lines {
					if strings.HasPrefix(line, "#") {
						continue
					}
					for _, word := range strings.Fields(line) {
						// ECDSA is an option of PAN-OS.
						if capitals.MatchString(word) && word != "ECDSA" {
							inTable = append(inTable, word)
						}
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

// What a row says of a key exchange when its options are not recorded, or not
// all of them.
func TestKexNotRecorded(t *testing.T) {
	const why = "the profile is not in the file"
	for _, tc := range []struct {
		typ, version string
		kex          assess.KexResult
		want         string
	}{
		{"tls", "1.2", assess.KexResult{Verdict: rules.VerdictClassical}, "Not recorded; classical before TLS 1.3"},
		{"tls", "1.3", assess.KexResult{Verdict: rules.VerdictClassical, Facts: []string{"f"}}, "Not recorded; classical in this firmware"},
		{"tls", "", assess.KexResult{Verdict: rules.VerdictClassical, Facts: []string{"f"}}, "Not recorded; classical in this firmware"},
		{"tls", "", assess.KexResult{Verdict: rules.VerdictUnknown, Reason: why}, "Not recorded: " + why},
		{"tls", "1.3", assess.KexResult{Verdict: rules.VerdictUnknown, Reason: why, Offered: []string{"X25519"}}, "X25519 (" + why + ")"},
		{"ssh", "", assess.KexResult{Verdict: rules.VerdictUnknown}, "Not recorded"},
		{"ssh", "", assess.KexResult{Verdict: rules.VerdictClassical}, "Not recorded"},
		{"ike", "2", assess.KexResult{Verdict: rules.VerdictPPK, PPK: "required"}, "Not recorded; a post-quantum preshared key is required"},
		{"ike", "2", assess.KexResult{Verdict: rules.VerdictUnknown, Reason: why, PPK: "optional"}, "Not recorded: " + why + "; a post-quantum preshared key is optional"},
		{"ike", "2", assess.KexResult{Verdict: rules.VerdictPPK, PPK: "required", Offered: []string{"ECP-384", "unknown"}}, "ECP-384, unknown; a post-quantum preshared key is required"},
	} {
		if got := web.kex(assess.ProtocolResult{Type: tc.typ, Version: tc.version, KeyExchange: tc.kex}); got != tc.want {
			t.Errorf("%s %q, %+v: %q, want %q", tc.typ, tc.version, tc.kex, got, tc.want)
		}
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
			"In the commands, replace TUNNEL with the tunnel's name, PHASE2 with the phase 2's name, USER with each user's name and SECRET with a secret you choose."},
	} {
		if got := replaceText(tc.changes); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// Each format gives the note of a change table once, and only with changes.
func TestReportsGiveTheNoteOfTheTable(t *testing.T) {
	const note = "What holds for all | of the commands."
	n := 0
	htmlPages(t, func(t *testing.T, r *assess.Report, sets []*rules.RuleSet, _ string) {
		if len(r.Changes) == 0 || r.ChangeTable.Note != "" {
			return
		}
		n++
		some := *r
		table := *r.ChangeTable
		table.Note = note
		some.ChangeTable = &table
		none := some
		none.Changes = nil
		for _, tc := range []struct {
			r    *assess.Report
			want int
		}{{&some, 1}, {&none, 0}, {r, 0}} {
			for format, text := range map[string]string{
				"HTML":     pageText(render(t, tc.r, sets, Backup{})),
				"Markdown": strings.ReplaceAll(string(Markdown(tc.r, sets)), `\|`, "|"),
				"text":     string(Text(tc.r, sets, Backup{})),
			} {
				if got := strings.Count(oneLine(text), note); got != tc.want {
					t.Errorf("%s has the note %d times, want %d", format, got, tc.want)
				}
			}
		}
	})
	if n == 0 {
		t.Error("no report without a note of its own")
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

// Next to the algorithms of the certificates that are there, a report names those
// that are not, on both systems.
func TestAuthNamesMissingCertificates(t *testing.T) {
	const missing = `the certificate "b" it names (line 7) is not in the backup`
	a := assess.AuthResult{Verdict: rules.VerdictClassical, Label: "Classical", Algorithms: []string{"RSA-2048"}, Certificates: []string{"a"}, Reason: missing}
	for note, want := range map[string]string{
		"":                        "Classical: RSA-2048 (a)",
		rules.NoteCertNotInBackup: "Classical: RSA-2048 (a); " + missing,
		rules.NoteCertNotInConfig: "Classical: RSA-2048 (a); " + missing,
	} {
		a.Notes = []string{note}
		if got := md.side(a); got != want {
			t.Errorf("note %q: %q, want %q", note, got, want)
		}
	}
}
