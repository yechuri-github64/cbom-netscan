// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package tree

import (
	"strings"
	"testing"
)

const limitsHeader = "#config-version=FGVM64-7.6.4-FW-build3596-250820:opmode=0:vdom=0:user=admin\n"

// TestNameLength: a config path, or the name of a VDOM, tunnel or certificate,
// of 255 bytes is read and a longer one is refused. The error gives the line
// and does not quote the name.
func TestNameLength(t *testing.T) {
	for _, tc := range []struct {
		what string
		line int
		text func(name string) string
	}{
		{"tunnel", 3, func(n string) string {
			return "config vpn ipsec phase1-interface\nedit \"" + n + "\"\nnext\nend\n"
		}},
		{"certificate", 3, func(n string) string {
			return "config vpn certificate local\nedit " + n + "\nnext\nend\n"
		}},
		{"VDOM", 3, func(n string) string {
			return "config vdom\nedit " + n + "\nconfig system settings\nend\nend\n"
		}},
		{"certificate in a VDOM", 5, func(n string) string {
			return "config vdom\nedit root\nconfig certificate ca\nedit " + n + "\nnext\nend\nend\n"
		}},
		{"config path", 2, func(n string) string { return "config " + n + "\nend\n" }},
		{"config path of several words", 2, func(n string) string {
			return "config " + n[:100] + " " + n[101:] + "\nend\n"
		}},
	} {
		t.Run(tc.what, func(t *testing.T) {
			if _, err := Parse(strings.NewReader(limitsHeader + tc.text(strings.Repeat("n", maxName)))); err != nil {
				t.Errorf("a name of %d bytes: %v", maxName, err)
			}
			_, err := Parse(strings.NewReader(limitsHeader + tc.text(strings.Repeat("n", maxName+1))))
			want := errAt(tc.line, "a name is longer than 255 characters, the most that cbom-netscan reads")
			if err == nil || err.Error() != want.Error() {
				t.Errorf("a name of %d bytes: %v, want %v", maxName+1, err, want)
			}
		})
	}
}

// TestLongNames: the names of other tables can be longer. FortiOS allows 511
// characters for an Active Directory group.
func TestLongNames(t *testing.T) {
	name := "CN=" + strings.Repeat("g", 508)
	tr, err := Parse(strings.NewReader(limitsHeader +
		"config user adgrp\nedit \"" + name + "\"\nnext\nend\n" +
		"config user fsso-polling\nedit 1\nconfig adgrp\nedit \"" + name + "\"\nnext\nend\nnext\nend\n"))
	if err != nil {
		t.Fatal(err)
	}
	if es := tr.Get(ScopeSingle, "user adgrp"); len(es) != 1 || es[0].Name != name {
		t.Errorf("user adgrp has %d entries, want the one with the long name", len(es))
	}
}

// TestTooManyWarnings: the parser stops at maxWarnings, for entries that are
// in a table twice and for entries without a next.
func TestTooManyWarnings(t *testing.T) {
	defer func(n int) { maxWarnings = n }(maxWarnings)
	maxWarnings = 3
	for _, tc := range []struct{ what, before, each, after string }{
		{"repeated entry", "config system admin\nedit a\nnext\n", "edit a\nnext\n", "end\n"},
		{"no next", "", "config system admin\nedit a\nend\n", ""},
	} {
		t.Run(tc.what, func(t *testing.T) {
			tr, err := Parse(strings.NewReader(limitsHeader + tc.before + strings.Repeat(tc.each, 3) + tc.after))
			if err != nil || len(tr.Warnings) != 3 {
				t.Fatalf("3 warnings: %v", err)
			}
			_, err = Parse(strings.NewReader(limitsHeader + tc.before + strings.Repeat(tc.each, 4) + tc.after))
			if err == nil || !strings.HasSuffix(err.Error(), ": more than 3 entries are repeated or have no next") {
				t.Errorf("4 warnings: %v, want an error", err)
			}
		})
	}
}
