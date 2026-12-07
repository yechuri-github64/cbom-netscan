// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package lexer_test

import (
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/lexer"
)

// Model names may contain hyphens (FortiCarrier chassis such as FG-5KE),
// and blank lines may come before the header; the header keeps its line.
func TestHeaderVariants(t *testing.T) {
	l, err := lexer.New(strings.NewReader("#config-version=FG-5KE-6.2.10-FW-build1262-211029:opmode=0:vdom=0:user=admin\nconfig system global\nend\n"))
	if err != nil {
		t.Fatalf("hyphenated model: %v", err)
	}
	if h := l.Header; h.Model != "FG-5KE" || h.Version != "6.2.10" || h.Build != "1262" || h.BuildDate != "211029" || h.Line != 1 {
		t.Errorf("hyphenated model: header = %+v", *h)
	}

	l, err = lexer.New(strings.NewReader("\n  \r\n#config-version=FGVMH6-7.6.7-FW-build3704-260601:opmode=0:user=admin\nconfig system global\nend\n"))
	if err != nil {
		t.Fatalf("blank lines first: %v", err)
	}
	if l.Header.Line != 3 || l.Header.Version != "7.6.7" {
		t.Errorf("blank lines first: header = %+v, want line 3", *l.Header)
	}
	if len(l.Warnings) != 1 || l.Warnings[0].Code != "vdom-mode-unknown" || l.Warnings[0].Ev.Line != 3 {
		t.Errorf("blank lines first: warnings = %+v, want vdom-mode-unknown on line 3", l.Warnings)
	}
	tok, err := l.Next()
	if err != nil || tok.Kind != lexer.TokConfig || tok.Line != 4 {
		t.Errorf("blank lines first: first token = %+v, %v; want config on line 4", tok, err)
	}

	// Comment lines before the header, as Oxidized writes them: the header is
	// read, with or without --no-header.
	oxidized := "# Version: FortiGate-VM64 v7.6.5,build3651\n# Serial-Number: FGVMXXXX\n\n#config-version=FGVM64-7.6.5-FW-build3651-251002:opmode=0:vdom=0:user=oxidized\nconfig system global\nend\n"
	for _, noHeader := range []bool{false, true} {
		l, err := lexer.NewWithOptions(strings.NewReader(oxidized), lexer.Options{NoHeader: noHeader})
		if err != nil {
			t.Fatalf("comments first (--no-header %v): %v", noHeader, err)
		}
		if l.Header.Version != "7.6.5" || l.Header.Line != 4 || len(l.Warnings) != 0 {
			t.Errorf("comments first (--no-header %v): header = %+v, warnings %+v; want 7.6.5 on line 4, no warnings", noHeader, *l.Header, l.Warnings)
		}
		if tok, err := l.Next(); err != nil || tok.Kind != lexer.TokConfig || tok.Line != 5 {
			t.Errorf("comments first (--no-header %v): first token = %+v, %v; want config on line 5", noHeader, tok, err)
		}
	}
}

// Old or pasted input gets a message that says what it looks like, without
// quoting it.
func TestHeaderHints(t *testing.T) {
	for _, c := range []struct {
		name, input string
		opts        lexer.Options
		want        string
	}{
		{"two-part version (FortiOS 4.x)", "#config-version=FG3K8A-4.00-FW-build099-090407:opmode=0:vdom=1:user=admin\n", lexer.Options{}, "two-part version"},
		{"PuTTY log", "=~=~=~=~=~=~= PuTTY log 2026.12.06 10:00:00 =~=~=~=~=~=~=\nFG # show\n", lexer.Options{NoHeader: true}, "PuTTY session log"},
		{"prompt and command", "FGT60E (root) # show full-configuration\nconfig system global\nend\n", lexer.Options{NoHeader: true}, "a prompt or command line"},
		{"prompt with $", "FG $ show\nconfig system global\nend\n", lexer.Options{}, "a prompt or command line"},
		{"comment lines, then config without a header", "# Version: FortiGate-VM64 v7.6.5,build3651\nconfig system global\nend\n", lexer.Options{}, "needs --no-header"},
		{"comment lines only", "# one\n# two\n", lexer.Options{}, "only comment and blank lines"},
		{"comment lines only, --no-header", "# one\n\n# two\n", lexer.Options{NoHeader: true}, "hold no config block"},
		{"no FW- part", "#config-version=FGVMH6-7.6.7-build3704-260601:opmode=0:vdom=0:user=admin\n", lexer.Options{}, "bad build"},
		{"encrypted backup after a comment line", "# copied from the device\n#FGBK|4|FGT80F|7|4|0318|\n", lexer.Options{NoHeader: true}, "encrypted FortiOS backup"},
	} {
		_, err := lexer.NewWithOptions(strings.NewReader(c.input), c.opts)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", c.name, err, c.want)
		}
		for _, leak := range []string{"FG3K8A", "FGT60E", "2026.12.06", "FortiGate-VM64"} {
			if err != nil && strings.Contains(err.Error(), leak) {
				t.Errorf("%s: the error quotes the input (%q): %v", c.name, leak, err)
			}
		}
	}
}

// With --no-header, comment lines before the first config block, as Oxidized
// and RANCID write them, are skipped; line numbers still count them.
func TestNoHeaderSkipsLeadingComments(t *testing.T) {
	in := "# Version: FortiGate-VM64 v7.6.5,build3651,251002 (GA.F)\n# Serial-Number: FGVMXXXX\n\nconfig system global\nend\n"
	l, err := lexer.NewWithOptions(strings.NewReader(in), lexer.Options{NoHeader: true})
	if err != nil {
		t.Fatal(err)
	}
	var config lexer.Token
	for {
		tok, err := l.Next()
		if err != nil {
			t.Fatal(err)
		}
		if tok.Kind == lexer.TokEOF || tok.Kind == lexer.TokConfig {
			config = tok
			break
		}
	}
	if config.Kind != lexer.TokConfig || config.Line != 4 {
		t.Errorf("first config token = %+v, want line 4", config)
	}
}
