// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package lexer_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/lexer"
)

const fullConfig = "config system global\n    set hostname \"fw01\"\n    set strong-crypto enable\nend\n"

// With NoHeader, CLI output without the #config-version= header is read
// from its first line, the header fields are empty, and a no-header warning
// says what that means.
func TestNoHeader(t *testing.T) {
	for name, input := range map[string]string{
		"plain":                  fullConfig,
		"BOM and blank lines":    "\xEF\xBB\xBF\n  \r\n" + fullConfig,
		"CRLF line endings":      strings.ReplaceAll(fullConfig, "\n", "\r\n"),
		"indented first config":  "  " + fullConfig,
		"only the first section": "config system global\nend\n",
	} {
		l, err := lexer.NewWithOptions(strings.NewReader(input), lexer.Options{NoHeader: true})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if l.Header == nil || l.Header.Version != "" || l.Header.Model != "" || l.Header.VDOMMode != lexer.VDOMUnknown {
			t.Errorf("%s: header = %+v, want empty", name, l.Header)
		}
		if len(l.Warnings) != 1 || l.Warnings[0].Code != "no-header" {
			t.Errorf("%s: warnings = %+v, want one no-header", name, l.Warnings)
		}
		tok, err := l.Next()
		if err != nil || tok.Kind != lexer.TokConfig {
			t.Errorf("%s: first keyword = %+v, %v; want config", name, tok, err)
		}
	}
}

// Line numbers count from the input's first line, blank lines and a BOM
// included, and the no-header warning names no symbol that is not there.
func TestNoHeaderLines(t *testing.T) {
	l, err := lexer.NewWithOptions(strings.NewReader("\xEF\xBB\xBF\n  \r\n"+fullConfig), lexer.Options{NoHeader: true})
	if err != nil {
		t.Fatal(err)
	}
	if w := l.Warnings[0]; w.Ev.Line != 1 || w.Ev.Symbol != "" {
		t.Errorf("warning evidence = %+v, want line 1 and no symbol", w.Ev)
	}
	var lines []int
	for {
		tok, err := l.Next()
		if err != nil {
			t.Fatal(err)
		}
		if tok.Kind == lexer.TokEOF {
			break
		}
		if tok.Kind == lexer.TokConfig || tok.Kind == lexer.TokSet || tok.Kind == lexer.TokEnd {
			lines = append(lines, tok.Line)
		}
	}
	if want := []int{3, 4, 5, 6}; fmt.Sprint(lines) != fmt.Sprint(want) {
		t.Errorf("config, set, set, end on lines %v, want %v", lines, want)
	}
}

// A backup with the header is read as usual, with or without NoHeader.
func TestNoHeaderWithAHeader(t *testing.T) {
	input := "#config-version=FGVM64-7.6.5-FW-build3651-251002:opmode=0:vdom=0:user=admin\n" + fullConfig
	l, err := lexer.NewWithOptions(strings.NewReader(input), lexer.Options{NoHeader: true})
	if err != nil {
		t.Fatal(err)
	}
	if l.Header.Version != "7.6.5" || len(l.Warnings) != 0 {
		t.Errorf("header = %+v, warnings = %+v; want version 7.6.5 and no warning", l.Header, l.Warnings)
	}
}

func TestNoHeaderRefusals(t *testing.T) {
	for _, c := range []struct {
		name, input string
		opts        lexer.Options
		want        string
	}{
		{"config blocks without the option", fullConfig, lexer.Options{}, "needs --no-header"},
		{"a prompt before the output", "FGT01 # show full-configuration\n" + fullConfig, lexer.Options{NoHeader: true}, "the first line is not a config block"},
		{"a pager line", "--More--\n" + fullConfig, lexer.Options{NoHeader: true}, "the first line is not a config block"},
		{"a PEM file", "-----BEGIN PRIVATE KEY-----\nMIIB\n", lexer.Options{NoHeader: true}, "PEM/key file"},
		{"an encrypted backup", "#FGBK|1|xyz\n", lexer.Options{NoHeader: true}, "encrypted FortiOS backup"},
		{"an empty file", "\n\n", lexer.Options{NoHeader: true}, "empty file"},
		{"more than 4 KiB of blank lines", strings.Repeat("\n", 5000) + fullConfig, lexer.Options{NoHeader: true}, "hold no config block"},
		{"UTF-16 from PowerShell", "\xFF\xFEc\x00o\x00n\x00f\x00", lexer.Options{NoHeader: true}, "UTF-16"},
		{"UTF-16 without the option", "\xFF\xFEc\x00o\x00n\x00f\x00", lexer.Options{}, "UTF-16"},
	} {
		_, err := lexer.NewWithOptions(strings.NewReader(c.input), c.opts)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", c.name, err, c.want)
		}
		if err != nil && strings.Contains(err.Error(), "FGT01") {
			t.Errorf("%s: the error quotes the input: %v", c.name, err)
		}
	}
}
