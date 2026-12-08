// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package lexer_test

import (
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/lexer"
)

// ! comment lines before the header or the first config block are skipped
// like # lines; line numbers still count them.
func TestBangCommentLines(t *testing.T) {
	in := "!RANCID-CONTENT-TYPE: fortigate\n!\n#config-version=FGVM64-7.6.5-FW-build3651-251002:opmode=0:vdom=0:user=rancid\nconfig system global\nend\n"
	for _, noHeader := range []bool{false, true} {
		l, err := lexer.NewWithOptions(strings.NewReader(in), lexer.Options{NoHeader: noHeader})
		if err != nil {
			t.Fatalf("--no-header %v: %v", noHeader, err)
		}
		if l.Header.Version != "7.6.5" || l.Header.Line != 3 {
			t.Errorf("--no-header %v: header = %+v, want 7.6.5 on line 3", noHeader, *l.Header)
		}
	}
	l, err := lexer.NewWithOptions(strings.NewReader("! collected by a tool\n\nconfig system global\nend\n"), lexer.Options{NoHeader: true})
	if err != nil {
		t.Fatal(err)
	}
	if tok, err := l.Next(); err != nil || tok.Kind != lexer.TokConfig || tok.Line != 3 {
		t.Errorf("--no-header: first token = %+v, %v; want config on line 3", tok, err)
	}
}

// Header fields that are not MODEL-X.Y.Z-FW-buildN get a message naming the
// expected form or the two-part version, without quoting the input.
func TestHeaderFormats(t *testing.T) {
	for _, c := range []struct{ name, field, want string }{
		{"get system status form", "FortiGate-VM64 v6.2.3,build1066,191218 (GA)", "bad field format (expected MODEL-X.Y.Z-FW-buildN)"},
		{"two-part version", "FG100D-4.03-FW-build7777-110101", "two-part version such as 5.04, as older FortiOS releases write"},
	} {
		_, err := lexer.New(strings.NewReader("#config-version=" + c.field + ":opmode=0:vdom=0:user=admin\nconfig system global\nend\n"))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", c.name, err, c.want)
		}
		if err != nil && (strings.Contains(err.Error(), "FG100D") || strings.Contains(err.Error(), "VM64") ||
			strings.Contains(err.Error(), "4.03") || strings.Contains(err.Error(), "7777") || strings.Contains(err.Error(), "6.2.3")) {
			t.Errorf("%s: the error quotes the input: %v", c.name, err)
		}
	}
}
