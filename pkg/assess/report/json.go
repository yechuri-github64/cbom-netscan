// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

// Package report writes an assessment report as JSON, for tools, or as
// Markdown, for auditors (docs/proposals/assess.md §7). Both may be shown on
// a terminal and both carry names from the CBOM, which can be untrusted, so
// neither lets a name act on the terminal or, in Markdown, add markup.
package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess"
)

// JSON returns r as indented JSON with a final newline.
func JSON(r *assess.Report) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(r); err != nil {
		return nil, err
	}
	return printable(buf.Bytes()), nil
}

// printable escapes, as JSON \u escapes, the runes encoding/json leaves as
// they are but a terminal could act on: DEL, C1 controls, and format
// characters such as bidirectional overrides. The JSON value is unchanged.
// encoding/json has already escaped C0 controls inside strings and replaced
// invalid UTF-8, and outside strings there are only ASCII and newlines.
func printable(b []byte) []byte {
	var out bytes.Buffer
	out.Grow(len(b))
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		switch {
		case r == '\n' || unicode.IsPrint(r):
			out.Write(b[:size])
		case r > 0xffff:
			r1, r2 := utf16.EncodeRune(r)
			fmt.Fprintf(&out, `\u%04x\u%04x`, r1, r2)
		default:
			fmt.Fprintf(&out, `\u%04x`, r)
		}
		b = b[size:]
	}
	return out.Bytes()
}
