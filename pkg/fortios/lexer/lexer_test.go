// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package lexer_test

// Synthetic test fixtures below are dedicated to the public domain (CC0-1.0).
// They are minimal hand-crafted strings that resemble FortiOS backup syntax
// but contain no real device configuration or credentials.

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/lexer"
)

// hdr is a valid #config-version= header used as a common prefix in tests
// that focus on token behaviour rather than header parsing.
const hdr = "#config-version=FGT80F-7.4.12-FW-build0318-220920:opmode=0:vdom=0:user=admin\n"

// tokenize runs the lexer on input and returns all tokens (excluding TokEOF).
// It fails the test immediately on any lexer error.
func tokenize(t *testing.T, input string) ([]lexer.Token, *lexer.ConfigHeader) {
	t.Helper()
	l, err := lexer.New(strings.NewReader(input))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var toks []lexer.Token
	for {
		tok, err := l.Next()
		if err != nil {
			t.Fatalf("Next: %v", err)
		}
		if tok.Kind == lexer.TokEOF {
			break
		}
		toks = append(toks, tok)
	}
	return toks, l.Header
}

// TestLexer_Header checks that the #config-version= header is parsed into the
// correct Model, Version, and Build fields across representative firmware strings.
func TestLexer_Header(t *testing.T) {
	cases := []struct {
		name          string
		input         string
		wantModel     string
		wantVersion   string
		wantBuild     string
		wantBuildDate string
		wantVDOM      lexer.VDOMMode
		wantWarnings  []string // expected warning codes, in order
	}{
		{
			name:          "FGT80F_7.4.12",
			input:         "#config-version=FGT80F-7.4.12-FW-build0318-220920:opmode=0:vdom=0:user=admin\n",
			wantModel:     "FGT80F",
			wantVersion:   "7.4.12",
			wantBuild:     "0318",
			wantBuildDate: "220920",
			wantVDOM:      lexer.VDOMSingle,
		},
		{
			name:          "FGVMK6_7.0.8",
			input:         "#config-version=FGVMK6-7.0.8-FW-build0418-220920:opmode=0:vdom=0:user=admin\n",
			wantModel:     "FGVMK6",
			wantVersion:   "7.0.8",
			wantBuild:     "0418",
			wantBuildDate: "220920",
			wantVDOM:      lexer.VDOMSingle,
		},
		{
			name:          "FGT200F_8.0.1_multi_vdom",
			input:         "#config-version=FGT200F-8.0.1-FW-build1500-260101:opmode=1:vdom=1:user=sysadmin\n",
			wantModel:     "FGT200F",
			wantVersion:   "8.0.1",
			wantBuild:     "1500",
			wantBuildDate: "260101",
			wantVDOM:      lexer.VDOMMulti,
		},
		{
			// Field order is not assumed; user= first and opmode= absent.
			name:          "reordered_fields_no_opmode",
			input:         "#config-version=FGT60F-7.6.7-FW-build0999-260601:user=admin:vdom=1\n",
			wantModel:     "FGT60F",
			wantVersion:   "7.6.7",
			wantBuild:     "0999",
			wantBuildDate: "260601",
			wantVDOM:      lexer.VDOMMulti,
		},
		{
			// No colon fields at all: accepted, VDOM mode left to the tree builder.
			name:          "minimal_header",
			input:         "#config-version=FGT60F-7.6.7-FW-build0999-260601\n",
			wantModel:     "FGT60F",
			wantVersion:   "7.6.7",
			wantBuild:     "0999",
			wantBuildDate: "260601",
			wantVDOM:      lexer.VDOMUnknown,
			wantWarnings:  []string{"vdom-mode-unknown"},
		},
		{
			name:        "missing_build_date",
			input:       "#config-version=FGT80F-7.4.12-FW-build0318:opmode=0:vdom=0:user=admin\n",
			wantModel:   "FGT80F",
			wantVersion: "7.4.12",
			wantBuild:   "0318",
			wantVDOM:    lexer.VDOMSingle,
		},
		{
			name:        "build_date_not_6_digits",
			input:       "#config-version=FGT80F-7.4.12-FW-build0318-2606:opmode=0:vdom=0:user=admin\n",
			wantModel:   "FGT80F",
			wantVersion: "7.4.12",
			wantBuild:   "0318",
			wantVDOM:    lexer.VDOMSingle,
		},
		{
			name:        "build_date_with_trailing_text",
			input:       "#config-version=FGT80F-7.4.12-FW-build0318-260601-beta:opmode=0:vdom=0:user=admin\n",
			wantModel:   "FGT80F",
			wantVersion: "7.4.12",
			wantBuild:   "0318",
			wantVDOM:    lexer.VDOMSingle,
		},
		{
			name:          "vdom_not_0_or_1",
			input:         "#config-version=FGT60F-7.6.7-FW-build0999-260601:opmode=0:vdom=2:user=admin\n",
			wantModel:     "FGT60F",
			wantVersion:   "7.6.7",
			wantBuild:     "0999",
			wantBuildDate: "260601",
			wantVDOM:      lexer.VDOMUnknown,
			wantWarnings:  []string{"vdom-mode-unknown"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l, err := lexer.New(strings.NewReader(tc.input))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			hd := l.Header
			var codes []string
			for _, w := range l.Warnings {
				codes = append(codes, w.Code)
			}
			if fmt.Sprint(codes) != fmt.Sprint(tc.wantWarnings) {
				t.Errorf("warning codes = %v, want %v", codes, tc.wantWarnings)
			}
			if hd.Model != tc.wantModel {
				t.Errorf("Model = %q, want %q", hd.Model, tc.wantModel)
			}
			if hd.Version != tc.wantVersion {
				t.Errorf("Version = %q, want %q", hd.Version, tc.wantVersion)
			}
			if hd.Build != tc.wantBuild {
				t.Errorf("Build = %q, want %q", hd.Build, tc.wantBuild)
			}
			if hd.BuildDate != tc.wantBuildDate {
				t.Errorf("BuildDate = %q, want %q", hd.BuildDate, tc.wantBuildDate)
			}
			if hd.VDOMMode != tc.wantVDOM {
				t.Errorf("VDOMMode = %v, want %v", hd.VDOMMode, tc.wantVDOM)
			}
		})
	}
}

// TestLexer_DeviceHeader uses the #config-version= line from a FortiOS 7.6.7
// device and the header-block lines that follow it in a backup.  Those lines
// must land in ConfigHeader, not in the token stream.
func TestLexer_DeviceHeader(t *testing.T) {
	input := "#config-version=FGVMH6-7.6.7-FW-build3704-260601:opmode=0:vdom=0:user=admin\n" +
		"#conf_file_ver=1234567890123456\n" +
		"#buildno=3704\n" +
		"#global_vdom=1\n" +
		"config system global\n" +
		"end\n"

	toks, hd := tokenize(t, input)

	want := lexer.ConfigHeader{
		Model:       "FGVMH6",
		Version:     "7.6.7",
		Build:       "3704",
		BuildDate:   "260601",
		OpMode:      "0",
		VDOMMode:    lexer.VDOMSingle,
		Line:        1,
		ConfFileVer: "1234567890123456",
		BuildNo:     "3704",
		GlobalVDOM:  "1",
	}
	if *hd != want {
		t.Errorf("ConfigHeader:\n got %+v\nwant %+v", *hd, want)
	}

	if got := fmt.Sprintf("%#v", *hd); strings.Contains(got, "admin") {
		t.Errorf("ConfigHeader stores the user= value: %s", got)
	}

	if len(toks) == 0 || toks[0].Kind != lexer.TokConfig || toks[0].Line != 5 {
		t.Fatalf("first token = %v, want TokConfig on line 5 (header block consumed)", toks)
	}
	for _, tok := range toks {
		if tok.Kind == lexer.TokComment {
			t.Errorf("header-block line leaked into token stream: %+v", tok)
		}
	}
}

// TestLexer_HeaderErrorsRedactUser checks that error messages for bad headers
// never contain the user= value.
func TestLexer_HeaderErrorsRedactUser(t *testing.T) {
	inputs := []string{
		"#config-version=FGVMH6:opmode=0:vdom=0:user=alice-secret\n",
		"#config-version=FGVMH6-7.x-FW-build3704-260601:user=alice-secret\n",
		"#cfg:user=alice-secret\n",
	}
	for _, in := range inputs {
		_, err := lexer.New(strings.NewReader(in))
		if err == nil {
			t.Fatalf("New(%q): expected error", in)
		}
		if strings.Contains(err.Error(), "alice-secret") {
			t.Errorf("error leaks user= value: %v", err)
		}
	}

	// Accepted headers with warnings must not leak it either.
	l, err := lexer.New(strings.NewReader("#config-version=FGVMH6-7.6.7-FW-build3704-260601:user=alice-secret\n"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if got := fmt.Sprintf("%#v %#v", *l.Header, l.Warnings); strings.Contains(got, "alice-secret") {
		t.Errorf("header or warnings leak user= value: %s", got)
	}
}

// TestLexer_PrivateEncryptionKeyNeverLeaks feeds #private-encryption-key=
// lines through every path the lexer has (header block, comment later in the
// file, CRLF, line-1 errors, crafted header fields) and fails if the key
// value appears in any token, header field, warning, or error.
func TestLexer_PrivateEncryptionKeyNeverLeaks(t *testing.T) {
	const key = "c3ludGhldGljLXRlc3Qta2V5LTAwMQ=="
	const dev = "#config-version=FGVMH6-7.6.7-FW-build3704-260601:opmode=0:vdom=0:user=admin\n"

	cases := []struct {
		name     string
		input    string
		wantErr  bool
		wantFlag bool
	}{
		{
			name: "header_block",
			input: dev + "#conf_file_ver=1234567890123456\n#buildno=3704\n#global_vdom=1\n" +
				"#private-encryption-key=" + key + "\nconfig system global\nend\n",
			wantFlag: true,
		},
		{
			name:     "after_ordinary_comment",
			input:    dev + "# note\n#private-encryption-key=" + key + "\nconfig system global\nend\n",
			wantFlag: true,
		},
		{
			name:     "indented_later_in_file",
			input:    dev + "config system global\nend\n    #private-encryption-key=" + key + "\n",
			wantFlag: true,
		},
		{
			name:     "crlf",
			input:    strings.ReplaceAll(dev+"#private-encryption-key="+key+"\nconfig system global\nend\n", "\n", "\r\n"),
			wantFlag: true,
		},
		{
			name:    "on_line_1",
			input:   "#private-encryption-key=" + key + "\n",
			wantErr: true,
		},
		{
			name:    "inside_malformed_header",
			input:   "#config-version=FGVMH6:private-encryption-key=" + key + "\n",
			wantErr: true,
		},
		{
			name:  "inside_vdom_field",
			input: "#config-version=FGVMH6-7.6.7-FW-build3704-260601:vdom=private-encryption-key=" + key + "\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var seen strings.Builder
			l, err := lexer.New(strings.NewReader(tc.input))
			if err != nil {
				seen.WriteString(err.Error())
			} else {
				for {
					tok, err := l.Next()
					if err != nil {
						seen.WriteString(err.Error())
						break
					}
					if tok.Kind == lexer.TokEOF {
						break
					}
					fmt.Fprintf(&seen, "%#v\n", tok)
				}
				fmt.Fprintf(&seen, "%#v\n%#v\n", *l.Header, l.Warnings)
			}

			if (err != nil) != tc.wantErr {
				t.Fatalf("New error = %v, wantErr %v", err, tc.wantErr)
			}
			for i := 0; i+12 <= len(key); i++ {
				if strings.Contains(seen.String(), key[i:i+12]) {
					t.Fatalf("key value leaked (fragment %q) in:\n%s", key[i:i+12], seen.String())
				}
			}
			if err != nil {
				return
			}

			h := l.Header
			if h.PrivateEncryptionKey != tc.wantFlag || h.OpaqueSecrets != tc.wantFlag {
				t.Errorf("PrivateEncryptionKey=%v OpaqueSecrets=%v, want both %v",
					h.PrivateEncryptionKey, h.OpaqueSecrets, tc.wantFlag)
			}
			n := 0
			for _, w := range l.Warnings {
				if w.Code == "opaque-secrets" {
					n++
				}
			}
			if want := map[bool]int{true: 1, false: 0}[tc.wantFlag]; n != want {
				t.Errorf("opaque-secrets warnings = %d, want %d", n, want)
			}
		})
	}
}

// TestLexer_Reject verifies that New returns an error for inputs that are not
// FortiOS standard backups: encrypted blobs, YAML exports, and empty files.
// TestLexer_RejectNeverEchoesInput feeds files passed by mistake, led by a
// fake PEM private key, plus malformed #config-version lines, and fails if any
// 6-byte run of the file data appears in the error. A fixed classification
// phrase is all the error may contain.
func TestLexer_RejectNeverEchoesInput(t *testing.T) {
	const fakeKey = "-----BEGIN OPENSSH PRIVATE KEY-----\n" +
		"c3ludGhldGljLWZha2UtcHJpdmF0ZS1rZXktbGluZS0x\n" +
		"c3ludGhldGljLWZha2UtcHJpdmF0ZS1rZXktbGluZS0y\n" +
		"-----END OPENSSH PRIVATE KEY-----\n"

	inputs := map[string]string{
		"pem_private_key":       fakeKey,
		"pem_private_key_bom":   "\xEF\xBB\xBF" + fakeKey,
		"credentials_file":      "API_TOKEN=c3ludGhldGljLXRva2Vu\n",
		"short_secret_one_line": "hunter2-c3ludGhldGlj",
		// Malformed headers that carry user= and key-like text.
		"header_bad_model":        "#config-version=-7.6.7-FW-build3704-260601:opmode=0:vdom=0:user=alice-c3ludGhldGlj\n",
		"header_bad_version":      "#config-version=FGVMH6-7.x-FW-build3704-260601:opmode=0:vdom=0:user=alice-c3ludGhldGlj\n",
		"header_bad_build":        "#config-version=FGVMH6-7.6.7-FW-buildXYZ:opmode=0:vdom=0:user=alice-c3ludGhldGlj\n",
		"header_bad_field_format": "#config-version=c3ludGhldGljLWtleQ==:private-encryption-key=c3ludGhldGljLXBlaw==\n",
	}
	for name, in := range inputs {
		t.Run(name, func(t *testing.T) {
			_, err := lexer.New(strings.NewReader(in))
			if err == nil {
				t.Fatal("New: expected error")
			}
			msg := err.Error()
			// "#config-version=" is fixed syntax the error may name; every
			// byte after it is file data and must not appear.
			data := strings.TrimPrefix(in, "#config-version=")
			for i := 0; i+6 <= len(data); i++ {
				frag := data[i : i+6]
				if strings.TrimSpace(frag) != frag {
					continue // whitespace-edged runs can match ordinary prose
				}
				if strings.Contains(msg, frag) {
					t.Fatalf("error %q contains input bytes %q", msg, frag)
				}
			}
		})
	}
}

func TestLexer_Reject(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		wantMsg string // substring expected in the error message
	}{
		{
			name:    "encrypted_blob_FGBK",
			input:   "#FGBK|4|FGT80F|7|4|0318|\x00\x01\x02",
			wantMsg: "not a FortiOS config backup: encrypted FortiOS backup (#FGBK)",
		},
		{
			name:    "yaml_export",
			input:   "---\nfortigate:\n  hostname: fw01\n",
			wantMsg: "not a FortiOS config backup: looks like YAML",
		},
		{
			name:    "yaml_without_document_marker",
			input:   "fortigate:\n  hostname: fw01\n",
			wantMsg: "not a FortiOS config backup: looks like YAML",
		},
		{
			name:    "empty_file",
			input:   "",
			wantMsg: "not a FortiOS config backup: empty file",
		},
		{
			name:    "whitespace_only",
			input:   "\n  \r\n\t\n",
			wantMsg: "not a FortiOS config backup: empty file",
		},
		{
			name:    "blank_first_line_then_content",
			input:   "\nconfig system global\nend\n",
			wantMsg: "not a FortiOS config backup: config blocks without a #config-version= header",
		},
		{
			name:    "pem_certificate",
			input:   "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
			wantMsg: "not a FortiOS config backup: looks like a PEM/key file",
		},
		{
			name:    "openssh_public_key",
			input:   "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBogus comment\n",
			wantMsg: "not a FortiOS config backup: looks like a PEM/key file",
		},
		{
			name:    "header_bad_model",
			input:   "#config-version=-7.6.7-FW-build3704-260601:vdom=0\n",
			wantMsg: "malformed #config-version line: bad model",
		},
		{
			name:    "header_bad_version",
			input:   "#config-version=FGVMH6-7.6-FW-build3704-260601:vdom=0\n",
			wantMsg: "malformed #config-version line: bad version",
		},
		{
			name:    "header_bad_build",
			input:   "#config-version=FGVMH6-7.6.7-FW-buildXYZ-260601:vdom=0\n",
			wantMsg: "malformed #config-version line: bad build",
		},
		{
			name:    "header_missing_build",
			input:   "#config-version=FGVMH6-7.6.7:vdom=0\n",
			wantMsg: "malformed #config-version line: bad build",
		},
		{
			name:    "header_bad_field_format",
			input:   "#config-version=FGVMH6:vdom=0\n",
			wantMsg: "malformed #config-version line: bad field format",
		},
		{
			name:    "config_without_header",
			input:   "config system global\n    set hostname fw01\nend\n",
			wantMsg: "not a FortiOS config backup: config blocks without a #config-version= header, as in show full-configuration output, which needs --no-header",
		},
		{
			name:    "xml",
			input:   "\n<config version=\"12.1.0\">\n",
			wantMsg: "not a FortiOS config backup: looks like XML, as a PAN-OS configuration is",
		},
		{
			name:    "plain_text",
			input:   "hello\nworld\n",
			wantMsg: "not a FortiOS config backup: unrecognised format",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := lexer.New(strings.NewReader(tc.input))
			if err == nil {
				t.Fatal("New: expected error, got nil")
			}
			if !strings.Contains(err.Error(), tc.wantMsg) {
				t.Errorf("error = %q, want substring %q", err.Error(), tc.wantMsg)
			}
			if got, want := errors.Is(err, lexer.ErrUnrecognised), tc.name == "plain_text"; got != want {
				t.Errorf("error %q is ErrUnrecognised: %v, want %v", err, got, want)
			}
		})
	}
}

// TestLexer_Tokens is the main table-driven suite.  Each case supplies the
// body that follows the standard header, and the expected token stream.
func TestLexer_Tokens(t *testing.T) {
	tok := func(k lexer.TokenKind, v string, line int) lexer.Token {
		return lexer.Token{Kind: k, Value: v, Line: line}
	}

	cases := []struct {
		name string
		body string // appended to hdr; line 2 is the first body line
		want []lexer.Token
	}{
		// ── keywords ────────────────────────────────────────────────────────
		{
			name: "all_keywords",
			body: "config vpn ipsec phase1-interface\n" +
				"    edit \"vpn-a\"\n" +
				"        set proposal aes256-sha256\n" +
				"        unset ike-version\n" +
				"    next\n" +
				"end\n",
			want: []lexer.Token{
				tok(lexer.TokConfig, "config", 2),
				tok(lexer.TokWord, "vpn", 2),
				tok(lexer.TokWord, "ipsec", 2),
				tok(lexer.TokWord, "phase1-interface", 2),
				tok(lexer.TokEdit, "edit", 3),
				tok(lexer.TokString, "vpn-a", 3),
				tok(lexer.TokSet, "set", 4),
				tok(lexer.TokWord, "proposal", 4),
				tok(lexer.TokWord, "aes256-sha256", 4),
				tok(lexer.TokUnset, "unset", 5),
				tok(lexer.TokWord, "ike-version", 5),
				tok(lexer.TokNext, "next", 6),
				tok(lexer.TokEnd, "end", 7),
			},
		},
		// ── nested config ───────────────────────────────────────────────────
		{
			name: "nested_config",
			body: "config vpn ipsec phase1-interface\n" +
				"    edit \"outer\"\n" +
				"        config system replacemsg mail \"partial\"\n" +
				"        end\n" +
				"    next\n" +
				"end\n",
			want: []lexer.Token{
				tok(lexer.TokConfig, "config", 2),
				tok(lexer.TokWord, "vpn", 2),
				tok(lexer.TokWord, "ipsec", 2),
				tok(lexer.TokWord, "phase1-interface", 2),
				tok(lexer.TokEdit, "edit", 3),
				tok(lexer.TokString, "outer", 3),
				tok(lexer.TokConfig, "config", 4),
				tok(lexer.TokWord, "system", 4),
				tok(lexer.TokWord, "replacemsg", 4),
				tok(lexer.TokWord, "mail", 4),
				tok(lexer.TokString, "partial", 4),
				tok(lexer.TokEnd, "end", 5),
				tok(lexer.TokNext, "next", 6),
				tok(lexer.TokEnd, "end", 7),
			},
		},
		// ── multi-value set ─────────────────────────────────────────────────
		{
			name: "multi_value_set",
			body: "config vpn ipsec phase1-interface\n" +
				"    edit 1\n" +
				"        set proposal aes128-sha256 aes256-sha256\n" +
				"        set dhgrp 21 20\n" +
				"    next\n" +
				"end\n",
			want: []lexer.Token{
				tok(lexer.TokConfig, "config", 2),
				tok(lexer.TokWord, "vpn", 2),
				tok(lexer.TokWord, "ipsec", 2),
				tok(lexer.TokWord, "phase1-interface", 2),
				tok(lexer.TokEdit, "edit", 3),
				tok(lexer.TokWord, "1", 3),
				tok(lexer.TokSet, "set", 4),
				tok(lexer.TokWord, "proposal", 4),
				tok(lexer.TokWord, "aes128-sha256", 4),
				tok(lexer.TokWord, "aes256-sha256", 4),
				tok(lexer.TokSet, "set", 5),
				tok(lexer.TokWord, "dhgrp", 5),
				tok(lexer.TokWord, "21", 5),
				tok(lexer.TokWord, "20", 5),
				tok(lexer.TokNext, "next", 6),
				tok(lexer.TokEnd, "end", 7),
			},
		},
		// ── double-quote basic ──────────────────────────────────────────────
		{
			name: "double_quote_basic",
			body: "config test\n    set name \"hello world\"\nend\n",
			want: []lexer.Token{
				tok(lexer.TokConfig, "config", 2),
				tok(lexer.TokWord, "test", 2),
				tok(lexer.TokSet, "set", 3),
				tok(lexer.TokWord, "name", 3),
				tok(lexer.TokString, "hello world", 3),
				tok(lexer.TokEnd, "end", 4),
			},
		},
		// ── double-quote escapes ─────────────────────────────────────────────
		// AG-8.0.1 §"Special characters": \", \', \\, and backslash-space.
		{
			name: "double_quote_escapes",
			body: "config test\n" +
				"    set a \"she said \\\"hi\\\"\"\n" + // she said "hi"
				"    set b \"it\\'s fine\"\n" + // it's fine
				"    set c \"back\\\\slash\"\n" + // back\slash
				"    set d \"space\\ here\"\n" + // space here
				"end\n",
			want: []lexer.Token{
				tok(lexer.TokConfig, "config", 2),
				tok(lexer.TokWord, "test", 2),
				tok(lexer.TokSet, "set", 3), tok(lexer.TokWord, "a", 3), tok(lexer.TokString, `she said "hi"`, 3),
				tok(lexer.TokSet, "set", 4), tok(lexer.TokWord, "b", 4), tok(lexer.TokString, "it's fine", 4),
				tok(lexer.TokSet, "set", 5), tok(lexer.TokWord, "c", 5), tok(lexer.TokString, `back\slash`, 5),
				tok(lexer.TokSet, "set", 6), tok(lexer.TokWord, "d", 6), tok(lexer.TokString, "space here", 6),
				tok(lexer.TokEnd, "end", 7),
			},
		},
		// ── single-quote: no escape processing ──────────────────────────────
		// Batfish FortiosLexer.g4: single-quoted text has no escapes.
		// The backslash and quote characters are literal inside '…'.
		{
			name: "single_quote_no_escape",
			body: "config test\n" +
				"    set val 'back\\slash and \\\"quote'\n" +
				"end\n",
			want: []lexer.Token{
				tok(lexer.TokConfig, "config", 2),
				tok(lexer.TokWord, "test", 2),
				tok(lexer.TokSet, "set", 3),
				tok(lexer.TokWord, "val", 3),
				// Backslash and \" are NOT processed; the string ends at the first '.
				tok(lexer.TokString, `back\slash and \"quote`, 3),
				tok(lexer.TokEnd, "end", 4),
			},
		},
		// ── multi-line double-quoted (PEM certificate value) ─────────────────
		{
			name: "multiline_pem_value",
			body: "config vpn certificate local\n" +
				"    edit \"test-cert\"\n" +
				"        set certificate \"-----BEGIN CERTIFICATE-----\n" +
				"MIIBIQIDAQAB\n" +
				"-----END CERTIFICATE-----\"\n" +
				"    next\n" +
				"end\n",
			want: []lexer.Token{
				tok(lexer.TokConfig, "config", 2),
				tok(lexer.TokWord, "vpn", 2),
				tok(lexer.TokWord, "certificate", 2),
				tok(lexer.TokWord, "local", 2),
				tok(lexer.TokEdit, "edit", 3),
				tok(lexer.TokString, "test-cert", 3),
				tok(lexer.TokSet, "set", 4),
				tok(lexer.TokWord, "certificate", 4),
				tok(lexer.TokString,
					"-----BEGIN CERTIFICATE-----\nMIIBIQIDAQAB\n-----END CERTIFICATE-----",
					4),
				tok(lexer.TokNext, "next", 7),
				tok(lexer.TokEnd, "end", 8),
			},
		},
		// ── comment at line start ────────────────────────────────────────────
		{
			name: "comment_at_line_start",
			body: "# secondary header comment\n" +
				"config test\n" +
				"end\n",
			want: []lexer.Token{
				tok(lexer.TokComment, " secondary header comment", 2),
				tok(lexer.TokConfig, "config", 3),
				tok(lexer.TokWord, "test", 3),
				tok(lexer.TokEnd, "end", 4),
			},
		},
		// ── comment after leading whitespace ─────────────────────────────────
		// atLineStart remains true through horizontal whitespace, so an
		// indented # is still a comment (matches typical FortiOS comment style).
		{
			name: "comment_after_leading_whitespace",
			body: "    # indented comment\n" +
				"end\n",
			want: []lexer.Token{
				tok(lexer.TokComment, " indented comment", 2),
				tok(lexer.TokEnd, "end", 3),
			},
		},
		// ── inline # is NOT a comment ─────────────────────────────────────────
		// "#" mid-line (atLineStart == false) is included in the bare word.
		// In practice FortiOS values containing # would be quoted; this tests
		// that the lexer doesn't accidentally start a comment mid-line.
		{
			name: "inline_hash_is_word",
			body: "config test\n    set tag v1.0#rc1\nend\n",
			want: []lexer.Token{
				tok(lexer.TokConfig, "config", 2),
				tok(lexer.TokWord, "test", 2),
				tok(lexer.TokSet, "set", 3),
				tok(lexer.TokWord, "tag", 3),
				tok(lexer.TokWord, "v1.0#rc1", 3),
				tok(lexer.TokEnd, "end", 4),
			},
		},
		// ── CRLF line endings ─────────────────────────────────────────────────
		{
			name: "crlf_endings",
			body: "config test\r\n    set x 1\r\nend\r\n",
			want: []lexer.Token{
				tok(lexer.TokConfig, "config", 2),
				tok(lexer.TokWord, "test", 2),
				tok(lexer.TokSet, "set", 3),
				tok(lexer.TokWord, "x", 3),
				tok(lexer.TokWord, "1", 3),
				tok(lexer.TokEnd, "end", 4),
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := tokenize(t, hdr+tc.body)
			if len(got) != len(tc.want) {
				t.Fatalf("token count: got %d, want %d\ngot:  %v\nwant: %v",
					len(got), len(tc.want), got, tc.want)
			}
			for i, w := range tc.want {
				if got[i] != w {
					t.Errorf("token[%d]: got  {%v %q line %d}\n"+
						"                 want {%v %q line %d}",
						i, got[i].Kind, got[i].Value, got[i].Line,
						w.Kind, w.Value, w.Line)
				}
			}
		})
	}
}

// TestLexer_DeviceVerifiedEscapes uses a line verified on FortiOS 7.6.7
// build 3704, where the device writes every value double-quoted and escapes
// ', ", and \ with a backslash.
func TestLexer_DeviceVerifiedEscapes(t *testing.T) {
	const line = `set comment "it\'s a \"quoted\" comment with a \\ backslash"`
	const want = `it's a "quoted" comment with a \ backslash`

	toks, _ := tokenize(t, hdr+line+"\n")
	if len(toks) != 3 {
		t.Fatalf("got %d tokens, want 3: %v", len(toks), toks)
	}
	if toks[0].Kind != lexer.TokSet || toks[1].Value != "comment" {
		t.Fatalf("unexpected leading tokens: %v", toks[:2])
	}
	if toks[2].Kind != lexer.TokString {
		t.Fatalf("value kind = %v, want TokString", toks[2].Kind)
	}
	if toks[2].Value != want {
		t.Errorf("decoded value = %q, want %q", toks[2].Value, want)
	}
}

// TestLexer_BareWordEscapes covers backslash escapes in unquoted values.
// The a\ b\ c case is verified on FortiOS 7.6.7 build 3704: the device stores
// and shows it as set comment "a b c".
func TestLexer_BareWordEscapes(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want []string // values of the tokens after "set comment"
	}{
		{"backslash_space_device_verified", `a\ b\ c`, []string{"a b c"}},
		{"escaped_quotes_and_backslash", `it\'s\ \"x\"\ \\`, []string{`it's "x" \`}},
		{"unknown_escape_kept_literal", `C:\temp`, []string{`C:\temp`}},
		{"trailing_backslash_at_eof", `abc\`, []string{`abc\`}},
		{"backslash_before_newline_keeps_line_break", "abc\\\nend", []string{`abc\`, "end"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			toks, _ := tokenize(t, hdr+"set comment "+tc.in)
			if len(toks) != 2+len(tc.want) {
				t.Fatalf("got %d tokens, want %d: %v", len(toks), 2+len(tc.want), toks)
			}
			for i, w := range tc.want {
				if got := toks[2+i].Value; got != w {
					t.Errorf("token[%d] value = %q, want %q", 2+i, got, w)
				}
			}
		})
	}

	toks, _ := tokenize(t, hdr+"set comment a\\ b\\ c\nend\n")
	if toks[2].Kind != lexer.TokWord || toks[3].Kind != lexer.TokEnd || toks[3].Line != 3 {
		t.Errorf("after a\\ b\\ c: got %v, want TokWord then TokEnd on line 3", toks[2:])
	}
}

// TestLexer_UnterminatedQuote verifies that a quoted string that reaches EOF
// without a closing delimiter returns a clear error with the opening line
// number, and never hangs or panics.
func TestLexer_UnterminatedQuote(t *testing.T) {
	cases := []struct {
		name    string
		body    string
		wantErr string // required substring in error message
	}{
		{
			name:    "double_quote_at_eof",
			body:    "set x \"no closing quote",
			wantErr: "unterminated double-quoted string starting at line 2",
		},
		{
			name:    "single_quote_at_eof",
			body:    "set x 'no closing quote",
			wantErr: "unterminated single-quoted string starting at line 2",
		},
		{
			// Multi-line: opening " on line 2, spans to EOF with no closing ".
			name: "double_quote_multiline_at_eof",
			body: "set pem \"-----BEGIN CERTIFICATE-----\n" +
				"MIIBIQIDAQAB\n" +
				"(no end marker, no closing quote)",
			wantErr: "unterminated double-quoted string starting at line 2",
		},
		{
			// Opening quote is deeper in the file; error must report its line.
			name:    "double_quote_on_later_line",
			body:    "config test\n    set x \"missing\nend\n",
			wantErr: "unterminated double-quoted string starting at line 3",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l, err := lexer.New(strings.NewReader(hdr + tc.body))
			if err != nil {
				t.Fatalf("New: unexpected error: %v", err)
			}
			var lexErr error
			for {
				tok, err := l.Next()
				if err != nil {
					lexErr = err
					break
				}
				if tok.Kind == lexer.TokEOF {
					break
				}
			}
			if lexErr == nil {
				t.Fatal("expected an error for unterminated quote, got nil")
			}
			if !strings.Contains(lexErr.Error(), tc.wantErr) {
				t.Errorf("error = %q, want substring %q", lexErr.Error(), tc.wantErr)
			}
		})
	}
}

// TestLexer_UTF8BOM verifies that a UTF-8 BOM (\xEF\xBB\xBF) at the start
// of the file is silently stripped before the #config-version= check, so
// configs saved by Windows text editors are accepted without manual cleaning.
func TestLexer_UTF8BOM(t *testing.T) {
	const bomPrefix = "\xEF\xBB\xBF"
	input := bomPrefix + hdr + "config test\nend\n"

	l, err := lexer.New(strings.NewReader(input))
	if err != nil {
		t.Fatalf("New with BOM: %v", err)
	}
	if l.Header.Model != "FGT80F" {
		t.Errorf("Header.Model = %q, want FGT80F", l.Header.Model)
	}
	if l.Header.Version != "7.4.12" {
		t.Errorf("Header.Version = %q, want 7.4.12", l.Header.Version)
	}

	// Confirm tokenization works normally after the BOM.
	var kinds []lexer.TokenKind
	for {
		tok, err := l.Next()
		if err != nil {
			t.Fatalf("Next after BOM: %v", err)
		}
		if tok.Kind == lexer.TokEOF {
			break
		}
		kinds = append(kinds, tok.Kind)
	}
	// Expect: config test end
	want := []lexer.TokenKind{lexer.TokConfig, lexer.TokWord, lexer.TokEnd}
	if len(kinds) != len(want) {
		t.Fatalf("token kinds: got %v, want %v", kinds, want)
	}
	for i, k := range want {
		if kinds[i] != k {
			t.Errorf("token[%d] kind: got %v, want %v", i, kinds[i], k)
		}
	}
}

// TestLexer_LineNumbers verifies that tokens in a multi-line input carry the
// correct 1-based source line numbers, including after a multi-line PEM value.
func TestLexer_LineNumbers(t *testing.T) {
	body := "config vpn certificate local\n" + // line 2
		"    edit \"cert1\"\n" + // line 3
		"        set certificate \"-----BEGIN CERTIFICATE-----\n" + // line 4
		"MIIBIQIDAQAB\n" + // line 5 (inside string)
		"-----END CERTIFICATE-----\"\n" + // line 6 (closes string)
		"    next\n" + // line 7
		"end\n" // line 8

	toks, _ := tokenize(t, hdr+body)

	// Find the "next" token and check it lands on line 7.
	for _, tok := range toks {
		if tok.Kind == lexer.TokNext {
			if tok.Line != 7 {
				t.Errorf("next token line = %d, want 7", tok.Line)
			}
			return
		}
	}
	t.Error("next token not found")
}

// TestLexer_LineNumbersAfterEscapedNewline checks that a backslash before a
// newline inside a double-quoted string still counts that newline: the value
// keeps both characters, and the tokens after it keep their line numbers.
func TestLexer_LineNumbersAfterEscapedNewline(t *testing.T) {
	body := "config system admin\n" + // line 2
		"    edit \"a\"\n" + // line 3
		"        set comments \"one\\\n" + // line 4: backslash, then the newline
		"two\"\n" + // line 5 (closes string)
		"        set accprofile \"super_admin\"\n" + // line 6
		"    next\n" + // line 7
		"end\n" // line 8

	toks, _ := tokenize(t, hdr+body)

	lines := map[string]int{}
	for _, tok := range toks {
		switch {
		case tok.Kind == lexer.TokString && tok.Value == "one\\\ntwo":
			lines["value"] = tok.Line
		case tok.Kind == lexer.TokWord && tok.Value == "accprofile":
			lines["accprofile"] = tok.Line
		case tok.Kind == lexer.TokNext:
			lines["next"] = tok.Line
		}
	}
	for what, want := range map[string]int{"value": 4, "accprofile": 6, "next": 7} {
		if got, ok := lines[what]; !ok {
			t.Errorf("%s token not found (the value should keep the backslash and newline)", what)
		} else if got != want {
			t.Errorf("%s token line = %d, want %d", what, got, want)
		}
	}
}
