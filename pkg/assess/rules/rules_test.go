// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"regexp"
	"strings"
	"testing"
)

// pinned records each built-in rule set's SHA-256 per version. A report
// names a rule set by ID and version, so the same ID and version must always
// mean the same rules: an edit to a file without a version bump fails here.
// When you change a rule set, bump its version and date, add the new hash
// here, keep the old ones, and note the change in the CHANGELOG.
var pinned = map[string]map[int]string{
	"pqc": {
		1: "52dcc950ce52400494a2527bd92d6a2a7852998c3e95dccc8c39d6c18f9cbf4f",
		2: "af3957aa409d91de0017c55c3e883d5dded79c9581427400936fbdac0a4e8440",
		3: "0ed49d1783b35058223feec2c5584f78ce75fad4f8e016580c50f7ce1ba50a71",
		4: "29f51f15bc635353ad71bf5933c39bd33381f69752a257ede6382d82c1a47fd5",
		5: "e4b8b697f6289d2122c3a50393e591cc51f33bd80fba15384abf285540328f14",
		6: "43a319a0848d48a1030aa68fa1f5a9f535ea14ff73dcf504d4a43d67d01560de",
		7: "a2331892c785334ad285bb4f8eb57106ff938646ad9fbbfdb64ef0d62bda13f9",
	},
	"classical": {
		1: "3666bf100a25bf0a6f446d21d5fd93468180f1aaf3ad8eba534d4ec8a83da49a",
		2: "092453f9840811f7b90d08ce4e77dc1bec5fc54a261d8ebaa42aca7a55808721",
		3: "a0f9b6bc77ce8d0b5d93ee6e973ae8e6ca66722a2930a37b3068b1a8301f0e3a",
		4: "e9cdc2d93e28a273ae61459628325fac8ae3293597b14872ea828980bb13a1ce",
		5: "61ba0dce67b860cee625ddc63697e09d3cdb15a2812668230d185daac88afa83",
		6: "3729204904249909902fd36e9d2e1b9b7b8593b8b57a33f6155e0c55b1556cf3",
	},
	"precaution": {
		1: "d686db049597cef4132e704fec5aeba6c7c359699c9fd73a05291c3cd2501cf2",
	},
}

func TestBuiltin(t *testing.T) {
	sets, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	if len(sets) != len(IDs) {
		t.Fatalf("Builtin() = %d rule sets, want %d", len(sets), len(IDs))
	}
	for i, rs := range sets {
		if rs.ID != IDs[i] {
			t.Errorf("rule set %d is %q, want %q", i, rs.ID, IDs[i])
		}
		want, ok := pinned[rs.ID][rs.Version]
		if !ok {
			t.Errorf("%s version %d has no pinned hash; add %s to pinned", rs.ID, rs.Version, rs.SHA256)
			continue
		}
		if rs.SHA256 != want {
			t.Errorf("%s.json changed (SHA-256 %s) but is still version %d; bump its version and date, and pin the new hash", rs.ID, rs.SHA256, rs.Version)
		}
	}
	if _, err := Get("nope"); err == nil || !strings.Contains(err.Error(), "built in: pqc, classical, precaution") {
		t.Errorf("Get(nope) = %v, want an error naming the built-in rule sets", err)
	}
}

// A rule set's texts do not name its version: the number would be wrong after
// the next change, and every report gives the version itself.
func TestTextsNameNoRuleSetVersion(t *testing.T) {
	number := regexp.MustCompile(`version \d+[^.\d].{0,40}`) // not "version 8.0.0"
	for _, id := range IDs {
		data, err := files.ReadFile(id + ".json")
		if err != nil {
			t.Fatal(err)
		}
		for _, text := range number.FindAllString(string(data), -1) {
			t.Errorf("%s.json has %q; write \"this rule set\"", id, text)
		}
	}
}

// valid is a minimal rule set that Parse accepts; each case below breaks it
// in one way.
const valid = `{
  "id": "x", "version": 1, "date": "2026-12-06", "title": "T", "about": "A.",
  "statuses": {"disallowed": "No."},
  "notJudged": ["N."],
  "rules": [{
    "id": "r", "status": "disallowed", "summary": "S",
    "match": [{"algorithm": {"names": ["X"]}}],
    "sources": [{"cite": "C", "url": "https://example.org/", "quote": "Q.", "checked": "2026-12-06"}]
  }]
}`

func TestParseRefuses(t *testing.T) {
	if _, err := Parse([]byte(valid)); err != nil {
		t.Fatalf("valid rule set refused: %v", err)
	}
	cases := []struct{ name, from, to, want string }{
		{"unknown field", `"title": "T"`, `"title": "T", "titel": "T"`, "unknown field"},
		{"misspelt matcher field", `{"names": ["X"]}`, `{"name": ["X"]}`, "unknown field"},
		{"bad id", `"id": "x"`, `"id": "X Y"`, "lower-case"},
		{"version 0", `"version": 1`, `"version": 0`, "version"},
		{"bad date", `"date": "2026-12-06"`, `"date": "6 Dec 2026"`, "YYYY-MM-DD"},
		{"no rules", `"rules": [{`, `"rules": [], "x": [{`, ""},
		{"unknown status", `"status": "disallowed"`, `"status": "weak"`, "not one of the rule set's statuses"},
		{"no sources", `"sources": [{"cite": "C", "url": "https://example.org/", "quote": "Q.", "checked": "2026-12-06"}]`, `"sources": []`, "every rule cites one"},
		{"no quote", `"quote": "Q."`, `"quote": ""`, "verbatim quote"},
		{"http URL", `"url": "https://example.org/"`, `"url": "http://example.org/"`, "https"},
		{"checked after date", `"checked": "2026-12-06"`, `"checked": "2026-12-07"`, "checked after"},
		{"two matcher kinds", `{"algorithm": {"names": ["X"]}}`, `{"algorithm": {"names": ["X"]}, "protocol": {"type": "tls"}}`, "exactly one"},
		{"empty matcher", `{"algorithm": {"names": ["X"]}}`, `{}`, "exactly one"},
		{"algorithm without names", `{"names": ["X"]}`, `{"primitives": ["mac"]}`, "oids, names, namePrefixes or curves"},
		{"use without names", `{"algorithm": {"names": ["X"]}}`, `{"uses": {"sizeBelow": 3072}}`, "oids, names, namePrefixes or curves"},
		{"algorithm and use", `{"algorithm": {"names": ["X"]}}`, `{"algorithm": {"names": ["X"]}, "uses": {"names": ["X"]}}`, "exactly one"},
		// Each of these would match every component without a name or curve.
		{"empty name", `{"names": ["X"]}`, `{"names": ["X", ""]}`, "empty name"},
		{"empty name prefix", `{"names": ["X"]}`, `{"namePrefixes": [""]}`, "empty name"},
		{"empty curve", `{"names": ["X"]}`, `{"curves": [""]}`, "empty name"},
		{"negative size", `{"names": ["X"]}`, `{"names": ["X"], "sizeBelow": -1}`, "must be positive"},
		{"no size left between", `{"names": ["X"]}`, `{"names": ["X"], "sizeFrom": 2048, "sizeBelow": 2048}`, "sizeFrom the smaller"},
		{"bad OID", `{"names": ["X"]}`, `{"oids": ["1.2.x"]}`, "dotted OID"},
		{"bad OID in a use", `{"algorithm": {"names": ["X"]}}`, `{"uses": {"oids": ["1.2.x"]}}`, "dotted OID"},
		{"protocol without type", `{"algorithm": {"names": ["X"]}}`, `{"protocol": {"versions": ["1.0"]}}`, "needs a type"},
		{"a command for a setting", `{"algorithm": {"names": ["X"]}}`, `{"protocol": {"type": "ike", "settings": ["set ike-version"]}}`, "not the name of a setting"},
		{"a symbol for a setting", `{"algorithm": {"names": ["X"]}}`, `{"protocol": {"type": "ike", "settings": ["network ike gateway/hq/protocol version"]}}`, "not the name of a setting"},
		{"two spaces in a setting", `{"algorithm": {"names": ["X"]}}`, `{"protocol": {"type": "ike", "settings": ["protocol  version"]}}`, "not the name of a setting"},
		{"no name for a setting", `{"algorithm": {"names": ["X"]}}`, `{"protocol": {"type": "ike", "settings": [""]}}`, "not the name of a setting"},
		{"duplicate rule", `"rules": [{`, `"rules": [{"id": "r", "status": "disallowed", "summary": "S", "match": [{"algorithm": {"names": ["X"]}}], "sources": [{"cite": "C", "url": "https://example.org/", "quote": "Q.", "checked": "2026-12-06"}]}, {`, "used twice"},
		{"markup: code", `"summary": "S"`, "\"summary\": \"`S`\"", "markup"},
		{"markup: link", `"about": "A."`, `"about": "[A](https://evil.example)"`, "markup"},
		{"markup: html", `"quote": "Q."`, `"quote": "<img src=x>"`, "markup"},
		{"markup: bare URL", `"about": "A."`, `"about": "See https://evil.example"`, "markup"},
		{"markup: emphasis", `"title": "T"`, `"title": "_T_"`, "markup"},
		{"control character", `"title": "T"`, `"title": "T\u001b[31m"`, "printable"},
		{"trailing data", `}]
}`, `}]
} {}`, "after the rule set"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if !strings.Contains(valid, c.from) {
				t.Fatalf("case does not apply: %q not in the valid rule set", c.from)
			}
			_, err := Parse([]byte(strings.Replace(valid, c.from, c.to, 1)))
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %q, want it to mention %q", err, c.want)
			}
		})
	}
	// Intraword underscores, "<" before a space, and "|" are plain text.
	ok := strings.Replace(valid, `"quote": "Q."`, `"quote": "AUTH_HMAC_SHA1_96 | len(p) < 2048"`, 1)
	if _, err := Parse([]byte(ok)); err != nil {
		t.Errorf("plain text refused: %v", err)
	}
}

func TestMatchers(t *testing.T) {
	rsa := Rule{Match: []Matcher{{Algorithm: &AlgorithmMatch{OIDs: []string{"1.2.840.113549.1.1.1"}, NamePrefixes: []string{"RSA-"}, SizeBelow: 2048}}}}
	tls10 := Rule{Match: []Matcher{{Protocol: &ProtocolMatch{Type: "tls", Versions: []string{"1.0"},
		Properties: []PropertyMatch{{Name: "t", Token: "dtls", Not: true}}}}}}
	prop := Rule{Match: []Matcher{{Property: &PropertyMatch{Name: "p", Token: "sha1"}}}}
	ffc := Rule{Match: []Matcher{{Algorithm: &AlgorithmMatch{NamePrefixes: []string{"MODP-"}, Primitives: []string{"key-agree"}, SizeBelow: 2048}}}}
	between := Rule{Match: []Matcher{{Algorithm: &AlgorithmMatch{NamePrefixes: []string{"MODP-"}, SizeFrom: 2048, SizeBelow: 3072}}}}
	from := Rule{Match: []Matcher{{Algorithm: &AlgorithmMatch{NamePrefixes: []string{"MODP-"}, SizeFrom: 2048}}}}
	curve := Rule{Match: []Matcher{{Algorithm: &AlgorithmMatch{Curves: []string{"secp192r1"}}}}}
	uses := Rule{Match: []Matcher{{Uses: &AlgorithmMatch{Curves: []string{"x25519"}}}}}
	cases := []struct {
		name string
		rule Rule
		s    Subject
		want bool
	}{
		{"RSA by OID", rsa, Subject{AssetType: "algorithm", Name: "anything", OID: "1.2.840.113549.1.1.1", ParameterSet: "1024"}, true},
		{"RSA by name", rsa, Subject{AssetType: "algorithm", Name: "RSA-1024", ParameterSet: "1024"}, true},
		{"RSA at the threshold", rsa, Subject{AssetType: "algorithm", Name: "RSA-2048", ParameterSet: "2048"}, false},
		{"RSA without a size", rsa, Subject{AssetType: "algorithm", Name: "RSA-1024"}, false},
		{"RSA with a non-numeric size", rsa, Subject{AssetType: "algorithm", Name: "RSA-x", ParameterSet: "small"}, false},
		{"RSA name on a protocol", rsa, Subject{AssetType: "protocol", Name: "RSA-1024", ParameterSet: "1024"}, false},
		{"other name and OID", rsa, Subject{AssetType: "algorithm", Name: "SHA256-RSA", OID: "1.2.840.113549.1.1.11", ParameterSet: "1024"}, false},
		{"MODP key-agree", ffc, Subject{AssetType: "algorithm", Name: "MODP-1024", Primitive: "key-agree", ParameterSet: "1024"}, true},
		{"MODP wrong primitive", ffc, Subject{AssetType: "algorithm", Name: "MODP-1024", Primitive: "signature", ParameterSet: "1024"}, false},
		{"TLS 1.0", tls10, Subject{AssetType: "protocol", ProtocolType: "tls", ProtocolVersion: "1.0"}, true},
		{"DTLS 1.0 is not TLS 1.0", tls10, Subject{AssetType: "protocol", ProtocolType: "tls", ProtocolVersion: "1.0", Properties: map[string]string{"t": "dtls"}}, false},
		{"TLS 1.2", tls10, Subject{AssetType: "protocol", ProtocolType: "tls", ProtocolVersion: "1.2"}, false},
		{"SSH 1.0", tls10, Subject{AssetType: "protocol", ProtocolType: "ssh", ProtocolVersion: "1.0"}, false},
		{"property token", prop, Subject{Properties: map[string]string{"p": "sha2-256 sha1"}}, true},
		{"property substring is not a token", prop, Subject{Properties: map[string]string{"p": "aes256-sha1"}}, false},
		{"property absent", prop, Subject{}, false},
		{"below the smallest size", between, Subject{AssetType: "algorithm", Name: "MODP-1536", ParameterSet: "1536"}, false},
		{"the smallest size", between, Subject{AssetType: "algorithm", Name: "MODP-2048", ParameterSet: "2048"}, true},
		{"the size limit", between, Subject{AssetType: "algorithm", Name: "MODP-3072", ParameterSet: "3072"}, false},
		{"no size recorded", between, Subject{AssetType: "algorithm", Name: "MODP-2048"}, false},
		{"only a smallest size", from, Subject{AssetType: "algorithm", Name: "MODP-8192", ParameterSet: "8192"}, true},
		{"only a smallest size, below it", from, Subject{AssetType: "algorithm", Name: "MODP-1024", ParameterSet: "1024"}, false},
		{"curve in capitals", curve, Subject{AssetType: "algorithm", Name: "x", Curve: "SECP192R1"}, true},
		{"another curve", curve, Subject{AssetType: "algorithm", Name: "secp192r1", Curve: "secp256r1"}, false},
		{"no curve recorded", curve, Subject{AssetType: "algorithm", Name: "secp192r1"}, false},
		// The algorithm is not the finding: what uses it by itself is.
		{"an algorithm that a rule wants used", uses, Subject{AssetType: "algorithm", Name: "x", Curve: "x25519"}, false},
	}
	for _, c := range cases {
		if got := c.rule.Matches(c.s); got != c.want {
			t.Errorf("%s: Matches = %v, want %v", c.name, got, c.want)
		}
	}
	x25519 := Subject{AssetType: "algorithm", Name: "x", Curve: "x25519"}
	if !uses.MatchesUse(x25519) || curve.MatchesUse(Subject{AssetType: "algorithm", Curve: "secp192r1"}) || uses.MatchesUse(Subject{AssetType: "algorithm", Curve: "x448"}) {
		t.Error("MatchesUse does not follow the rule's uses alone")
	}

	// The settings are those of the matcher that a component meets.
	either := Rule{Match: []Matcher{
		{Algorithm: &AlgorithmMatch{Names: []string{"X"}}},
		{Protocol: &ProtocolMatch{Type: "ike", Versions: []string{"1"}, Settings: []string{"ike-version"}}},
		{Protocol: &ProtocolMatch{Type: "ike", Settings: []string{"signature-hash-alg", "authmethod"}}},
	}}
	for _, c := range []struct {
		s    Subject
		want string
	}{
		{Subject{AssetType: "algorithm", Name: "X"}, ""},
		{Subject{AssetType: "protocol", ProtocolType: "ike", ProtocolVersion: "1"}, "ike-version"},
		{Subject{AssetType: "protocol", ProtocolType: "ike", ProtocolVersion: "2"}, "signature-hash-alg authmethod"},
		{Subject{AssetType: "protocol", ProtocolType: "tls", ProtocolVersion: "1"}, ""},
	} {
		if got := strings.Join(either.Settings(c.s), " "); got != c.want {
			t.Errorf("Settings(%+v) = %q, want %q", c.s, got, c.want)
		}
	}
}
