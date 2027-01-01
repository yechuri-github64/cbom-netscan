// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package assess

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

func readFile(t *testing.T, path string) *CBOM {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Read(data)
	if err != nil {
		t.Fatalf("Read(%s): %v", path, err)
	}
	return c
}

func classical(t *testing.T) *rules.RuleSet {
	t.Helper()
	rs, err := rules.Get("classical")
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

// findings maps each component name to the rules it matches.
func findings(r *Report) map[string][]string {
	out := map[string][]string{}
	for _, f := range r.Findings {
		out[f.Component.Name] = append(out[f.Component.Name], f.Rule)
	}
	return out
}

// Every classical rule has components that must match it, and near misses
// that must not (docs/proposals/assess.md §8). A wrong verdict either way is
// a bug, so the expected rules are listed per component, not just counted.
func TestClassicalFixtures(t *testing.T) {
	rs := classical(t)
	want := map[string][]string{
		"TLS 1.0":                            {"tls-1.0"},
		"TLS 1.1":                            {"tls-1.1"},
		"DTLS 1.0":                           {"dtls-1.0"},
		"DES-CBC":                            {"des"},
		"Single DES by OID":                  {"des"},
		"3DES-CBC":                           {"tdea"},
		"Triple DES by OID":                  {"tdea"},
		"MODP-1024":                          {"ffc-below-2048"},
		"MODP-1536":                          {"ffc-below-2048"},
		"diffie-hellman-group1-sha1":         {"ffc-below-2048", "sha1-mac"},
		"ECDSA-P192":                         {"ec-below-224"},
		"ECDH on a 160-bit curve":            {"ec-below-224"},
		"RSA-1024":                           {"rsa-below-2048"},
		"RSASSA-PSS-1024":                    {"rsa-below-2048"},
		"RSA key named by another tool":      {"rsa-below-2048"},
		"DSA-1024":                           {"dsa-below-2048"},
		"MD5-RSA":                            {"md5-signature"},
		"MD5 signature by OID":               {"md5-signature"},
		"SHA1-RSA":                           {"sha1-signature"},
		"ECDSA-SHA1":                         {"sha1-signature"},
		"DSA-SHA1":                           {"sha1-signature"},
		"ssh-rsa":                            {"sha1-signature"},
		"IKE tunnel signing with SHA-1":      {"sha1-signature"},
		"HMAC-MD5":                           {"md5-mac"},
		"HMAC-MD5-96":                        {"md5-mac"},
		"PRF-HMAC-MD5":                       {"md5-mac"},
		"HMAC-SHA1":                          {"sha1-mac"},
		"PRF-HMAC-SHA1":                      {"sha1-mac"},
		"diffie-hellman-group14-sha1":        {"sha1-mac"},
		"diffie-hellman-group-exchange-sha1": {"sha1-mac"},
		"IKE 1":                              {"ikev1"},
		"IKE 1.0":                            {"ikev1"},
		"IKE IKEv1":                          {"ikev1"},
		"IKE 1 in aggressive mode with a preshared key":         {"ikev1", "ikev1-aggressive-psk"},
		"IKE 1 in main mode with a preshared key":               {"ikev1"},
		"IKE 1 in aggressive mode with a certificate":           {"ikev1", "ikev1-aggressive-cert"},
		"IKE 1 in main mode with a certificate":                 {"ikev1"},
		"IKE 1 in aggressive mode, authentication not recorded": {"ikev1"},
		"PAN-OS, IKE 1 in aggressive mode with a preshared key": {"ikev1", "ikev1-aggressive-psk"},
		"PAN-OS, IKE 1 in auto mode with a preshared key":       {"ikev1", "ikev1-auto-psk"},
		"PAN-OS, IKE 1 in main mode with a preshared key":       {"ikev1"},
		"PAN-OS, IKE 1 in aggressive mode with a certificate":   {"ikev1", "ikev1-aggressive-cert"},
		"PAN-OS, IKE 1 in auto mode with a certificate":         {"ikev1", "ikev1-aggressive-cert"},
		"PAN-OS, IKE 1 in main mode with a certificate":         {"ikev1"},
		"NULL":                  {"no-encryption"},
		"NULL-MAC":              {"no-integrity"},
		"PAN-OS, IPsec with AH": {"ah-alone"},
		"RC4":                   {"rc4"},
		"RC4-128-drop1536":      {"rc4"},
		"RC4 by OID":            {"rc4"},
		"Blowfish-CBC":          {"blowfish-cast128"},
		"Blowfish by OID":       {"blowfish-cast128"},
		"CAST-128-CBC":          {"blowfish-cast128"},
		"CAST-128 by OID":       {"blowfish-cast128"},
	}
	r := Run(readFile(t, "testdata/classical/match.cdx.json"), []*rules.RuleSet{rs}, Meta{})
	got := findings(r)
	for name, rules := range want {
		g := slices.Clone(got[name])
		slices.Sort(g)
		if !slices.Equal(g, rules) {
			t.Errorf("%s matches %q, want %q", name, g, rules)
		}
	}
	for name := range got {
		if _, ok := want[name]; !ok {
			t.Errorf("unexpected finding for %s: %q", name, got[name])
		}
	}
	// Every rule is exercised.
	matched := map[string]bool{}
	for _, f := range r.Findings {
		matched[f.Rule] = true
	}
	for _, rule := range rs.Rules {
		if !matched[rule.ID] {
			t.Errorf("rule %s has no matching fixture", rule.ID)
		}
	}

	// The near misses: same names with sizes at the threshold, SHA-2
	// versions, DTLS 1.2, IKEv2, ESP, ciphers and OIDs like the weak ones, a
	// size or version not recorded, ML-DSA.
	r = Run(readFile(t, "testdata/classical/nomatch.cdx.json"), []*rules.RuleSet{rs}, Meta{})
	if len(r.Findings) != 0 {
		t.Errorf("near misses matched: %v", findings(r))
	}
}

// Findings are ordered by rule as the rule set lists them, then by component
// name; each carries the component's occurrences and the rule's sources.
func TestRunOrderAndContent(t *testing.T) {
	rs := classical(t)
	r := Run(readFile(t, "testdata/classical/match.cdx.json"), []*rules.RuleSet{rs}, Meta{File: "m.json", SHA256: "ab", ToolVersion: "v", AssessedAt: "2026-12-06T00:00:00Z"})
	order := map[string]int{}
	for i, rule := range rs.Rules {
		order[rule.ID] = i
	}
	for i := 1; i < len(r.Findings); i++ {
		a, b := r.Findings[i-1], r.Findings[i]
		if order[a.Rule] > order[b.Rule] || (a.Rule == b.Rule && a.Component.Name > b.Component.Name) {
			t.Errorf("finding %d (%s %s) is before %d (%s %s)", i-1, a.Rule, a.Component.Name, i, b.Rule, b.Component.Name)
		}
	}
	if f := r.Findings[0]; f.Rule != "no-encryption" || f.Status != "unencrypted" {
		t.Errorf("first finding = %+v", f)
	}
	f := r.Findings[slices.IndexFunc(r.Findings, func(f Finding) bool { return f.Rule == "ikev1-aggressive-psk" })]
	if f.Rule != "ikev1-aggressive-psk" || f.Status != "disallowed" || f.Summary != "IKEv1 aggressive mode with a preshared key" || f.RuleSet != "classical" {
		t.Errorf("finding = %+v", f)
	}
	if len(f.Occurrences) != 1 || f.Occurrences[0].Context != "vdom root" || f.Occurrences[0].Line == 0 {
		t.Errorf("occurrences = %+v", f.Occurrences)
	}
	if len(f.Sources) != 3 || f.Sources[2] != "NIST SP 800-77 Rev. 1, §7.2.6" {
		t.Errorf("sources = %q", f.Sources)
	}
	if r.ReportFormat != ReportFormat || r.Tool.Version != "v" || r.CBOM.File != "m.json" || r.CBOM.Generator != "hand-made 1" ||
		r.CBOM.SerialNumber == "" || r.AssessedAt == "" || len(r.RuleSets) != 1 || r.RuleSets[0].SHA256 != rs.SHA256 {
		t.Errorf("report header = %+v", r)
	}
}

func TestReadRefuses(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"not JSON", "secret-config-text", "invalid JSON at byte"},
		{"a JSON array", `[1,2]`, "the document is a JSON array"},
		{"not CycloneDX", `{"bomFormat":"SPDX","specVersion":"1.6"}`, `bomFormat is not "CycloneDX"`},
		{"CycloneDX 1.5", `{"bomFormat":"CycloneDX","specVersion":"1.5"}`, `"1.5" is not supported`},
		{"CycloneDX 1.7", `{"bomFormat":"CycloneDX","specVersion":"1.7"}`, `"1.7" is not supported`},
		{"long spec version", `{"bomFormat":"CycloneDX","specVersion":"1.6-and-a-very-long-tail-of-text"}`, `"1.6-and-a-very-l…"`},
		{"wrong field type", `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":7}]}`, "name has the wrong JSON type"}, // Go 1.27 writes components.0.name,
	}
	for _, c := range cases {
		_, err := Read([]byte(c.in))
		if err == nil {
			t.Errorf("%s: accepted", c.name)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %q, want %q", c.name, err, c.want)
		}
		if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "tail-of-text") {
			t.Errorf("%s: error quotes the input: %q", c.name, err)
		}
	}
}

// Nested components are read, other component types skipped, a repeated
// bom-ref warned about, and both forms of metadata.tools understood.
func TestReadShapes(t *testing.T) {
	c, err := Read([]byte(`{
  "bomFormat": "CycloneDX", "specVersion": "1.6",
  "metadata": {"tools": [{"vendor": "v", "name": "old-tool", "version": "2"}]},
  "components": [
    {"type": "application", "name": "app", "components": [
      {"bom-ref": "a", "type": "cryptographic-asset", "name": "nested",
       "cryptoProperties": {"assetType": "algorithm"},
       "properties": [{"name": "p", "value": "first"}, {"name": "p", "value": "second"}],
       "evidence": {"occurrences": [{"location": "f", "line": 9}, {"location": "f", "line": 2}, {"location": "f", "line": 0}]}}
    ]},
    {"bom-ref": "a", "type": "cryptographic-asset", "name": "again", "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "1.0"}}},
    {"type": "cryptographic-asset", "name": "no crypto properties"}
  ]
}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Generator != "old-tool 2" {
		t.Errorf("generator = %q", c.Generator)
	}
	var names []string
	for _, comp := range c.Components {
		names = append(names, comp.Name)
	}
	if !slices.Equal(names, []string{"nested", "again"}) {
		t.Errorf("components = %q", names)
	}
	n := c.Components[0]
	if n.Properties["p"] != "first" {
		t.Errorf("repeated property = %q, want the first", n.Properties["p"])
	}
	if len(n.Occurrences) != 3 || n.Occurrences[0].Line != 0 || n.Occurrences[1].Line != 2 || n.Occurrences[2].Line != 9 {
		t.Errorf("occurrences not sorted: %+v", n.Occurrences)
	}
	if c.Components[1].ProtoType != "tls" || c.Components[1].ProtoVer != "1.0" {
		t.Errorf("protocol = %+v", c.Components[1])
	}
	if len(c.Warnings) != 1 || c.Warnings[0].Code != "duplicate-bom-ref" {
		t.Errorf("warnings = %+v", c.Warnings)
	}
}

// FuzzRead: no input makes Read panic, and whatever it accepts can be
// assessed.
func FuzzRead(f *testing.F) {
	for _, s := range []string{
		`{"bomFormat":"CycloneDX","specVersion":"1.6"}`,
		`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"tools":{"components":[{"name":"t"}]}},"components":[{"bom-ref":"a","type":"cryptographic-asset","name":"RSA-1024","cryptoProperties":{"assetType":"algorithm","oid":"1.2.840.113549.1.1.1","algorithmProperties":{"primitive":"pke","parameterSetIdentifier":"1024"}},"evidence":{"occurrences":[{"location":"f","line":1}]}}]}`,
		`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"x","components":[{"type":"cryptographic-asset","cryptoProperties":{"assetType":"protocol","protocolProperties":{"type":"tls","version":"1.0"}},"properties":[{"name":"cbom-netscan:fortios:transport","value":"dtls"}]}]}]}`,
		`[]`, `{}`, `null`,
	} {
		f.Add([]byte(s))
	}
	sets, err := rules.Builtin()
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := Read(data)
		if err != nil {
			return
		}
		Run(c, sets, Meta{})
	})
}
