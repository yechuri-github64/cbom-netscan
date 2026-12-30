// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package assess

import (
	"slices"
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

// protocolNamed returns the verdicts of one protocol of a report.
func protocolNamed(t *testing.T, r *Report, name string) ProtocolResult {
	t.Helper()
	i := slices.IndexFunc(r.Protocols, func(p ProtocolResult) bool { return p.Name == name })
	if i < 0 {
		t.Fatalf("no protocol %q", name)
	}
	return r.Protocols[i]
}

// PAN-OS names an RSA host key by its length only, not by a signature
// algorithm. The key is judged all the same.
func TestRSAHostKey(t *testing.T) {
	precaution, err := rules.Get("precaution")
	if err != nil {
		t.Fatal(err)
	}
	const ssh = "PAN-OS admin SSH"
	for _, c := range []struct {
		file, key string
		short     []string // the rules it matches
	}{
		{"panos-branch-10.2", "RSA-2048", []string{"rsa-below-3072"}},
		{"panos-mlkem-12.1", "ecdsa-sha2-nistp384", nil},
	} {
		r := Run(goldenWith(t, c.file, nil), []*rules.RuleSet{pqcRuleSet(t), precaution}, Meta{})
		if a := protocolNamed(t, r, ssh).Authentication; a.Verdict != rules.VerdictClassical || !slices.Equal(a.Algorithms, []string{c.key}) {
			t.Errorf("%s: authentication is %s by %q (%s), want classical by %s", c.file, a.Verdict, a.Algorithms, a.Reason, c.key)
		}
		var short []string
		for _, f := range r.Findings {
			if f.Component.Name == ssh && slices.Contains(f.Algorithms, c.key) {
				short = append(short, f.Rule)
			}
		}
		if !slices.Equal(short, c.short) {
			t.Errorf("%s: the host key %s matches %q, want %q", c.file, c.key, short, c.short)
		}
	}
}

// A peer that may present a certificate of any one of several CAs is no better
// authenticated than by the weakest of them.
func TestPeerWithSeveralCAs(t *testing.T) {
	const gateway, ca, other = "PAN-OS IKE gateway certificates", "PAN-OS certificate lab-root-ca", "PAN-OS certificate gw.example.net"
	for _, c := range []struct {
		name   string
		cas    []string
		reason string
	}{
		{"one", []string{ca}, "the peer's certificate must chain to " + ca + ", whose key is classical"},
		{"two", []string{ca, other}, "the peer's certificate can chain to " + ca + ", whose key is classical"},
		{"two, one with an unknown key", []string{other, ca}, "the peer's certificate can chain to " + ca + ", whose key is classical"},
	} {
		cbom := editedCBOM(t, "../testdata/golden/panos-mlkem-12.1.cdx.json", func(bom map[string]any) {
			var refs []string
			for _, name := range c.cas {
				refs = append(refs, component(t, bom, name)["bom-ref"].(string))
			}
			setProperty(component(t, bom, gateway), "cbom-netscan:auth:remote-refs", strings.Join(refs, " "))
			if c.cas[0] == other {
				crypto := component(t, bom, other)["cryptoProperties"].(map[string]any)
				crypto["certificateProperties"].(map[string]any)["subjectPublicKeyRef"] = "not-in-the-cbom"
			}
		})
		r := Run(cbom, []*rules.RuleSet{pqcRuleSet(t)}, Meta{})
		if a := protocolNamed(t, r, gateway).Authentication.Remote; a == nil || a.Verdict != rules.VerdictClassical || a.Reason != c.reason {
			t.Errorf("%s: the peer's side is %+v, want classical: %s", c.name, a, c.reason)
		}
	}
}
