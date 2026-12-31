// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package assess

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

// The rules on IKEv1 read the exchange mode and the authentication that a
// PAN-OS CBOM records, and give the lines of the settings they are about, or no
// line where PAN-OS has them by default.
func TestPANOSExchangeModes(t *testing.T) {
	for file, want := range map[string][]string{
		"branch-10.2": {
			"ikev1 PAN-OS IKE gateway head-office [] defaults 10.2",
			"ikev1 PAN-OS IKE gateway partner [272] defaults ",
			"ikev1-aggressive-psk PAN-OS IKE gateway partner [274] defaults ",
			"ikev1-auto-psk PAN-OS IKE gateway head-office [] defaults 10.2",
		},
		"kyber-11.2": {
			"ikev1 PAN-OS IKE gateway any-peer (IKEv1 fallback) [162] defaults ",
		},
		"mlkem-12.1": nil,
	} {
		var got []string
		for _, f := range Run(readFile(t, "../testdata/golden/panos-"+file+".cdx.json"), []*rules.RuleSet{classical(t)}, Meta{}).Findings {
			if f.Protocol() != "ike" {
				continue
			}
			lines := []int{}
			for _, o := range f.Occurrences {
				lines = append(lines, o.Line)
			}
			got = append(got, fmt.Sprint(f.Rule, " ", f.Component.Name, " ", lines, " defaults ", f.Defaults))
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", file, got, want)
		}
	}
}

// A PAN-OS service finds its certificate by the name in the setting, in its own
// virtual system too. Without one, the report says why.
func TestPANOSCertificates(t *testing.T) {
	const file = "../testdata/golden/panos-kyber-11.2.cdx.json"
	const portal, name = "PAN-OS Authentication Portal TLS 1.2 (vsys vsys1)", "cbom-netscan:panos:certificate:"
	for _, tc := range []struct {
		name, protocol        string
		edit                  func(bom map[string]any)
		verdict, reason, note string
	}{
		{"in the file", portal, func(map[string]any) {}, "classical", "", ""},
		{"another name", portal, func(bom map[string]any) { setProperty(component(t, bom, portal), name+"value", "other") }, "classical", `the certificate "other" it names (line 260) is not in the backup`, "cert-not-in-config"},
		{"not in the file", portal, func(bom map[string]any) { without(t, bom, "PAN-OS certificate portal (vsys vsys1)") }, "unknown", `the certificate "portal" it names (line 260) is not in the backup`, "cert-not-in-config"},
		{"none named", "PAN-OS Authentication Portal TLS (vsys vsys2)", func(map[string]any) {}, "unknown", "the file names no SSL/TLS service profile for it, but Panorama manages this firewall and can set one, which the file does not show", ""},
		{"the host key of SSH", "PAN-OS admin SSH", func(map[string]any) {}, "unknown", "the file names no SSH service profile for it, but Panorama manages this firewall and can set one, which the file does not show", ""},
	} {
		a := protocolNamed(t, Run(editedCBOM(t, file, tc.edit), []*rules.RuleSet{pqcRuleSet(t)}, Meta{}), tc.protocol).Authentication
		if a.Verdict != tc.verdict || a.Reason != tc.reason || strings.Join(a.Notes, " ") != tc.note {
			t.Errorf("%s: %s, reason %q, notes %q; want %s, %q, %q", tc.name, a.Verdict, a.Reason, a.Notes, tc.verdict, tc.reason, tc.note)
		}
	}
}

// A PAN-OS gateway that offers ML-KEM falls back for a peer without it. The
// report says so where that decides the verdict.
func TestPANOSFallback(t *testing.T) {
	const reason = "cbom-netscan:panos:ake:optional-reason"
	for _, tc := range []struct {
		name, round, ppk, reason string
		want                     string
	}{
		{"offers ML-KEM", "ML-KEM-768 none", "", "it falls back", "pq-optional addke-fallback"},
		{"offers ML-KEM and a preshared key", "ML-KEM-768 none", "optional", "it falls back", "pq-optional ppk addke-fallback"},
		{"requires a preshared key", "ML-KEM-768 none", "required", "it falls back", "ppk ppk"},
		{"requires ML-KEM", "ML-KEM-768", "", "", "hybrid addke-responder"},
		{"offers a KEM that is no standard, and a preshared key", "BIKE-L3 none", "optional", "it falls back", "pq-optional other-kem ppk"},
		{"offers ML-KEM, as another system", "ML-KEM-768 none", "", "", "pq-optional"},
	} {
		p := protoAsset("p", "ike", "ECP-384", "ECP-384", "ML-KEM-768", "BIKE-L3")
		p["cryptoProperties"].(map[string]any)["protocolProperties"].(map[string]any)["version"] = "2"
		setProperty(p, model.PropKexAdditional(1), tc.round)
		if tc.ppk != "" {
			setProperty(p, model.PropKexPPK, tc.ppk)
		}
		if tc.reason != "" {
			setProperty(p, reason, tc.reason)
		}
		c := assetsCBOM(t, "cbom-netscan", algAsset("ECP-384", "key-agree", "secp384r1", ""), algAsset("ML-KEM-768", "kem", "", ""), algAsset("BIKE-L3", "kem", "", ""), p)
		k := protocolNamed(t, Run(c, []*rules.RuleSet{pqcRuleSet(t)}, Meta{}), "p").KeyExchange
		if got := strings.Join(append([]string{k.Verdict}, k.Notes...), " "); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestScopeSuffix(t *testing.T) {
	for name, want := range map[string]string{
		"a": "", "a (global)": " (global)", "a (vdom b)": " (vdom b)", "a (vsys vsys2)": " (vsys vsys2)", "a (line 7)": " (line 7)",
		"a (vsys vsys2) (line 7)": " (vsys vsys2) (line 7)", "a (b)": "", "a (b) (vsys vsys2)": " (vsys vsys2)", "a(vsys vsys2)": "",
	} {
		if got := scopeSuffix(name); got != want {
			t.Errorf("%s: suffix %q, want %q", name, got, want)
		}
	}
}

// What a PAN-OS release later than the change table offers already, or not, is
// in the reason that there is no change.
func TestPANOSWithoutChange(t *testing.T) {
	for _, tc := range []struct {
		name, options, ppk, want string
	}{
		{"classical", "ECP-256", "", "no sourced post-quantum change for this protocol on PAN-OS 13.0.0 in this version"},
		{"a preshared key", "ECP-256", "required", "no sourced post-quantum change for this verdict on PAN-OS 13.0.0 in this version"},
		{"a KEM", "ML-KEM-768 ECP-256", "", "a post-quantum key exchange is offered already, and PAN-OS has no documented setting that makes it the only one"},
	} {
		p := protoAsset(tc.name, "ike", tc.options, "ECP-256", "ML-KEM-768")
		p["cryptoProperties"].(map[string]any)["protocolProperties"].(map[string]any)["version"] = "2"
		if tc.ppk != "" {
			p["properties"] = append(p["properties"].([]any), map[string]any{"name": model.PropKexPPK, "value": tc.ppk})
		}
		c := assetsCBOM(t, "cbom-netscan", algAsset("ECP-256", "key-agree", "secp256r1", ""), algAsset("ML-KEM-768", "kem", "", ""), p)
		c.Properties = map[string]string{"cbom-netscan:panos:firmware": "13.0.0"}
		r := Run(c, []*rules.RuleSet{pqcRuleSet(t)}, Meta{})
		if len(r.Changes) != 0 || len(r.NoChange) == 0 || r.NoChange[0] != (NoChange{tc.name, tc.want}) {
			t.Errorf("%s: changes %+v, without a change %+v; want the reason %q", tc.name, r.Changes, r.NoChange, tc.want)
		}
	}
}

// without removes a component from a decoded CBOM.
func without(t *testing.T, bom map[string]any, name string) {
	t.Helper()
	gone := component(t, bom, name)
	bom["components"] = slices.DeleteFunc(bom["components"].([]any), func(c any) bool { return c.(map[string]any)["bom-ref"] == gone["bom-ref"] })
}

// Where a CBOM says why the options are not known, the report says so too.
func TestWhyOptionsAreUnknown(t *testing.T) {
	const none, notKnown = "the CBOM does not record the key exchange options", "an option is not recognised by the tool that made the CBOM"
	for _, tc := range []struct {
		name, options, why, want string
	}{
		{"no options", "", "", none},
		{"no options, with a reason", "", "the manual does not say", "the manual does not say"},
		{"no options, with a blank reason", "", " ", none},
		{"an unknown option", "X25519 " + model.KexUnknown, "", notKnown},
		{"an unknown option, with a reason", "X25519 " + model.KexUnknown, "the manual does not say", "the manual does not say"},
		{"a long reason", model.KexUnknown, strings.Repeat("x", 201), strings.Repeat("x", 200) + "…"},
		{"options that are known", "X25519", "the manual does not say", ""},
	} {
		p := protoAsset("p", "tls", tc.options, "X25519")
		props, _ := p["properties"].([]any)
		p["properties"] = append(props, map[string]any{"name": model.PropKexUnknownReason, "value": tc.why})
		r := Run(assetsCBOM(t, "cbom-netscan", algAsset("X25519", "key-agree", "x25519", ""), p), []*rules.RuleSet{pqcRuleSet(t)}, Meta{})
		if got := protocolNamed(t, r, "p").KeyExchange.Reason; got != tc.want {
			t.Errorf("%s: reason %q, want %q", tc.name, got, tc.want)
		}
	}
}
