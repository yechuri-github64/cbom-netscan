// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package assess

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

// assetsCBOM is a CBOM of the given components, made by generator. In the
// components below, a bom-ref is the component's name.
func assetsCBOM(t *testing.T, generator string, comps ...map[string]any) *CBOM {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.6", "components": comps,
		"metadata": map[string]any{
			"tools":      map[string]any{"components": []any{map[string]any{"name": generator}}},
			"properties": []any{map[string]any{"name": "cbom-netscan:fortios:firmware", "value": "7.6.7"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	c, err := Read(data)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func asset(name, kind string, props map[string]any) map[string]any {
	props["assetType"] = kind
	return map[string]any{"bom-ref": name, "type": "cryptographic-asset", "name": name, "cryptoProperties": props}
}

func algAsset(name, primitive, curve, size string) map[string]any {
	p := map[string]any{"primitive": primitive}
	if curve != "" {
		p["curve"] = curve
	}
	if size != "" {
		p["parameterSetIdentifier"] = size
	}
	return asset(name, "algorithm", map[string]any{"algorithmProperties": p})
}

// protoAsset is a protocol that refers to refs; options "" are not recorded.
func protoAsset(name, typ, options string, refs ...string) map[string]any {
	a := asset(name, "protocol", map[string]any{"protocolProperties": map[string]any{"type": typ, "cryptoRefArray": refs}})
	if options != "" {
		a["properties"] = []any{map[string]any{"name": model.PropKexOptions, "value": options}}
	}
	return a
}

// certAssets are a certificate, its public key and, by ref, its algorithm.
func certAssets(name, alg string) []map[string]any {
	return []map[string]any{
		asset(name, "certificate", map[string]any{"certificateProperties": map[string]any{"subjectPublicKeyRef": name + " key"}}),
		asset(name+" key", "related-crypto-material", map[string]any{"relatedCryptoMaterialProperties": map[string]any{"type": "public-key", "algorithmRef": alg}}),
	}
}

// at gives a component one occurrence per line.
func at(a map[string]any, lines ...int) map[string]any {
	var os []any
	for _, l := range lines {
		os = append(os, map[string]any{"location": "fw.conf", "line": l, "symbol": "s"})
	}
	a["evidence"] = map[string]any{"occurrences": os}
	return a
}

func precaution(t *testing.T) *rules.RuleSet {
	t.Helper()
	rs, err := rules.Get("precaution")
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

// A short key counts where something rests on it alone: not inside a hybrid
// group, and not where the CBOM leaves open whether it is.
func TestUsedAlone(t *testing.T) {
	algs := []map[string]any{
		algAsset("X25519", "key-agree", "x25519", ""), algAsset("ECP-384", "key-agree", "secp384r1", ""),
		algAsset("ML-KEM-768", "kem", "", ""), algAsset("X25519MLKEM768", "combiner", "x25519", ""),
		algAsset("ssh-ed25519", "signature", "ed25519", ""), algAsset("nobody uses it", "key-agree", "secp256r1", ""),
	}
	round := protoAsset("p", "ike", "X25519", "X25519", "ML-KEM-768")
	round["properties"] = append(round["properties"].([]any), map[string]any{"name": model.PropKexAdditional(1), "value": "ML-KEM-768"})
	const own, other = "cbom-netscan", "another tool"
	for _, c := range []struct {
		name, generator string
		proto           map[string]any
		want            string
	}{
		{"alone", own, protoAsset("p", "tls", "X25519", "X25519"), "X25519"},
		{"inside a hybrid group", own, protoAsset("p", "tls", "X25519MLKEM768", "X25519MLKEM768"), ""},
		{"inside a hybrid group, with a reference to the part", own, protoAsset("p", "tls", "X25519MLKEM768", "X25519MLKEM768", "X25519"), ""},
		{"next to the hybrid group", own, protoAsset("p", "tls", "X25519MLKEM768 X25519", "X25519MLKEM768", "X25519"), "X25519"},
		{"listed twice", own, protoAsset("p", "tls", "X25519 X25519", "X25519"), "X25519"},
		{"a longer curve", own, protoAsset("p", "tls", "ECP-384", "ECP-384"), ""},
		{"an option that is not in the CBOM", own, protoAsset("p", "tls", "X25519", "ECP-384"), ""},
		{"options that are not known", own, protoAsset("p", "tls", model.KexUnknown, "X25519"), ""},
		{"more options than are read", own, protoAsset("p", "tls", strings.Repeat("X25519 ", maxNames+1), "X25519"), ""},
		{"an IPsec tunnel with an ML-KEM round", own, round, "X25519"},
		{"the host key of SSH", own, protoAsset("p", "ssh", "ECP-384", "ECP-384", "ssh-ed25519"), "ssh-ed25519"},
		{"both, in SSH", own, protoAsset("p", "ssh", "X25519", "ssh-ed25519", "X25519"), "X25519, ssh-ed25519"},
		{"a signature algorithm outside SSH", own, protoAsset("p", "tls", "ECP-384", "ECP-384", "ssh-ed25519"), ""},
		{"options not recorded", own, protoAsset("p", "tls", "", "X25519"), ""},
		{"another tool, classical only", other, protoAsset("p", "tls", "", "X25519"), "X25519"},
		{"another tool, perhaps two parts of a hybrid", other, protoAsset("p", "tls", "", "X25519", "ML-KEM-768"), ""},
		{"another tool, a hybrid group and its part", other, protoAsset("p", "tls", "", "X25519MLKEM768", "X25519"), ""},
	} {
		r := Run(assetsCBOM(t, c.generator, append(slices.Clone(algs), c.proto)...), []*rules.RuleSet{precaution(t)}, Meta{})
		var got []string
		for _, f := range r.Findings {
			if f.Component.Name != "p" || f.Component.Type != "protocol" || f.Rule != "ec-below-384" {
				t.Errorf("%s: finding %s on %s", c.name, f.Rule, f.Component.Name)
			}
			got = append(got, f.Algorithms...)
		}
		if strings.Join(got, ", ") != c.want || len(r.Findings) > 1 {
			t.Errorf("%s: %d findings, for %q; want one for %q, or none", c.name, len(r.Findings), got, c.want)
		}
	}

	// A bom-ref that two components share says nothing.
	twice := func(comps ...map[string]any) int {
		return len(Run(assetsCBOM(t, own, comps...), []*rules.RuleSet{precaution(t)}, Meta{}).Findings)
	}
	tls := protoAsset("p", "tls", "X25519", "X25519")
	if n := twice(algs[0], tls); n != 1 {
		t.Fatalf("%d findings without a shared bom-ref, want 1", n)
	}
	if n := twice(algs[0], algs[0], tls); n != 0 {
		t.Errorf("%d findings from an algorithm whose bom-ref is shared", n)
	}
	rsa, cert := algAsset("RSA-2048", "pke", "", "2048"), certAssets("c", "RSA-2048")
	if n := twice(rsa, cert[0], cert[1]); n != 1 {
		t.Fatalf("%d findings for a certificate, want 1", n)
	}
	if n := twice(rsa, rsa, cert[0], cert[1]); n != 0 {
		t.Errorf("%d findings for a certificate whose algorithm's bom-ref is shared", n)
	}
	if n := twice(rsa, cert[0], cert[1], cert[1]); n != 0 {
		t.Errorf("%d findings for a certificate whose key's bom-ref is shared", n)
	}
	if n := twice(rsa, cert[0]); n != 0 {
		t.Errorf("%d findings for a certificate without its key", n)
	}
}

// Every length is judged once: below the classical limit it is a weakness,
// from there to the length that agencies advise a precaution, and above it
// nothing at all.
func TestKeyLengthsJudgedOnce(t *testing.T) {
	const kex, sig, pke = "key-agree", "signature", "pke"
	for _, c := range []struct {
		alg, primitive, curve, size, want string
	}{
		{"ECP-192", kex, "secp192r1", "", "ec-below-224"},
		{"ECP-224", kex, "secp224r1", "", "ec-below-384"},
		{"ECP-256", kex, "secp256r1", "", "ec-below-384"},
		{"ECP-384", kex, "secp384r1", "", ""},
		{"ECP-521", kex, "secp521r1", "", ""},
		{"brainpoolP160r1", kex, "brainpoolP160r1", "", "ec-below-224"},
		{"brainpoolP224r1", kex, "brainpoolP224r1", "", "ec-below-384"},
		{"brainpoolP256r1", kex, "brainpoolP256r1", "", "ec-below-384"},
		{"brainpoolP320r1", kex, "brainpoolP320r1", "", "ec-below-384"},
		{"brainpoolP384r1", kex, "brainpoolP384r1", "", ""},
		{"brainpoolP512r1", kex, "brainpoolP512r1", "", ""},
		{"X25519", kex, "x25519", "", "ec-below-384"},
		{"X448", kex, "x448", "", ""},
		{"MODP-1536", kex, "", "1536", "ffc-below-2048"},
		{"MODP-2048", kex, "", "2048", "ffc-below-3072"},
		{"MODP-3072", kex, "", "3072", ""},
		{"FFDHE-2048", kex, "", "2048", "ffc-below-3072"},
		{"FFDHE-3072", kex, "", "3072", ""},
		{"ECDSA-P192", sig, "secp192r1", "", "ec-below-224"},
		{"ECDSA-P256", sig, "secp256r1", "", "ec-below-384"},
		{"ECDSA-P384", sig, "secp384r1", "", ""},
		{"Ed25519", sig, "ed25519", "", "ec-below-384"},
		{"Ed448", sig, "ed448", "", ""},
		{"RSA-1024", pke, "", "1024", "rsa-below-2048"},
		{"RSA-2048", pke, "", "2048", "rsa-below-3072"},
		{"RSA-3072", pke, "", "3072", ""},
		{"DSA-1024", sig, "", "1024", "dsa-below-2048"},
		{"DSA-2048", sig, "", "2048", ""},
		{"curve-by-OID", kex, "", "", "ec-below-384"},
		{"key-by-OID", sig, "", "", "ec-below-384"},
	} {
		comps := []map[string]any{algAsset(c.alg, c.primitive, c.curve, c.size)}
		if oid := map[string]string{
			"DSA-1024": "1.2.840.10040.4.1", "DSA-2048": "1.2.840.10040.4.1",
			"curve-by-OID": "1.3.101.110", "key-by-OID": "1.2.840.10045.3.1.7",
		}[c.alg]; oid != "" {
			comps[0]["cryptoProperties"].(map[string]any)["oid"] = oid
		}
		if c.primitive == kex {
			comps = append(comps, protoAsset("p", "ike", c.alg, c.alg))
		} else {
			comps = append(comps, certAssets("c", c.alg)...)
		}
		r := Run(assetsCBOM(t, "cbom-netscan", comps...), []*rules.RuleSet{classical(t), precaution(t)}, Meta{})
		var got []string
		for _, f := range r.Findings {
			got = append(got, f.Rule)
		}
		if strings.Join(got, ", ") != c.want {
			t.Errorf("%s: %q, want %q", c.alg, got, c.want)
		}
	}
}

// A finding points at the line that sets the short key, not at every line of
// the tunnel, and names the firmware defaults only when they set one.
func TestUsePlaces(t *testing.T) {
	tunnel := func(lines ...int) map[string]any {
		p := at(protoAsset("p", "ike", "X25519 MODP-2048", "X25519", "MODP-2048"), lines...)
		p["properties"] = append(p["properties"].([]any), map[string]any{"name": "cbom-netscan:fortios:defaults-table", "value": "7.6"})
		return p
	}
	many := make([]int, 60)
	for i := range many {
		many[i] = i + 1
	}
	for _, c := range []struct {
		name         string
		x25519, modp []int // the lines of each algorithm; none is a default
		tunnel       []int
		want         string
	}{
		{"both on the line", []int{41}, []int{41}, []int{37, 40, 41}, "ec-below-384 [41] , ffc-below-3072 [41] "},
		{"one from the defaults", []int{41}, nil, []int{37, 41}, "ec-below-384 [41] , ffc-below-3072 [] 7.6"},
		{"set by many tunnels", many, []int{99}, []int{37, 41, 99}, "ec-below-384 [37 41] , ffc-below-3072 [99] "},
		{"only another tunnel's lines", []int{7}, []int{41}, []int{37, 41}, "ec-below-384 [] 7.6, ffc-below-3072 [41] "},
	} {
		x, m := algAsset("X25519", "key-agree", "x25519", ""), algAsset("MODP-2048", "key-agree", "", "2048")
		r := Run(assetsCBOM(t, "cbom-netscan", at(x, c.x25519...), at(m, c.modp...), tunnel(c.tunnel...)), []*rules.RuleSet{precaution(t)}, Meta{})
		var got []string
		for _, f := range r.Findings {
			var lines []int
			for _, o := range f.Occurrences {
				lines = append(lines, o.Line)
			}
			if f.Occurrences == nil {
				t.Errorf("%s: %s has no list of places, which JSON would show as null", c.name, f.Rule)
			}
			got = append(got, fmt.Sprint(f.Rule, " ", lines, " ", f.Defaults))
		}
		if strings.Join(got, ", ") != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}

	// A CBOM that gives places for protocols only: the tunnel's are all there
	// is to show.
	p := at(protoAsset("p", "tls", "", "X25519"), 5, 9)
	r := Run(assetsCBOM(t, "another tool", algAsset("X25519", "key-agree", "x25519", ""), p), []*rules.RuleSet{precaution(t)}, Meta{})
	if len(r.Findings) != 1 || len(r.Findings[0].Occurrences) != 2 {
		t.Errorf("findings %+v, want one with both places", r.Findings)
	}

	// More short groups than any tunnel has: its places stay as they are,
	// because looking all of them up makes a crafted CBOM slow to assess.
	var groups []string
	var algs []map[string]any
	for i := range maxPlaced + 1 {
		groups = append(groups, fmt.Sprintf("MODP-%d", i))
		algs = append(algs, at(algAsset(groups[i], "key-agree", "", "2048"), 9))
	}
	for n, want := range map[int]int{maxPlaced: 1, maxPlaced + 1: 2} {
		tunnel := at(protoAsset("p", "ike", strings.Join(groups[:n], " "), groups[:n]...), 5, 9)
		r := Run(assetsCBOM(t, "cbom-netscan", append(slices.Clone(algs), tunnel)...), []*rules.RuleSet{precaution(t)}, Meta{})
		if len(r.Findings) != 1 || len(r.Findings[0].Algorithms) != n || len(r.Findings[0].Occurrences) != want {
			t.Errorf("%d groups: findings %+v, want one with %d places", n, r.Findings, want)
		}
	}

	// The names come from the CBOM, so a report gets no more than the start.
	long := "MODP-" + strings.Repeat("x", 5000)
	r = Run(assetsCBOM(t, "cbom-netscan", algAsset(long, "key-agree", "", "2048"), protoAsset("p", "ike", long, long)), []*rules.RuleSet{precaution(t)}, Meta{})
	if len(r.Findings) != 1 || len(r.Findings[0].Algorithms) != 1 || len([]rune(r.Findings[0].Algorithms[0])) > 81 {
		t.Errorf("findings %+v, want one, with the name cut short", r.Findings)
	}
}

// A finding about one setting of a tunnel gives the line of that setting, or
// the firmware defaults when the tunnel does not set it.
func TestSettingPlaces(t *testing.T) {
	for _, c := range []struct {
		name, settings, defaults string // the settings are on lines 1, 2 and so on
		want                     string
	}{
		{"set, with other defaults", "proposal ike-version dhgrp", "7.6", "[2] "},
		{"set, without defaults", "proposal ike-version", "", "[2] "},
		{"set twice", "ike-version proposal ike-version", "7.6", "[1 3] "},
		{"from the defaults", "proposal dhgrp", "7.6", "[] 7.6"},
		{"nothing set", "", "7.6", "[] 7.6"},
		{"named by no place", "proposal dhgrp", "", "[1 2] "},
		{"another setting with a similar name", "ike-version-x x-ike-version", "7.6", "[] 7.6"},
	} {
		var places []any
		for i, s := range strings.Fields(c.settings) {
			places = append(places, map[string]any{"location": "fw.conf", "line": i + 1, "symbol": "vpn ipsec phase1-interface/to/hub/" + s})
		}
		p := protoAsset("p", "ike", "")
		p["cryptoProperties"].(map[string]any)["protocolProperties"].(map[string]any)["version"] = "1"
		p["evidence"] = map[string]any{"occurrences": places}
		if c.defaults != "" {
			p["properties"] = []any{map[string]any{"name": "cbom-netscan:fortios:defaults-table", "value": c.defaults}}
		}
		r := Run(assetsCBOM(t, "cbom-netscan", p), []*rules.RuleSet{classical(t)}, Meta{})
		if len(r.Findings) != 1 || r.Findings[0].Rule != "ikev1" || r.Findings[0].Occurrences == nil {
			t.Errorf("%s: findings %+v, want one for ikev1 with a list of places", c.name, r.Findings)
			continue
		}
		lines := []int{}
		for _, o := range r.Findings[0].Occurrences {
			lines = append(lines, o.Line)
		}
		if got := fmt.Sprint(lines, " ", r.Findings[0].Defaults); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// A finding about an old version of TLS gives the line that allows it, on both
// systems, and not those of the certificate or the service.
func TestTLSVersionPlaces(t *testing.T) {
	for _, tc := range []struct {
		version, transport string
		symbols            []string // on lines 1, 2 and so on
		want               string
	}{
		{"1.0", "", []string{"vpn ssl settings/servercert", "vpn ssl settings/ssl-max-proto-ver", "vpn ssl settings/ssl-min-proto-ver"}, "tls-1.0 [3]"},
		{"1.1", "", []string{"system global/admin-https-ssl-versions", "system global/admin-server-cert"}, "tls-1.1 [1]"},
		{"1.0", "dtls", []string{"vpn ssl settings/dtls-min-proto-ver", "vpn ssl settings/ssl-min-proto-ver"}, "dtls-1.0 [1]"},
		{"1.1", "", []string{"shared ssl-tls-service-profile/web/certificate", "shared ssl-tls-service-profile/web/protocol-settings max-version", "shared ssl-tls-service-profile/web/protocol-settings min-version"}, "tls-1.1 [3]"},
		{"1.0", "", []string{"deviceconfig system tls-mode", "deviceconfig system certificate"}, "tls-1.0 [1]"},
	} {
		var places []any
		for i, s := range tc.symbols {
			places = append(places, map[string]any{"location": "fw", "line": i + 1, "symbol": s})
		}
		p := protoAsset("p", "tls", "")
		p["cryptoProperties"].(map[string]any)["protocolProperties"].(map[string]any)["version"] = tc.version
		p["evidence"] = map[string]any{"occurrences": places}
		if tc.transport != "" {
			p["properties"] = []any{map[string]any{"name": "cbom-netscan:fortios:transport", "value": tc.transport}}
		}
		r := Run(assetsCBOM(t, "cbom-netscan", p), []*rules.RuleSet{classical(t)}, Meta{})
		var got []string
		for _, f := range r.Findings {
			lines := []int{}
			for _, o := range f.Occurrences {
				lines = append(lines, o.Line)
			}
			got = append(got, fmt.Sprint(f.Rule, " ", lines))
		}
		if strings.Join(got, ", ") != tc.want {
			t.Errorf("TLS %s of %q: %q, want %q", tc.version, tc.symbols, got, tc.want)
		}
	}
}

// A finding on an algorithm names the firmware defaults when a protocol has it
// from them, next to the lines that set it elsewhere.
func TestAlgorithmFromDefaults(t *testing.T) {
	withDefaults := func(a map[string]any) map[string]any {
		a["properties"] = []any{map[string]any{"name": "cbom-netscan:panos:defaults-table", "value": "10.2"}}
		return a
	}
	alg := func(lines ...int) map[string]any { return at(algAsset("HMAC-SHA1", "mac", "", ""), lines...) }
	proto := func(name string, lines ...int) map[string]any {
		return at(protoAsset(name, "ssh", "", "HMAC-SHA1"), lines...)
	}
	many := at(protoAsset("many", "ssh", ""), 1)
	var names []string
	comps := []map[string]any{withDefaults(many), alg()}
	for i := range maxPlaced {
		name := fmt.Sprintf("HMAC-MD5-%d", i)
		a := algAsset(name, "mac", "", "")
		a["cryptoProperties"].(map[string]any)["oid"] = "1.2.840.113549.2.6"
		names, comps = append(names, name), append(comps, a)
	}
	many["cryptoProperties"].(map[string]any)["protocolProperties"].(map[string]any)["cryptoRefArray"] = append(names, "HMAC-SHA1")
	for _, tc := range []struct {
		name  string
		comps []map[string]any
		want  string
	}{
		{"set", []map[string]any{alg(3), withDefaults(proto("a", 3, 4))}, "[3] "},
		{"from the defaults", []map[string]any{alg(), withDefaults(proto("a", 4))}, "[] 10.2"},
		{"from the defaults, with nothing set", []map[string]any{alg(), withDefaults(proto("a"))}, "[] 10.2"},
		{"set in one place, from the defaults in another", []map[string]any{alg(3), withDefaults(proto("a", 3)), withDefaults(proto("b", 5))}, "[3] 10.2"},
		{"from the defaults in one place, set in another", []map[string]any{alg(5), withDefaults(proto("a", 3)), withDefaults(proto("b", 5))}, "[5] 10.2"},
		{"no defaults", []map[string]any{alg(), proto("a", 4)}, "[] "},
		{"used by nothing", []map[string]any{alg(3)}, "[3] "},
		{"more algorithms than are looked up", comps, "[] "},
	} {
		r := Run(assetsCBOM(t, "cbom-netscan", tc.comps...), []*rules.RuleSet{classical(t)}, Meta{})
		var got []string
		for _, f := range r.Findings {
			if f.Rule == "sha1-mac" {
				lines := []int{}
				for _, o := range f.Occurrences {
					lines = append(lines, o.Line)
				}
				got = append(got, fmt.Sprint(lines, " ", f.Defaults))
			}
		}
		if len(got) != 1 || got[0] != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// A change names a service once, with the lines of all it has too short, in
// whichever order the findings come.
func TestChangeOfTwoFindings(t *testing.T) {
	for _, lines := range [][2]int{{20, 21}, {21, 20}} {
		r := Run(assetsCBOM(t, "cbom-netscan",
			at(algAsset("diffie-hellman-group14-sha256", "key-agree", "", "2048"), lines[0]),
			at(algAsset("ssh-ed25519", "signature", "ed25519", ""), lines[1]),
			at(protoAsset("p", "ssh", "diffie-hellman-group14-sha256", "diffie-hellman-group14-sha256", "ssh-ed25519"), 3, 20, 21, 30),
		), []*rules.RuleSet{precaution(t)}, Meta{})
		if len(r.Findings) != 2 || len(r.Changes) != 1 || r.Changes[0].ID != "admin-ssh-longer-keys" {
			t.Fatalf("findings %+v, changes %+v; want two findings and the one change for SSH", r.Findings, r.Changes)
		}
		if a := r.Changes[0].Affected; len(a) != 1 || a[0].Lines == nil || *a[0].Lines != (LineRange{First: 20, Last: 21}) {
			t.Errorf("key exchange on line %d, host key on line %d: affected %+v, want p once, with lines 20 to 21", lines[0], lines[1], a)
		}
	}
}

// The precautions of two real configurations, complete: the SSL VPN of VDOM
// root offers X25519MLKEM768 but not X25519, so it is not listed, although
// the CBOM has X25519 as an algorithm.
func TestPrecautionsOfRealConfigs(t *testing.T) {
	const ssh = "ec-below-384: FortiOS admin SSH: curve25519-sha256@libssh.org ecdh-sha2-nistp256 ecdsa-sha2-nistp256 ssh-ed25519 [] 7.6"
	const ssh14 = "ffc-below-3072: FortiOS admin SSH: diffie-hellman-group14-sha256 [] 7.6"
	for file, want := range map[string][]string{
		"fortios-certs-sslvpn-multivdom-7.6": {
			"ec-below-384: FortiOS SSL VPN TLS 1.3 (vdom branch): X25519 [106] ",
			ssh,
			"ec-below-384: FortiOS certificate local shared-gw (global): ECDSA-P256 [18] ",
			ssh14,
			"rsa-below-3072: FortiOS certificate local root-rsa (vdom root): RSA-2048 [59] ",
		},
		"fortios-fgvm-multivdom-7.6": {
			"ec-below-384: FortiOS IPsec phase1-interface test-vpn1 (vdom root): ECP-256 [104] ",
			ssh,
			"ffc-below-3072: FortiOS IPsec phase1-interface test-vpn1 (vdom root): MODP-2048 [104] ",
			"ffc-below-3072: FortiOS IPsec phase2-interface test-vpn1-p2 (vdom root): MODP-2048 [113] ",
			ssh14,
			"rsa-below-3072: FortiOS certificate local Fortinet_Factory (global): RSA-2048 [35 87 121] ",
		},
	} {
		c := readFile(t, "../testdata/golden/"+file+".cdx.json")
		r := Run(c, []*rules.RuleSet{precaution(t)}, Meta{})
		var got []string
		for _, f := range r.Findings {
			var lines []int
			for _, o := range f.Occurrences {
				lines = append(lines, o.Line)
			}
			got = append(got, fmt.Sprintf("%s: %s: %s %v %s", f.Rule, f.Component.Name, strings.Join(f.Algorithms, " "), lines, f.Defaults))
			if f.Status != "precaution" || len(f.Sources) == 0 {
				t.Errorf("%s: %+v", file, f)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s:\n got %s\nwant %s", file, strings.Join(got, "\n     "), strings.Join(want, "\n     "))
		}
	}
}
