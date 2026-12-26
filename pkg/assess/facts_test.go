// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package assess

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

// factsCBOM is the verdict fixture with the given metadata properties, and
// the given extra properties on named protocols, so a test can say which
// FortiOS service a protocol is and which firmware and FIPS-CC mode the
// device has.
func factsCBOM(t *testing.T, meta map[string]string, props map[string]map[string]string) *CBOM {
	t.Helper()
	data, err := os.ReadFile("testdata/pqc/verdicts.cdx.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	var mp []any
	for k, v := range meta {
		mp = append(mp, map[string]any{"name": k, "value": v})
	}
	m, _ := doc["metadata"].(map[string]any)
	if m == nil {
		m = map[string]any{}
		doc["metadata"] = m
	}
	m["properties"] = mp
	for _, c := range doc["components"].([]any) {
		comp := c.(map[string]any)
		extra, ok := props[comp["name"].(string)]
		if !ok {
			continue
		}
		ps, _ := comp["properties"].([]any)
		for k, v := range extra {
			ps = append(ps, map[string]any{"name": k, "value": v})
		}
		comp["properties"] = ps
	}
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	cbom, err := Read(out)
	if err != nil {
		t.Fatal(err)
	}
	return cbom
}

// The firmware facts decide what a TLS service can offer at all. Two fixture
// protocols stand in for the FortiOS services: one whose CBOM records
// post-quantum options (pq-optional without facts) as the SSL VPN, and a TLS
// 1.3 one with no recorded options (unknown without facts) as admin HTTPS.
func TestFirmwareFacts(t *testing.T) {
	const (
		sslvpn = "tls hybrid and classical"
		admin  = "tls nothing recorded"
		tls12  = "tls12 no options"
		both   = "tls unknown marker"
	)
	services := map[string]map[string]string{
		sslvpn: {"cbom-netscan:fortios:servercert:value": "gw"},
		admin:  {"cbom-netscan:fortios:admin-server-cert:value": "Fortinet_GUI_Server"},
		tls12:  {"cbom-netscan:fortios:admin-server-cert:value": "Fortinet_GUI_Server"},
		// Both services' settings on one protocol: which one is unknown.
		both: {"cbom-netscan:fortios:admin-server-cert:value": "x", "cbom-netscan:fortios:servercert:value": "y"},
	}
	type want struct {
		verdict string
		cat     int
		facts   []string
		reason  string // part of the reason
	}
	cases := []struct {
		name           string
		firmware, fips string // fips is the CBOM's fips-cc value, "" for none
		want           map[string]want
	}{
		{"7.6.4: no post-quantum group exists", "7.6.4", "disable", map[string]want{
			admin: {verdict: "classical", facts: []string{"admin-https-tls-classical-before-765"}},
			// Post-quantum options recorded where the firmware has none:
			// a contradiction, so unknown, never a guess either way.
			sslvpn: {verdict: "unknown", facts: []string{"ssl-vpn-tls-classical-before-765"}, reason: "offers none for this service"},
		}},
		{"7.6.4 holds whatever the FIPS-CC mode", "7.6.4", "", map[string]want{
			admin: {verdict: "classical", facts: []string{"admin-https-tls-classical-before-765"}},
		}},
		{"7.6.5, FIPS-CC off", "7.6.5", "disable", map[string]want{
			admin:  {verdict: "pq-optional", cat: 3, facts: []string{"admin-https-tls-pq-optional"}},
			sslvpn: {verdict: "pq-optional", cat: 3}, // its configuration decides
		}},
		{"8.0.1, FIPS-CC off", "8.0.1", "disable", map[string]want{
			admin: {verdict: "pq-optional", cat: 3, facts: []string{"admin-https-tls-pq-optional"}},
		}},
		{"7.6.5, FIPS-CC on: the groups are unavailable", "7.6.5", "enable", map[string]want{
			admin:  {verdict: "classical", facts: []string{"tls-pq-unavailable-in-fips-cc"}},
			sslvpn: {verdict: "classical", facts: []string{"tls-pq-unavailable-in-fips-cc"}},
		}},
		// An unknown FIPS-CC mode fails closed: in FIPS-CC mode the recorded
		// post-quantum groups would be unavailable.
		{"7.6.5, a FIPS mode the facts do not cover", "7.6.5", "fips-ciphers", map[string]want{
			admin:  {verdict: "unknown", reason: `depend on the FIPS-CC mode, and the CBOM records it as "fips-ciphers", which the facts do not cover`},
			sslvpn: {verdict: "unknown", facts: []string{"tls-pq-unavailable-in-fips-cc"}, reason: `offers none for this service in FIPS-CC mode, and the CBOM records that mode as "fips-ciphers"`},
		}},
		{"7.6.5, FIPS-CC not recorded", "7.6.5", "", map[string]want{
			admin:  {verdict: "unknown", reason: "depend on the FIPS-CC mode, and the CBOM does not record it"},
			sslvpn: {verdict: "unknown", facts: []string{"tls-pq-unavailable-in-fips-cc"}, reason: "in FIPS-CC mode, and the CBOM does not record that mode"},
		}},
		{"8.0.1, FIPS-CC not recorded", "8.0.1", "", map[string]want{
			sslvpn: {verdict: "unknown", facts: []string{"tls-pq-unavailable-in-fips-cc"}},
		}},
		{"7.4.12: no documented fact", "7.4.12", "disable", map[string]want{
			admin:  {verdict: "unknown", reason: "no firmware fact covers FortiOS 7.4.12 for this service"},
			sslvpn: {verdict: "pq-optional", cat: 3},
		}},
		{"8.0.3, the latest covered", "8.0.3", "disable", map[string]want{
			admin: {verdict: "pq-optional", cat: 3, facts: []string{"admin-https-tls-pq-optional"}},
		}},
		{"7.6.10: past the documented range", "7.6.10", "disable", map[string]want{
			admin: {verdict: "unknown", reason: "no firmware fact covers FortiOS 7.6.10"},
		}},
		{"TLS 1.2 and an unclear service are left alone", "7.6.5", "enable", map[string]want{
			tls12: {verdict: "classical"},
			both:  {verdict: "unknown"},
		}},
	}
	rs := pqcRuleSet(t)
	for _, c := range cases {
		meta := map[string]string{"cbom-netscan:fortios:firmware": c.firmware}
		if c.fips != "" {
			meta["cbom-netscan:fortios:fips-cc:value"] = c.fips
		}
		r := Run(factsCBOM(t, meta, services), []*rules.RuleSet{rs}, Meta{})
		got := map[string]KexResult{}
		for _, p := range r.Protocols {
			got[p.Name] = p.KeyExchange
		}
		for name, w := range c.want {
			k := got[name]
			if k.Verdict != w.verdict || k.NISTCategory != w.cat || !slices.Equal(k.Facts, w.facts) || !strings.Contains(k.Reason, w.reason) {
				t.Errorf("%s: %s: verdict %s, category %d, facts %q, reason %q; want %s, %d, %q, a reason with %q",
					c.name, name, k.Verdict, k.NISTCategory, k.Facts, k.Reason, w.verdict, w.cat, w.facts, w.reason)
			}
			if k.Verdict == "unknown" && k.Reason == "" {
				t.Errorf("%s: %s: unknown without a reason", c.name, name)
			}
		}
	}
}

// A CBOM that contradicts itself is unknown, and no firmware fact may turn
// that into a verdict: neither the classical fact of 7.6.4 nor the
// post-quantum optional one of 7.6.5. The same holds for post-quantum options
// recorded next to one that is not recognised.
func TestFirmwareFactsKeepContradictions(t *testing.T) {
	many := strings.TrimSpace(strings.Repeat("X25519 ", maxNames+1))
	cases := []struct {
		name, options string
		props         map[string]string
		duplicate     bool
		// reason is part of the reason on 7.6.4 and 7.6.5; mixed says that
		// on 7.6.4 the fact itself gives the reason.
		reason string
		mixed  bool
	}{
		{name: "a duplicated bom-ref", options: "X25519", duplicate: true, reason: "a bom-ref that more than one component uses"},
		{name: "a PPK on TLS", options: "X25519", props: map[string]string{"cbom-netscan:kex:ppk": "required"}, reason: "on a protocol that is not IKE"},
		{name: "an RFC 9370 round on TLS", options: "X25519", props: map[string]string{"cbom-netscan:kex:additional-1": "none"}, reason: "on a protocol that is not IKE or IPsec"},
		{name: "too many options", options: many, reason: "key exchange options are recorded"},
		{name: "a post-quantum option and one not recognised", options: "X25519MLKEM768 mystery", reason: "option mystery matches 0", mixed: true},
		{name: "a post-quantum option that is not described", options: "X25519 SecP256r1MLKEM768", reason: "option SecP256r1MLKEM768 matches 0", mixed: true},
	}
	for _, c := range cases {
		for _, firmware := range []string{"7.6.4", "7.6.5"} {
			props := []any{
				map[string]any{"name": "cbom-netscan:fortios:admin-server-cert:value", "value": "x"},
				map[string]any{"name": "cbom-netscan:kex:options", "value": c.options},
			}
			for k, v := range c.props {
				props = append(props, map[string]any{"name": k, "value": v})
			}
			algorithm := func(ref, name, primitive string) map[string]any {
				return map[string]any{"bom-ref": ref, "type": "cryptographic-asset", "name": name,
					"cryptoProperties": map[string]any{"assetType": "algorithm", "algorithmProperties": map[string]any{"primitive": primitive}}}
			}
			comps := []any{
				map[string]any{"bom-ref": "p", "type": "cryptographic-asset", "name": "admin", "properties": props,
					"cryptoProperties": map[string]any{"assetType": "protocol", "protocolProperties": map[string]any{
						"type": "tls", "version": "1.3", "cryptoRefArray": []string{"x", "h"}}}},
				algorithm("x", "X25519", "key-agree"),
				algorithm("h", "X25519MLKEM768", "combiner"),
				algorithm("k", "ML-KEM-768", "kem"),
			}
			if c.duplicate {
				comps = append(comps, algorithm("x", "X448", "key-agree"))
			}
			data, err := json.Marshal(map[string]any{"bomFormat": "CycloneDX", "specVersion": "1.6",
				"metadata": map[string]any{"properties": []any{
					map[string]any{"name": "cbom-netscan:fortios:firmware", "value": firmware},
					map[string]any{"name": "cbom-netscan:fortios:fips-cc:value", "value": "disable"},
				}},
				"components":   comps,
				"dependencies": []any{map[string]any{"ref": "h", "dependsOn": []string{"x", "k"}}}})
			if err != nil {
				t.Fatal(err)
			}
			cbom, err := Read(data)
			if err != nil {
				t.Fatal(err)
			}
			r := Run(cbom, []*rules.RuleSet{pqcRuleSet(t)}, Meta{})
			want := c.reason
			if c.mixed && firmware == "7.6.4" {
				want = "by firmware fact admin-https-tls-classical-before-765"
			}
			if k := r.Protocols[0].KeyExchange; k.Verdict != "unknown" || k.NISTCategory != 0 || !strings.Contains(k.Reason, want) {
				t.Errorf("%s on %s: verdict %s, category %d, reason %q; want unknown, 0, a reason with %q", c.name, firmware, k.Verdict, k.NISTCategory, k.Reason, want)
			}
		}
	}
}

// Without a firmware version, as in a CBOM from another tool or from
// cbom-netscan before 0.7.0, no fact applies and the reason is unchanged.
func TestFirmwareFactsNeedTheFirmware(t *testing.T) {
	r := Run(factsCBOM(t, nil, map[string]map[string]string{
		"tls nothing recorded": {"cbom-netscan:fortios:admin-server-cert:value": "Fortinet_GUI_Server"},
	}), []*rules.RuleSet{pqcRuleSet(t)}, Meta{})
	for _, p := range r.Protocols {
		if p.Name == "tls nothing recorded" {
			if k := p.KeyExchange; k.Verdict != "unknown" || len(k.Facts) != 0 || k.Reason != "the CBOM does not record the key exchange options" {
				t.Errorf("without firmware: %+v", k)
			}
		}
	}
}
