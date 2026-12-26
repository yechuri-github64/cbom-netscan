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

// Before FortiOS 8.0.0 a post-quantum preshared key is silently not applied
// to an IKEv2 tunnel that uses EAP, even with ppk require. Counting it would
// be a false post-quantum verdict, the worst error there is; without the
// firmware version the answer is unknown.
func TestPPKWithEAP(t *testing.T) {
	const (
		eap      = "cbom-netscan:fortios:eap"
		required = "ike ppk required"
		optional = "ike ppk optional"
		version  = "ike ppk unknown" // the IKE version is not recorded
		option   = "ike ppk required with an unknown option"
		none     = "ike ppk required without kex options"
		phase2   = "p2 no pfs under ppk"
		hybrid   = "ike mandatory round" // a required ML-KEM round
	)
	type want struct {
		verdict, ppk string
		notes        []string
		reason       string // part of the reason
	}
	notApplied := want{verdict: "classical", ppk: "not-applied", notes: []string{"ppk-eap"}}
	noFirmware := want{verdict: "unknown", ppk: "unknown", reason: "before 8.0.0 FortiOS does not apply a post-quantum preshared key with EAP, and the CBOM does not record the firmware"}
	cases := []struct {
		firmware, eap string
		want          map[string]want
	}{
		{"7.4.12", "enable", map[string]want{
			required: notApplied, optional: notApplied, version: notApplied, phase2: notApplied,
			option: {verdict: "unknown", ppk: "not-applied", reason: "not recognised"},
			none:   {verdict: "unknown", ppk: "not-applied", reason: "does not record the key exchange options"},
			// The ML-KEM round protects the tunnel whatever the key does.
			hybrid: {verdict: "hybrid", ppk: "not-applied", notes: []string{"ppk-eap", "addke-responder"}},
		}},
		{"7.6.9", "enable", map[string]want{required: notApplied}},
		{"8.0.0", "enable", map[string]want{
			required: {verdict: "ppk", ppk: "required", notes: []string{"ppk"}},
			optional: {verdict: "pq-optional", ppk: "optional", notes: []string{"ppk"}},
			version:  {verdict: "unknown", ppk: "unknown", reason: "the IKE version is unknown"},
			phase2:   {verdict: "ppk", ppk: "required", notes: []string{"ppk"}},
		}},
		{"", "enable", map[string]want{
			required: noFirmware, optional: noFirmware, phase2: noFirmware,
			hybrid: {verdict: "hybrid", ppk: "unknown", notes: []string{"addke-responder"}},
		}},
		{"not a version", "enable", map[string]want{required: noFirmware}},
		// Without EAP the key counts on every version.
		{"7.4.12", "", map[string]want{
			required: {verdict: "ppk", ppk: "required", notes: []string{"ppk"}},
			optional: {verdict: "pq-optional", ppk: "optional", notes: []string{"ppk"}},
		}},
	}
	for _, c := range cases {
		props := map[string]map[string]string{hybrid: {"cbom-netscan:kex:ppk": "required"}}
		if c.eap != "" {
			for _, name := range []string{required, optional, version, option, none, hybrid} {
				if props[name] == nil {
					props[name] = map[string]string{}
				}
				props[name][eap] = c.eap
			}
		}
		meta := map[string]string{}
		if c.firmware != "" {
			meta["cbom-netscan:fortios:firmware"] = c.firmware
		}
		r := Run(factsCBOM(t, meta, props), []*rules.RuleSet{pqcRuleSet(t)}, Meta{})
		got := map[string]KexResult{}
		for _, p := range r.Protocols {
			got[p.Name] = p.KeyExchange
		}
		for name, w := range c.want {
			k := got[name]
			if k.Verdict != w.verdict || k.PPK != w.ppk || !slices.Equal(k.Notes, w.notes) || !strings.Contains(k.Reason, w.reason) {
				t.Errorf("FortiOS %q, eap %q: %s: verdict %s, ppk %s, notes %q, reason %q; want %+v",
					c.firmware, c.eap, name, k.Verdict, k.PPK, k.Notes, k.Reason, w)
			}
		}
	}
}
