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
)

// inWords writes a place as "197-210; IKE crypto profile quantum 88-99; defaults 12.1".
func inWords(p Place) string {
	var parts []string
	span := func(name string, r *LineRange) {
		if r != nil {
			parts = append(parts, strings.TrimSpace(fmt.Sprintf("%s %d-%d", name, r.First, r.Last)))
		}
	}
	span("", p.Lines)
	for _, profile := range p.Profiles {
		span(profile.Name, profile.Lines)
	}
	if p.Defaults != "" {
		parts = append(parts, "defaults "+p.Defaults)
	}
	return strings.Join(parts, "; ")
}

func TestPlaceOf(t *testing.T) {
	const ike, tls = "IKE crypto profile a", "SSL/TLS service profile a"
	at := func(context string, lines ...int) []Occurrence {
		var os []Occurrence
		for _, line := range lines {
			os = append(os, Occurrence{Location: "x", Line: line, Context: context})
		}
		return os
	}
	for _, c := range []struct {
		name     string
		of       []Occurrence
		defaults string
		want     string
	}{
		{"nothing", nil, "", ""},
		{"defaults only", nil, "7.4", "defaults 7.4"},
		{"its own lines, in any order", at("", 7, 3, 5), "", "3-7"},
		{"a virtual domain is no profile", at("vdom root", 3, 4), "7.4", "3-4; defaults 7.4"},
		{"no line", at("", 0, -1), "", ""},
		{"no line of a profile", at(ike, 0), "", ""},
		{"a profile only", at(ike, 9, 8), "", ike + " 8-9"},
		{"its own and two profiles", slices.Concat(at(tls, 1, 2), at("", 50), at(ike, 20), at(tls, 5), at("", 60)), "", "50-60; " + tls + " 1-5; " + ike + " 20-20"},
	} {
		if got := inWords(placeOf(c.of, c.defaults)); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}

	// Two places of one component, as when two findings call for one change.
	a, b := placeOf(slices.Concat(at("", 50), at(ike, 20)), ""), placeOf(slices.Concat(at(ike, 25), at(tls, 1), at("", 40)), "10.2")
	for _, got := range []string{inWords(a.and(b)), inWords(a.and(Place{}).and(b)), inWords(Place{}.and(a).and(b))} {
		if want := "40-50; " + ike + " 20-25; " + tls + " 1-1; defaults 10.2"; got != want {
			t.Errorf("together: %q, want %q", got, want)
		}
	}
	if got := inWords(a); got != "50-50; "+ike+" 20-20" {
		t.Errorf("putting places together changed one of them: %q", got)
	}
}

// A protocol of PAN-OS has its own lines and those of the profiles it names.
// The lines between them belong to something else.
func TestPlacesOfProfiles(t *testing.T) {
	for file, want := range map[string]map[string]string{
		"mlkem-12.1": {
			"PAN-OS IKE gateway certificates":                  "197-210; certificate profile vpn-peers 48-48; IKE crypto profile quantum 88-99",
			"PAN-OS IPsec tunnel two-lines":                    "259-262; IPsec crypto profile classical 134-142",
			"PAN-OS GlobalProtect portal remote-users TLS 1.3": "320-320; SSL/TLS service profile quantum 56-64",
			"PAN-OS admin SSH":                                 "275-275; SSH service profile strict 282-293",
		},
		"branch-10.2": {
			"PAN-OS IKE gateway head-office": "234-234; IKE crypto profile default 119-126",
			"PAN-OS admin HTTPS TLS 1.0":     "",
		},
	} {
		r := Run(goldenWith(t, "panos-"+file, nil), []*rules.RuleSet{pqcRuleSet(t)}, Meta{})
		for name, place := range want {
			i := slices.IndexFunc(r.Protocols, func(p ProtocolResult) bool { return p.Name == name })
			if i < 0 {
				t.Errorf("%s: no protocol %s", file, name)
			} else if got := inWords(Place{Lines: r.Protocols[i].Lines, Profiles: r.Protocols[i].Profiles}); got != place {
				t.Errorf("%s: %s is at %q, want %q", file, name, got, place)
			}
		}
	}
}

func TestPlaceInJSON(t *testing.T) {
	place := Place{Lines: &LineRange{1, 2}, Profiles: []Profile{{"IKE crypto profile a", &LineRange{3, 4}}}, Defaults: "10.2"}
	const want = `"lines":{"first":1,"last":2},"profiles":[{"name":"IKE crypto profile a","lines":{"first":3,"last":4}}],"defaults":"10.2"}`
	for _, v := range []any{ProtocolResult{Place: place}, Affected{Place: place}} {
		if out, err := json.Marshal(v); err != nil || !strings.HasSuffix(string(out), ","+want) {
			t.Errorf("%T is %s (%v), want it to end with %s", v, out, err, want)
		}
		empty, err := json.Marshal(map[string]any{"affected": Affected{}, "protocol": ProtocolResult{}})
		if err != nil || strings.Contains(string(empty), `"profiles"`) || strings.Contains(string(empty), `"lines"`) || strings.Contains(string(empty), `"defaults"`) {
			t.Errorf("without a place: %s (%v)", empty, err)
		}
	}
}
