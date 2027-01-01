// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package coverage_test

// Synthetic test fixtures below are dedicated to the public domain (CC0-1.0).

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/extract/coverage"
	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/lexer"
	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/tree"
)

const (
	hdr  = "#config-version=FGVMH6-7.6.7-FW-build3704-260601:opmode=0:vdom=0:user=admin\n"
	hdrM = "#config-version=FGVMH6-7.6.7-FW-build3704-260601:opmode=0:vdom=1:user=admin\n"
)

func TestCheck(t *testing.T) {
	cases := []struct {
		name                         string
		cfg                          string
		inventoried, uncov, settings []string
	}{
		{
			name:        "covered_only",
			cfg:         hdr + "config system global\nend\nconfig vpn ipsec phase1-interface\nend\nconfig firewall address\nend\n",
			inventoried: []string{"system global", "vpn ipsec phase1-interface"},
		},
		{
			name:        "uncovered_sections_sorted",
			cfg:         hdr + "config vpn qkd\nend\nconfig vpn certificate crl\nend\nconfig vpn ssl settings\nend\nconfig system global\nend\n",
			inventoried: []string{"system global", "vpn ssl settings"},
			uncov:       []string{"vpn certificate crl", "vpn qkd"},
		},
		{
			// Settings-only sections are recorded but not warned about.
			name:        "settings_are_metadata_only",
			cfg:         hdr + "config system global\nend\nconfig system admin\nend\nconfig system ntp\nend\n",
			inventoried: []string{"system global"},
			settings:    []string{"system admin", "system ntp"},
		},
		{
			name: "vip_without_ssl_is_not_relevant",
			cfg:  hdr + "config firewall vip\n    edit \"v\"\n        set extip 192.0.2.5\n    next\nend\n",
		},
		{
			name:  "vip_with_ssl_offload",
			cfg:   hdr + "config firewall vip\n    edit \"v\"\n        set ssl-mode full\n    next\nend\n",
			uncov: []string{"firewall vip"},
		},
		{
			name:        "multi_vdom_scopes",
			cfg:         hdrM + "config vdom\nedit root\nnext\nend\nconfig global\nconfig system global\nend\nend\nconfig vdom\nedit root\nconfig vpn certificate local\nend\nconfig vpn certificate ocsp-server\nend\nend\n",
			inventoried: []string{"system global", "vpn certificate local"},
			uncov:       []string{"vpn certificate ocsp-server"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr, err := tree.Parse(strings.NewReader(tc.cfg))
			if err != nil {
				t.Fatal(err)
			}
			r := coverage.Check(tr)
			if !slices.Equal(r.Inventoried, tc.inventoried) || !slices.Equal(r.NotInventoried, tc.uncov) || !slices.Equal(r.NotInventoriedSettings, tc.settings) {
				t.Errorf("Check = %+v, want inventoried %v, not inventoried %v, settings %v", r, tc.inventoried, tc.uncov, tc.settings)
			}
			w := r.Warning("fw.conf")
			switch {
			case tc.uncov == nil && w != nil:
				t.Errorf("warning %+v, want none", w)
			case tc.uncov != nil && (w == nil || w.Code != "section-not-inventoried" || !strings.HasSuffix(w.Message, strings.Join(tc.uncov, ", "))):
				t.Errorf("warning = %+v, want section-not-inventoried naming %v", w, tc.uncov)
			}
			props := r.Properties()
			if got := props["cbom-netscan:fortios:sections-not-inventoried"]; got != strings.Join(tc.uncov, ", ") {
				t.Errorf("sections-not-inventoried = %q", got)
			}
			if got := props["cbom-netscan:fortios:sections-inventoried"]; got != strings.Join(tc.inventoried, ", ") {
				t.Errorf("sections-inventoried = %q", got)
			}
			if got := props["cbom-netscan:fortios:settings-not-inventoried"]; got != strings.Join(tc.settings, ", ") {
				t.Errorf("settings-not-inventoried = %q", got)
			}
		})
	}
}

// TestListsDisjoint guards against a section being in two lists, or twice in one.
func TestListsDisjoint(t *testing.T) {
	all := append(append(slices.Clone(coverage.Inventoried), coverage.NotInventoried...), coverage.NotInventoriedSettings...)
	if len(all) != len(slicesCompactSorted(all)) {
		t.Errorf("a section is listed more than once across Inventoried, NotInventoried, NotInventoriedSettings: %s", fmt.Sprint(all))
	}
}

// TestNameLimit guards against a table in the CBOM whose names the parser does
// not limit: the CBOM repeats them, so long ones need a lot of memory.
func TestNameLimit(t *testing.T) {
	noEntries := []string{"system global", "system fips-cc", "system ssh-config", "vpn ssl settings"}
	for _, p := range coverage.Inventoried {
		if slices.Contains(noEntries, p) {
			continue
		}
		_, err := tree.Parse(strings.NewReader(hdr + "config " + p + "\nedit " + strings.Repeat("n", 256) + "\nnext\nend\n"))
		if err == nil || !strings.Contains(err.Error(), "a name is longer than") {
			t.Errorf("config %s: %v, want the error for a long name", p, err)
		}
	}
}

func slicesCompactSorted(s []string) []string {
	c := slices.Clone(s)
	slices.Sort(c)
	return slices.Compact(c)
}

// The header gives the device; an unknown or empty field is left out, and
// input read without a header (Line 0) records nothing.
func TestDeviceProperties(t *testing.T) {
	p := "cbom-netscan:fortios:"
	cases := []struct {
		name string
		h    *lexer.ConfigHeader
		want map[string]string
	}{
		{"full", &lexer.ConfigHeader{Line: 1, Model: "FGT60F", Version: "7.4.10", Build: "2829", VDOMMode: lexer.VDOMMulti},
			map[string]string{p + "model": "FGT60F", p + "firmware": "7.4.10", p + "build": "2829", p + "vdom-mode": "multi"}},
		{"single VDOM", &lexer.ConfigHeader{Line: 1, Version: "7.6.7", VDOMMode: lexer.VDOMSingle},
			map[string]string{p + "firmware": "7.6.7", p + "vdom-mode": "single"}},
		{"unknown VDOM mode and empty fields", &lexer.ConfigHeader{Line: 3, Version: "8.0.1", VDOMMode: lexer.VDOMUnknown},
			map[string]string{p + "firmware": "8.0.1"}},
		{"read without a header", &lexer.ConfigHeader{Line: 0, Version: "7.6.7", Model: "X"}, map[string]string{}},
		{"nil", nil, map[string]string{}},
	}
	for _, c := range cases {
		got := coverage.DeviceProperties(c.h)
		if !maps.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// FIPS-CC mode comes from config system fips-cc's status, in the global
// scope; without a set line, from the defaults table for the firmware.
func TestFIPSCCProperties(t *testing.T) {
	// Read without a header (show full-configuration output): a set line is
	// still evidence, but no default is claimed for an unknown firmware.
	for cfg, want := range map[string]map[string]string{
		"config system fips-cc\n    set status enable\nend\n": {"cbom-netscan:fortios:fips-cc:value": "enable", "cbom-netscan:fortios:fips-cc:source": "configured", "cbom-netscan:fortios:fips-cc:line": "2"},
		"config system global\nend\n":                         {},
	} {
		tr, err := tree.ParseWithOptions(strings.NewReader(cfg), lexer.Options{NoHeader: true})
		if err != nil {
			t.Fatal(err)
		}
		// A firmware version without a header line (Line 0), as in
		// TestDeviceProperties, does not select a defaults table either.
		tr.Header = &lexer.ConfigHeader{Version: "7.6.7"}
		if got := coverage.FIPSCCProperties(tr); !maps.Equal(got, want) {
			t.Errorf("headerless %q: %v, want %v", cfg, got, want)
		}
	}
	const k = "cbom-netscan:fortios:fips-cc:"
	hdr75 := "#config-version=FGVMH6-7.5.1-FW-build1000-260601:opmode=0:vdom=0:user=admin\n"
	cases := []struct {
		name, cfg string
		want      map[string]string // the properties, without default-source
	}{
		{"set", hdr + "config system global\nend\nconfig system fips-cc\n    set status enable\nend\n",
			map[string]string{k + "value": "enable", k + "source": "configured", k + "line": "5"}},
		{"another value is recorded as it is", hdr + "config system fips-cc\n    set status fips-ciphers\nend\n",
			map[string]string{k + "value": "fips-ciphers", k + "source": "configured", k + "line": "3"}},
		{"default", hdr + "config system global\nend\n",
			map[string]string{k + "value": "disable", k + "source": "default"}},
		{"unset restores the default", hdr + "config system fips-cc\n    unset status\nend\n",
			map[string]string{k + "value": "disable", k + "source": "default"}},
		{"multi-VDOM: under config global", hdrM + "config global\nconfig system fips-cc\n    set status enable\nend\nend\nconfig vdom\nedit root\nend\n",
			map[string]string{k + "value": "enable", k + "source": "configured", k + "line": "4"}},
		{"no table for the firmware", hdr75 + "config system global\nend\n", map[string]string{}},
		// One VDOM's export: the global scope, where FIPS-CC is set, was
		// not in the backup, so no default is claimed.
		{"multi-VDOM without config global", hdrM + "config vdom\nedit root\nconfig system interface\nend\nnext\nend\n", map[string]string{}},
		{"multi-VDOM without config global, set in a VDOM is not read", hdrM + "config vdom\nedit root\nconfig system fips-cc\n    set status enable\nend\nnext\nend\n", map[string]string{}},
		// A config global read as an ordinary block was not searched, so
		// no default is claimed for it either.
		{"single-VDOM header with a top-level config global", hdr + "config global\nconfig system fips-cc\n    set status enable\nend\nend\n", map[string]string{}},
		{"no vdom= and config global without config vdom", "#config-version=FGVMH6-7.6.7-FW-build3704-260601:opmode=0:user=admin\nconfig global\nconfig system fips-cc\n    set status enable\nend\nend\n", map[string]string{}},
	}
	for _, c := range cases {
		tr, err := tree.Parse(strings.NewReader(c.cfg))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		got := coverage.FIPSCCProperties(tr)
		src := got[k+"default-source"]
		delete(got, k+"default-source")
		if !maps.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
		if (c.want[k+"source"] == "default") != (src != "") {
			t.Errorf("%s: default-source %q", c.name, src)
		}
	}
}
