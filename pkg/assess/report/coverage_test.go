// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess"
	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

// cbomWithMetadata is a CBOM with no components and the given metadata
// properties, as name/value pairs.
func cbomWithMetadata(t *testing.T, props ...string) []byte {
	t.Helper()
	type prop struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	var ps []prop
	for i := 0; i+1 < len(props); i += 2 {
		ps = append(ps, prop{props[i], props[i+1]})
	}
	doc := map[string]any{
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.6",
		"serialNumber": "urn:uuid:00000000-0000-4000-8000-000000000000",
		"version":      1,
		"metadata":     map[string]any{"properties": ps},
		"components":   []any{},
	}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// assessBoth returns the Markdown and the decoded JSON report of a CBOM.
func assessBoth(t *testing.T, data []byte) (string, *assess.Report) {
	t.Helper()
	sets, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	c, err := assess.Read(data)
	if err != nil {
		t.Fatal(err)
	}
	r := assess.Run(c, sets, assess.Meta{File: "x.cdx.json", ToolVersion: "test"})
	return string(Markdown(r, sets)), r
}

// A CBOM that records no device and no sections, such as one from another
// tool or an older version, says so instead of implying full coverage.
func TestCoverageNotRecorded(t *testing.T) {
	md, r := assessBoth(t, cbomWithMetadata(t))
	if r.Device != nil {
		t.Errorf("Device = %+v, want nil", r.Device)
	}
	if r.Coverage == nil || r.Coverage.SectionsRecorded {
		t.Fatalf("Coverage = %+v, want sections not recorded", r.Coverage)
	}
	for _, want := range []string{
		"- **Device:** not recorded in the CBOM.",
		"- **In the CBOM:** 0 protocols and 0 certificates.",
		"- **Sections:** the CBOM does not record which configuration sections were\n  read, so what it leaves out is unknown.",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	for _, unwanted := range []string{"| Device |", "**Not covered:**", "**Read:**"} {
		if strings.Contains(md, unwanted) {
			t.Errorf("report has %q", unwanted)
		}
	}
}

// Sections that hold cryptography but were not read are named near the top
// and in the coverage section, so a clean report cannot pass for a full one.
func TestCoverageNotCovered(t *testing.T) {
	md, r := assessBoth(t, cbomWithMetadata(t,
		"cbom-netscan:fortios:firmware", "7.4.10",
		"cbom-netscan:fortios:model", "FGT60F",
		"cbom-netscan:fortios:sections-inventoried", "system global, vpn ssl settings",
		"cbom-netscan:fortios:sections-not-inventoried", "firewall ssl-ssh-profile, firewall vip",
		"cbom-netscan:fortios:settings-not-inventoried", "log syslogd setting",
	))
	if r.Device == nil || r.Device.Firmware != "7.4.10" || r.Device.Model != "FGT60F" || r.Device.Build != "" {
		t.Errorf("Device = %+v", r.Device)
	}
	if c := r.Coverage; !c.SectionsRecorded || len(c.SectionsNotRead) != 2 || c.SectionsNotRead[1] != "firewall vip" {
		t.Errorf("Coverage = %+v", c)
	}
	for _, want := range []string{
		"| Device | FortiOS 7.4.10 on FGT60F |",
		"- **Not covered:** the configuration also has `firewall ssl-ssh-profile` and `firewall vip`, which hold cryptography\n  this version does not read yet. Nothing in them is assessed here; see\n  Coverage.",
		"- **Read:** `system global` and `vpn ssl settings`.",
		"- **Not read:** `firewall ssl-ssh-profile` and `firewall vip`. They hold cryptography that this version does not read yet,",
		"- **Settings not assessed:** `log syslogd setting`. It has cryptographic settings, such as",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	// The warning comes before the first rule set's section.
	if strings.Index(md, "**Not covered:**") > strings.Index(md, "\n## Post-quantum") {
		t.Error("the Not covered warning is not near the top")
	}
}

// What manages a firewall can have settings for it that its configuration does
// not show. Every report says so near the top, and says nothing when the
// configuration has such settings.
func TestReportsSayWhenIncomplete(t *testing.T) {
	const by, templates = "cbom-netscan:panos:managed-by", "cbom-netscan:panos:template-settings"
	sets, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		props []string
		want  string
	}{
		{"Panorama", []string{by, "Panorama", templates, "no"}, "Panorama manages this firewall, and the configuration has no settings from a Panorama template. If there is a template for it, tunnels and settings are missing here. The output of the command show config merged has them."},
		{"Strata Cloud Manager", []string{by, "Strata Cloud Manager", templates, "no"}, "Strata Cloud Manager manages this firewall, and the configuration marks no setting as coming from there. Tunnels and settings that Strata Cloud Manager sets may be missing here."},
		{"with the settings", []string{by, "Panorama", templates, "yes"}, ""},
		{"not said", []string{by, "Panorama"}, ""},
		{"nothing manages it", nil, ""},
		{"something else", []string{by, "**evil** <b>", templates, "no"}, ""},
		{"a FortiGate", []string{"cbom-netscan:fortios:managed-by", "Panorama", "cbom-netscan:fortios:template-settings", "no"}, ""},
	} {
		markdown, r := assessBoth(t, cbomWithMetadata(t, tc.props...))
		if got := r.Coverage.Incomplete; got != tc.want {
			t.Errorf("%s: incomplete = %q, want %q", tc.name, got, tc.want)
		}
		page, err := HTML(r, sets, Backup{})
		if err != nil {
			t.Fatal(err)
		}
		_, _, headline := Headline(r)
		devs := []FleetDevice{{Name: "fw", Report: r}}
		plain := string(Text(r, sets, Backup{}))
		if got := strings.Contains(plain, noProtocols+"\nTraffic recorded today"); got != (tc.want == "") {
			t.Errorf("%s: nothing between the result and what it is about: %v", tc.name, got)
		}
		reports := map[string]string{"Markdown": markdown, "HTML": pageText(string(page)), "text": oneLine(plain), "headline": headline}
		for kind, got := range reports {
			if tc.want == "" {
				if strings.Contains(got, "incomplete") {
					t.Errorf("%s: the %s says that it may be incomplete", tc.name, kind)
				}
			} else if n := strings.Count(strings.ReplaceAll(got, "**", ""), "This report may be incomplete. "+tc.want); n != 1 {
				t.Errorf("%s: the %s gives the reason %d times, want once", tc.name, kind, n)
			}
		}
		if got := strings.HasSuffix(strings.TrimSpace(reports["text"]), "This report may be incomplete. The beginning says why."); got != (tc.want != "") {
			t.Errorf("%s: the end of the text says that it may be incomplete: %v", tc.name, got)
		}
		fleet := string(FleetMarkdown(devs, sets[0], FleetMeta{}))
		for _, s := range []string{"| fw | 0 | — | No protocol in the CBOM, may be incomplete |", "- **\"May be incomplete\"** marks a device"} {
			if got := strings.Contains(fleet, s); got != (tc.want != "") {
				t.Errorf("%s: the summary has %q: %v", tc.name, s, got)
			}
		}
	}
}

// Metadata comes from the CBOM, which may be hostile: it cannot add
// Markdown, links, HTML or table cells to the report.
func TestCoverageHostileMetadata(t *testing.T) {
	md, _ := assessBoth(t, cbomWithMetadata(t,
		"cbom-netscan:fortios:model", "FG`x`<b>|y",
		"cbom-netscan:fortios:firmware", "[7](https://evil.example)",
		"cbom-netscan:fortios:vdom-mode", "**multi**",
		"cbom-netscan:fortios:sections-not-inventoried", "a`b, <img src=x>",
	))
	for _, bad := range []string{"`x`", "[7](", "**multi**", "multi-VDOM"} {
		if strings.Contains(md, bad) {
			t.Errorf("report contains %q from the metadata", bad)
		}
	}
	// Every "<" from the metadata is escaped, so no HTML tag survives.
	for _, tag := range []string{"<b>", "<img"} {
		if n, esc := strings.Count(md, tag[:2]), strings.Count(md, "\\"+tag[:2]); n != esc {
			t.Errorf("%d of %d %q are not escaped", n-esc, n, tag[:2])
		}
	}
	for _, want := range []string{"FG\\`x\\`\\<b\\>\\|y", "a\\`b", "\\<img src=x\\>"} {
		if !strings.Contains(md, want) {
			t.Errorf("report lacks the escaped %q", want)
		}
	}
}
