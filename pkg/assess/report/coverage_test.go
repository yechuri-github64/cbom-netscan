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
