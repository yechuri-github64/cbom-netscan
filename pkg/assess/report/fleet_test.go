// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/csv"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess"
	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

// fleetDevices assesses three FortiOS golden CBOMs as a fleet, with one CBOM
// that could not be read and one that has no protocol.
func fleetDevices(t *testing.T) ([]FleetDevice, *rules.RuleSet) {
	t.Helper()
	rs, err := rules.Get("pqc")
	if err != nil {
		t.Fatal(err)
	}
	var devs []FleetDevice
	for _, name := range []string{"fortios-certs-sslvpn-7.6", "fortios-ipsec-multivdom-7.6", "fortios-fgvm-multivdom-7.6"} {
		data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "golden", name+".cdx.json"))
		if err != nil {
			t.Fatal(err)
		}
		c, err := assess.Read(data)
		if err != nil {
			t.Fatal(err)
		}
		r := assess.Run(c, []*rules.RuleSet{rs}, assess.Meta{File: name + ".cdx.json", SHA256: strings.Repeat("ab", 32), ToolVersion: "test"})
		devs = append(devs, NewFleetDevice("cboms/"+name+".cdx.json", c, r))
	}
	devs = append(devs, FleetDevice{Name: "cboms/broken.cdx.json", Err: "unexpected end of JSON input"})
	empty, err := assess.Read([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	devs = append(devs, NewFleetDevice("cboms/sbom-not-cbom.cdx.json", empty, assess.Run(empty, []*rules.RuleSet{rs}, assess.Meta{})))
	return devs, rs
}

// The fleet summary of the golden CBOMs, in both formats.
func TestFleetGolden(t *testing.T) {
	devs, rs := fleetDevices(t)
	compare(t, filepath.Join("..", "testdata", "golden", "fleet.md"), FleetMarkdown(devs, rs, FleetMeta{ToolVersion: "test"}))
	compare(t, filepath.Join("..", "testdata", "golden", "fleet.csv"), FleetCSV(devs, rs))
}

// The CSV has a row per protocol of every CBOM read and one for each device
// that was not read or has no protocol; every device appears; a cell that a
// spreadsheet would run as a formula is defused; a pq-optional row has no
// guaranteed category.
func TestFleetCSV(t *testing.T) {
	devs, rs := fleetDevices(t)
	devs[0].Name = "=HYPERLINK(\"http://example.invalid\",\"x\")"
	out := FleetCSV(devs, rs)
	if !bytes.HasSuffix(out, []byte("\r\n")) || !bytes.HasPrefix(out, []byte(`"device","protocol",`)) {
		t.Errorf("not quoted CSV with CRLF line ends: %q", out[:60])
	}
	recs, err := csv.NewReader(bytes.NewReader(out)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	want := 1
	for _, d := range devs {
		if d.Report != nil && len(d.Report.Protocols) > 0 {
			want += len(d.Report.Protocols)
		} else {
			want++
		}
	}
	if len(recs) != want {
		t.Fatalf("%d records, want %d", len(recs), want)
	}
	for i, h := range fleetCSVHeader {
		if recs[0][i] != h {
			t.Errorf("header column %d = %q, want %q", i, recs[0][i], h)
		}
	}
	verdicts := map[string]string{}
	for _, r := range recs[1:] {
		verdicts[r[0]] = r[5]
		if r[1] == "FortiOS SSL VPN TLS 1.3" && (r[5] != "pq-optional" || r[7] != "" || r[8] != "3") {
			t.Errorf("SSL VPN row: verdict %s, nist_category %q, offered %q; want pq-optional, empty, 3", r[5], r[7], r[8])
		}
	}
	if verdicts["cboms/broken.cdx.json"] != "not-read" || verdicts["cboms/sbom-not-cbom.cdx.json"] != "no-protocols" {
		t.Errorf("device rows = %v, want not-read and no-protocols rows", verdicts)
	}
	if _, ok := verdicts["'"+devs[0].Name]; !ok {
		t.Errorf("the formula device name is not prefixed with an apostrophe: %v", verdicts)
	}
}

func TestCSVSafe(t *testing.T) {
	for in, want := range map[string]string{
		"=1+1": "'=1+1", "+1": "'+1", "-1": "'-1", "@SUM(A1)": "'@SUM(A1)",
		"  =1": "'  =1", "＝1": "'＝1", "＠x": "'＠x", "－1": "'－1", "＋1": "'＋1",
		"\t=1": `\t=1`, "\r=1": `\r=1`, "a\nb": `a\nb`, "\x1b[31mred": `\x1b[31mred`, "bad\xffbyte": `bad\xffbyte`,
		"a=1": "a=1", "": "", "FortiOS IPsec": "FortiOS IPsec", "x;=cmd|'/c calc'!A1": "x;=cmd|'/c calc'!A1",
	} {
		if got := csvSafe(in); got != want {
			t.Errorf("csvSafe(%q) = %q, want %q", in, got, want)
		}
	}
}

// Text from a CBOM cannot add markup, cells, lines or links to the Markdown
// summary.
func TestFleetMarkdownEscapes(t *testing.T) {
	devs, rs := fleetDevices(t)
	devs[0].Name = "x|y<script>"
	devs[3].Err = "bad `code` [link](http://example.invalid)"
	p := &devs[0].Report.Protocols[0]
	p.Name = "proto\n| injected | row https://example.invalid www.example.invalid"
	devs[0].Scopes[p.BOMRef] = "*scope*"
	out := FleetMarkdown(devs, rs, FleetMeta{})
	for _, bad := range []string{"x|y", "<script>", "`code`", "[link](", "\n| injected", "https://example", "www.example", "*scope*"} {
		if bytes.Contains(out, []byte(bad)) {
			t.Errorf("summary contains %q unescaped", bad)
		}
	}
	for _, want := range []string{"| cboms/broken.cdx.json | — | — | Not read:", "| cboms/sbom-not-cbom.cdx.json | 0 | — | No protocol in the CBOM |", "3 if chosen"} {
		if !bytes.Contains(out, []byte(want)) {
			t.Errorf("summary lacks %q", want)
		}
	}
}
