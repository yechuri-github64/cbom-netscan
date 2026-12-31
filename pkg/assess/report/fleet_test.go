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
		devs = append(devs, goldenDevice(t, rs, name))
	}
	devs = append(devs, FleetDevice{Name: "cboms/broken.cdx.json", Err: "unexpected end of JSON input"})
	empty, err := assess.Read([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	devs = append(devs, NewFleetDevice("cboms/sbom-not-cbom.cdx.json", empty, assess.Run(empty, []*rules.RuleSet{rs}, assess.Meta{})))
	return devs, rs
}

// goldenDevice assesses a golden CBOM for a fleet.
func goldenDevice(t *testing.T, rs *rules.RuleSet, name string) FleetDevice {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "golden", name+".cdx.json"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := assess.Read(data)
	if err != nil {
		t.Fatal(err)
	}
	r := assess.Run(c, []*rules.RuleSet{rs}, assess.Meta{File: name + ".cdx.json", SHA256: strings.Repeat("ab", 32), ToolVersion: "test"})
	return NewFleetDevice("cboms/"+name+".cdx.json", c, r)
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

// A verdict that rests on a firmware fact says so in both formats, with the
// table it comes from, so a reader of the summary alone can repeat it.
func TestFleetNamesFacts(t *testing.T) {
	const fact = "admin-https-tls-pq-optional"
	devs, rs := fleetDevices(t)
	recs, err := csv.NewReader(bytes.NewReader(FleetCSV(devs, rs))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	col := map[string]int{}
	for i, h := range recs[0] {
		col[h] = i
	}
	found := false
	for _, r := range recs[1:] {
		if read := r[col["key_exchange"]] != "not-read"; strings.HasPrefix(r[col["fact_table"]], "fortios-facts version ") != read {
			t.Errorf("%s: fact_table %q", r[0], r[col["fact_table"]])
		}
		if r[col["protocol"]] == "FortiOS admin HTTPS TLS 1.3" {
			found = true
			if r[col["firmware_facts"]] != fact || r[col["authentication_notes"]] != "cert-not-in-backup" {
				t.Errorf("firmware_facts %q, authentication_notes %q", r[col["firmware_facts"]], r[col["authentication_notes"]])
			}
		} else if r[col["firmware_facts"]] != "" {
			t.Errorf("%s: firmware_facts %q", r[col["protocol"]], r[col["firmware_facts"]])
		}
	}
	if !found {
		t.Fatal("no admin HTTPS TLS 1.3 row")
	}
	md := string(FleetMarkdown(devs, rs, FleetMeta{}))
	for _, want := range []string{"| Fact table | `fortios-facts` version ", "| 3 if chosen | `" + fact + "` |", "- Firmware fact `" + fact + "`: "} {
		if !strings.Contains(md, want) {
			t.Errorf("summary lacks %q", want)
		}
	}
}

// A fleet can have the firewalls of several makers. The summary names the fact
// table of each and explains the facts of both, and a row names its own.
func TestFleetOfTwoMakers(t *testing.T) {
	const forti, pan, portal = "admin-https-tls-pq-optional", "admin-https-classical-before-1212", "auth-portal-classical-before-122"
	devs, rs := fleetDevices(t)
	devs = append(devs, goldenDevice(t, rs, "panos-kyber-11.2"), goldenDevice(t, rs, "panos-mlkem-12.1"))
	recs, err := csv.NewReader(bytes.NewReader(FleetCSV(devs, rs))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	facts := map[string]int{}
	for _, r := range recs[1:] {
		device, fact, table := r[0], r[18], r[20]
		want := "fortios-facts version "
		if strings.Contains(device, "panos-") {
			want = "panos-facts version "
		}
		if r[5] != "not-read" && !strings.HasPrefix(table, want) {
			t.Errorf("%s: fact_table %q, want %s", device, table, want)
		}
		if fact != "" {
			facts[fact+" "+table[:strings.Index(table, " ")]]++
		}
	}
	if len(facts) != 3 || facts[forti+" fortios-facts"] == 0 || facts[pan+" panos-facts"] == 0 || facts[portal+" panos-facts"] == 0 {
		t.Errorf("facts of the rows: %v", facts)
	}
	md := string(FleetMarkdown(devs, rs, FleetMeta{}))
	for _, want := range []string{
		"| Fact table | `fortios-facts` version ", "| Fact table | `panos-facts` version ",
		"- Firmware fact `" + forti + "`: ", "- Firmware fact `" + pan + "`: ",
		"| cboms/panos-kyber-11.2.cdx.json | 11 | 9 | Read, may be incomplete |", "| cboms/panos-mlkem-12.1.cdx.json | 10 | 2 | Read |",
	} {
		if n := strings.Count(md, want); n != 1 {
			t.Errorf("%q is in the summary %d times, want once", want, n)
		}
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
