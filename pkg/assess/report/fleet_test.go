// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/csv"
	"os"
	"path/filepath"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess"
	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

// fleetDevices assesses three FortiOS golden CBOMs as a fleet, with one CBOM
// that could not be read.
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
		r := assess.Run(c, []*rules.RuleSet{rs}, assess.Meta{File: name + ".cdx.json", ToolVersion: "test"})
		devs = append(devs, NewFleetDevice("cboms/"+name+".cdx.json", c, r))
	}
	devs = append(devs, FleetDevice{Name: "cboms/broken.cdx.json", Err: "unexpected end of JSON input"})
	return devs, rs
}

// The fleet summary of the golden CBOMs, in both formats.
func TestFleetGolden(t *testing.T) {
	devs, rs := fleetDevices(t)
	compare(t, filepath.Join("..", "testdata", "golden", "fleet.md"), FleetMarkdown(devs, rs, FleetMeta{ToolVersion: "test"}))
	out, err := FleetCSV(devs)
	if err != nil {
		t.Fatal(err)
	}
	compare(t, filepath.Join("..", "testdata", "golden", "fleet.csv"), out)
}

// The CSV has a row per protocol of every CBOM read, and a cell that a
// spreadsheet would run as a formula is defused.
func TestFleetCSV(t *testing.T) {
	devs, _ := fleetDevices(t)
	devs[0].Name = "=HYPERLINK(\"http://example.invalid\",\"x\")"
	out, err := FleetCSV(devs)
	if err != nil {
		t.Fatal(err)
	}
	recs, err := csv.NewReader(bytes.NewReader(out)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	want := 1
	for _, d := range devs {
		if d.Report != nil {
			want += len(d.Report.Protocols)
		}
	}
	if len(recs) != want {
		t.Fatalf("%d records, want a header and %d protocol rows", len(recs), want-1)
	}
	for i, h := range fleetCSVHeader {
		if recs[0][i] != h {
			t.Errorf("header column %d = %q, want %q", i, recs[0][i], h)
		}
	}
	if got := recs[1][0]; got != "'"+devs[0].Name {
		t.Errorf("device cell = %q, want it prefixed with an apostrophe", got)
	}
}

func TestCSVSafe(t *testing.T) {
	for in, want := range map[string]string{
		"=1+1": "'=1+1", "+1": "'+1", "-1": "'-1", "@SUM(A1)": "'@SUM(A1)",
		"\tx": "'\tx", "\rx": "'\rx", "a=1": "a=1", "": "", "FortiOS IPsec": "FortiOS IPsec",
	} {
		if got := csvSafe(in); got != want {
			t.Errorf("csvSafe(%q) = %q, want %q", in, got, want)
		}
	}
}

// Text from a CBOM cannot add markup to the Markdown summary.
func TestFleetMarkdownEscapes(t *testing.T) {
	devs, rs := fleetDevices(t)
	devs[0].Name = "x|y<script>"
	devs[3].Err = "bad `code` [link](http://example.invalid)"
	out := FleetMarkdown(devs, rs, FleetMeta{})
	for _, bad := range []string{"x|y", "<script>", "`code`", "[link]("} {
		if bytes.Contains(out, []byte(bad)) {
			t.Errorf("summary contains %q unescaped", bad)
		}
	}
}
