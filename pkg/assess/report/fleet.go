// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess"
	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

// scopeProperty is where the FortiOS extractor records a protocol's VDOM
// ("vdom root") or "global".
const scopeProperty = "cbom-netscan:fortios:scope"

// FleetDevice is one CBOM of a fleet summary, usually one device.
type FleetDevice struct {
	// Name identifies the device: the CBOM's path as given.
	Name string
	// Report is the CBOM's pqc assessment; nil if the CBOM was not read.
	Report *assess.Report
	// Scopes maps a protocol's bom-ref to its scope, such as "vdom root",
	// where the CBOM records one.
	Scopes map[string]string
	// Err says why the CBOM was not read.
	Err string
}

// NewFleetDevice makes the fleet entry for a CBOM and its assessment.
func NewFleetDevice(name string, c *assess.CBOM, r *assess.Report) FleetDevice {
	d := FleetDevice{Name: name, Report: r, Scopes: map[string]string{}}
	for _, p := range r.Protocols {
		if comp := c.Get(p.BOMRef); comp != nil && comp.Properties[scopeProperty] != "" {
			d.Scopes[p.BOMRef] = comp.Properties[scopeProperty]
		}
	}
	return d
}

// FleetMeta is what a fleet summary records about its run.
type FleetMeta struct {
	ToolVersion string
	AssessedAt  string
}

// protocolKinds orders and names the protocol types in the totals.
var protocolKinds = []struct{ typ, name string }{
	{"ike", "IPsec phase 1 (IKE)"},
	{"ipsec", "IPsec phase 2"},
	{"tls", "TLS"},
	{"ssh", "SSH"},
}

func kindName(typ string) string {
	for _, k := range protocolKinds {
		if k.typ == typ {
			return k.name
		}
	}
	return typ
}

type fleetRow struct {
	dev *FleetDevice
	p   assess.ProtocolResult
}

// fleetRows are the protocols of the devices that were read, by device and
// then in the order of the key exchange verdicts, best first.
func fleetRows(devs []FleetDevice) []fleetRow {
	order := func(v string) int { return slices.Index(rules.KeyExchangeVerdicts, v) }
	var rows []fleetRow
	for i := range devs {
		d := &devs[i]
		if d.Report == nil {
			continue
		}
		ps := slices.Clone(d.Report.Protocols)
		slices.SortStableFunc(ps, func(a, b assess.ProtocolResult) int {
			return order(a.KeyExchange.Verdict) - order(b.KeyExchange.Verdict)
		})
		for _, p := range ps {
			rows = append(rows, fleetRow{d, p})
		}
	}
	return rows
}

// fleetCSVHeader names the CSV columns.
var fleetCSVHeader = []string{
	"device", "protocol", "scope", "type", "version",
	"key_exchange", "key_exchange_label", "nist_category", "notes", "from_phase1", "key_exchange_reason",
	"authentication", "authentication_label", "authentication_reason", "config_lines",
}

// FleetCSV writes a fleet summary as CSV (RFC 4180), one row per protocol
// of every device that was read. Verdicts and notes are the rule set's IDs,
// with the labels next to them.
func FleetCSV(devs []FleetDevice) ([]byte, error) {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	if err := w.Write(fleetCSVHeader); err != nil {
		return nil, err
	}
	for _, r := range fleetRows(devs) {
		p := r.p
		cat := ""
		if p.KeyExchange.NISTCategory > 0 {
			cat = strconv.Itoa(p.KeyExchange.NISTCategory)
		}
		lines := ""
		switch {
		case p.Lines != nil && p.Lines.First == p.Lines.Last:
			lines = strconv.Itoa(p.Lines.First)
		case p.Lines != nil:
			lines = fmt.Sprintf("%d to %d", p.Lines.First, p.Lines.Last)
		case p.Defaults != "":
			lines = "defaults " + p.Defaults
		}
		rec := []string{
			r.dev.Name, p.Name, r.dev.Scopes[p.BOMRef], p.Type, p.Version,
			p.KeyExchange.Verdict, p.KeyExchange.Label, cat, strings.Join(p.KeyExchange.Notes, " "), p.FromPhase1, p.KeyExchange.Reason,
			p.Authentication.Verdict, p.Authentication.Label, p.Authentication.Reason, lines,
		}
		for i := range rec {
			rec[i] = csvSafe(rec[i])
		}
		if err := w.Write(rec); err != nil {
			return nil, err
		}
	}
	w.Flush()
	return b.Bytes(), w.Error()
}

// csvSafe keeps a spreadsheet from running a cell as a formula: a cell that
// starts with "=", "+", "-", "@", a tab or a carriage return gets a leading
// apostrophe, as OWASP advises against CSV injection. Device and protocol
// names come from files, so they are not trusted.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// FleetMarkdown writes a fleet summary as Markdown: what was assessed, the
// totals by protocol type and key exchange verdict, a row per protocol, the
// CBOMs that were not read, and what the verdicts and notes mean.
func FleetMarkdown(devs []FleetDevice, rs *rules.RuleSet, m FleetMeta) []byte {
	var b bytes.Buffer
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	d := rs.PQC

	var read, notRead int
	for _, dev := range devs {
		if dev.Report == nil {
			notRead++
		} else {
			read++
		}
	}
	w("# Fleet summary: post-quantum key exchange\n\n")
	w("| | |\n|---|---|\n")
	cboms := fmt.Sprintf("%d read", read)
	if notRead > 0 {
		cboms += fmt.Sprintf(", %d not read (listed below)", notRead)
	}
	w("| CBOMs | %s |\n", cboms)
	w("| Rule set | `%s` version %d (%s), SHA-256 `%s` |\n", idOnly(rs.ID), rs.Version, text(rs.Date), hexOnly(rs.SHA256))
	tool := "cbom-netscan"
	if m.ToolVersion != "" {
		tool += " " + text(m.ToolVersion)
	}
	w("| Tool | %s |\n", tool)
	if m.AssessedAt != "" {
		w("| Assessed | %s |\n", text(m.AssessedAt))
	}
	w("\n## How to read it\n\n")
	w("- **Each row is one protocol of one device** as its configuration records it, not what a peer negotiates.\n")
	w("- **It is not a compliance verdict.** It applies the `pqc` rule set and nothing more. The report of each device (`cbom-netscan assess`) gives the key exchange options, the sources of the rules, and the classical findings.\n")
	w("- **Treat it as confidential**, like the CBOMs: it lists a fleet's weak spots.\n\n")

	rows := fleetRows(devs)
	var all []assess.ProtocolResult
	for _, r := range rows {
		all = append(all, r.p)
	}
	if len(all) == 0 {
		w("**No protocols.**\n\n")
	} else {
		w("**%s**\n\n", summary(all))
	}

	// Totals by protocol type and verdict.
	counts := map[string]map[string]int{}
	var kinds []string
	for _, k := range protocolKinds {
		kinds = append(kinds, k.typ)
	}
	for _, p := range all {
		if !slices.Contains(kinds, p.Type) {
			kinds = append(kinds, p.Type)
		}
		if counts[p.Type] == nil {
			counts[p.Type] = map[string]int{}
		}
		counts[p.Type][p.KeyExchange.Verdict]++
		counts[p.Type][""]++
	}
	if len(all) > 0 {
		w("## Totals\n\n| Protocol | All |")
		for _, v := range d.KeyExchange {
			w(" %s |", plain(v.Label))
		}
		w("\n|---|---|")
		for range d.KeyExchange {
			w("---|")
		}
		w("\n")
		total := map[string]int{}
		for _, k := range kinds {
			if counts[k] == nil {
				continue
			}
			w("| %s | %d |", text(kindName(k)), counts[k][""])
			for _, v := range d.KeyExchange {
				w(" %d |", counts[k][v.ID])
				total[v.ID] += counts[k][v.ID]
			}
			w("\n")
		}
		w("| **All** | **%d** |", len(all))
		for _, v := range d.KeyExchange {
			w(" **%d** |", total[v.ID])
		}
		w("\n\n")

		w("## Protocols\n\n")
		w("| Device | Protocol | Scope | Key exchange | NIST category | Notes | Authentication | Config lines |\n")
		w("|---|---|---|---|---|---|---|---|\n")
		for _, r := range rows {
			p := r.p
			verdict := plain(p.KeyExchange.Label)
			if p.FromPhase1 != "" {
				verdict += ", from phase 1 " + text(p.FromPhase1)
			}
			if p.KeyExchange.Verdict == "unknown" && p.KeyExchange.Reason != "" {
				verdict += " (" + text(p.KeyExchange.Reason) + ")"
			}
			cat := "—"
			if p.KeyExchange.NISTCategory > 0 {
				cat = strconv.Itoa(p.KeyExchange.NISTCategory)
			}
			var notes []string
			for _, n := range p.KeyExchange.Notes {
				notes = append(notes, "`"+idOnly(n)+"`")
			}
			noteText := "—"
			if len(notes) > 0 {
				noteText = strings.Join(notes, ", ")
			}
			scope := "—"
			if s := r.dev.Scopes[p.BOMRef]; s != "" {
				scope = text(s)
			}
			auth := plain(p.Authentication.Label)
			if p.FromPhase1 != "" || p.Type == "ipsec" {
				auth += ", from phase 1"
			}
			w("| %s | %s | %s | %s | %s | %s | %s | %s |\n", text(r.dev.Name), text(p.Name), scope, verdict, cat, noteText, auth, linesText(p))
		}
		w("\n")
	}

	if notRead > 0 {
		w("## Not read\n\n")
		for _, dev := range devs {
			if dev.Report == nil {
				w("- %s: %s\n", text(dev.Name), text(dev.Err))
			}
		}
		w("\n")
	}

	w("## What the verdicts mean\n\n")
	for _, v := range d.KeyExchange {
		w("- **%s**: %s\n", plain(v.Label), plain(v.Meaning))
	}
	var used []string
	for _, p := range all {
		for _, n := range p.KeyExchange.Notes {
			if !slices.Contains(used, n) {
				used = append(used, n)
			}
		}
	}
	if len(used) > 0 {
		w("\nNotes:\n\n")
		for _, n := range d.Notes {
			if slices.Contains(used, n.ID) {
				w("- `%s`: %s\n", idOnly(n.ID), plain(n.Text))
			}
		}
	}
	w("\nAuthentication:\n\n")
	for _, v := range d.Authentication {
		w("- **%s**: %s\n", plain(v.Label), plain(v.Meaning))
	}
	return b.Bytes()
}
