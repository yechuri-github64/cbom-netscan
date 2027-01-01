// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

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

// fleetRows are the protocols of the devices that were read, by device and then
// worst first: not encrypted, unknown, classical only, and so on up to
// post-quantum, since an audit of harvest-now exposure starts with what is not
// protected.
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
			return order(b.KeyExchange.Verdict) - order(a.KeyExchange.Verdict)
		})
		for _, p := range ps {
			rows = append(rows, fleetRow{d, p})
		}
	}
	return rows
}

// guaranteedCategory is the NIST category every option has, which only a
// pq or hybrid verdict promises; offeredCategory is the lowest category of
// the options that have a NIST KEM, which a peer gets only if it picks one.
func guaranteedCategory(verdict string, nist int) int {
	if verdict == rules.VerdictPQ || verdict == rules.VerdictHybrid {
		return nist
	}
	return 0
}

// ifChosenMeaning explains "if chosen" in the text of categoryText.
const ifChosenMeaning = "is that of the post-quantum options a peer may or may not pick; only Post-quantum and Hybrid promise their category."

// categoryText is the NIST category a key exchange verdict promises, the one
// of options a peer may pick ("if chosen"), or "" when there is none.
func categoryText(verdict string, nist int) string {
	switch {
	case guaranteedCategory(verdict, nist) > 0:
		return strconv.Itoa(nist)
	case nist > 0:
		return strconv.Itoa(nist) + " if chosen"
	}
	return ""
}

// categoryCell is categoryText as a table cell, with a dash for none.
func categoryCell(verdict string, nist int) string {
	if s := categoryText(verdict, nist); s != "" {
		return s
	}
	return "—"
}

// fleetCSVHeader names the CSV columns. nist_category is the category every
// option a peer can choose has (pq and hybrid only), so a filter on it does
// not count a protocol whose post-quantum options are optional;
// nist_category_offered is the lowest category among the options that have
// a NIST KEM. firmware_facts are the facts of fact_table a key exchange
// verdict rests on. A device that was not read, or that has no protocol, has
// one row with key_exchange "not-read" or "no-protocols". New columns go at
// the end, so what reads the file by position keeps working.
var fleetCSVHeader = []string{
	"device", "protocol", "scope", "type", "version",
	"key_exchange", "key_exchange_label", "nist_category", "nist_category_offered", "notes", "from_phase1", "key_exchange_reason",
	"authentication", "authentication_label", "authentication_reason", "config_lines",
	"cbom_sha256", "rule_set", "firmware_facts", "authentication_notes", "fact_table",
}

// FleetCSV writes a fleet summary as CSV (RFC 4180: every field quoted,
// CRLF line ends), one row per protocol of every device, and one row for a
// device that was not read or has no protocol. Verdicts and notes are the
// rule set's IDs, with the labels next to them.
func FleetCSV(devs []FleetDevice, rs *rules.RuleSet) []byte {
	var b bytes.Buffer
	write := func(rec []string) {
		for i, f := range rec {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`"` + strings.ReplaceAll(csvSafe(f), `"`, `""`) + `"`)
		}
		b.WriteString("\r\n")
	}
	write(fleetCSVHeader)
	ruleSet := fmt.Sprintf("%s version %d (%s)", rs.ID, rs.Version, rs.Date)
	rows := fleetRows(devs)
	for i := range devs {
		d := &devs[i]
		switch {
		case d.Report == nil:
			write(deviceRecord(d, "not-read", "Not read", d.Err, ruleSet))
			continue
		case len(d.Report.Protocols) == 0:
			write(deviceRecord(d, "no-protocols", "No protocols", "the CBOM records no protocol", ruleSet))
			continue
		}
		for _, r := range rows {
			if r.dev != d {
				continue
			}
			p := r.p
			var lines []string
			if p.Lines != nil {
				lines = append(lines, sheet.span(p.Lines))
			}
			for _, profile := range p.Profiles {
				lines = append(lines, sheet.profile(profile))
			}
			if p.Defaults != "" {
				lines = append(lines, "defaults "+p.Defaults)
			}
			write([]string{
				d.Name, p.Name, d.Scopes[p.BOMRef], p.Type, p.Version,
				p.KeyExchange.Verdict, p.KeyExchange.Label, category(guaranteedCategory(p.KeyExchange.Verdict, p.KeyExchange.NISTCategory)), category(p.KeyExchange.NISTCategory),
				strings.Join(p.KeyExchange.Notes, " "), strings.Join(p.Phase1s(), " or "), p.KeyExchange.Reason,
				p.Authentication.Verdict, p.Authentication.Label, p.Authentication.Reason, strings.Join(lines, "; "),
				d.Report.CBOM.SHA256, ruleSet,
				strings.Join(p.KeyExchange.Facts, " "), strings.Join(p.Authentication.Notes, " "), factTable(d.Report),
			})
		}
	}
	return b.Bytes()
}

// deviceRecord is the one CSV row of a device without protocols.
func deviceRecord(d *FleetDevice, verdict, label, reason, ruleSet string) []string {
	rec := make([]string, len(fleetCSVHeader))
	set := func(column, value string) { rec[slices.Index(fleetCSVHeader, column)] = value }
	set("device", d.Name)
	set("key_exchange", verdict)
	set("key_exchange_label", label)
	set("key_exchange_reason", reason)
	set("rule_set", ruleSet)
	if d.Report != nil {
		set("cbom_sha256", d.Report.CBOM.SHA256)
		set("fact_table", factTable(d.Report))
	}
	return rec
}

// factTable names the fact table a report consulted, such as "fortios-facts
// version 1 (2026-12-26)", or "" when it consulted none.
func factTable(r *assess.Report) string {
	if r.FactTable == nil {
		return ""
	}
	return fmt.Sprintf("%s version %d (%s)", r.FactTable.ID, r.FactTable.Version, r.FactTable.Date)
}

func category(c int) string {
	if c == 0 {
		return ""
	}
	return strconv.Itoa(c)
}

// csvSafe makes a CSV field safe to open in a spreadsheet and to print on a
// terminal. Characters that are not printable (controls, tabs, newlines,
// escape sequences, bidirectional overrides) and invalid UTF-8 are written
// as Go escapes such as \t or \x1b. A field whose first character after
// leading spaces is "=", "+", "-" or "@", or their full-width forms, gets a
// leading apostrophe, as OWASP advises against CSV injection; with every
// field quoted, a ";" or "," inside a field cannot start a new cell either.
// Device and protocol names come from files, so they are not trusted.
func csvSafe(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case unicode.IsPrint(r):
			b.WriteRune(r)
		default:
			q := strconv.QuoteRuneToASCII(r)
			b.WriteString(q[1 : len(q)-1])
		}
		i += size
	}
	out := b.String()
	if r, _ := utf8.DecodeRuneInString(strings.TrimLeft(out, " ")); strings.ContainsRune("=+-@＝＋－＠", r) {
		return "'" + out
	}
	return out
}

// FleetMarkdown writes a fleet summary as Markdown: what was assessed, every
// device with its protocol count, the totals by protocol type and key
// exchange verdict, a row per protocol (worst first), and what the verdicts
// and notes mean.
func FleetMarkdown(devs []FleetDevice, rs *rules.RuleSet, m FleetMeta) []byte {
	var b bytes.Buffer
	fleetHeader(&b, devs, rs, m)
	rows := fleetRows(devs)
	var all []assess.ProtocolResult
	for _, r := range rows {
		all = append(all, r.p)
	}
	if len(all) == 0 {
		b.WriteString("**No protocols.**\n\n")
	} else {
		fmt.Fprintf(&b, "**%s**\n\n", summary(all))
	}
	fleetDeviceTable(&b, devs)
	if len(all) > 0 {
		fleetTotals(&b, all, rs.PQC)
		fleetProtocolTable(&b, rows)
	}
	fleetMeanings(&b, all, rs.PQC)
	return b.Bytes()
}

// fleetHeader writes the title, what was assessed, and how to read the
// summary.
func fleetHeader(b *bytes.Buffer, devs []FleetDevice, rs *rules.RuleSet, m FleetMeta) {
	var read, notRead int
	for _, dev := range devs {
		if dev.Report == nil {
			notRead++
		} else {
			read++
		}
	}
	b.WriteString("# Fleet summary: post-quantum key exchange\n\n")
	b.WriteString("| | |\n|---|---|\n")
	cboms := fmt.Sprintf("%d read", read)
	if notRead > 0 {
		cboms += fmt.Sprintf(", %d not read", notRead)
	}
	fmt.Fprintf(b, "| CBOMs | %s |\n", cboms)
	fmt.Fprintf(b, "| Rule set | `%s` version %d (%s), SHA-256 `%s` |\n", idOnly(rs.ID), rs.Version, text(rs.Date), hexOnly(rs.SHA256))
	// Every report about the same operating system consults the same table.
	tables := map[string]bool{}
	for _, dev := range devs {
		if dev.Report == nil || dev.Report.FactTable == nil || tables[dev.Report.FactTable.ID] {
			continue
		}
		ft := dev.Report.FactTable
		tables[ft.ID] = true
		fmt.Fprintf(b, "| Fact table | `%s` version %d (%s), SHA-256 `%s` |\n", idOnly(ft.ID), ft.Version, text(ft.Date), hexOnly(ft.SHA256))
	}
	tool := "cbom-netscan"
	if m.ToolVersion != "" {
		tool += " " + text(m.ToolVersion)
	}
	fmt.Fprintf(b, "| Tool | %s |\n", tool)
	if m.AssessedAt != "" {
		fmt.Fprintf(b, "| Assessed | %s |\n", text(m.AssessedAt))
	}
	b.WriteString("\n## How to read it\n\n")
	b.WriteString("- **Each row is one protocol of one device** as its configuration records it, not what a peer negotiates. A phase 2 that always encrypts takes its phase 1's verdict, so a tunnel with several phase 2s appears once per phase 2 as well.\n")
	b.WriteString("- **It is not a compliance verdict.** It applies the `pqc` rule set and nothing more. The report of each device (`cbom-netscan assess`) gives the key exchange options, the sources of the rules, and the classical findings.\n")
	b.WriteString("- **A NIST category with \"if chosen\"** " + ifChosenMeaning + "\n")
	b.WriteString("- **Treat it as confidential**, like the CBOMs: it lists a fleet's weak spots.\n")
	if slices.ContainsFunc(devs, mayLack) {
		b.WriteString("- **\"May be incomplete\"** marks a device that something else manages, such as Panorama, and whose configuration has no settings from there. The report of the device says more.\n")
	}
	b.WriteString("\n")
}

// mayLack reports whether the configuration of a device may lack settings that
// the device has.
func mayLack(dev FleetDevice) bool {
	return dev.Report != nil && dev.Report.Coverage != nil && dev.Report.Coverage.Incomplete != ""
}

// fleetDeviceTable lists every device, so that none is missing from the
// summary unseen.
func fleetDeviceTable(b *bytes.Buffer, devs []FleetDevice) {
	b.WriteString("## Devices\n\n| Device | Protocols | Classical only, unknown or without encryption | Status |\n|---|---|---|---|\n")
	for _, dev := range devs {
		note := ""
		if mayLack(dev) {
			note = ", may be incomplete"
		}
		switch {
		case dev.Report == nil:
			fmt.Fprintf(b, "| %s | — | — | Not read: %s |\n", text(dev.Name), text(dev.Err))
		case len(dev.Report.Protocols) == 0:
			fmt.Fprintf(b, "| %s | 0 | — | No protocol in the CBOM%s |\n", text(dev.Name), note)
		default:
			weak := 0
			for _, p := range dev.Report.Protocols {
				if v := p.KeyExchange.Verdict; v == rules.VerdictClassical || v == rules.VerdictUnknown || rules.InClear(v) {
					weak++
				}
			}
			fmt.Fprintf(b, "| %s | %d | %d | Read%s |\n", text(dev.Name), len(dev.Report.Protocols), weak, note)
		}
	}
	b.WriteString("\n")
}

// fleetTotals writes the protocol counts by type and key exchange verdict:
// the known types in their order, then any other type as first seen.
func fleetTotals(b *bytes.Buffer, all []assess.ProtocolResult, d *rules.PQCData) {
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
	b.WriteString("## Totals\n\n| Protocol | All |")
	for _, v := range d.KeyExchange {
		fmt.Fprintf(b, " %s |", plain(v.Label))
	}
	b.WriteString("\n|---|---|")
	for range d.KeyExchange {
		b.WriteString("---|")
	}
	b.WriteString("\n")
	total := map[string]int{}
	for _, k := range kinds {
		if counts[k] == nil {
			continue
		}
		fmt.Fprintf(b, "| %s | %d |", text(kindName(k)), counts[k][""])
		for _, v := range d.KeyExchange {
			fmt.Fprintf(b, " %d |", counts[k][v.ID])
			total[v.ID] += counts[k][v.ID]
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(b, "| **All** | **%d** |", len(all))
	for _, v := range d.KeyExchange {
		fmt.Fprintf(b, " **%d** |", total[v.ID])
	}
	b.WriteString("\n\n")
}

// fleetProtocolTable writes a row per protocol, worst first.
func fleetProtocolTable(b *bytes.Buffer, rows []fleetRow) {
	b.WriteString("## Protocols, worst first\n\n")
	b.WriteString("| Device | Protocol | Scope | Key exchange | NIST category | Notes | Authentication | Config lines |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|\n")
	for _, r := range rows {
		p := r.p
		scope := "—"
		if s := r.dev.Scopes[p.BOMRef]; s != "" {
			scope = text(s)
		}
		auth := plain(p.Authentication.Label)
		if p.FromPhase1 != "" {
			auth += ", from phase 1"
		}
		if len(p.Authentication.Notes) > 0 {
			auth += " (" + fleetNotes(p.Authentication.Notes) + ")"
		}
		fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s | %s | %s |\n", text(r.dev.Name), text(p.Name), scope,
			fleetVerdict(p), categoryCell(p.KeyExchange.Verdict, p.KeyExchange.NISTCategory), fleetNotes(append(slices.Clone(p.KeyExchange.Notes), p.KeyExchange.Facts...)), auth, md.lines(p))
	}
	b.WriteString("\n")
}

// fleetVerdict is a protocol's key exchange label, a phase 2's phase 1, and the
// reason for an unknown verdict.
func fleetVerdict(p assess.ProtocolResult) string {
	verdict := plain(p.KeyExchange.Label) + ofPhase1(p.KeyExchange.Verdict, md.join(p.Phase1s(), " or "))
	if p.KeyExchange.Verdict == rules.VerdictUnknown && p.KeyExchange.Reason != "" {
		verdict += " (" + text(p.KeyExchange.Reason) + ")"
	}
	return verdict
}

// fleetNotes is note and firmware fact IDs as code, or a dash.
func fleetNotes(ids []string) string {
	if len(ids) == 0 {
		return "—"
	}
	var notes []string
	for _, n := range ids {
		notes = append(notes, "`"+idOnly(n)+"`")
	}
	return strings.Join(notes, ", ")
}

// fleetMeanings writes what the key exchange verdicts, the notes and
// firmware facts that appear, and the authentication verdicts mean.
func fleetMeanings(b *bytes.Buffer, all []assess.ProtocolResult, d *rules.PQCData) {
	b.WriteString("## What the verdicts mean\n\n")
	for _, v := range d.KeyExchange {
		fmt.Fprintf(b, "- **%s**: %s\n", plain(v.Label), plain(v.Meaning))
	}
	var used, facts []string
	for _, p := range all {
		for _, id := range p.KeyExchange.Facts {
			if !slices.Contains(facts, id) {
				facts = append(facts, id)
			}
		}
		for _, n := range append(slices.Clone(p.KeyExchange.Notes), p.Authentication.Notes...) {
			if !slices.Contains(used, n) {
				used = append(used, n)
			}
		}
	}
	if len(used) > 0 {
		b.WriteString("\nNotes:\n\n")
		for _, n := range d.Notes {
			if slices.Contains(used, n.ID) {
				fmt.Fprintf(b, "- `%s`: %s\n", idOnly(n.ID), plain(n.Text))
			}
		}
	}
	if len(facts) > 0 {
		slices.Sort(facts)
		b.WriteString("\nFirmware facts, for what a backup does not show:\n\n")
		for _, id := range facts {
			fmt.Fprintf(b, "- %s\n", factText(id))
		}
	}
	b.WriteString("\nAuthentication:\n\n")
	for _, v := range d.Authentication {
		fmt.Fprintf(b, "- **%s**: %s\n", plain(v.Label), plain(v.Meaning))
	}
}
