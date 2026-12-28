// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess"
)

// DiffJSON returns a comparison as indented JSON with a final newline.
func DiffJSON(d *assess.Diff) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(d); err != nil {
		return nil, err
	}
	return printable(buf.Bytes()), nil
}

// DiffMarkdown writes a comparison of two CBOMs for reading: the two CBOMs,
// the post-quantum summary before and after, the protocols whose results
// changed, and the components added, removed and changed.
func DiffMarkdown(d *assess.Diff) []byte {
	var b bytes.Buffer
	diffHeader(&b, d)
	diffVerdicts(&b, d.Verdicts)
	diffComponents(&b, "Added", d.Added)
	diffComponents(&b, "Removed", d.Removed)
	diffChanged(&b, d.Changed)
	b.WriteString("## How to read it\n\n")
	b.WriteString("- **Components are matched by bom-ref**, which cbom-netscan derives from a component's type and name since version 0.3.0, so a renamed component shows as removed and added.\n")
	b.WriteString("- **Compared fields:** name, asset type, OID, primitive, parameter set, mode, NIST quantum level, protocol type and version, references and IKEv2 transforms (as sorted names), dependencies, a certificate's key, signature algorithm, subject, issuer, validity and format, related material's type, algorithm, size and state, and every property.\n")
	b.WriteString("- **Not compared:** configuration line numbers, which move when unrelated lines change; the sources of firmware defaults; evidence; the order of references.\n")
	b.WriteString("- **A protocol's result** counts as changed when its key exchange or authentication verdict, either NIST category, its notes, its PPK, the reason for an unknown verdict, or the phase 1 it takes its verdict from changes. `cbom-netscan assess` explains the verdicts for each CBOM.\n")
	b.WriteString("- **Treat it as confidential**, like the CBOMs.\n")
	return b.Bytes()
}

// diffHeader writes the title, the table of the two CBOMs, the post-quantum
// summary before and after, and the warnings.
func diffHeader(b *bytes.Buffer, d *assess.Diff) {
	o, n := d.Old, d.New
	fmt.Fprintf(b, "# CBOM comparison: %s (old) and %s (new)\n\n", text(o.CBOM.File), text(n.CBOM.File))
	b.WriteString("| | Old | New |\n|---|---|---|\n")
	fmt.Fprintf(b, "| CBOM | %s | %s |\n", text(o.CBOM.File), text(n.CBOM.File))
	fmt.Fprintf(b, "| SHA-256 | %s | %s |\n", shaCell(o.CBOM.SHA256), shaCell(n.CBOM.SHA256))
	fmt.Fprintf(b, "| Made | %s | %s |\n", madeCell(o), madeCell(n))
	fmt.Fprintf(b, "| Components | %d | %d |\n", o.Components, n.Components)
	fmt.Fprintf(b, "| Rule set | `%s` version %d (%s) | the same |\n", idOnly(d.RuleSet.ID), d.RuleSet.Version, text(d.RuleSet.Date))
	tool := "cbom-netscan"
	if d.Tool.Version != "" {
		tool += " " + text(d.Tool.Version)
	}
	fmt.Fprintf(b, "| Tool | %s | |\n\n", tool)

	fmt.Fprintf(b, "**Before:** %s\n\n", summary(o.Protocols))
	fmt.Fprintf(b, "**After:** %s\n\n", summary(n.Protocols))

	for _, wr := range d.Warnings {
		fmt.Fprintf(b, "> **Warning** (`%s`): %s\n\n", idOnly(wr.Code), text(wr.Message))
	}
}

// shaCell is a CBOM's SHA-256 as code, or a dash.
func shaCell(s string) string {
	if h := hexOnly(s); h != "" {
		return "`" + h + "`"
	}
	return "—"
}

// madeCell is when and by what a CBOM was made, or a dash.
func madeCell(s assess.Side) string {
	m := text(s.CBOM.Timestamp)
	if s.CBOM.Generator != "" {
		m = strings.TrimSpace(m + " by " + text(s.CBOM.Generator))
	}
	if m == "" {
		return "—"
	}
	return m
}

// diffVerdicts writes the protocols whose results changed, old → new.
func diffVerdicts(b *bytes.Buffer, vs []assess.VerdictChange) {
	b.WriteString("## Verdict changes (`pqc`)\n\n")
	if len(vs) == 0 {
		b.WriteString("No protocol's result changed.\n\n")
		return
	}
	b.WriteString("| Protocol | Key exchange | Notes | Authentication |\n|---|---|---|---|\n")
	for _, v := range vs {
		fmt.Fprintf(b, "| %s | %s | %s | %s |\n", text(v.Name),
			arrowCell(verdictKex(v.Old), verdictKex(v.New)),
			arrowCell(verdictNotes(v.Old), verdictNotes(v.New)),
			arrowCell(verdictAuth(v.Old), verdictAuth(v.New)))
	}
	b.WriteString("\n")
}

// notInCBOM is the cell of a protocol that is only in the other CBOM.
const notInCBOM = "not in this CBOM"

// verdictKex is a key exchange result: label, category, PPK, the phase 1
// it comes from, and the reason for an unknown verdict.
func verdictKex(v *assess.VerdictDetail) string {
	if v == nil {
		return notInCBOM
	}
	s := plain(v.KeyExchangeLabel)
	if cat := categoryText(v.KeyExchange, v.NISTCategory); cat != "" {
		s += ", category " + cat
	}
	switch v.PPK {
	case "required", "optional":
		s += ", PPK " + v.PPK
	case "not-applied":
		s += ", PPK not applied"
	}
	if v.FromPhase1 != "" {
		s += ", from phase 1 " + text(v.FromPhase1)
	}
	if v.Reason != "" {
		s += " (" + text(v.Reason) + ")"
	}
	return s
}

// verdictNotes is a result's note IDs as code, or "none".
func verdictNotes(v *assess.VerdictDetail) string {
	if v == nil {
		return notInCBOM
	}
	if len(v.Notes) == 0 {
		return "none"
	}
	var ns []string
	for _, x := range v.Notes {
		ns = append(ns, "`"+idOnly(x)+"`")
	}
	return strings.Join(ns, ", ")
}

// verdictAuth is an authentication result: label, category and reason.
func verdictAuth(v *assess.VerdictDetail) string {
	if v == nil {
		return notInCBOM
	}
	s := plain(v.AuthenticationLabel)
	if v.AuthenticationCategory > 0 {
		s += fmt.Sprintf(", category %d", v.AuthenticationCategory)
	}
	if v.AuthenticationReason != "" {
		s += " (" + text(v.AuthenticationReason) + ")"
	}
	return s
}

// arrowCell is a, or "a → b" when they differ.
func arrowCell(a, b string) string {
	if a == b {
		return a
	}
	return a + " → " + b
}

// diffComponents writes the added or removed components.
func diffComponents(b *bytes.Buffer, title string, cs []assess.DiffComponent) {
	fmt.Fprintf(b, "## %s (%d)\n\n", title, len(cs))
	if len(cs) == 0 {
		b.WriteString("None.\n\n")
		return
	}
	b.WriteString("| Component | Type |\n|---|---|\n")
	for _, c := range cs {
		fmt.Fprintf(b, "| %s | %s |\n", text(c.Name), text(c.AssetType))
	}
	b.WriteString("\n")
}

// diffChanged writes the components whose compared fields changed.
func diffChanged(b *bytes.Buffer, cs []assess.DiffChange) {
	fmt.Fprintf(b, "## Changed (%d)\n\n", len(cs))
	if len(cs) == 0 {
		b.WriteString("None of the compared fields changed.\n\n")
		return
	}
	b.WriteString("| Component | Type | What changed |\n|---|---|---|\n")
	for _, c := range cs {
		var parts []string
		for _, f := range c.Fields {
			parts = append(parts, fmt.Sprintf("%s: %s → %s", text(f.Field), fieldValue(f.Old), fieldValue(f.New)))
		}
		fmt.Fprintf(b, "| %s | %s | %s |\n", text(c.Name), text(c.AssetType), strings.Join(parts, "; "))
	}
	b.WriteString("\n")
}

// fieldValue is a compared field's value, or "(not set)".
func fieldValue(s string) string {
	if s == "" {
		return "(not set)"
	}
	return text(s)
}
