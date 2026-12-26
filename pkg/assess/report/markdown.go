// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess"
	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

// Markdown returns r as a Markdown report. sets are the rule sets r was made
// with; their texts (titles, statuses, sources) come from them.
func Markdown(r *assess.Report, sets []*rules.RuleSet) []byte {
	byID := map[string]*rules.RuleSet{}
	for _, rs := range sets {
		byID[rs.ID] = rs
	}
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }

	w("# Cryptographic assessment: %s\n\n", text(r.CBOM.File))
	w("| | |\n|---|---|\n")
	w("| CBOM | %s |\n", text(r.CBOM.File))
	if h := hexOnly(r.CBOM.SHA256); h != "" {
		w("| CBOM SHA-256 | `%s` |\n", h)
	}
	if r.CBOM.SerialNumber != "" {
		w("| CBOM serial number | %s |\n", text(r.CBOM.SerialNumber))
	}
	if r.CBOM.Timestamp != "" || r.CBOM.Generator != "" {
		made := text(r.CBOM.Timestamp)
		if r.CBOM.Generator != "" {
			made = strings.TrimSpace(made + " by " + text(r.CBOM.Generator))
		}
		w("| CBOM made | %s |\n", made)
	}
	if d := deviceText(r.Device); d != "" {
		w("| Device | %s |\n", d)
	}
	for _, rs := range r.RuleSets {
		w("| Rule set `%s` | version %d (%s), SHA-256 `%s` |\n", idOnly(rs.ID), rs.Version, text(rs.Date), hexOnly(rs.SHA256))
	}
	if ct := r.ChangeTable; ct != nil {
		w("| Change table `%s` | version %d (%s), SHA-256 `%s` |\n", idOnly(ct.ID), ct.Version, text(ct.Date), hexOnly(ct.SHA256))
	}
	if ft := r.FactTable; ft != nil {
		w("| Fact table `%s` | version %d (%s), SHA-256 `%s` |\n", idOnly(ft.ID), ft.Version, text(ft.Date), hexOnly(ft.SHA256))
	}
	w("| Tool | cbom-netscan %s |\n", text(r.Tool.Version))
	if r.AssessedAt != "" {
		w("| Assessed | %s |\n", text(r.AssessedAt))
	}

	w("\n## How to read it\n\n")
	w("- **The report describes the configuration** recorded in the CBOM, not what a\n")
	w("  peer negotiates. Each finding gives the configuration lines behind it.\n")
	w("- **It is not a compliance verdict.** It applies the rules listed below, each\n")
	w("  citing its source, and nothing more. A component that no rule matches is\n")
	w("  not thereby strong.\n")
	w("- **Treat it as confidential**, like the CBOM: it lists weak spots.\n")
	if c := r.Coverage; c != nil && len(c.SectionsNotRead) > 0 {
		w("- **Not covered:** the configuration also has %s, which %s cryptography\n", sectionList(c.SectionsNotRead), plural(len(c.SectionsNotRead), "holds", "hold"))
		w("  this version does not read yet. Nothing in %s is assessed here; see\n", plural(len(c.SectionsNotRead), "it", "them"))
		w("  Coverage.\n")
	}

	for _, info := range r.RuleSets {
		rs := byID[info.ID]
		if rs == nil {
			continue
		}
		if rs.PQC != nil {
			pqcSection(&b, rs, r.Protocols)
			continue
		}
		var found []assess.Finding
		for _, f := range r.Findings {
			if f.RuleSet == rs.ID {
				found = append(found, f)
			}
		}
		findingsSection(&b, rs, found)
	}

	changeSection(&b, r)
	coverageSection(&b, r)
	notJudgedSection(&b, r, byID)

	w("\n## Could not assess\n\n")
	if len(r.Warnings) == 0 {
		w("Nothing: every component was read.\n")
	}
	for _, wr := range r.Warnings {
		w("- %s (`%s`)\n", text(wr.Message), idOnly(wr.Code))
	}
	return []byte(b.String())
}

// changeGroupTitles are the headings of the change groups.
var changeGroupTitles = map[string]string{
	"exposed-now":  "Exposed now",
	"post-quantum": "Post-quantum key exchange",
}

// changeSection writes the changes that apply, exposed-now first, each with
// what it applies to, what it needs, its commands and its sources, and then
// what no change covers.
func changeSection(b *strings.Builder, r *assess.Report) {
	if r.ChangeTable == nil {
		return
	}
	w := func(format string, a ...any) { fmt.Fprintf(b, format, a...) }
	w("\n## What to change\n\n")
	if len(r.Changes) == 0 && len(r.NoChange) == 0 {
		w("Nothing: no protocol or finding calls for a change.\n")
		return
	}
	w("Changes that remove what this report finds, from the change table `%s` version %d.\n", idOnly(r.ChangeTable.ID), r.ChangeTable.Version)
	w("Each is a suggestion to review, not a script to paste: a change that a peer\n")
	w("or client does not support cuts the connection it protects. Make changes in a\n")
	w("maintenance window, with console or out-of-band access. In the commands,\n")
	w("TUNNEL stands for the tunnel's name and SECRET for a secret you choose.\n")
	n := 0
	for _, group := range rules.ChangeGroups {
		first := true
		for _, c := range r.Changes {
			if c.Group != group {
				continue
			}
			if first {
				w("\n### %s\n", changeGroupTitles[group])
				first = false
			}
			n++
			w("\n#### %d. %s (`%s`)\n\n%s\n\n", n, plain(c.Title), idOnly(c.ID), plain(c.Change))
			var targets []string
			for _, a := range c.Affected {
				targets = append(targets, affectedText(a))
			}
			w("- **Applies to:** %s\n", strings.Join(targets, "; "))
			w("- **Needs:** %s\n", plain(c.Needs))
			for _, cmd := range c.Commands {
				if cmd.Firmware != "" {
					w("- **On FortiOS %s:**\n", text(cmd.Firmware))
				}
				w("\n```\n%s\n```\n\n", strings.Join(cmd.Lines, "\n"))
			}
			var cites []string
			for _, s := range c.Sources {
				cites = append(cites, plain(s))
			}
			w("- **Sources:** %s.\n", strings.Join(cites, "; "))
		}
	}
	if len(r.NoChange) > 0 {
		w("\n### No change suggested\n\n")
		for _, nc := range r.NoChange {
			// In bold, a name such as "# All clear" cannot open a heading, a
			// quote or a list of its own at the start of the item.
			name := nameText(nc.Name)
			if name != unnamed {
				name = "**" + name + "**"
			}
			w("- %s: %s.\n", name, text(strings.TrimSuffix(nc.Reason, ".")))
		}
	}
}

// unnamed stands for a component whose name is empty.
const unnamed = "(unnamed)"

// nameText is a component's name as inline text, or unnamed.
func nameText(s string) string {
	if s = strings.TrimSpace(s); s == "" {
		return unnamed
	}
	return text(s)
}

// affectedText names a protocol or component a change applies to, with its
// configuration lines, such as "FortiOS SSL VPN DTLS 1.0 (line 8999;
// defaults 7.4)".
func affectedText(a assess.Affected) string {
	var parts []string
	switch {
	case a.Lines != nil && a.Lines.First == a.Lines.Last:
		parts = append(parts, fmt.Sprintf("line %d", a.Lines.First))
	case a.Lines != nil:
		parts = append(parts, fmt.Sprintf("lines %d–%d", a.Lines.First, a.Lines.Last))
	}
	if a.Defaults != "" {
		parts = append(parts, "defaults "+text(a.Defaults))
	}
	if len(parts) == 0 {
		return nameText(a.Name)
	}
	return nameText(a.Name) + " (" + strings.Join(parts, "; ") + ")"
}

// deviceText describes the device the CBOM records, such as "FortiOS 7.6.7
// build 3704 on FGVMH6, multi-VDOM", or "" when it records none.
func deviceText(d *assess.Device) string {
	if d == nil {
		return ""
	}
	var s string
	if d.Firmware != "" {
		s = "FortiOS " + text(d.Firmware)
		if d.Build != "" {
			s += " build " + text(d.Build)
		}
	}
	if d.Model != "" {
		if s != "" {
			s += " on "
		}
		s += text(d.Model)
	}
	switch d.VDOMMode {
	case "single", "multi":
		if s != "" {
			s += ", "
		}
		s += d.VDOMMode + "-VDOM"
	}
	return s
}

// sectionList names configuration sections in code spans, as "a, b and c".
// A name a code span cannot hold safely is written as escaped text instead.
func sectionList(names []string) string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = section(n)
	}
	if len(out) == 1 {
		return out[0]
	}
	return strings.Join(out[:len(out)-1], ", ") + " and " + out[len(out)-1]
}

// section puts a section name such as "firewall ssl-ssh-profile" in a code
// span when it is made only of lower-case letters, digits, "-", "." and
// spaces, as FortiOS section names are; anything else is escaped text.
func section(name string) string {
	for _, r := range name {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789-. ", r) {
			return text(name)
		}
	}
	return "`" + name + "`"
}

// coverageSection writes what the CBOM covers: the device, the sections that
// were read, those that hold cryptography but were not, and the settings
// recorded by name only.
func coverageSection(b *strings.Builder, r *assess.Report) {
	c := r.Coverage
	if c == nil {
		return
	}
	w := func(format string, a ...any) { fmt.Fprintf(b, format, a...) }
	w("\n## Coverage\n\n")
	if d := deviceText(r.Device); d != "" {
		w("- **Device:** %s.\n", d)
	} else {
		w("- **Device:** not recorded in the CBOM.\n")
	}
	w("- **In the CBOM:** %d %s and %d %s.\n", c.Protocols, plural(c.Protocols, "protocol", "protocols"), c.Certificates, plural(c.Certificates, "certificate", "certificates"))
	if !c.SectionsRecorded {
		w("- **Sections:** the CBOM does not record which configuration sections were\n")
		w("  read, so what it leaves out is unknown.\n")
		return
	}
	if len(c.SectionsRead) > 0 {
		w("- **Read:** %s.\n", sectionList(c.SectionsRead))
	} else {
		w("- **Read:** none of the sections this version reads.\n")
	}
	if len(c.SectionsNotRead) > 0 {
		w("- **Not read:** %s. %s cryptography that this version does not read yet,\n", sectionList(c.SectionsNotRead), plural(len(c.SectionsNotRead), "It holds", "They hold"))
		w("  so the CBOM and this report leave it out.\n")
	} else {
		w("- **Not read:** no section this version knows to hold cryptography was\n")
		w("  skipped.\n")
	}
	if len(c.SettingsNotAssessed) > 0 {
		w("- **Settings not assessed:** %s. %s cryptographic settings, such as\n", sectionList(c.SettingsNotAssessed), plural(len(c.SettingsNotAssessed), "It has", "They have"))
		w("  TLS options or credentials, that the CBOM records by section name only.\n")
	}
}

// notJudgedSection writes what the rule sets deliberately leave out, in rule
// set order. Rule sets can share a limit, such as what a peer negotiates; it
// is listed once, where it first appears.
func notJudgedSection(b *strings.Builder, r *assess.Report, byID map[string]*rules.RuleSet) {
	b.WriteString("\n## What the report does not judge\n\n")
	seen := map[string]bool{}
	for _, info := range r.RuleSets {
		rs := byID[info.ID]
		if rs == nil {
			continue
		}
		for _, s := range rs.NotJudged {
			line := plain(s)
			if seen[line] {
				continue
			}
			seen[line] = true
			fmt.Fprintf(b, "- %s\n", line)
		}
	}
}

// findingsSection writes a rule set's findings: a summary, one table row per
// configuration line, the statuses, and every rule with its sources, so a
// reader sees what was checked as well as what matched.
func findingsSection(b *strings.Builder, rs *rules.RuleSet, found []assess.Finding) {
	fmt.Fprintf(b, "\n## %s (`%s` version %d)\n\n%s\n\n", plain(rs.Title), rs.ID, rs.Version, plain(rs.About))
	if len(found) == 0 {
		fmt.Fprintf(b, "**None of the %d rules match.**\n", len(rs.Rules))
	} else {
		findingsSummary(b, rs, found)
		findingsTable(b, found)
	}
	rulesAndSources(b, rs)
}

// findingsSummary writes how many rules match, by status, in how many
// findings.
func findingsSummary(b *strings.Builder, rs *rules.RuleSet, found []assess.Finding) {
	matched := map[string]bool{}
	byStatus := map[string]int{}
	for _, f := range found {
		if !matched[f.Rule] {
			matched[f.Rule] = true
			byStatus[f.Status]++
		}
	}
	var parts []string
	for _, st := range statusOrder(rs) {
		if n := byStatus[st]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d `%s`", n, st))
		}
	}
	fmt.Fprintf(b, "**%d of the %d rules match (%s), in %d %s.**\n\n", len(matched), len(rs.Rules), strings.Join(parts, ", "), len(found), plural(len(found), "finding", "findings"))
}

// findingsTable writes one row per finding and configuration line.
func findingsTable(b *strings.Builder, found []assess.Finding) {
	b.WriteString("| Rule | Status | Found | Where | Line | Source |\n|---|---|---|---|---|---|\n")
	for _, f := range found {
		source := ""
		if len(f.Sources) > 0 {
			source = plain(f.Sources[0])
		}
		if len(f.Occurrences) == 0 && f.Defaults == "" {
			fmt.Fprintf(b, "| `%s` | %s | %s | no location in the CBOM | — | %s |\n", f.Rule, f.Status, text(f.Component.Name), source)
			continue
		}
		for _, o := range f.Occurrences {
			fmt.Fprintf(b, "| `%s` | %s | %s | %s | %s | %s |\n", f.Rule, f.Status, text(f.Component.Name), occurrenceWhere(o), occurrenceLine(o), source)
		}
		// Values left at their default have no line; without this row a
		// finding would point only at the lines that are configured.
		if f.Defaults != "" {
			fmt.Fprintf(b, "| `%s` | %s | %s | firmware defaults (%s) | — | %s |\n", f.Rule, f.Status, text(f.Component.Name), text(f.Defaults), source)
		}
	}
}

// occurrenceWhere is where an occurrence is: its symbol, or else its
// location, with its context.
func occurrenceWhere(o assess.Occurrence) string {
	where := text(o.Symbol)
	if where == "" {
		where = text(o.Location)
	}
	if o.Context != "" {
		where += " (" + text(o.Context) + ")"
	}
	return where
}

// occurrenceLine is an occurrence's line number, or a dash.
func occurrenceLine(o assess.Occurrence) string {
	if o.Line > 0 {
		return strconv.Itoa(o.Line)
	}
	return "—"
}

// rulesAndSources writes the statuses, then every rule with its sources,
// so a reader sees what was checked as well as what matched.
func rulesAndSources(b *strings.Builder, rs *rules.RuleSet) {
	b.WriteString("\nStatuses:")
	for _, st := range statusOrder(rs) {
		fmt.Fprintf(b, " **%s**: %s", st, plain(rs.Statuses[st]))
	}
	fmt.Fprintf(b, "\n\n### Rules and sources (`%s` version %d, %s)\n\n", rs.ID, rs.Version, rs.Date)
	for _, rule := range rs.Rules {
		fmt.Fprintf(b, "- `%s` (%s): %s.", rule.ID, rule.Status, plain(rule.Summary))
		for _, s := range rule.Sources {
			fmt.Fprintf(b, " %s: \"%s\" Checked %s, <%s>.", plain(s.Cite), plain(s.Quote), s.Checked, s.URL)
		}
		b.WriteString("\n")
	}
}

// statusOrder lists a rule set's statuses in the order its rules first use
// them, then any unused ones by name, so the output does not depend on map
// order.
func statusOrder(rs *rules.RuleSet) []string {
	var out []string
	seen := map[string]bool{}
	for _, r := range rs.Rules {
		if !seen[r.Status] {
			seen[r.Status] = true
			out = append(out, r.Status)
		}
	}
	var rest []string
	for st := range rs.Statuses {
		if !seen[st] {
			rest = append(rest, st)
		}
	}
	sortStrings(rest)
	return append(out, rest...)
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// mdSpecial are the ASCII punctuation characters that can start markup,
// links, HTML, entities, or table cells; they are backslash-escaped. "_" and
// ":" are handled separately in text.
const mdSpecial = "\\`*[]<>|~&"

// text makes s, which may come from the CBOM, safe as Markdown inline text,
// including in a table cell:
//   - characters a terminal could act on (controls, ESC, bidirectional
//     overrides) and invalid UTF-8 are written as Go escapes such as \x1b or
//     \u202e, so they show instead of acting; a newline becomes \n;
//   - Markdown punctuation is backslash-escaped, so a name cannot add
//     emphasis, code, links, HTML, entities, or cells. "_" is escaped only
//     at a word edge, since between letters or digits it cannot start
//     emphasis (Fortinet_SSL stays readable). ":" is escaped before "//" and
//     the dot of "www." after "www", so a name cannot form an autolink.
func text(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r < utf8.RuneSelf && strings.ContainsRune(mdSpecial, r),
			r == '_' && !(alnumAt(s, i-1) && alnumAt(s, i+1)),
			r == ':' && strings.HasPrefix(s[i+1:], "//"):
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '.' && i >= 3 && strings.EqualFold(s[i-3:i], "www"):
			b.WriteString(`\.`)
		case unicode.IsPrint(r):
			b.WriteRune(r)
		default:
			q := strconv.QuoteRuneToASCII(r)
			b.WriteString(q[1 : len(q)-1])
		}
		i += size
	}
	return b.String()
}

// alnumAt reports whether s has an ASCII letter or digit at byte i.
func alnumAt(s string, i int) bool {
	if i < 0 || i >= len(s) {
		return false
	}
	c := s[i]
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// plain renders a rule-set text, which rules.Parse has checked holds no
// Markdown markup, escaping only "|" so it is safe in a table cell too.
func plain(s string) string {
	return strings.ReplaceAll(s, "|", `\|`)
}

// hexOnly returns s if it is lower-case hex, as a SHA-256 the tool computed
// is, and "" otherwise; it goes in a code span, where escapes do not work.
func hexOnly(s string) string {
	for _, r := range s {
		if !strings.ContainsRune("0123456789abcdef", r) {
			return ""
		}
	}
	return s
}

// idOnly returns s if it is a lower-case identifier such as a warning code,
// for use in a code span, and "?" otherwise.
func idOnly(s string) string {
	for _, r := range s {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789-.", r) {
			return "?"
		}
	}
	return s
}
