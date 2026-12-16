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
	for _, rs := range r.RuleSets {
		w("| Rule set `%s` | version %d (%s), SHA-256 `%s` |\n", idOnly(rs.ID), rs.Version, text(rs.Date), hexOnly(rs.SHA256))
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
