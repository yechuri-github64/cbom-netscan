// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess"
	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

// textWidth is how wide the text report is: what a terminal has unless it is
// resized. Only a command or a name that is longer goes over it, so that both
// can be copied.
const textWidth = 80

// Text returns r as text for a terminal: the same verdicts, findings and
// changes as HTML, from the same page, without the sources and the exact
// definitions. sets are the rule sets r was made with.
//
// It has no colors, and no character of its own outside ASCII. Names from the
// CBOM go through visible, so none can act on the terminal.
func Text(r *assess.Report, sets []*rules.RuleSet, from Backup) []byte {
	p := newHTMLPage(term.forReport(r), r, sets, from)
	t := &textWriter{}
	t.para(0, p.File)
	if p.Device != "" {
		t.para(0, p.Device)
	}
	if p.Checked != "" {
		t.para(0, "Checked "+p.Checked)
	}
	t.para(0, "Confidential: this report lists the device's weak spots.")
	t.answer(p.Answer)
	for _, w := range p.Weak {
		t.weak(w)
	}
	t.changes(p.Changes, p.OS)
	t.coverage(p.Coverage)
	if len(p.Warnings) > 0 {
		t.title("Warnings", len(p.Warnings))
		for _, w := range p.Warnings {
			t.item(2, "- ", w)
		}
	}
	t.title("About this report", 0)
	t.para(0, strings.TrimSpace("Made by cbom-netscan "+p.Version)+", which connects to nothing. It is not a compliance verdict, and a setting that no rule matches is not thereby strong. The HTML and Markdown reports add the source of every verdict, who authenticates how, and what is not judged.")
	// A terminal shows the end of a long text, so the answer is there too.
	t.line("")
	t.para(0, "In short: "+p.short())
	return []byte(t.b.String())
}

// short is the report in one or two sentences.
func (p *htmlPage) short() string {
	s := ""
	if p.Answer != nil {
		s = p.Answer.Summary
	}
	if p.Found != "" {
		s += " Also found: " + p.Found + "."
	}
	if p.Answer != nil && p.Answer.Incomplete != "" {
		s += " " + mayBeIncomplete + " The beginning says why."
	}
	return strings.TrimSpace(s)
}

type textWriter struct{ b strings.Builder }

// line writes one line as it is.
func (t *textWriter) line(s string) {
	t.b.WriteString(strings.TrimRight(s, " "))
	t.b.WriteByte('\n')
}

// para writes s wrapped, each line indented.
func (t *textWriter) para(indent int, s string) { t.item(indent, "", s) }

// item writes s wrapped after a mark, such as "1. ", with its other lines
// under its first word.
func (t *textWriter) item(indent int, mark, s string) {
	in := strings.Repeat(" ", indent)
	for i, l := range wrap(s, textWidth-indent-len(mark)) {
		if i > 0 {
			mark = strings.Repeat(" ", len(mark))
		}
		t.line(in + mark + l)
	}
}

// title starts a section; n is how many things it lists, if any.
func (t *textWriter) title(s string, n int) {
	s = strings.ToUpper(s)
	if n > 0 {
		s = fmt.Sprintf("%s (%d)", s, n)
	}
	t.line("")
	t.line("")
	t.line(s)
	t.line(strings.Repeat("-", len(s)))
}

// list writes the first entries of a list of names that are in the text
// before, and how many it leaves out.
func (t *textWriter) list(indent int, mark string, l htmlList) {
	for _, s := range l.First {
		t.item(indent, mark, s)
	}
	if n := len(l.Rest); n > 0 {
		t.item(indent, mark, fmt.Sprintf("and %d more, which the HTML report lists", n))
	}
}

func (t *textWriter) answer(a *htmlAnswer) {
	if a == nil {
		return
	}
	t.line("")
	t.para(0, a.Summary)
	if a.Incomplete != "" {
		t.para(0, a.Incomplete)
	}
	t.para(0, "Traffic recorded today can be decrypted later if a large quantum computer can break its key exchange. This report says what the configuration allows, not what a peer negotiates.")
	if len(a.Rows) == 0 {
		return
	}
	t.title("Tunnels and services", len(a.Rows))
	for i, v := range a.Verdicts {
		if i > 0 {
			t.line("")
		}
		t.para(0, fmt.Sprintf("%s (%d)", strings.ToUpper(v.Label), v.Count))
		t.para(0, v.Meaning)
		t.line("")
		var rows [][3]string
		for _, r := range a.Rows {
			if r.Verdict == v.Label {
				rows = append(rows, textRow(r))
			}
		}
		t.table(rows)
	}

	// Who authenticates how fits no column; how many are open does.
	var labels []string
	count, notes := map[string]int{}, map[string][]int{}
	for _, r := range a.Rows {
		if count[r.Auth]++; count[r.Auth] == 1 {
			labels = append(labels, r.Auth)
		}
		for _, n := range r.AuthNotes {
			if !slices.Contains(notes[r.Auth], n) {
				notes[r.Auth] = append(notes[r.Auth], n)
			}
		}
	}
	for i, l := range labels {
		slices.Sort(notes[l])
		labels[i] = fmt.Sprintf("%s %d", l, count[l]) + textNotes(notes[l])
	}
	t.line("")
	t.para(0, "Authentication: "+strings.Join(labels, ", ")+". A quantum computer matters here only from the day it exists, not for traffic recorded before, so the key exchange comes first.")
	if a.IfChosen != "" {
		t.line("")
		t.para(0, `A NIST category with "if chosen" `+a.IfChosen)
	}
	if len(a.Notes) > 0 {
		t.line("")
		for _, n := range a.Notes {
			t.item(0, fmt.Sprintf("[%d] ", n.N), n.Text)
		}
	}
}

// textRow is a protocol as the cells name, what a peer can choose, and
// configuration lines.
func textRow(r htmlRow) [3]string {
	name, kind := r.Name, r.Kind
	if section, vdom, ok := strings.Cut(kind, ", vdom "); ok {
		name, kind = name+" (vdom "+vdom+")", section
	}
	switch {
	case strings.HasPrefix(kind, "IPsec phase1"):
		kind = "Phase 1"
	case strings.HasPrefix(kind, "IPsec phase2") && r.From != "":
		kind = "Phase 2 of " + r.From
	case strings.HasPrefix(kind, "IPsec phase2"):
		kind = "Phase 2"
	case r.From != "" && r.OwnVerdict:
		kind = cmp.Or(kind, "Phase 2") + " of " + r.From
	case r.From != "":
		kind = strings.TrimPrefix(kind+", from phase 1 "+r.From, ", ")
	}
	options := r.Options
	if kind != "" {
		options = kind + ": " + options
	}
	if r.Groups != "" {
		options += " (" + r.Groups + ")"
	}
	if r.Category != "" {
		options += ", NIST category " + r.Category
	}
	lines := r.Lines
	switch {
	case lines != "" && strings.Contains(lines, "-"):
		lines = "lines " + lines
	case lines != "":
		lines = "line " + lines
	case r.Defaults != "":
		lines = "defaults"
	}
	about := []string{options + textNotes(r.Notes)}
	for _, p := range r.Profiles {
		about = append(about, p.Name+": "+p.Lines)
	}
	return [3]string{name, strings.Join(about, "\n"), lines}
}

// textNotes refers to notes, such as " [1] [3]".
func textNotes(ns []int) string {
	s := ""
	for _, n := range ns {
		s += fmt.Sprintf(" [%d]", n)
	}
	return s
}

// table writes rows in three columns, each line of the middle one wrapped. A
// name too long for its column has a line of its own.
func (t *textWriter) table(rows [][3]string) {
	const maxName, gap = 28, 2
	name, last := 0, 0
	for _, r := range rows {
		if n := utf8.RuneCountInString(r[0]); n <= maxName {
			name = max(name, n)
		}
		last = max(last, utf8.RuneCountInString(r[2]))
	}
	name = max(name, 8)
	middle := textWidth - 2 - name - gap - gap - last
	for _, r := range rows {
		own := r[0]
		if utf8.RuneCountInString(own) > name {
			t.line("  " + own)
			own = ""
		}
		var lines []string
		for _, l := range strings.Split(r[1], "\n") {
			lines = append(lines, wrap(l, middle)...)
		}
		for i, l := range lines {
			end := ""
			if i == 0 {
				end = r[2]
			} else {
				own = ""
			}
			t.line("  " + pad(own, name+gap) + pad(l, middle+gap) + end)
		}
	}
}

// weak lists every place: nothing else in the text has them, and a text cannot
// unfold.
func (t *textWriter) weak(w htmlWeak) {
	t.title(w.Title, len(w.Rows))
	t.para(0, w.Summary)
	for _, r := range w.Rows {
		t.line("")
		if r.Status == "" {
			t.para(2, r.Name)
		} else {
			t.para(2, r.Name+": "+strings.ToUpper(r.Status))
			t.para(4, r.Summary)
		}
		for _, s := range slices.Concat(r.Where.First, r.Where.Rest) {
			t.item(4, "- ", s)
		}
	}
	if len(w.Statuses) > 0 {
		t.line("")
	}
	for _, s := range w.Statuses {
		t.para(0, strings.ToUpper(s.Label)+": "+s.Text)
	}
}

func (t *textWriter) changes(c *htmlChanges, os string) {
	if c == nil {
		return
	}
	t.title("What to change", c.Count)
	if len(c.Groups) == 0 && len(c.NoChange) == 0 {
		t.para(0, "Nothing: no protocol or finding calls for a change.")
		return
	}
	intro := "These are suggestions to review, not a script to paste: a change that a peer or client does not support cuts the connection it protects. Make changes in a maintenance window, with console or out-of-band access."
	if c.Replace != "" {
		intro += " " + c.Replace
	}
	t.para(0, intro)
	if c.Note != "" {
		t.line("")
		t.para(0, c.Note)
	}
	for _, g := range c.Groups {
		t.line("")
		t.para(0, strings.ToUpper(g.Title))
		for _, ch := range g.List {
			t.line("")
			mark := fmt.Sprintf("%d. ", ch.N)
			t.item(0, mark, ch.Title)
			in := len(mark)
			t.para(in, ch.Text)
			t.para(in, "Applies to:")
			t.list(in, "- ", ch.Affected)
			t.para(in, "Needs: "+ch.Needs)
			for _, cmd := range ch.Commands {
				t.line("")
				if cmd.Firmware != "" {
					// The ranges are the change table's own text.
					t.para(in, "On "+os+" "+strings.ReplaceAll(cmd.Firmware, "–", term.dash)+":")
				}
				for _, l := range strings.Split(cmd.Lines, "\n") {
					t.line(strings.Repeat(" ", in+4) + l)
				}
			}
		}
	}
	if len(c.NoChange) > 0 {
		t.line("")
		t.para(0, "NO CHANGE SUGGESTED")
		t.line("")
		for _, n := range c.NoChange {
			names := strings.Join(n.Names.First, ", ")
			if rest := len(n.Names.Rest); rest > 0 {
				names += fmt.Sprintf(" and %d more", rest)
			}
			t.item(0, "- ", names+": "+n.Reason+".")
		}
	}
}

func (t *textWriter) coverage(c *htmlCoverage) {
	if c == nil {
		return
	}
	t.title("What was read", 0)
	t.para(0, "Found: "+c.Counts+".")
	if !c.Recorded {
		t.para(0, "The CBOM does not record which configuration sections were read, so what it leaves out is unknown.")
		return
	}
	section := func(label string, names []string, after string) {
		if len(names) > 0 {
			t.para(0, label+": "+strings.Join(names, ", ")+after)
		}
	}
	section("Read", c.Read, ".")
	section("Not read", c.NotRead, ". This version does not read the cryptography in "+plural(len(c.NotRead), "this section", "these sections")+" yet, so this report leaves it out.")
	section("Not assessed", c.NameOnly, ". Cryptographic settings here, such as TLS options or credentials, are noted by section name only.")
	if len(c.Read) == 0 {
		t.para(0, "Read: none of the sections this version reads.")
	}
	if len(c.NotRead) == 0 {
		t.para(0, "Not read: no section this version knows to hold cryptography was skipped.")
	}
}

// wrap breaks s at spaces into lines of at most width characters; a longer
// word stays whole.
func wrap(s string, width int) []string {
	var lines []string
	line, n := "", 0
	for i, word := range strings.Split(s, " ") {
		w := utf8.RuneCountInString(word)
		switch {
		case i == 0:
			line, n = word, w
		case n+1+w <= width:
			line, n = line+" "+word, n+1+w
		default:
			lines = append(lines, line)
			line, n = word, w
		}
	}
	return append(lines, line)
}

// pad fills s up with spaces to n characters.
func pad(s string, n int) string {
	return s + strings.Repeat(" ", max(n-utf8.RuneCountInString(s), 0))
}
