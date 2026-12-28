// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess"
	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

// oneLine undoes the wrapping: words with one space between them.
func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// The text shows every protocol under its verdict, and every finding, change,
// command and warning, as the other formats do.
func TestTextShowsTheWholeReport(t *testing.T) {
	htmlPages(t, func(t *testing.T, r *assess.Report, sets []*rules.RuleSet, _ string) {
		text := string(Text(r, sets, Backup{}))
		flat := oneLine(text)
		has := func(what, s string) {
			t.Helper()
			if !strings.Contains(flat, oneLine(visible(s))) {
				t.Errorf("the text lacks %s %q", what, s)
			}
		}
		if len(r.Protocols) == 0 {
			has("the summary", noProtocols)
			return
		}
		has("the summary", "In short: "+summary(r.Protocols))
		_, tunnels, _ := strings.Cut(text, "\nTUNNELS AND SERVICES (")
		count := map[string]int{}
		for _, p := range r.Protocols {
			count[p.KeyExchange.Label]++
		}
		for _, p := range r.Protocols {
			label := strings.ToUpper(p.KeyExchange.Label)
			_, part, ok := strings.Cut(tunnels, "\n"+label+" ("+itoa(count[p.KeyExchange.Label])+")\n")
			if !ok {
				t.Fatalf("no part %q for its %d protocols", label, count[p.KeyExchange.Label])
			}
			// The meaning, an empty line, the rows, and an empty line again.
			_, part, _ = strings.Cut(part, "\n\n")
			part, _, _ = strings.Cut(part, "\n\n")
			row := textRow(newHTMLRow(term, p))
			i := strings.Index("\n"+part+"\n", "\n  "+row[0])
			if i < 0 {
				t.Errorf("%q is not under %s", row[0], label)
				continue
			}
			for _, word := range strings.Fields(row[1] + " " + row[2]) {
				if !strings.Contains(part[i:], word) {
					t.Errorf("the row for %q lacks %q", row[0], word)
				}
			}
			has("the authentication", p.Authentication.Label+" ")
		}
		for _, f := range r.Findings {
			has("the finding", term.name(f.Component.Name)+": "+strings.ToUpper(f.Status)+" "+f.Summary)
		}
		for _, c := range r.Changes {
			has("the change", c.Title+" "+c.Change)
			has("what the change needs", c.Needs)
			for _, a := range c.Affected[:min(len(c.Affected), htmlListLen)] {
				has("what the change applies to", term.affected(a))
			}
			for _, cmd := range c.Commands {
				// A command is never wrapped, so it can be copied.
				for _, line := range cmd.Lines {
					if !strings.Contains(text, "    "+line+"\n") {
						t.Errorf("the text lacks the command %q", line)
					}
				}
			}
		}
		for _, w := range r.Warnings {
			has("the warning", w.Message)
		}
		if r.Coverage != nil && r.Coverage.SectionsRecorded {
			for _, s := range append(slices.Clone(r.Coverage.SectionsRead), r.Coverage.SectionsNotRead...) {
				has("the section", s)
			}
		}
	})
}

func itoa(n int) string { return strings.TrimSpace(strings.Trim(textNotes([]int{n}), " []")) }

// The text fits a terminal of 80 characters, except for one word or command
// that is longer, and has no character of its own that a terminal may not
// show.
func TestTextFitsATerminal(t *testing.T) {
	htmlPages(t, func(t *testing.T, r *assess.Report, sets []*rules.RuleSet, _ string) {
		commands := map[string]bool{}
		for _, c := range r.Changes {
			for _, cmd := range c.Commands {
				for _, l := range cmd.Lines {
					commands[strings.TrimSpace(l)] = true
				}
			}
		}
		for _, line := range strings.Split(string(Text(r, sets, Backup{})), "\n") {
			if i := strings.IndexFunc(line, func(c rune) bool { return c > unicode.MaxASCII || !unicode.IsPrint(c) }); i >= 0 {
				t.Errorf("not printable ASCII: %q", line)
			}
			if strings.HasSuffix(line, " ") {
				t.Errorf("a space at the end of %q", line)
			}
			if utf8.RuneCountInString(line) > textWidth && !commands[strings.TrimSpace(line)] && len(strings.Fields(line)) > 2 {
				t.Errorf("%d characters: %q", utf8.RuneCountInString(line), line)
			}
		}
	})
}

// A name from the input cannot act on the terminal or start a line of its own.
func TestTextEscapesNames(t *testing.T) {
	r, sets := hostilePage(t)
	evil := r.Findings[0].Component.Name
	for _, from := range []Backup{{}, {File: evil, SHA256: evil, Notes: []string{evil}}} {
		text := string(Text(r, sets, from))
		for _, c := range text {
			if c != '\n' && !unicode.IsPrint(c) || c == utf8.RuneError {
				t.Fatalf("the text has the character %q", c)
			}
		}
		for _, want := range []string{`\x1b[31mred`, `\u202eevil`, `line\nbreak`} {
			if !strings.Contains(oneLine(text), oneLine(want)) {
				t.Errorf("the text does not show %q", want)
			}
		}
	}
}

func TestTextTable(t *testing.T) {
	var w textWriter
	long := strings.Repeat("n", 40)
	w.table([][3]string{
		{"short", "one", "line 1"},
		{long, strings.Repeat("word ", 14) + "end", "lines 10-20"},
		{"other", "two", ""},
	})
	want := `  short     one                                                      line 1
  ` + long + `
            word word word word word word word word word word word   lines 10-20
            word word word end
  other     two
`
	if w.b.String() != want {
		t.Errorf("got\n%s\nwant\n%s", w.b.String(), want)
	}
}

func TestWrap(t *testing.T) {
	for _, c := range []struct {
		s     string
		width int
		want  []string
	}{
		{"", 10, []string{""}},
		{"one two", 7, []string{"one two"}},
		{"one two", 6, []string{"one", "two"}},
		{"a-very-long-word b", 5, []string{"a-very-long-word", "b"}},
		{"é é é", 3, []string{"é é", "é"}},           // counted in characters, not bytes
		{"two  spaces", 20, []string{"two  spaces"}}, // a name keeps its spaces
	} {
		if got := wrap(c.s, c.width); !slices.Equal(got, c.want) {
			t.Errorf("wrap(%q, %d) = %q, want %q", c.s, c.width, got, c.want)
		}
	}
}

// Without protocols or changes the text still says so.
func TestTextOfAnEmptyReport(t *testing.T) {
	sets, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	var infos []assess.RuleSetInfo
	for _, rs := range sets {
		infos = append(infos, assess.RuleSetInfo{ID: rs.ID, Version: rs.Version, Date: rs.Date})
	}
	r := &assess.Report{RuleSets: infos, ChangeTable: &assess.RuleSetInfo{ID: "fortios-changes", Version: 1}}
	text := string(Text(r, sets, Backup{File: "fw.conf"}))
	for _, want := range []string{"fw.conf\nConfidential", noProtocols, "Nothing found: none of the", "Nothing: no protocol or finding calls for a change.", "In short: " + noProtocols + " 0 weak settings and 0 suggested changes.\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("the text lacks %q:\n%s", want, text)
		}
	}
}

// What was not read, or could not be, is said: a text that leaves it out would
// read as if the whole backup had been checked.
func TestTextSaysWhatIsMissing(t *testing.T) {
	sets, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	r := &assess.Report{
		Coverage: &assess.Coverage{Protocols: 1, Certificates: 2, SectionsRecorded: true,
			SectionsRead:        []string{"system global"},
			SectionsNotRead:     []string{"firewall ssl-ssh-profile", "system snmp user"},
			SettingsNotAssessed: []string{"user ldap"}},
		Warnings: []assess.Warning{{Code: "x", Message: "from the assessment"}},
	}
	text := string(Text(r, sets, Backup{File: "fw.conf", Notes: []string{"line 3: from the backup"}}))
	for _, want := range []string{
		"Found: 1 protocol and 2 certificates.\nRead: system global.\n",
		"\nNot read: firewall ssl-ssh-profile, system snmp user. This version does not read",
		"\nNot assessed: user ldap. ",
		"\nWARNINGS (2)\n------------\n  - line 3: from the backup\n  - from the assessment\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the text lacks %q:\n%s", want, text)
		}
	}
	r.Coverage = &assess.Coverage{}
	if text := oneLine(string(Text(r, sets, Backup{}))); !strings.Contains(text, "what it leaves out is unknown.") {
		t.Errorf("the text does not say that the coverage is unknown:\n%s", text)
	}
}
