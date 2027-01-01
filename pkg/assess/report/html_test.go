// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess"
	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

// htmlPages renders every golden CBOM and the CBOM with every verdict.
func htmlPages(t *testing.T, check func(t *testing.T, r *assess.Report, sets []*rules.RuleSet, page string)) {
	t.Helper()
	sets, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	cboms, err := filepath.Glob("../../testdata/golden/*os-*.cdx.json")
	if err != nil || len(cboms) == 0 {
		t.Fatalf("no golden CBOMs: %v", err)
	}
	for _, path := range append(cboms, "../testdata/pqc/verdicts.cdx.json") {
		t.Run(filepath.Base(path), func(t *testing.T) {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			c, err := assess.Read(data)
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(data)
			r := assess.Run(c, sets, assess.Meta{File: filepath.Base(path), SHA256: hex.EncodeToString(sum[:]), ToolVersion: "test", AssessedAt: "2026-12-28T10:00:00Z"})
			check(t, r, sets, render(t, r, sets, Backup{}))
		})
	}
}

func render(t *testing.T, r *assess.Report, sets []*rules.RuleSet, from Backup) string {
	t.Helper()
	page, err := HTML(r, sets, from)
	if err != nil {
		t.Fatal(err)
	}
	return string(page)
}

var (
	styleElement  = regexp.MustCompile(`(?s)<style>(.*?)</style>`)
	htmlTag       = regexp.MustCompile(`<[^>]*>`)
	tagName       = regexp.MustCompile(`^</?([a-zA-Z0-9!]+)`)
	contentPolicy = regexp.MustCompile(`content="default-src[^"]*"`)
	attribute     = regexp.MustCompile(`\s([a-zA-Z-]+)(?:="([^"]*)")?`)
)

// pageText is what a page shows, one line per piece of text.
func pageText(page string) string {
	return html.UnescapeString(htmlTag.ReplaceAllString(styleElement.ReplaceAllString(page, ""), "\n"))
}

// tableRows returns the text of each row of the table in a section, its
// pieces joined by " | ".
func tableRows(t *testing.T, page, section string) []string {
	t.Helper()
	_, rest, ok := strings.Cut(page, `<section id="`+section+`">`)
	if !ok {
		t.Fatalf("the page has no section %q", section)
	}
	_, rest, _ = strings.Cut(rest, "<tbody>")
	body, _, ok := strings.Cut(rest, "</tbody>")
	if !ok {
		t.Fatalf("section %q has no table", section)
	}
	var rows []string
	for _, row := range strings.Split(body, "</tr>") {
		if pieces := strings.FieldsFunc(pageText(row), func(r rune) bool { return r == '\n' }); len(pieces) > 0 {
			rows = append(rows, strings.Join(pieces, " | "))
		}
	}
	return rows
}

// The page shows every protocol, finding, change and warning of a report,
// with the verdicts the other formats give.
func TestHTMLShowsTheWholeReport(t *testing.T) {
	verdicts := map[string]bool{}
	htmlPages(t, func(t *testing.T, r *assess.Report, sets []*rules.RuleSet, page string) {
		text := pageText(page)
		has := func(what, s string) {
			t.Helper()
			if !strings.Contains(text, visible(s)) {
				t.Errorf("the page lacks %s %q", what, s)
			}
		}
		if len(r.Protocols) == 0 {
			has("the summary", noProtocols)
			return
		}
		has("the summary", summary(r.Protocols))
		web := web.forReport(r)
		rows := tableRows(t, page, "tunnels")
		if len(rows) != len(r.Protocols) {
			t.Fatalf("%d rows for %d protocols", len(rows), len(r.Protocols))
		}
		for _, p := range r.Protocols {
			verdicts[p.KeyExchange.Verdict] = true
			own, kind := splitName(web, p.Name, p.Type)
			i := slices.IndexFunc(rows, func(row string) bool {
				return strings.HasPrefix(row, strings.TrimSuffix(own+" | "+kind, " | ")+" | ") && strings.Contains(row, " | "+p.KeyExchange.Label+" | ")
			})
			if i < 0 {
				t.Errorf("no row for %q with the verdict %q", p.Name, p.KeyExchange.Label)
				continue
			}
			for _, want := range append([]string{p.Authentication.Label, web.kex(p)}, p.KeyExchange.Offered...) {
				if want != "none" && !strings.Contains(rows[i], want) {
					t.Errorf("the row for %q lacks %q: %s", p.Name, want, rows[i])
				}
			}
			rows = slices.Delete(rows, i, i+1)
		}
		for _, f := range r.Findings {
			// One row for each finding, but one for all that a rule finds
			// on tunnels, or advises.
			section, first, others := "weak-0", web.name(f.Component.Name), []string{f.Summary, f.Status}
			if onTunnel(f) {
				first, others = f.Summary, []string{f.Status, web.use(f)}
			}
			if f.RuleSet == "precaution" {
				section, first, others = "weak-1", f.Summary, []string{web.use(f)}
			}
			shows := func(row string) bool {
				return strings.HasPrefix(row, first+" | ") && !slices.ContainsFunc(others, func(piece string) bool { return !strings.Contains(row+" | ", " | "+piece+" | ") })
			}
			if !slices.ContainsFunc(tableRows(t, page, section), shows) {
				t.Errorf("no row for the finding %s in %q", f.Rule, f.Component.Name)
			}
		}
		for _, c := range r.Changes {
			has("the change", c.Title)
			has("what the change needs", c.Needs)
			for _, a := range c.Affected {
				has("what the change applies to", web.affected(a))
			}
			for _, cmd := range c.Commands {
				for _, line := range cmd.Lines {
					has("the command", line)
				}
			}
		}
		for _, nc := range r.NoChange {
			has("what has no change", web.name(nc.Name))
		}
		for _, w := range r.Warnings {
			has("the warning", w.Message)
		}
		if r.Coverage != nil {
			for _, s := range append(slices.Clone(r.Coverage.SectionsRead), r.Coverage.SectionsNotRead...) {
				has("the section", s)
			}
		}
		for _, rs := range sets {
			has("the rule set's hash", rs.SHA256)
			for _, s := range rs.NotJudged {
				has("the limit", s)
			}
			for _, rule := range rs.Rules {
				for _, s := range rule.Sources {
					has("the quote", s.Quote)
				}
			}
		}
	})
	for _, v := range rules.KeyExchangeVerdicts {
		if !verdicts[v] {
			t.Errorf("no test CBOM has the verdict %s", v)
		}
	}
}

// checkSafe fails when a page has anything but its own markup: a tag or
// attribute the template does not use, a script, a style or something loaded
// from elsewhere.
func checkSafe(t *testing.T, page string, sets []*rules.RuleSet) {
	t.Helper()
	const attributes = " aria-hidden aria-label charset class content cx cy d data-label height href http-equiv id lang name r rel role scope tabindex viewBox width x y "
	urls := map[string]bool{"https://github.com/yechuri-github64/cbom-netscan": true}
	add := func(ss []rules.Source) {
		for _, s := range ss {
			urls[s.URL] = true
		}
	}
	for _, rs := range sets {
		for _, rule := range rs.Rules {
			add(rule.Sources)
		}
		if rs.PQC != nil {
			for _, a := range append(slices.Clone(rs.PQC.KEMs), rs.PQC.Signatures...) {
				add(a.Sources)
			}
			for _, b := range rs.PQC.Basis {
				add(b.Sources)
			}
			for _, n := range rs.PQC.Notes {
				add(n.Sources)
			}
		}
	}
	for _, table := range []func() (*rules.FactSet, error){rules.FortiOSFacts, rules.PANOSFacts} {
		facts, err := table()
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range facts.Facts {
			add(f.Sources)
		}
	}
	styles := styleElement.FindAllStringSubmatch(page, -1)
	if len(styles) != 1 || styles[0][1] != htmlStyle {
		t.Fatal("the page's style is not html.css")
	}
	policy := html.UnescapeString(contentPolicy.FindString(page))
	if want := `content="default-src 'none'; style-src '` + styleHash(styles[0][1]) + `'; base-uri 'none'; form-action 'none'"`; policy != want {
		t.Errorf("the Content-Security-Policy is %s, want %s", policy, want)
	}
	ids := map[string]int{}
	var fragments []string
	for _, tag := range htmlTag.FindAllString(styleElement.ReplaceAllString(page, ""), -1) {
		name := tagName.FindStringSubmatch(tag)
		if name == nil || !strings.Contains(htmlTemplate, "<"+name[1]) {
			t.Errorf("the page has the tag %s", tag)
			continue
		}
		if strings.HasPrefix(tag, "</") || name[1] == "!DOCTYPE" {
			continue
		}
		for _, a := range attribute.FindAllStringSubmatch(tag[len(name[0]):], -1) {
			value := html.UnescapeString(a[2])
			switch {
			case !strings.Contains(attributes, " "+a[1]+" "):
				t.Errorf("the page has the attribute %s in %s", a[1], tag)
			case a[1] == "id":
				ids[value]++
			case a[1] == "href" && strings.HasPrefix(value, "#"):
				fragments = append(fragments, value[1:])
			case a[1] == "href" && !urls[value]:
				t.Errorf("the page links to %s, which is in no rule set", value)
			}
		}
	}
	for id, n := range ids {
		if n > 1 {
			t.Errorf("%d elements have the id %q", n, id)
		}
	}
	for _, f := range fragments {
		if ids[f] == 0 {
			t.Errorf("a link leads to #%s, which is not on the page", f)
		}
	}
	for _, bad := range []string{"\x1b", "\u202e", "\xff", "\x07", "ZgotmplZ", "<script", "url(", "@import"} {
		if strings.Contains(page, bad) {
			t.Errorf("the page contains %q", bad)
		}
	}
}

// Every class on a page has a rule in the style sheet, so nothing meant to
// look different is plain by mistake.
func TestHTMLStylesEveryClass(t *testing.T) {
	styled := map[string]bool{}
	for _, m := range regexp.MustCompile(`\.([a-z][a-z-]*)`).FindAllStringSubmatch(htmlStyle, -1) {
		styled[m[1]] = true
	}
	classes := regexp.MustCompile(`\sclass="([^"]*)"`)
	htmlPages(t, func(t *testing.T, _ *assess.Report, _ []*rules.RuleSet, page string) {
		for _, m := range classes.FindAllStringSubmatch(page, -1) {
			for _, class := range strings.Fields(m[1]) {
				if !styled[class] {
					t.Errorf("the style sheet has no rule for the class %q", class)
				}
			}
		}
	})
}

func TestHTMLHasOnlyItsOwnMarkup(t *testing.T) {
	htmlPages(t, func(t *testing.T, _ *assess.Report, sets []*rules.RuleSet, page string) { checkSafe(t, page, sets) })
}

// hostilePage is a report whose every name and text from the input tries to
// act on a browser or a terminal.
func hostilePage(t *testing.T) (*assess.Report, []*rules.RuleSet) {
	t.Helper()
	r, sets := hostile(t)
	evil := r.Findings[0].Component.Name
	pqc, err := rules.Get("pqc")
	if err != nil {
		t.Fatal(err)
	}
	sets = append(sets, pqc)
	r.RuleSets = append(r.RuleSets, assess.RuleSetInfo{ID: pqc.ID, Version: pqc.Version, Date: pqc.Date})
	r.AssessedAt = evil
	r.Device = &assess.Device{Firmware: evil, Build: evil, Model: evil, VDOMMode: evil}
	side := assess.AuthResult{Verdict: "classical", Label: "Classical", Algorithms: []string{evil}, Certificates: []string{evil}}
	place := assess.Place{Profiles: []assess.Profile{{Name: evil, Lines: &assess.LineRange{First: 1, Last: 2}}}, Defaults: evil}
	for _, typ := range []string{"ike", "ipsec", "tls", evil} {
		r.Protocols = append(r.Protocols, assess.ProtocolResult{
			Name: "FortiOS IPsec phase1-interface " + evil, Type: typ, FromPhase1: evil, FromPhase1Ref: evil, BOMRef: evil,
			KeyExchange:    assess.KexResult{Verdict: "hybrid", Label: "Hybrid", Offered: []string{evil}, Rounds: [][]string{{"none", evil}}, Notes: []string{"addke-responder"}, Facts: []string{evil}},
			Authentication: assess.AuthResult{Verdict: "classical", Label: "Classical", Local: &side, Remote: &side, Reason: evil},
			Place:          place,
		})
	}
	r.Protocols[2].Authentication = side
	r.ChangeTable = &assess.RuleSetInfo{ID: evil, Version: 1, Date: evil, SHA256: evil}
	r.NoChange = []assess.NoChange{{Name: evil, Reason: "finding x: " + evil}}
	r.Changes = []assess.ChangeResult{{ID: evil, Group: "exposed-now", Affected: []assess.Affected{{Name: evil, Place: place}},
		Commands: []assess.CommandResult{{Firmware: evil, Lines: []string{"x"}}}}}
	r.Coverage = &assess.Coverage{SectionsRecorded: true, SectionsRead: []string{evil}, SectionsNotRead: []string{evil}, SettingsNotAssessed: []string{evil}}
	return r, sets
}

// Every group of changes has a heading of its own.
func TestChangeGroupsHaveTitles(t *testing.T) {
	titles := map[string]bool{"": true}
	for _, group := range rules.ChangeGroups {
		if title := changeGroupTitles[group]; titles[title] {
			t.Errorf("group %s has the title %q, which is empty or another group's", group, title)
		} else {
			titles[title] = true
		}
	}
}

// What has no change is listed by reason, and each name once per reason: a
// certificate can have a short key and a SHA-1 signature.
func TestNoChangeByReason(t *testing.T) {
	r := &assess.Report{OS: "FortiOS", ChangeTable: &assess.RuleSetInfo{ID: "fortios-changes", Version: 1}, NoChange: []assess.NoChange{
		{Name: "FortiOS a", Reason: "finding x: built in"}, {Name: "FortiOS b", Reason: "finding x: no change"},
		{Name: "FortiOS a", Reason: "finding y: built in"}, {Name: "FortiOS c", Reason: "finding y: built in."},
		{Name: "FortiOS b", Reason: "finding y: built in"},
	}}
	want := "NO CHANGE SUGGESTED\n\n- a, c, b: built in.\n- b: no change.\n"
	if text := string(Text(r, nil, Backup{})); !strings.Contains(text, want) {
		t.Errorf("want %q in\n%s", want, text)
	}
}

// Names, warnings and file names come from the input. They show as text,
// whatever they hold.
func TestHTMLEscapesNames(t *testing.T) {
	r, sets := hostilePage(t)
	evil := r.Findings[0].Component.Name
	for _, o := range []Backup{{}, {File: evil, SHA256: evil, Notes: []string{evil}}} {
		page := render(t, r, sets, o)
		checkSafe(t, page, sets)
		text := pageText(page)
		for _, want := range []string{"<img src=x onerror=alert(1)>", `\x1b[31mred`, `\u202eevil`, `line\nbreak \xff`, "&lt; line", `bom-ref "<a>" twice`} {
			if !strings.Contains(text, want) {
				t.Errorf("the page does not show %q", want)
			}
		}
		if strings.Contains(text, "not hex") {
			t.Error("the page shows a hash that is not hexadecimal")
		}
	}
}

// Precautions have a part of their own, with one row for each rule. Nothing in
// it reads as a weakness of today: no status, and no word of one.
func TestPrecautionsAreNotWeaknesses(t *testing.T) {
	sets, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("../../testdata/golden/fortios-fgvm-multivdom-7.6.cdx.json")
	if err != nil {
		t.Fatal(err)
	}
	c, err := assess.Read(data)
	if err != nil {
		t.Fatal(err)
	}
	r := assess.Run(c, sets, assess.Meta{})
	page := render(t, r, sets, Backup{})
	const lead = "No practical attack on these keys is public. Security agencies advise longer ones as a precaution, until post-quantum cryptography takes over. 3 of the 3 rules match, in 6 places."
	want := []string{
		"Elliptic curve below 384 bits" +
			" | IPsec phase1-interface test-vpn1 (vdom root): DH group 19 (ECP-256), line 104" +
			" | admin SSH: curve25519-sha256@libssh.org, ecdh-sha2-nistp256, ecdsa-sha2-nistp256, ssh-ed25519, firmware defaults (7.6)",
		"Finite-field Diffie-Hellman group below 3072 bits" +
			" | IPsec phase1-interface test-vpn1 (vdom root): DH group 14 (MODP-2048), line 104" +
			" | IPsec phase2-interface test-vpn1-p2 (vdom root): DH group 14 (MODP-2048), line 113" +
			" | admin SSH: diffie-hellman-group14-sha256, firmware defaults (7.6)",
		"RSA key below 3072 bits | certificate local Fortinet_Factory (global): RSA-2048, lines 35, 87, 121",
	}
	if got := tableRows(t, page, "weak-1"); !slices.Equal(got, want) {
		t.Errorf("rows\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	_, html, _ := strings.Cut(page, `<section id="weak-1">`)
	html, _, _ = strings.Cut(html, "</section>")
	_, text, ok := strings.Cut(string(Text(r, sets, Backup{})), "\nPRECAUTIONS (3)\n")
	text, _, _ = strings.Cut(text, "\nWHAT TO CHANGE")
	if !ok {
		t.Fatal("the text has no part PRECAUTIONS (3)")
	}
	for name, part := range map[string]string{"page": oneLine(pageText(html)), "text": oneLine(text)} {
		if !strings.Contains(part, lead) {
			t.Errorf("the %s does not begin with %q:\n%s", name, lead, part)
		}
		if name == "text" {
			for _, row := range want {
				for _, piece := range strings.Split(row, " | ") {
					if !strings.Contains(part, piece) {
						t.Errorf("the text lacks %q", piece)
					}
				}
			}
		}
		for _, bad := range []string{"weak", "disallowed", "deprecated", "status", "insecure", "broken"} {
			if strings.Contains(strings.ToLower(part), bad) {
				t.Errorf("the %s says %q of a precaution:\n%s", name, bad, part)
			}
		}
	}
}

// Every verdict has its short meaning and a look the style sheet knows.
func TestHTMLVerdictsAreComplete(t *testing.T) {
	want := map[string]string{
		rules.VerdictPQ: "good", rules.VerdictHybrid: "good", rules.VerdictPPK: "good",
		rules.VerdictOtherPQ: "warn", rules.VerdictPQOptional: "warn",
		rules.VerdictClassical: "bad", rules.VerdictUnknown: "none",
		rules.VerdictEncryptionOptional: "bad", rules.VerdictUnencrypted: "bad",
	}
	for _, v := range rules.KeyExchangeVerdicts {
		if shortMeaning[v] == "" {
			t.Errorf("verdict %s has no short meaning", v)
		}
		if verdictClass(v) != want[v] {
			t.Errorf("verdict %s looks %q, want %q", v, verdictClass(v), want[v])
		}
	}
	if len(want) != len(rules.KeyExchangeVerdicts) || len(shortMeaning) != len(rules.KeyExchangeVerdicts) {
		t.Errorf("%d short meanings for %d verdicts", len(shortMeaning), len(rules.KeyExchangeVerdicts))
	}
	for _, class := range []string{"good", "warn", "bad", "none"} {
		if !strings.Contains(htmlTemplate, `<symbol id="i-`+class+`"`) || !strings.Contains(htmlStyle, ".icon."+class+" ") || !strings.Contains(htmlStyle, ".bar ."+class+" ") {
			t.Errorf("the look %q has no icon or color", class)
		}
	}
	if verdictClass("something new") != "none" {
		t.Error("an unknown verdict must not look good")
	}
}

// Every status that a built-in rule gives has its look.
func TestHTMLStatuses(t *testing.T) {
	want := map[string]string{"unencrypted": "bad", "disallowed": "bad", "deprecated": "warn", "precaution": "warn"}
	sets, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	for _, rs := range sets {
		for status := range rs.Statuses {
			if want[status] == "" || statusClass(status) != want[status] {
				t.Errorf("status %s of rule set %s looks %q, want %q", status, rs.ID, statusClass(status), want[status])
			}
		}
	}
}

func protocolsWith(verdicts ...string) []assess.ProtocolResult {
	var ps []assess.ProtocolResult
	for i, v := range verdicts {
		ps = append(ps, assess.ProtocolResult{Name: strconv.Itoa(i), BOMRef: "ref-" + strconv.Itoa(i), Type: "ike", KeyExchange: assess.KexResult{Verdict: v}})
	}
	return ps
}

// The bar's parts fill it from end to end, worst first, and one tunnel in
// two thousand still shows.
func TestHTMLBar(t *testing.T) {
	rs, err := rules.Get("pqc")
	if err != nil {
		t.Fatal(err)
	}
	many := slices.Repeat([]string{rules.VerdictHybrid}, 1999)
	a := &htmlAnswer{}
	a.verdicts(rs.PQC, protocolsWith(append(many, rules.VerdictClassical)...))
	if len(a.Verdicts) != 2 || a.Verdicts[0].Class != "bad" || a.Verdicts[0].Count != 1 || a.Verdicts[1].Count != 1999 {
		t.Fatalf("verdicts %+v", a.Verdicts)
	}
	if a.Bar != "1 Classical only, 1999 Hybrid" {
		t.Errorf("the bar reads %q", a.Bar)
	}
	at := 0.0
	for _, v := range a.Verdicts {
		x, w := number(t, v.X), number(t, v.Width)
		if x-at > 0.01 || at-x > 0.01 {
			t.Errorf("a part starts at %v, the one before ends at %v", x, at)
		}
		if w < 0.9 {
			t.Errorf("a part is only %v%% wide", w)
		}
		at = x + w
	}
	if at < 99.99 || at > 100.01 {
		t.Errorf("the bar ends at %v%%", at)
	}
}

func number(t *testing.T, percent string) float64 {
	t.Helper()
	f, err := strconv.ParseFloat(strings.TrimSuffix(percent, "%"), 64)
	if err != nil || !strings.HasSuffix(percent, "%") {
		t.Fatalf("%q is not a percentage", percent)
	}
	return f
}

// Rows come worst first, and a phase 2 right after its phase 1.
func TestHTMLRowOrder(t *testing.T) {
	ps := protocolsWith(rules.VerdictHybrid, rules.VerdictClassical, rules.VerdictHybrid, rules.VerdictUnknown, rules.VerdictClassical, rules.VerdictClassical)
	ps[0].Name, ps[0].Type, ps[0].FromPhase1Ref = "0 of 2", "ipsec", "ref-2"
	ps[5].Name, ps[5].Type, ps[5].FromPhase1Ref = "5 of 1", "ipsec", "ref-1"
	var got []string
	for _, p := range worstFirst(ps) {
		got = append(got, p.Name)
	}
	if want := "3, 1, 5 of 1, 4, 2, 0 of 2"; strings.Join(got, ", ") != want {
		t.Errorf("order %q, want %q", strings.Join(got, ", "), want)
	}
	if ps[0].Name != "0 of 2" {
		t.Error("sorting changed the report")
	}
	// A CBOM from another tool may have no bom-refs.
	for i := range ps {
		ps[i].BOMRef, ps[i].FromPhase1Ref = "", ""
	}
	if n := len(worstFirst(ps)); n != len(ps) {
		t.Errorf("%d of %d rows", n, len(ps))
	}
}

func TestHTMLNames(t *testing.T) {
	for _, c := range []struct{ name, typ, own, kind string }{
		{"FortiOS IPsec phase1-interface to-dc1", "ike", "to-dc1", "IPsec phase1-interface"},
		{"FortiOS IPsec phase2 old (vdom root)", "ipsec", "old", "IPsec phase2, vdom root"},
		{"FortiOS IPsec phase1-interface a (vdom b) (vdom c)", "ike", "a (vdom b)", "IPsec phase1-interface, vdom c"},
		{"FortiOS IPsec phase1-interface (vdom c)", "ike", "(vdom c)", "IPsec phase1-interface"},
		{"FortiOS IPsec phase1-interface  ", "ike", "IPsec phase1-interface", "IPsec phase 1 (IKE)"},
		{"FortiOS admin SSH", "ssh", "admin SSH", ""},
		{"FortiOS SSL VPN TLS 1.3", "tls", "SSL VPN TLS 1.3", ""},
		{"gateway", "tls", "gateway", "TLS"},
		{"", "tls", "(unnamed)", "TLS"},
	} {
		if own, kind := splitName(web.forReport(&assess.Report{OS: "FortiOS"}), c.name, c.typ); own != c.own || kind != c.kind {
			t.Errorf("splitName(%q, %q) = %q, %q, want %q, %q", c.name, c.typ, own, kind, c.own, c.kind)
		}
	}
	for _, c := range []struct {
		offered []string
		want    string
	}{
		{[]string{"MODP-2048"}, "DH group 14"},
		{[]string{"ECP-384", "MODP-1536"}, "DH groups 20, 5"},
		{[]string{"MODP-2048", "GOST"}, ""}, // half a list would mislead
		{[]string{"none"}, ""},
		{nil, ""},
	} {
		if got := groupNumbers(c.offered); got != c.want {
			t.Errorf("groupNumbers(%q) = %q, want %q", c.offered, got, c.want)
		}
	}
}

// A device can have hundreds of tunnels, so all those that one rule finds are
// one entry, and count as one weak setting. The Markdown and JSON reports still
// have a finding for each. Services are few, so each is an entry by itself.
func TestTunnelsOfARuleAreOneEntry(t *testing.T) {
	sets, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	const table, setting = `{"name":"cbom-netscan:fortios:defaults-table","value":"7.6"}`, "vpn ipsec phase1-interface/"
	tunnel := func(name, version, properties string, places string) string {
		return `{"bom-ref":"` + name + `","type":"cryptographic-asset","name":"FortiOS IPsec phase1-interface ` + name + `","properties":[` + properties + `],` +
			`"cryptoProperties":{"assetType":"protocol","protocolProperties":{"type":"ike","version":"` + version + `"}},"evidence":{"occurrences":[` + places + `]}}`
	}
	place := func(line int, symbol string) string {
		return fmt.Sprintf(`{"location":"fw.conf","line":%d,"symbol":"%s"}`, line, setting+symbol)
	}
	comps := []string{
		`{"bom-ref":"tls1","type":"cryptographic-asset","name":"FortiOS admin HTTPS TLS 1.1","cryptoProperties":{"assetType":"protocol","protocolProperties":{"type":"tls","version":"1.1"}}}`,
		`{"bom-ref":"tls2","type":"cryptographic-asset","name":"FortiOS SSL VPN TLS 1.1","properties":[` + table + `],"cryptoProperties":{"assetType":"protocol","protocolProperties":{"type":"tls","version":"1.1"}}}`,
		`{"bom-ref":"des","type":"cryptographic-asset","name":"DES-CBC","cryptoProperties":{"assetType":"algorithm"}}`,
		tunnel("a", "1", table, place(11, "a/ike-version")+","+place(12, "a/proposal")),
		tunnel("b", "2", table+`,{"name":"cbom-netscan:fortios:signature-hash-alg:value","value":"sha1"}`, place(20, "b/ike-version")+","+place(21, "b/signature-hash-alg")),
	}
	for i := range 40 {
		name := fmt.Sprintf("c%02d", i)
		comps = append(comps, tunnel(name, "1", table, place(100+i, name+"/proposal")))
	}
	c, err := assess.Read([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[` + strings.Join(comps, ",") + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	r := assess.Run(c, sets, assess.Meta{})
	if len(r.Findings) != 45 {
		t.Fatalf("%d findings, want two for TLS 1.1, one for DES, one for SHA-1 and 41 for IKEv1", len(r.Findings))
	}
	page := render(t, r, sets, Backup{})
	rows := tableRows(t, page, "weak-0")
	want := []string{
		"SSL VPN TLS 1.1 | TLS 1.1 | disallowed | firmware defaults (7.6)",
		"admin HTTPS TLS 1.1 | TLS 1.1 | disallowed | no location in the CBOM",
		"DES-CBC | DES | disallowed | no location in the CBOM",
		"SHA-1 in signatures | 1 tunnel | disallowed | IPsec phase1-interface b, line 21",
		"IKEv1 | 41 tunnels | deprecated | IPsec phase1-interface a, line 11 | IPsec phase1-interface c00, firmware defaults (7.6) | ",
	}
	last := len(want) - 1
	if len(rows) != len(want) || !slices.Equal(rows[:last], want[:last]) || !strings.HasPrefix(rows[last], want[last]) || strings.Count(rows[last], "firmware defaults (7.6)") != 40 {
		t.Errorf("rows\n%s\nwant\n%s and the other tunnels", strings.Join(rows, "\n"), strings.Join(want, "\n"))
	}
	if !strings.Contains(page, "<summary>35 more</summary>") {
		t.Error("the page does not fold the long list of tunnels")
	}
	const count = "4 of the 22 rules match, in 5 findings."
	if !strings.Contains(oneLine(pageText(page)), count) {
		t.Errorf("the page lacks %q", count)
	}
	text := string(Text(r, sets, Backup{}))
	for _, want := range []string{count, "IKEv1: DEPRECATED 41 tunnels - IPsec phase1-interface a, line 11 - IPsec phase1-interface c00, firmware defaults (7.6) -"} {
		if !strings.Contains(oneLine(text), want) {
			t.Errorf("the text lacks %q", want)
		}
	}
	const inMarkdown = "**4 of the 22 rules match (3 `disallowed`, 1 `deprecated`), in 45 findings.**"
	if md := string(Markdown(r, sets)); !strings.Contains(md, inMarkdown) || strings.Count(md, "| `ikev1` | deprecated | ") != 41 {
		t.Errorf("the Markdown report lacks %q or one of the 41 tunnels", inMarkdown)
	}
	if got := Found(r); !strings.HasPrefix(got, "5 weak settings, ") {
		t.Errorf("Found = %q, want 5 weak settings", got)
	}
}

// A long list shows its first entries and folds the others away; none is
// left out.
func TestHTMLFoldsLongLists(t *testing.T) {
	r, sets := hostile(t)
	r.Findings[0].Occurrences = nil
	for i := range 40 {
		r.Findings[0].Occurrences = append(r.Findings[0].Occurrences, assess.Occurrence{Symbol: fmt.Sprintf("place-%d.", i), Line: i + 1})
	}
	page := render(t, r, sets, Backup{})
	open, folded, ok := strings.Cut(page, "<summary>34 more</summary>")
	if !ok || !strings.Contains(open, "line 6: place-5.") || strings.Contains(open, "line 7: ") || !strings.Contains(folded, "line 40: place-39.") {
		t.Error("the page does not show 6 of 40 places and fold the others")
	}
	if l := newHTMLList(make([]string, 7)); len(l.First) != 7 || l.Rest != nil {
		t.Errorf("a list of 7 is folded into %d and %d", len(l.First), len(l.Rest))
	}
}

// A report about nothing still gives a page that says so.
func TestHTMLOfAnEmptyReport(t *testing.T) {
	sets, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	r := &assess.Report{}
	for _, rs := range sets {
		r.RuleSets = append(r.RuleSets, assess.RuleSetInfo{ID: rs.ID})
	}
	page := render(t, r, sets, Backup{File: "fw.conf"})
	checkSafe(t, page, sets)
	text := pageText(page)
	for _, want := range []string{"fw.conf", noProtocols, "Nothing found: none of the 22 rules matches.", "Nothing found: none of the 3 rules matches."} {
		if !strings.Contains(text, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Contains(page, `class="bar"`) || strings.Contains(page, `id="tunnels"`) {
		t.Error("a page without protocols has a bar or a table of them")
	}
	if device, result, incomplete := Headline(r); device != "" || result != noProtocols || incomplete != "" {
		t.Errorf("Headline = %q, %q, %q", device, result, incomplete)
	}
}
