// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	_ "embed" // for the template and its style sheet
	"encoding/base64"
	"fmt"
	"html/template"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess"
	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

var (
	//go:embed html.tmpl
	htmlTemplate string
	//go:embed html.css
	htmlStyleFile string

	// htmlStyle is html.css without its license comment, and htmlStyleHash
	// the source the page's Content-Security-Policy allows: this style sheet
	// and nothing else.
	_, htmlStyle, _ = strings.Cut(htmlStyleFile, "*/\n")
	htmlStyleHash   = styleHash(htmlStyle)

	htmlPageTemplate = template.Must(template.New("report").Parse(htmlTemplate))
)

func styleHash(css string) string {
	sum := sha256.Sum256([]byte(css))
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
}

// Backup says which configuration backup an HTML or text report was made
// directly from. The zero value is a report about a CBOM file.
type Backup struct {
	File   string // the backup's file name
	SHA256 string // hex SHA-256 of the backup's bytes
	// Notes are the warnings from reading the backup, which the CBOM and so
	// the assessment do not hold.
	Notes []string
}

// HTML returns r as one HTML file for a browser: no script, nothing loaded
// from anywhere, and a Content-Security-Policy that says so. It gives the same
// verdicts, findings and changes as Markdown. sets are the rule sets r was
// made with.
//
// Every string of the page is plain text that html/template escapes where it
// is used; names from the CBOM go through visible first, so a character such
// as a bidirectional override shows instead of acting. Links come only from
// the rule sets.
func HTML(r *assess.Report, sets []*rules.RuleSet, from Backup) ([]byte, error) {
	var b bytes.Buffer
	if err := htmlPageTemplate.Execute(&b, newHTMLPage(web.forReport(r), r, sets, from)); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// htmlPage is what the page shows, in order. The text report is written from
// it too, with the words of a terminal.
type htmlPage struct {
	w words

	Style     template.CSS
	StyleHash string

	File, Device, Checked, Version string
	OS                             string // the operating system that commands are for
	Answer                         *htmlAnswer
	Found                          string // what else there is, in numbers
	Weak                           []htmlWeak
	Changes                        *htmlChanges
	Coverage                       *htmlCoverage
	Warnings                       []string // from reading the backup and from the assessment
	NotJudged                      []htmlLimits
	Meanings                       []htmlMeanings
	Sources                        []htmlSources
	About                          []htmlAbout
}

// htmlAnswer is the pqc part: the answer in one line, how many protocols have
// each verdict, and one row per protocol.
type htmlAnswer struct {
	Summary    string
	Incomplete string        // why the configuration may lack settings, or ""
	Verdicts   []htmlVerdict // worst first, only those that occur
	Bar        string        // the bar in words
	Rows       []htmlRow
	IfChosen   string // explains "if chosen", when a row says it
	Notes      []htmlNote
}

type htmlVerdict struct {
	Class, Label, Meaning string
	Count                 int
	X, Width              string // its part of the bar, in percent
}

type htmlRow struct {
	Name, Kind       string
	Class, Verdict   string
	From, Category   string // From is the phase 1 of a phase 2
	OwnVerdict       bool   // the verdict is not that of From
	Options, Groups  string
	Notes            []int
	Auth, AuthDetail string
	Local, Remote    string // each side, when it says more than Auth
	AuthNotes        []int
	Lines, Defaults  string
	Profiles         []htmlProfile
}

// htmlProfile is a profile that a protocol uses. Its lines are apart from its
// name, so that a narrow column breaks between the two and not in the lines.
type htmlProfile struct{ Name, Lines string }

type htmlNote struct {
	N    int
	Text string
}

// htmlWeak is a rule set of findings: what matched, or that nothing did.
type htmlWeak struct {
	Title, Summary string // Summary is what matched
	Rows           []htmlFinding
	Statuses       []htmlMeaning // none in a rule set of advice
}

// htmlFinding is a finding or, in a rule set of advice, a rule with all it
// matched; that has a Name and Where only.
type htmlFinding struct {
	Name, Class, Status, Summary string
	Where                        htmlList
}

// htmlList is a list that shows its first entries and folds the others away.
type htmlList struct{ First, Rest []string }

const htmlListLen = 6

func newHTMLList(all []string) htmlList {
	if len(all) <= htmlListLen+1 { // folding one entry away saves nothing
		return htmlList{First: all}
	}
	return htmlList{First: all[:htmlListLen], Rest: all[htmlListLen:]}
}

type htmlChanges struct {
	Count    int
	Replace  string // what to put in place of the commands' placeholders
	Note     string // what the change table says about all its commands
	Groups   []htmlGroup
	NoChange []htmlNoChange
}

// htmlNoChange is a reason why no change is suggested, and what it is about.
type htmlNoChange struct {
	Reason string
	Names  htmlList
}

type htmlGroup struct {
	Title string
	List  []htmlChange
}

type htmlChange struct {
	N                  int
	Title, Text, Needs string
	Affected           htmlList
	Commands           []htmlCommand
	Sources            string
}

type htmlCommand struct{ Firmware, Lines string }

type htmlCoverage struct {
	Counts                  string
	Recorded                bool
	Read, NotRead, NameOnly []string
}

// htmlLimits is what a rule set does not judge.
type htmlLimits struct {
	Title string
	List  []string
}

type htmlMeaning struct{ Class, Label, Text string }

type htmlMeanings struct {
	Title string
	List  []htmlMeaning
}

type htmlSources struct {
	Title string
	List  []htmlSource
}

type htmlSource struct {
	About string
	Cites []rules.Source
}

type htmlAbout struct{ Label, Value, Hash string }

// shortMeaning says in a few words what a key exchange verdict means; the
// rule set's exact definition is in the page too.
var shortMeaning = map[string]string{
	rules.VerdictPQ:         "Every option a peer can pick includes a NIST post-quantum algorithm.",
	rules.VerdictHybrid:     "Every option combines classical key exchange with a NIST post-quantum algorithm.",
	rules.VerdictOtherPQ:    "Every option is post-quantum, but at least one not with a NIST standard.",
	rules.VerdictPPK:        "A required post-quantum preshared key protects the traffic keys, if it is strong.",
	rules.VerdictPQOptional: "Some options are post-quantum and some are not, so a connection can end up classical.",
	rules.VerdictClassical:  "A quantum computer could break it: no option uses a NIST post-quantum algorithm.",
	rules.VerdictUnknown:    "The options a peer can pick are not recorded, or not recognised.",

	rules.VerdictEncryptionOptional: "A peer can pick no encryption, and then whoever can see the traffic can read it today.",
	rules.VerdictUnencrypted:        "Nothing encrypts the traffic, so whoever can see it can read it today.",
}

// verdictClass is the look of a key exchange verdict: good when every
// connection is protected, warn when some may be or the protection is not a
// NIST standard, bad when none is or one may not even be encrypted, and none
// when it is not known.
func verdictClass(verdict string) string {
	switch verdict {
	case rules.VerdictPQ, rules.VerdictHybrid, rules.VerdictPPK:
		return "good"
	case rules.VerdictOtherPQ, rules.VerdictPQOptional:
		return "warn"
	case rules.VerdictClassical, rules.VerdictEncryptionOptional, rules.VerdictUnencrypted:
		return "bad"
	}
	return "none"
}

// statusClass is the look of a finding's status: bad for what its source no
// longer allows and for traffic that nothing encrypts.
func statusClass(status string) string {
	switch status {
	case "disallowed", "unencrypted":
		return "bad"
	}
	return "warn"
}

func newHTMLPage(w words, r *assess.Report, sets []*rules.RuleSet, from Backup) *htmlPage {
	p := &htmlPage{
		w:         w,
		Style:     template.CSS(htmlStyle), // #nosec G203 -- a constant of this program
		StyleHash: htmlStyleHash,
		File:      w.text(r.CBOM.File),
		Device:    w.device(r.Device),
		OS:        w.text(r.OS),
		Checked:   htmlTime(r.AssessedAt),
		Found:     Found(r),
		Version:   w.text(r.Tool.Version),
	}
	if from.File != "" {
		p.File = w.text(from.File)
	}
	byID := map[string]*rules.RuleSet{}
	for _, rs := range sets {
		byID[rs.ID] = rs
	}
	for _, info := range r.RuleSets {
		rs := byID[info.ID]
		if rs == nil {
			continue
		}
		if rs.PQC != nil {
			p.pqc(rs, r.Protocols)
		} else {
			p.findings(rs, r.Findings)
		}
		if len(rs.NotJudged) > 0 {
			p.NotJudged = append(p.NotJudged, htmlLimits{rs.Title, rs.NotJudged})
		}
	}
	if c := r.Coverage; p.Answer != nil && c != nil && c.Incomplete != "" {
		p.Answer.Incomplete = mayBeIncomplete + " " + c.Incomplete
	}
	p.changes(r)
	p.coverage(r.Coverage)
	for _, n := range from.Notes {
		p.Warnings = append(p.Warnings, w.text(n))
	}
	for _, wr := range r.Warnings {
		p.Warnings = append(p.Warnings, w.text(wr.Message))
	}
	p.about(r, from)
	return p
}

// Headline is what a report says in short, for a terminal: the device, or ""
// when the CBOM records none, the post-quantum result in one line, and why the
// report may be incomplete, or "".
func Headline(r *assess.Report) (device, result, incomplete string) {
	device, result = web.device(r.Device), noProtocols
	if len(r.Protocols) > 0 {
		result = summary(r.Protocols)
	}
	if c := r.Coverage; c != nil && c.Incomplete != "" {
		incomplete = mayBeIncomplete + " " + c.Incomplete
	}
	return device, result, incomplete
}

const noProtocols = "No protocol was found."

// Found counts what a report lists besides the post-quantum result, such as
// "5 weak settings, 2 precautions and 6 suggested changes". Weak settings and
// precautions are counted as the report lists them.
func Found(r *assess.Report) string {
	count := func(n int, one, many string) string {
		if n == 0 {
			return "no " + many
		}
		return fmt.Sprintf("%d %s", n, plural(n, one, many))
	}
	var weak, advice bool
	isAdvice := map[string]bool{}
	for _, rs := range r.RuleSets {
		isAdvice[rs.ID] = rs.Advice
		weak = weak || !rs.Advice && rs.ID != "pqc"
		advice = advice || rs.Advice
	}
	var weakSettings []assess.Finding
	precautions := map[string]bool{}
	for _, f := range r.Findings {
		if isAdvice[f.RuleSet] {
			precautions[f.RuleSet+" "+f.Rule] = true
		} else {
			weakSettings = append(weakSettings, f)
		}
	}
	var parts []string
	if weak {
		parts = append(parts, count(len(entries(weakSettings)), "weak setting", "weak settings"))
	}
	if advice {
		parts = append(parts, count(len(precautions), "precaution", "precautions"))
	}
	if r.ChangeTable != nil {
		parts = append(parts, count(len(r.Changes), "suggested change", "suggested changes"))
	}
	return listed(parts)
}

// htmlTime is an RFC 3339 time as people write it, or s when it is not one.
func htmlTime(s string) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return web.text(s)
	}
	return t.UTC().Format("2 January 2006, 15:04 UTC")
}

// pqc fills in the answer from the protocols' verdicts, worst first: what is
// not protected is what a reader looks for.
func (p *htmlPage) pqc(rs *rules.RuleSet, protocols []assess.ProtocolResult) {
	a := &htmlAnswer{Summary: noProtocols}
	p.Answer = a
	d := rs.PQC
	if len(protocols) > 0 {
		a.Summary = summary(protocols)
	}
	a.verdicts(d, protocols)

	var noteOrder []string // rule-set note IDs, and "fact:" plus a fact ID
	mark := func(ids []string, prefix string) []int {
		var marks []int
		for _, id := range ids {
			id = prefix + id
			if !slices.Contains(noteOrder, id) {
				noteOrder = append(noteOrder, id)
			}
			marks = append(marks, slices.Index(noteOrder, id)+1)
		}
		return marks
	}
	for _, pr := range worstFirst(protocols) {
		row := newHTMLRow(p.w, pr)
		row.Notes = append(mark(pr.KeyExchange.Notes, ""), mark(pr.KeyExchange.Facts, "fact:")...)
		row.AuthNotes = mark(pr.Authentication.Notes, "")
		if strings.HasSuffix(row.Category, " if chosen") {
			a.IfChosen = ifChosenMeaning
		}
		a.Rows = append(a.Rows, row)
	}
	src := htmlSources{Title: rs.Title}
	for _, group := range [][]rules.PQAlgorithm{d.KEMs, d.Signatures} {
		for _, g := range bySource(group) {
			var names []string
			for _, alg := range g {
				names = append(names, fmt.Sprintf("%s (category %d)", alg.Name, alg.Category))
			}
			src.List = append(src.List, htmlSource{strings.Join(names, ", ") + ", " + g[0].Standard, g[0].Sources})
		}
	}
	for _, x := range d.Basis {
		src.List = append(src.List, htmlSource{x.About, x.Sources})
	}
	for i, id := range noteOrder {
		n := htmlNote{N: i + 1}
		var cites []rules.Source
		if fid, ok := strings.CutPrefix(id, "fact:"); ok {
			n.Text = "Firmware fact " + idOnly(fid)
			if _, f := rules.FindFact(fid); f != nil {
				n.Text, cites = f.Summary, f.Sources
			}
		} else {
			rn, _ := d.Note(id)
			n.Text, cites = rn.Text, rn.Sources
		}
		a.Notes = append(a.Notes, n)
		src.List = append(src.List, htmlSource{fmt.Sprintf("Note %d", n.N), cites})
	}
	p.Sources = append(p.Sources, src)
	kex, auth := htmlMeanings{Title: "Key exchange"}, htmlMeanings{Title: "Authentication"}
	for _, v := range d.KeyExchange {
		kex.List = append(kex.List, htmlMeaning{Label: v.Label, Text: v.Meaning})
	}
	for _, v := range d.Authentication {
		auth.List = append(auth.List, htmlMeaning{Label: v.Label, Text: v.Meaning})
	}
	p.Meanings = append(p.Meanings, kex, auth)
}

// worstFirst sorts protocols by verdict, and puts each phase 2 that takes its
// phase 1's verdict after that.
func worstFirst(protocols []assess.ProtocolResult) []assess.ProtocolResult {
	phase1 := map[string]int{}
	for i, p := range protocols {
		if p.Type == "ike" && p.BOMRef != "" {
			phase1[p.BOMRef] = i
		}
	}
	type row struct{ verdict, place, phase int }
	order := make([]int, len(protocols))
	rows := make([]row, len(protocols))
	for i, p := range protocols {
		order[i] = i
		rows[i] = row{slices.Index(rules.KeyExchangeVerdicts, p.KeyExchange.Verdict), i, 1}
		if at, ok := phase1[p.FromPhase1Ref]; ok {
			rows[i].place, rows[i].phase = at, 2
		}
	}
	slices.SortStableFunc(order, func(i, j int) int {
		a, b := rows[i], rows[j]
		return cmp.Or(cmp.Compare(b.verdict, a.verdict), cmp.Compare(a.place, b.place), cmp.Compare(a.phase, b.phase))
	})
	out := make([]assess.ProtocolResult, len(protocols))
	for i, at := range order {
		out[i] = protocols[at]
	}
	return out
}

// verdicts counts the protocols by verdict and lays out the bar. A part is at
// least one percent wide, so one tunnel in a thousand still shows.
func (a *htmlAnswer) verdicts(d *rules.PQCData, protocols []assess.ProtocolResult) {
	count := map[string]int{}
	for _, p := range protocols {
		count[p.KeyExchange.Verdict]++
	}
	total := 0.0
	var widths []float64
	var words []string
	for i := len(d.KeyExchange) - 1; i >= 0; i-- {
		v := d.KeyExchange[i]
		n := count[v.ID]
		if n == 0 {
			continue
		}
		w := max(100*float64(n)/float64(len(protocols)), 1)
		total += w
		widths = append(widths, w)
		words = append(words, fmt.Sprintf("%d %s", n, v.Label))
		a.Verdicts = append(a.Verdicts, htmlVerdict{Class: verdictClass(v.ID), Label: v.Label, Meaning: shortMeaning[v.ID], Count: n})
	}
	a.Bar = strings.Join(words, ", ")
	x := 0.0
	for i, w := range widths {
		w = 100 * w / total
		a.Verdicts[i].X, a.Verdicts[i].Width = percent(x), percent(w)
		x += w
	}
}

func percent(f float64) string { return strconv.FormatFloat(f, 'f', 3, 64) + "%" }

// newHTMLRow is a protocol as a table row, without its notes.
func newHTMLRow(w words, p assess.ProtocolResult) htmlRow {
	k, a := p.KeyExchange, p.Authentication
	row := htmlRow{
		Class: verdictClass(k.Verdict), Verdict: k.Label,
		OwnVerdict: rules.InClear(k.Verdict),
		Category:   categoryText(k.Verdict, k.NISTCategory),
		Options:    w.kex(p),
		Auth:       a.Label,
	}
	row.Name, row.Kind = splitName(w, p.Name, p.Type)
	var from []string
	for _, name := range p.Phase1s() {
		own, _ := splitName(w, name, "ike") // always in the phase 2's own VDOM
		from = append(from, own)
	}
	row.From = strings.Join(from, " or ")
	if a.Local != nil && a.Remote != nil {
		// Both sides saying no more than the verdict need no lines of their own.
		if l, r := w.side(*a.Local), w.side(*a.Remote); l != a.Label || r != a.Label {
			row.Local, row.Remote = l, r
		}
	} else {
		row.AuthDetail = strings.TrimPrefix(w.authDetail(a), ": ")
	}
	if p.Type == "ike" || p.Type == "ipsec" {
		row.Groups = groupNumbers(k.Offered)
	}
	if p.Lines != nil {
		row.Lines = w.span(p.Lines)
	}
	for _, profile := range p.Profiles {
		row.Profiles = append(row.Profiles, htmlProfile{w.text(profile.Name), w.lineSpan(profile.Lines)})
	}
	row.Defaults = w.text(p.Defaults)
	return row
}

// ikeGroups are the IANA numbers of IKE's Diffie-Hellman groups. A firewall
// shows and sets a group by its number, as in FortiOS "set dhgrp 14 19".
var ikeGroups = map[string]string{
	"MODP-768": "1", "MODP-1024": "2", "MODP-1536": "5", "MODP-2048": "14", "MODP-3072": "15",
	"MODP-4096": "16", "MODP-6144": "17", "MODP-8192": "18", "ECP-256": "19", "ECP-384": "20", "ECP-521": "21",
	"brainpoolP224r1": "27", "brainpoolP256r1": "28", "brainpoolP384r1": "29", "brainpoolP512r1": "30",
	"X25519": "31", "X448": "32",
}

// groupNumbers gives IKE key exchange options as an administrator set them,
// such as "DH groups 14, 19", or "" when one of them is not such a group.
func groupNumbers(offered []string) string {
	var nums []string
	for _, name := range offered {
		n, ok := ikeGroups[name]
		if !ok {
			return ""
		}
		nums = append(nums, n)
	}
	if len(nums) == 0 {
		return ""
	}
	return "DH " + plural(len(nums), "group ", "groups ") + strings.Join(nums, ", ")
}

// splitName splits a protocol's name into the tunnel's own name, which a
// reader looks for, and where it is: "FortiOS IPsec phase1-interface branch1
// (vdom root)" is "branch1" in "IPsec phase1-interface, vdom root". Other
// names stay whole, with the kind of protocol unless the name says it, as
// "admin SSH" does.
func splitName(w words, name, typ string) (own, kind string) {
	s := strings.TrimPrefix(name, w.drop)
	for _, section := range []string{"IPsec phase1-interface", "IPsec phase1", "IPsec phase2-interface", "IPsec phase2"} {
		if rest, ok := strings.CutPrefix(s, section+" "); ok && strings.TrimSpace(rest) != "" {
			if i := strings.LastIndex(rest, " (vdom "); i > 0 && strings.HasSuffix(rest, ")") {
				return w.text(rest[:i]), section + ", " + w.text(rest[i+2:len(rest)-1])
			}
			return w.text(rest), section
		}
	}
	own, kind = w.name(name), w.text(kindName(typ))
	if strings.Contains(strings.ToLower(own), strings.ToLower(kind)) {
		kind = ""
	}
	return own, kind
}

// findings fills in a rule set's findings.
func (p *htmlPage) findings(rs *rules.RuleSet, all []assess.Finding) {
	var found []assess.Finding
	for _, f := range all {
		if f.RuleSet == rs.ID {
			found = append(found, f)
		}
	}
	switch {
	case len(found) == 0:
		p.Weak = append(p.Weak, htmlWeak{Title: rs.Title, Summary: fmt.Sprintf("Nothing found: none of the %d rules matches.", len(rs.Rules))})
	case rs.Advice:
		p.Weak = append(p.Weak, p.advice(rs, found))
	default:
		p.Weak = append(p.Weak, p.weaknesses(rs, found))
	}
	src := htmlSources{Title: rs.Title}
	for _, rule := range rs.Rules {
		src.List = append(src.List, htmlSource{rule.Summary + " (" + rule.Status + ")", rule.Sources})
	}
	p.Sources = append(p.Sources, src)
}

// advice has one row per rule that matched, with everything that uses such a
// key: a device can have hundreds of tunnels with the same group.
func (p *htmlPage) advice(rs *rules.RuleSet, found []assess.Finding) htmlWeak {
	w := htmlWeak{Title: rs.Title}
	var lead []string
	for _, rule := range rs.Rules {
		var where []string
		for _, f := range found {
			if f.Rule == rule.ID {
				where = append(where, p.w.use(f))
			}
		}
		if len(where) == 0 {
			continue
		}
		w.Rows = append(w.Rows, htmlFinding{Name: rule.Summary, Where: newHTMLList(where)})
		if s := rs.Statuses[rule.Status]; !slices.Contains(lead, s) {
			lead = append(lead, s)
		}
	}
	w.Summary = strings.Join(lead, " ") + " " + matchCount(len(w.Rows), len(rs.Rules), len(found), "place", "places")
	return w
}

// matchCount says how many rules match, and how often.
func matchCount(matched, of, n int, one, many string) string {
	return fmt.Sprintf("%d of the %d rules %s, in %d %s.", matched, of, plural(matched, "matches", "match"), n, plural(n, one, many))
}

// onTunnel reports whether a finding is on a tunnel itself, such as on its IKE
// version, and not on an algorithm that tunnels use.
func onTunnel(f assess.Finding) bool {
	on := f.Protocol()
	return on == "ike" || on == "ipsec"
}

// entries groups findings as a report lists them: each by itself, but all the
// tunnels that one rule matches together, for a device can have hundreds.
func entries(found []assess.Finding) [][]assess.Finding {
	var out [][]assess.Finding
	tunnels := map[string]int{} // where in out the tunnels of a rule are
	for _, f := range found {
		if !onTunnel(f) {
			out = append(out, []assess.Finding{f})
			continue
		}
		rule := f.RuleSet + " " + f.Rule
		i, ok := tunnels[rule]
		if !ok {
			i = len(out)
			tunnels[rule] = i
			out = append(out, nil)
		}
		out[i] = append(out[i], f)
	}
	return out
}

// weaknesses has one row per entry, with every place it was found.
func (p *htmlPage) weaknesses(rs *rules.RuleSet, found []assess.Finding) htmlWeak {
	w := htmlWeak{Title: rs.Title}
	used := map[string]bool{}
	matched := map[string]bool{}
	for _, entry := range entries(found) {
		f := entry[0]
		used[f.Status], matched[f.Rule] = true, true
		name, about, where := p.w.name(f.Component.Name), f.Summary, p.w.places(f)
		if onTunnel(f) {
			name, about, where = f.Summary, fmt.Sprintf("%d %s", len(entry), plural(len(entry), "tunnel", "tunnels")), nil
			for _, tunnel := range entry {
				where = append(where, p.w.use(tunnel))
			}
		}
		w.Rows = append(w.Rows, htmlFinding{Name: name, Class: statusClass(f.Status), Status: p.w.text(f.Status), Summary: about, Where: newHTMLList(where)})
	}
	w.Summary = "Weak today, with no quantum computer needed. " + matchCount(len(matched), len(rs.Rules), len(w.Rows), "finding", "findings")
	for _, st := range statusOrder(rs) {
		if used[st] {
			w.Statuses = append(w.Statuses, htmlMeaning{Class: statusClass(st), Label: st, Text: rs.Statuses[st]})
		}
	}
	return w
}

// changes fills in the changes that apply and what none covers.
func (p *htmlPage) changes(r *assess.Report) {
	if r.ChangeTable == nil {
		return
	}
	c := &htmlChanges{Replace: replaceText(r.Changes)}
	if len(r.Changes) > 0 {
		c.Note = r.ChangeTable.Note
	}
	p.Changes = c
	n := 0
	for _, group := range rules.ChangeGroups {
		g := htmlGroup{Title: changeGroupTitles[group]}
		for _, ch := range r.Changes {
			if ch.Group != group {
				continue
			}
			n++
			hc := htmlChange{N: n, Title: ch.Title, Text: ch.Change, Needs: ch.Needs, Sources: strings.Join(ch.Sources, "; ")}
			var targets []string
			for _, a := range ch.Affected {
				targets = append(targets, p.w.affected(a))
			}
			hc.Affected = newHTMLList(targets)
			for _, cmd := range ch.Commands {
				hc.Commands = append(hc.Commands, htmlCommand{p.w.text(cmd.Firmware), strings.Join(cmd.Lines, "\n")})
			}
			g.List = append(g.List, hc)
		}
		if len(g.List) > 0 {
			c.Groups = append(c.Groups, g)
		}
	}
	c.Count = n
	// One entry per reason, with each name once: ten findings without a change
	// need not say so ten times. The rule a finding matched is in its own table.
	var reasons []string
	names := map[string][]string{}
	seen := map[[2]string]bool{}
	for _, nc := range r.NoChange {
		reason := strings.TrimSuffix(nc.Reason, ".")
		if finding, why, ok := strings.Cut(reason, ": "); ok && strings.HasPrefix(finding, "finding ") {
			reason = why
		}
		name := p.w.name(nc.Name)
		if seen[[2]string{reason, name}] {
			continue
		}
		seen[[2]string{reason, name}] = true
		if names[reason] == nil {
			reasons = append(reasons, reason)
		}
		names[reason] = append(names[reason], name)
	}
	for _, reason := range reasons {
		c.NoChange = append(c.NoChange, htmlNoChange{p.w.text(reason), newHTMLList(names[reason])})
	}
}

// coverage fills in what the CBOM covers.
func (p *htmlPage) coverage(c *assess.Coverage) {
	if c == nil {
		return
	}
	names := func(ss []string) []string {
		out := make([]string, len(ss))
		for i, s := range ss {
			out[i] = p.w.text(s)
		}
		return out
	}
	p.Coverage = &htmlCoverage{
		Counts:   fmt.Sprintf("%d %s and %d %s", c.Protocols, plural(c.Protocols, "protocol", "protocols"), c.Certificates, plural(c.Certificates, "certificate", "certificates")),
		Recorded: c.SectionsRecorded, Read: names(c.SectionsRead), NotRead: names(c.SectionsNotRead), NameOnly: names(c.SettingsNotAssessed),
	}
}

// about fills in what identifies the input, the tool and the rules, so the
// assessment can be repeated.
func (p *htmlPage) about(r *assess.Report, from Backup) {
	add := func(label, value, hash string) {
		if value != "" || hash != "" {
			p.About = append(p.About, htmlAbout{label, value, hexOnly(hash)})
		}
	}
	if from.File != "" {
		add("Configuration backup", p.w.text(from.File), from.SHA256)
	} else {
		add("CBOM", p.w.text(r.CBOM.File), r.CBOM.SHA256)
		add("CBOM serial number", p.w.text(r.CBOM.SerialNumber), "")
		made := p.w.text(r.CBOM.Timestamp)
		if r.CBOM.Generator != "" {
			made = strings.TrimSpace(made + " by " + p.w.text(r.CBOM.Generator))
		}
		add("CBOM made", made, "")
	}
	version := func(i *assess.RuleSetInfo) string {
		return fmt.Sprintf("version %d (%s)", i.Version, p.w.text(i.Date))
	}
	for _, rs := range r.RuleSets {
		add("Rule set "+idOnly(rs.ID), version(&rs), rs.SHA256)
	}
	if t := r.ChangeTable; t != nil {
		add("Change table "+idOnly(t.ID), version(t), t.SHA256)
	}
	if t := r.FactTable; t != nil {
		add("Fact table "+idOnly(t.ID), version(t), t.SHA256)
	}
	add("Tool", strings.TrimSpace("cbom-netscan "+p.Version), "")
}
