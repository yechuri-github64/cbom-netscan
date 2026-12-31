// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess"
	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

// words writes the phrases the Markdown, HTML and text reports share, so all
// say the same. They differ only in how a name from the CBOM (text) and a text
// of a rule set (plain) are written, in the prefix a name loses, and in the
// dash of a line range.
type words struct {
	text, plain func(string) string
	drop, dash  string
}

var (
	md = words{text: text, plain: plain, dash: "–"}
	// The HTML template escapes for HTML; a name only has to be visible.
	web = words{text: visible, plain: asIs, dash: "–"}
	// A terminal may not show a character outside ASCII, so the text report
	// writes none of its own.
	term = words{text: visible, plain: asIs, dash: "-"}
	// A spreadsheet can take "5-12" for a date.
	sheet = words{text: asIs, plain: asIs, dash: " to "}
)

// forReport returns the words for a page about one device, which does not repeat
// the device's operating system in every name.
func (w words) forReport(r *assess.Report) words {
	w.drop = r.OS + " "
	return w
}

func asIs(s string) string { return s }

// visible writes the characters a terminal or browser could act on (controls,
// ESC, bidirectional overrides) and invalid UTF-8 as Go escapes such as \x1b
// or \u202e, so they show instead of acting. Other text is unchanged.
func visible(s string) string {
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
	return b.String()
}

// placeholders are the words in capitals that the commands of the change tables
// have in place of a value only the reader knows, and what to put there.
var placeholders = [][2]string{
	{"TUNNEL", "the tunnel's name"},
	{"PHASE2", "the phase 2's name"},
	{"USER", "each user's name"},
	{"GATEWAY", "the IKE gateway's name"},
	{"PROFILE", "the profile's name"},
	{"CERTIFICATE", "the certificate's name"},
	{"GROUP", "each group to delete"},
	{"HASH", "each hash to delete"},
	{"KEYID", "a name you choose for the key"},
	{"SECRET", "a secret you choose"},
}

// replaceText says what to put in place of the placeholders in the commands
// of a report's changes. It names those the commands have and no others, and
// is empty when they have none.
func replaceText(changes []assess.ChangeResult) string {
	used := map[string]bool{}
	for _, c := range changes {
		for _, cmd := range c.Commands {
			for _, word := range strings.Fields(strings.Join(cmd.Lines, "\n")) {
				used[word] = true
			}
		}
	}
	var parts []string
	for _, p := range placeholders {
		if used[p[0]] {
			parts = append(parts, p[0]+" with "+p[1])
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "In the commands, replace " + listed(parts) + "."
}

// mayBeIncomplete starts what a report says when the configuration may lack
// settings of the device (assess.Coverage.Incomplete).
const mayBeIncomplete = "This report may be incomplete."

// listed joins the items of a sentence, as "a, b and c".
func listed(items []string) string {
	last := len(items) - 1
	if last < 1 {
		return strings.Join(items, "")
	}
	return strings.Join(items[:last], ", ") + " and " + items[last]
}

// unnamed stands for a component whose name is empty.
const unnamed = "(unnamed)"

// name is a component's name as inline text, or unnamed.
func (w words) name(s string) string {
	if s = strings.TrimSpace(s); s == "" {
		return unnamed
	}
	return w.text(strings.TrimPrefix(s, w.drop))
}

// span is a range of configuration lines, such as "151–157".
func (w words) span(r *assess.LineRange) string {
	if r.First == r.Last {
		return strconv.Itoa(r.First)
	}
	return fmt.Sprintf("%d%s%d", r.First, w.dash, r.Last)
}

// lineSpan is a range of configuration lines, such as "lines 151–157".
func (w words) lineSpan(r *assess.LineRange) string {
	if r.First == r.Last {
		return "line " + w.span(r)
	}
	return "lines " + w.span(r)
}

// profile names a profile with its lines, such as "IKE crypto profile strong:
// lines 45–52".
func (w words) profile(p assess.Profile) string {
	return w.text(p.Name) + ": " + w.lineSpan(p.Lines)
}

// affected names a protocol or component a change applies to, with its
// configuration lines, such as "FortiOS SSL VPN DTLS 1.0 (line 8999;
// defaults 7.4)".
func (w words) affected(a assess.Affected) string {
	var parts []string
	if a.Lines != nil {
		parts = append(parts, w.lineSpan(a.Lines))
	}
	for _, p := range a.Profiles {
		parts = append(parts, w.profile(p))
	}
	if a.Defaults != "" {
		parts = append(parts, "defaults "+w.text(a.Defaults))
	}
	if len(parts) == 0 {
		return w.name(a.Name)
	}
	return w.name(a.Name) + " (" + strings.Join(parts, "; ") + ")"
}

// device describes the device the CBOM records, such as "FortiOS 7.6.7
// build 3704 on FGVMH6, multi-VDOM", or "" when it records none.
func (w words) device(d *assess.Device) string {
	if d == nil {
		return ""
	}
	var s string
	if d.Firmware != "" {
		s = d.OS + " " + w.text(d.Firmware)
		if d.Build != "" {
			s += " build " + w.text(d.Build)
		}
	}
	if d.Model != "" {
		if s != "" {
			s += " on "
		}
		s += w.text(d.Model)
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

// where says where an occurrence is: its symbol, or else its location, with
// its context.
func (w words) where(o assess.Occurrence) string {
	where := w.text(o.Symbol)
	if where == "" {
		where = w.text(o.Location)
	}
	if o.Context != "" {
		where += " (" + w.text(o.Context) + ")"
	}
	return where
}

// places lists where a finding is, each configured place with its line.
func (w words) places(f assess.Finding) []string {
	var out []string
	for _, o := range f.Occurrences {
		s := w.where(o)
		if o.Line > 0 {
			s = fmt.Sprintf("line %d: %s", o.Line, s)
		}
		out = append(out, s)
	}
	if f.Defaults != "" {
		out = append(out, "firmware defaults ("+w.text(f.Defaults)+")")
	}
	if len(out) == 0 {
		out = []string{"no location in the CBOM"}
	}
	return out
}

// algorithms names what a component uses by itself, the Diffie-Hellman groups
// of a tunnel also by number, such as "DH group 19 (ECP-256)".
func (w words) algorithms(f assess.Finding) string {
	names := w.join(f.Algorithms, ", ")
	if on := f.Protocol(); on == "ike" || on == "ipsec" {
		if groups := groupNumbers(f.Algorithms); groups != "" {
			return groups + " (" + names + ")"
		}
	}
	return names
}

// use says in one line what a finding is on, the algorithms it uses by itself
// if it is about those, and where, such as
// "IPsec phase1-interface to-cloud: DH group 19 (ECP-256), line 41".
func (w words) use(f assess.Finding) string {
	parts := []string{w.name(f.Component.Name)}
	if len(f.Algorithms) > 0 {
		parts[0] += ": " + w.algorithms(f)
	}
	var in []string // the profiles that have the lines, "" for f's component
	lines := map[string][]string{}
	seen := map[string]bool{}
	first := func(s string) bool {
		was := seen[s]
		seen[s] = true
		return !was
	}
	for _, o := range f.Occurrences {
		if o.Line <= 0 {
			if at := w.where(o); first(at) {
				parts = append(parts, at)
			}
			continue
		}
		line, profile := strconv.Itoa(o.Line), o.Profile()
		if first("in " + profile) {
			in = append(in, profile)
		}
		if first(line + " of " + profile) {
			lines[profile] = append(lines[profile], line)
		}
	}
	for _, profile := range in {
		s := plural(len(lines[profile]), "line ", "lines ") + strings.Join(lines[profile], ", ")
		if profile != "" {
			s += " (" + w.text(profile) + ")"
		}
		parts = append(parts, s)
	}
	if f.Defaults != "" {
		parts = append(parts, "firmware defaults ("+w.text(f.Defaults)+")")
	}
	return strings.Join(parts, ", ")
}

// kex describes the key exchange options as recorded.
func (w words) kex(p assess.ProtocolResult) string {
	k := p.KeyExchange
	if k.OfferedSource == "firmware-fact" {
		return "At least " + w.join(k.Offered, ", ") + ", and classical groups (no setting chooses them)"
	}
	if len(k.Offered) == 1 && k.Offered[0] == model.KexNone {
		return "No key exchange of its own (no PFS)"
	}
	var s string
	switch {
	case len(k.Offered) > 0:
		s = w.options(k)
	case k.Reason != "":
		s = "Not recorded: " + w.text(k.Reason)
	case p.Type == "tls" && len(k.Facts) > 0:
		s = "Not recorded; classical in this firmware" // its fact is among the notes
	case p.Type == "tls" && k.Verdict == rules.VerdictClassical:
		s = "Not recorded; classical before TLS 1.3" // whatever the groups are
	default:
		s = "Not recorded"
	}
	switch k.PPK {
	case "required":
		s += "; a post-quantum preshared key is required"
	case "optional":
		s += "; a post-quantum preshared key is optional"
	case "not-applied":
		s += "; a post-quantum preshared key is set but not applied"
	}
	if len(k.Offered) > 0 && k.Verdict == rules.VerdictUnknown && k.Reason != "" {
		s += " (" + w.text(k.Reason) + ")"
	}
	return s
}

// options lists the key exchange options that are recorded, with those of each
// additional round.
func (w words) options(k assess.KexResult) string {
	sep := ", "
	if len(k.Rounds) > 0 {
		sep = " or "
	}
	s := w.join(k.Offered, sep)
	for _, round := range k.Rounds {
		var choices []string
		for _, c := range round {
			if c != model.KexNone {
				choices = append(choices, c)
			}
		}
		s += ", then " + w.join(choices, " or ")
		if slices.Contains(round, model.KexNone) {
			s += " (optional)"
		}
	}
	return s
}

// auth gives the authentication verdict and what it rests on. An IKE
// tunnel's verdict is the weaker of its two directions, each shown after it.
func (w words) auth(p assess.ProtocolResult) string {
	a := p.Authentication
	s := w.plain(a.Label)
	if p.FromPhase1 != "" || p.Type == "ipsec" {
		s += ", from phase 1"
	}
	if a.Local != nil && a.Remote != nil {
		return s + ". This device: " + w.side(*a.Local) + ". Peer: " + w.side(*a.Remote)
	}
	return s + w.authDetail(a)
}

// side gives one direction's verdict and what it rests on.
func (w words) side(a assess.AuthResult) string {
	return w.plain(a.Label) + w.authDetail(a)
}

// authDetail is what a verdict rests on, after a colon, or "".
func (w words) authDetail(a assess.AuthResult) string {
	s := ""
	switch {
	case a.Verdict == rules.VerdictPSK:
		// The key's component name repeats the protocol's; the label says it all.
	case len(a.Algorithms) > 0:
		s += ": " + w.join(a.Algorithms, ", ")
		if len(a.Certificates) > 0 {
			s += " (" + w.join(a.Certificates, ", ") + ")"
		}
		if a.NISTCategory > 0 {
			s += fmt.Sprintf(", category %d", a.NISTCategory)
		}
		// The algorithms are those of the certificates found; the reason
		// names the ones that are not in the backup.
		if a.Reason != "" && (slices.Contains(a.Notes, rules.NoteCertNotInBackup) || slices.Contains(a.Notes, rules.NoteCertNotInConfig)) {
			s += "; " + w.text(a.Reason)
		}
	case a.Reason != "":
		s += ": " + w.text(a.Reason)
	}
	return s
}

// lines is a protocol's configuration lines, those of its profiles, and the
// defaults table its other values come from, such as "151–157; defaults (7.4)",
// or a dash.
func (w words) lines(p assess.ProtocolResult) string {
	var parts []string
	if p.Lines != nil {
		parts = append(parts, w.span(p.Lines))
	}
	for _, profile := range p.Profiles {
		parts = append(parts, w.profile(profile))
	}
	if p.Defaults != "" {
		parts = append(parts, "defaults ("+w.text(p.Defaults)+")")
	}
	if len(parts) == 0 {
		return "—"
	}
	return strings.Join(parts, "; ")
}

// join is a list of names in one line.
func (w words) join(ss []string, sep string) string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = w.text(s)
	}
	return strings.Join(out, sep)
}
