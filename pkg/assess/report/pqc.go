// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess"
	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

// pqcSection writes the pqc verdicts: a summary, one row per protocol with
// key exchange first (it decides whether traffic recorded today stays
// confidential), the notes, what the verdicts mean, and the sources.
func pqcSection(b *strings.Builder, rs *rules.RuleSet, protocols []assess.ProtocolResult) {
	// The same embedded table assess.Run consulted; nil only if it cannot
	// load, and then a fact is shown by its ID alone.
	facts, _ := rules.FortiOSFacts()
	w := func(format string, a ...any) { fmt.Fprintf(b, format, a...) }
	d := rs.PQC
	w("\n## %s (`%s` version %d)\n\n%s\n\n", plain(rs.Title), rs.ID, rs.Version, plain(rs.About))
	if len(protocols) == 0 {
		w("**The CBOM has no protocols.**\n")
	} else {
		w("**%s**\n\n", summary(protocols))
		w("| Protocol | Key exchange | Verdict | NIST category | Authentication | Config lines |\n|---|---|---|---|---|---|\n")
	}

	rows := slices.Clone(protocols)
	order := func(v string) int { return slices.Index(rules.KeyExchangeVerdicts, v) }
	slices.SortStableFunc(rows, func(a, b assess.ProtocolResult) int {
		return order(a.KeyExchange.Verdict) - order(b.KeyExchange.Verdict)
	})

	var noteOrder []string // rule-set note IDs, and "fact:" plus a fact ID
	mark := func(ids []string) []string {
		var marks []string
		for _, n := range ids {
			if !slices.Contains(noteOrder, n) {
				noteOrder = append(noteOrder, n)
			}
			marks = append(marks, strconv.Itoa(slices.Index(noteOrder, n)+1))
		}
		return marks
	}
	ifChosen := false
	for _, p := range rows {
		marks := mark(p.KeyExchange.Notes)
		var factIDs []string
		for _, id := range p.KeyExchange.Facts {
			factIDs = append(factIDs, "fact:"+id)
		}
		marks = append(marks, mark(factIDs)...)
		auth := authText(p)
		if am := mark(p.Authentication.Notes); len(am) > 0 {
			auth += " (note " + strings.Join(am, ", ") + ")"
		}
		verdict := plain(p.KeyExchange.Label)
		if p.FromPhase1 != "" {
			verdict += ", from phase 1 " + text(p.FromPhase1)
		}
		if len(marks) > 0 {
			verdict += " (note " + strings.Join(marks, ", ") + ")"
		}
		cat := categoryCell(p.KeyExchange.Verdict, p.KeyExchange.NISTCategory)
		ifChosen = ifChosen || strings.HasSuffix(cat, " if chosen")
		w("| %s | %s | %s | %s | %s | %s |\n", text(p.Name), kexText(p), verdict, cat, auth, linesText(p))
	}
	if ifChosen {
		w("\nA NIST category with \"if chosen\" %s\n", ifChosenMeaning)
	}

	if len(noteOrder) > 0 {
		w("\nNotes:\n\n")
		for i, id := range noteOrder {
			if fid, ok := strings.CutPrefix(id, "fact:"); ok {
				w("%d. %s\n", i+1, factText(facts, fid))
				continue
			}
			n, _ := d.Note(id)
			w("%d. %s\n", i+1, plain(n.Text))
		}
	}
	w("\nKey exchange verdicts:\n\n")
	for _, v := range d.KeyExchange {
		w("- **%s**: %s\n", plain(v.Label), plain(v.Meaning))
	}
	w("\nAuthentication verdicts:\n\n")
	for _, v := range d.Authentication {
		w("- **%s**: %s\n", plain(v.Label), plain(v.Meaning))
	}

	w("\n### Basis and sources (`%s` version %d, %s)\n\n", rs.ID, rs.Version, rs.Date)
	for _, group := range [][]rules.PQAlgorithm{d.KEMs, d.Signatures} {
		for _, g := range bySource(group) {
			var names []string
			for _, a := range g {
				names = append(names, fmt.Sprintf("%s (category %d)", plain(a.Name), a.Category))
			}
			w("- %s, %s.%s\n", strings.Join(names, ", "), plain(g[0].Standard), sourcesText(g[0].Sources))
		}
	}
	for _, x := range d.Basis {
		w("- %s%s\n", plain(x.About), sourcesText(x.Sources))
	}
	for _, n := range d.Notes {
		w("- Note `%s`:%s\n", n.ID, sourcesText(n.Sources))
	}
	// The firmware facts the verdicts above rest on, with their sources.
	for _, id := range noteOrder {
		fid, ok := strings.CutPrefix(id, "fact:")
		if !ok || facts == nil {
			continue
		}
		for _, f := range facts.Facts {
			if f.ID == fid {
				w("- Firmware fact `%s` (`%s` version %d):%s\n", idOnly(f.ID), idOnly(facts.ID), facts.Version, sourcesText(f.Sources))
			}
		}
	}
}

// summary is the one-line result: how many protocols can use and how many
// require post-quantum key exchange, how many use only post-quantum KEMs
// that are not all NIST standards, and how many are unknown.
func summary(ps []assess.ProtocolResult) string {
	var can, require, other, unknown int
	for _, p := range ps {
		switch p.KeyExchange.Verdict {
		case rules.VerdictPQ, rules.VerdictHybrid, rules.VerdictPPK:
			can++
			require++
		case rules.VerdictPQOptional:
			can++
		case rules.VerdictOtherPQ:
			other++
		case rules.VerdictUnknown:
			unknown++
		}
	}
	s := fmt.Sprintf("%d of %d %s can use post-quantum key exchange; ", can, len(ps), plural(len(ps), "protocol", "protocols"))
	switch require {
	case 0:
		s += "none requires it."
	case 1:
		s += "1 requires it."
	default:
		s += fmt.Sprintf("%d require it.", require)
	}
	if other > 0 {
		s += fmt.Sprintf(" %d more %s post-quantum key exchange that is not a NIST standard.", other, plural(other, "uses", "use"))
	}
	if unknown > 0 {
		s += fmt.Sprintf(" %d %s unknown.", unknown, plural(unknown, "is", "are"))
	}
	return s
}

// kexText describes the key exchange options as recorded.
func kexText(p assess.ProtocolResult) string {
	k := p.KeyExchange
	if k.OfferedSource == "firmware-fact" {
		return "At least " + joinText(k.Offered, ", ") + ", and classical groups (no setting chooses them)"
	}
	if len(k.Offered) == 1 && k.Offered[0] == model.KexNone {
		return "No key exchange of its own (no PFS)"
	}
	if len(k.Offered) == 0 {
		if k.Reason != "" {
			return "Not recorded: " + text(k.Reason)
		}
		return "Not recorded"
	}
	sep := ", "
	if len(k.Rounds) > 0 {
		sep = " or "
	}
	s := joinText(k.Offered, sep)
	for _, round := range k.Rounds {
		var choices []string
		for _, c := range round {
			if c != model.KexNone {
				choices = append(choices, c)
			}
		}
		s += ", then " + joinText(choices, " or ")
		if slices.Contains(round, model.KexNone) {
			s += " (optional)"
		}
	}
	switch k.PPK {
	case "required":
		s += "; a post-quantum preshared key is required"
	case "optional":
		s += "; a post-quantum preshared key is optional"
	case "not-applied":
		s += "; a post-quantum preshared key is set but not applied"
	}
	if k.Verdict == rules.VerdictUnknown && k.Reason != "" {
		s += " (" + text(k.Reason) + ")"
	}
	return s
}

// authText gives the authentication verdict and what it rests on. An IKE
// tunnel's verdict is the weaker of its two directions, each shown after it.
func authText(p assess.ProtocolResult) string {
	a := p.Authentication
	s := plain(a.Label)
	if p.FromPhase1 != "" || p.Type == "ipsec" {
		s += ", from phase 1"
	}
	if a.Local != nil && a.Remote != nil {
		return s + ". This device: " + sideText(*a.Local) + ". Peer: " + sideText(*a.Remote)
	}
	return s + authDetail(a)
}

// sideText gives one direction's verdict and what it rests on.
func sideText(a assess.AuthResult) string {
	return plain(a.Label) + authDetail(a)
}

// authDetail is what a verdict rests on, after a colon, or "".
func authDetail(a assess.AuthResult) string {
	s := ""
	switch {
	case a.Verdict == rules.VerdictPSK:
		// The key's component name repeats the protocol's; the label says it all.
	case len(a.Algorithms) > 0:
		s += ": " + joinText(a.Algorithms, ", ")
		if len(a.Certificates) > 0 {
			s += " (" + joinText(a.Certificates, ", ") + ")"
		}
		if a.NISTCategory > 0 {
			s += fmt.Sprintf(", category %d", a.NISTCategory)
		}
		// The algorithms are those of the certificates found; the reason
		// names the ones that are not in the backup.
		if a.Reason != "" && slices.Contains(a.Notes, rules.NoteCertNotInBackup) {
			s += "; " + text(a.Reason)
		}
	case a.Reason != "":
		s += ": " + text(a.Reason)
	}
	return s
}

// linesText is a protocol's configuration lines, then the defaults table its
// other values come from, such as "151–157; defaults (7.4)", or a dash.
func linesText(p assess.ProtocolResult) string {
	var parts []string
	switch {
	case p.Lines != nil && p.Lines.First == p.Lines.Last:
		parts = append(parts, strconv.Itoa(p.Lines.First))
	case p.Lines != nil:
		parts = append(parts, fmt.Sprintf("%d–%d", p.Lines.First, p.Lines.Last))
	}
	if p.Defaults != "" {
		parts = append(parts, "defaults ("+text(p.Defaults)+")")
	}
	if len(parts) == 0 {
		return "—"
	}
	return strings.Join(parts, "; ")
}

func joinText(ss []string, sep string) string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = text(s)
	}
	return strings.Join(out, sep)
}

// bySource groups algorithms that cite the same quote, keeping their order,
// so a quote covering several parameter sets is printed once.
func bySource(algs []rules.PQAlgorithm) [][]rules.PQAlgorithm {
	var out [][]rules.PQAlgorithm
	for _, a := range algs {
		key := ""
		if len(a.Sources) > 0 {
			key = a.Sources[0].Quote
		}
		placed := false
		for i, g := range out {
			if len(g[0].Sources) > 0 && g[0].Sources[0].Quote == key {
				out[i] = append(out[i], a)
				placed = true
				break
			}
		}
		if !placed {
			out = append(out, []rules.PQAlgorithm{a})
		}
	}
	return out
}

// factText is a firmware fact's summary for the notes, or its ID when the
// table is not loaded.
func factText(facts *rules.FactSet, id string) string {
	if facts != nil {
		for _, f := range facts.Facts {
			if f.ID == id {
				return "Firmware fact `" + idOnly(f.ID) + "`: " + plain(f.Summary)
			}
		}
	}
	return "Firmware fact `" + idOnly(id) + "`."
}

func sourcesText(ss []rules.Source) string {
	var b strings.Builder
	for _, s := range ss {
		fmt.Fprintf(&b, " %s: \"%s\" Checked %s, <%s>.", plain(s.Cite), plain(s.Quote), s.Checked, s.URL)
	}
	return b.String()
}
