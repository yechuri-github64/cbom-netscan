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
)

// pqcSection writes the pqc verdicts: a summary, one row per protocol with
// key exchange first (it decides whether traffic recorded today stays
// confidential), the notes, what the verdicts mean, and the sources.
func pqcSection(b *strings.Builder, rs *rules.RuleSet, protocols []assess.ProtocolResult) {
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
		auth := md.auth(p)
		if am := mark(p.Authentication.Notes); len(am) > 0 {
			auth += " (note " + strings.Join(am, ", ") + ")"
		}
		verdict := plain(p.KeyExchange.Label) + ofPhase1(p.KeyExchange.Verdict, md.join(p.Phase1s(), " or "))
		if len(marks) > 0 {
			verdict += " (note " + strings.Join(marks, ", ") + ")"
		}
		cat := categoryCell(p.KeyExchange.Verdict, p.KeyExchange.NISTCategory)
		ifChosen = ifChosen || strings.HasSuffix(cat, " if chosen")
		w("| %s | %s | %s | %s | %s | %s |\n", text(p.Name), md.kex(p), verdict, cat, auth, md.lines(p))
	}
	if ifChosen {
		w("\nA NIST category with \"if chosen\" %s\n", ifChosenMeaning)
	}

	if len(noteOrder) > 0 {
		w("\nNotes:\n\n")
		for i, id := range noteOrder {
			if fid, ok := strings.CutPrefix(id, "fact:"); ok {
				w("%d. %s\n", i+1, factText(fid))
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
	// The notes above, and the firmware facts the verdicts rest on.
	for _, id := range noteOrder {
		if n, ok := d.Note(id); ok {
			w("- Note `%s`:%s\n", n.ID, sourcesText(n.Sources))
			continue
		}
		if facts, f := rules.FindFact(strings.TrimPrefix(id, "fact:")); f != nil {
			w("- Firmware fact `%s` (`%s` version %d):%s\n", idOnly(f.ID), idOnly(facts.ID), facts.Version, sourcesText(f.Sources))
		}
	}
}

// ofPhase1 says, after a phase 2's key exchange verdict, which phase 1 it comes
// from. A tunnel that can send its traffic without encryption has a verdict of its
// own, so there it says only whose phase 2 it is. phase1 is "" for other protocols.
func ofPhase1(verdict, phase1 string) string {
	switch {
	case phase1 == "":
		return ""
	case rules.InClear(verdict):
		return ", phase 2 of " + phase1
	}
	return ", from phase 1 " + phase1
}

// summary is the one-line result: how many protocols can use and how many
// require post-quantum key exchange, how many use only post-quantum KEMs
// that are not all NIST standards, how many tunnels are not encrypted or need
// not be, and how many are unknown.
func summary(ps []assess.ProtocolResult) string {
	var can, require, other, clear, optional, unknown int
	for _, p := range ps {
		switch p.KeyExchange.Verdict {
		case rules.VerdictPQ, rules.VerdictHybrid, rules.VerdictPPK:
			can++
			require++
		case rules.VerdictPQOptional:
			can++
		case rules.VerdictOtherPQ:
			other++
		case rules.VerdictUnencrypted:
			clear++
		case rules.VerdictEncryptionOptional:
			optional++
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
	if clear > 0 {
		s += fmt.Sprintf(" %d %s not encrypted.", clear, plural(clear, "is", "are"))
	}
	if optional > 0 {
		s += fmt.Sprintf(" %d can run without encryption.", optional)
	}
	if unknown > 0 {
		s += fmt.Sprintf(" %d %s unknown.", unknown, plural(unknown, "is", "are"))
	}
	return s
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

// factText is a firmware fact's summary for the notes, or its ID alone when no
// built-in table has it.
func factText(id string) string {
	if _, f := rules.FindFact(id); f != nil {
		return "Firmware fact `" + idOnly(f.ID) + "`: " + plain(f.Summary)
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
