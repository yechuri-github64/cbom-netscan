// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package assess

import (
	"cmp"
	"slices"
	"strings"
)

// Place says where in the configuration a component has its settings.
type Place struct {
	// Lines are its own lines, from the first to the last.
	Lines *LineRange `json:"lines,omitempty"`
	// Profiles are the profiles it takes settings from. Other components can
	// use them too, so their lines are given apart from its own.
	Profiles []Profile `json:"profiles,omitempty"`
	// Defaults names the table of firmware defaults that some of its values
	// come from, such as "7.4".
	Defaults string `json:"defaults,omitempty"`
}

// LineRange is the first and last of some configuration lines.
type LineRange struct {
	First int `json:"first"`
	Last  int `json:"last"`
}

// Profile is a group of settings with a name, such as an IKE crypto profile of
// PAN-OS.
type Profile struct {
	Name  string     `json:"name"`
	Lines *LineRange `json:"lines"`
}

// profileNames are how the names of profiles start in the context of evidence.
var profileNames = []string{"IKE crypto profile ", "IPsec crypto profile ", "SSL/TLS service profile ", "SSH service profile ", "certificate profile "}

// Profile names the profile that an occurrence is a line of. It is "" for a
// line of the component's own.
func (o Occurrence) Profile() string {
	if slices.ContainsFunc(profileNames, func(start string) bool { return strings.HasPrefix(o.Context, start) }) {
		return o.Context
	}
	return ""
}

// placeOf is where the occurrences with a line are.
func placeOf(os []Occurrence, defaults string) Place {
	p := Place{Defaults: defaults}
	for _, o := range os {
		line := &LineRange{First: o.Line, Last: o.Line}
		switch profile := o.Profile(); {
		case o.Line <= 0:
		case profile != "":
			p.Profiles = append(p.Profiles, Profile{Name: profile, Lines: line})
		default:
			p.Lines = p.Lines.and(line)
		}
	}
	p.Profiles = byName(p.Profiles)
	return p
}

// and is a place that covers both p and q.
func (p Place) and(q Place) Place {
	return Place{
		Lines:    p.Lines.and(q.Lines),
		Profiles: byName(slices.Concat(p.Profiles, q.Profiles)),
		Defaults: cmp.Or(p.Defaults, q.Defaults),
	}
}

// byName lists each profile once, with all of its lines, in the order in which
// they are first named.
func byName(profiles []Profile) []Profile {
	var out []Profile
	at := map[string]int{}
	for _, p := range profiles {
		if i, ok := at[p.Name]; ok {
			out[i].Lines = out[i].Lines.and(p.Lines)
			continue
		}
		at[p.Name] = len(out)
		out = append(out, p)
	}
	return out
}

// and is the range that covers a and b, either of which may be nil.
func (a *LineRange) and(b *LineRange) *LineRange {
	switch {
	case a == nil:
		return b
	case b == nil:
		return a
	}
	return &LineRange{First: min(a.First, b.First), Last: max(a.Last, b.Last)}
}
