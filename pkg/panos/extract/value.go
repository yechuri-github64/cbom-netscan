// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package extract

import (
	"cmp"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/yechuri-github64/cbom-netscan/pkg/model"
	"github.com/yechuri-github64/cbom-netscan/pkg/panos/tree"
)

// prefix starts the names of the PAN-OS properties. A setting FIELD has:
//
//	cbom-netscan:panos:FIELD:value           its value, or a list's values in file order
//	cbom-netscan:panos:FIELD:source          configured | default | unknown
//	cbom-netscan:panos:FIELD:line            when configured: the first line, with evidence for every one
//	cbom-netscan:panos:FIELD:default-source  the document a default comes from
//	cbom-netscan:panos:FIELD:unknown-reason  why the value is not known
//	cbom-netscan:panos:defaults-table        the release, when a component has any default
const prefix = "cbom-netscan:panos:"

// Where a value comes from.
const (
	configured = "configured"
	byDefault  = "default"
	unknown    = "unknown"
)

// value is one setting of a component: what the file says, or what PAN-OS uses
// when the file says nothing.
type value struct {
	field  string
	source string
	items  []item
	at     model.Evidence // the first line that sets it
	note   string         // the document a default comes from, or why the value is unknown
	// dropped is set when the file has a value that is no valid option. It is
	// left out of items, so a list built from them is not complete.
	dropped bool
	sep     string // between several values, a space when empty
}

// item is one value, and where the file has it. A default has no place.
type item struct {
	text string
	at   model.Evidence
}

// text is the value of a setting that has exactly one, otherwise "".
func (v value) text() string {
	if len(v.items) != 1 {
		return ""
	}
	return v.items[0].text
}

// why says why a setting is not known, "" when it is.
func (v value) why() string {
	if v.source != unknown {
		return ""
	}
	return v.note
}

func (v value) texts() []string {
	var out []string
	for _, it := range v.items {
		out = append(out, it.text)
	}
	return out
}

// options are the values PAN-OS documents for a setting. The option of an
// algorithm maps to its component name (package algo), any other to "".
type options map[string]string

func of(values ...string) options {
	o := options{}
	for _, v := range values {
		o[v] = ""
	}
	return o
}

var yesNo = of("yes", "no")

var (
	optionRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,40}$`)
	nameRE   = regexp.MustCompile(`^[A-Za-z0-9 _.@-]{1,255}$`)
)

// read resolves a setting from the elements that hold its value: one element,
// or every member of a list. An element without text counts as not there.
//
// An option that is not documented is kept and flagged when it looks like
// one, since a new release may add options. Anything else, also a setting that
// does not have the form of one, is dropped and not shown, so that stray secret
// text never reaches the output.
func (x *extractor) read(field string, known options, profile string, nodes ...*tree.Node) value {
	return x.accept(field, profile, nodes, func(n *tree.Node, at model.Evidence) bool {
		if _, ok := known[n.Text]; ok {
			return true
		}
		if optionRE.MatchString(n.Text) {
			x.warn("unknown-token", fmt.Sprintf("%s has unknown option %q; kept as unknown", n.Path, n.Text), at)
			return true
		}
		return false
	})
}

// name resolves a setting that names something else in the configuration.
func (x *extractor) name(field, profile string, n *tree.Node) value {
	return x.accept(field, profile, []*tree.Node{n}, func(n *tree.Node, _ model.Evidence) bool {
		return nameRE.MatchString(n.Text)
	})
}

func (x *extractor) accept(field, profile string, nodes []*tree.Node, ok func(*tree.Node, model.Evidence) bool) value {
	v := value{field: field, source: unknown}
	seen := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		if n == nil || n.Text == "" && !n.Odd {
			continue
		}
		at := x.at(n, profile)
		if v.source == unknown {
			v.source, v.at = configured, at
		}
		switch {
		case n.Odd || !seen[n.Text] && !ok(n, at):
			x.warn("unknown-token", n.Path+" has a value that is not a valid option; it was dropped and is not shown", at)
			v.dropped = true
		case !seen[n.Text]:
			v.items = append(v.items, item{n.Text, at})
		}
		seen[n.Text] = seen[n.Text] || !n.Odd
	}
	return v
}

// fallback is what PAN-OS uses for a setting that the file does not have, and
// the document that says so. Without values, it is not known, and source says
// why.
type fallback struct {
	values []string
	source string
}

// or returns v, or the fallback when the file does not set it.
func (v value) or(f fallback) value {
	if v.source != unknown {
		return v
	}
	v.note = f.source
	for _, text := range f.values {
		v.source = byDefault
		v.items = append(v.items, item{text: text})
	}
	return v
}

// record writes a value and its source to a component.
func (x *extractor) record(a *model.Asset, values ...value) {
	for _, v := range values {
		p := prefix + v.field
		a.Properties[p+":source"] = v.source
		if len(v.items) > 0 {
			a.Properties[p+":value"] = strings.Join(v.texts(), cmp.Or(v.sep, " "))
		}
		switch v.source {
		case configured:
			a.Properties[p+":line"] = strconv.Itoa(v.at.Line)
			a.Evidence = append(a.Evidence, v.at)
			same := 0
			for _, it := range v.items {
				if it.at != v.at {
					a.Evidence = append(a.Evidence, it.at)
				} else {
					same++
				}
			}
			x.inv.CountEvidence(max(same-1, 0))
		case byDefault:
			a.Properties[p+":default-source"] = v.note
			if x.release.known {
				a.Properties[prefix+"defaults-table"] = x.cfg.Branch()
			}
		case unknown:
			if v.note != "" {
				a.Properties[p+":unknown-reason"] = v.note
			}
		}
	}
}

// kexOptions sets the key exchange options of a protocol
// (model.PropKexOptions) from the names that v's values stand for. When v is
// not known, or the protocol can use none of its values, the options are not
// recorded, but why. A dropped value adds model.KexUnknown, so that the list
// does not look complete.
func kexOptions(a *model.Asset, v value, names model.KexList) {
	if v.source == unknown {
		notKnown(a, v.note)
		return
	}
	if v.dropped {
		names.Add(model.KexUnknown)
		notKnown(a, v.field+" has a value that is not a valid option")
	}
	switch out := a.Properties[prefix+v.field+":left-out"]; {
	case len(names) > 0:
		a.Properties[model.PropKexOptions] = names.String()
	case out != "":
		notKnown(a, v.field+" has only options that it cannot use: "+out)
	}
}

// notKnown records why the key exchange options of a protocol are not all known
// (model.PropKexUnknownReason). The first reason stays.
func notKnown(a *model.Asset, why string) {
	if why != "" && a.Properties[model.PropKexUnknownReason] == "" {
		a.Properties[model.PropKexUnknownReason] = why
	}
}
