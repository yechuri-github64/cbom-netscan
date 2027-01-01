// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package assess

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

// DiffFormat identifies the JSON form of a comparison.
const DiffFormat = "cbom-netscan/diff/v1"

// Diff compares two CBOMs of the same device. Components are matched by
// bom-ref, which cbom-netscan derives from a component's type and name
// since version 0.3.0, so a renamed component is removed and added.
type Diff struct {
	DiffFormat string `json:"diffFormat"`
	Tool       Tool   `json:"tool"`
	Old        Side   `json:"old"`
	New        Side   `json:"new"`
	// RuleSet is the pqc rule set the verdicts come from.
	RuleSet RuleSetInfo `json:"ruleSet"`
	// Common counts the components in both CBOMs.
	Common   int             `json:"common"`
	Verdicts []VerdictChange `json:"verdictChanges"`
	Added    []DiffComponent `json:"added"`
	Removed  []DiffComponent `json:"removed"`
	Changed  []DiffChange    `json:"changed"`
	Warnings []Warning       `json:"warnings"`
}

// Side is one of the two CBOMs and its pqc verdicts.
type Side struct {
	CBOM       CBOMInfo         `json:"cbom"`
	Components int              `json:"components"`
	Protocols  []ProtocolResult `json:"-"`
}

// DiffComponent names a component.
type DiffComponent struct {
	BOMRef    string `json:"bomRef"`
	Name      string `json:"name"`
	AssetType string `json:"assetType"`
}

// DiffChange is a component in both CBOMs whose content differs.
type DiffChange struct {
	DiffComponent
	Fields []FieldChange `json:"fields"`
}

// FieldChange is one field of a component, before and after. An empty
// value means the field is absent.
type FieldChange struct {
	Field string `json:"field"`
	Old   string `json:"old"`
	New   string `json:"new"`
}

// VerdictChange is a protocol whose pqc result differs in anything an
// auditor reads (verdicts, categories, notes, PPK, the reason for an
// unknown verdict, the phase 1 a phase 2 takes its verdict from), or that
// is only in one CBOM; the other side is then nil.
type VerdictChange struct {
	BOMRef string         `json:"bomRef"`
	Name   string         `json:"name"`
	Old    *VerdictDetail `json:"old"`
	New    *VerdictDetail `json:"new"`
}

// VerdictDetail is a protocol's pqc result on one side of a comparison.
type VerdictDetail struct {
	KeyExchange            string   `json:"keyExchange"`
	KeyExchangeLabel       string   `json:"keyExchangeLabel"`
	NISTCategory           int      `json:"nistCategory,omitempty"`
	Notes                  []string `json:"notes"`
	PPK                    string   `json:"ppk,omitempty"`
	Reason                 string   `json:"reason,omitempty"`
	FromPhase1             string   `json:"fromPhase1,omitempty"`
	Authentication         string   `json:"authentication"`
	AuthenticationLabel    string   `json:"authenticationLabel"`
	AuthenticationCategory int      `json:"authenticationNistCategory,omitempty"`
	AuthenticationReason   string   `json:"authenticationReason,omitempty"`
}

func detail(p ProtocolResult) *VerdictDetail {
	return &VerdictDetail{
		KeyExchange: p.KeyExchange.Verdict, KeyExchangeLabel: p.KeyExchange.Label, NISTCategory: p.KeyExchange.NISTCategory,
		Notes: slices.Clone(p.KeyExchange.Notes), PPK: p.KeyExchange.PPK, Reason: p.KeyExchange.Reason, FromPhase1: strings.Join(p.Phase1s(), " or "),
		Authentication: p.Authentication.Verdict, AuthenticationLabel: p.Authentication.Label,
		AuthenticationCategory: p.Authentication.NISTCategory, AuthenticationReason: p.Authentication.Reason,
	}
}

func (a *VerdictDetail) equal(b *VerdictDetail) bool {
	return a.KeyExchange == b.KeyExchange && a.NISTCategory == b.NISTCategory && slices.Equal(a.Notes, b.Notes) &&
		a.PPK == b.PPK && a.Reason == b.Reason && a.FromPhase1 == b.FromPhase1 &&
		a.Authentication == b.Authentication && a.AuthenticationCategory == b.AuthenticationCategory && a.AuthenticationReason == b.AuthenticationReason
}

// ignoredProperty reports whether a property is left out of the
// comparison: configuration line numbers move when unrelated lines change,
// and the documentation of a default is not configuration.
func ignoredProperty(name string) bool {
	return strings.HasSuffix(name, ":line") || strings.HasSuffix(name, ":default-source") || strings.HasSuffix(name, ":default-note")
}

// Compare compares two CBOMs and their pqc verdicts. The Meta values give
// the files' names and hashes and the tool version.
func Compare(oldC, newC *CBOM, pqc *rules.RuleSet, oldMeta, newMeta Meta) *Diff {
	d := &Diff{
		DiffFormat: DiffFormat,
		Tool:       Tool{Name: "cbom-netscan", Version: oldMeta.ToolVersion},
		RuleSet:    RuleSetInfo{ID: pqc.ID, Version: pqc.Version, Date: pqc.Date, Title: pqc.Title, SHA256: pqc.SHA256},
		Verdicts:   []VerdictChange{},
		Added:      []DiffComponent{},
		Removed:    []DiffComponent{},
		Changed:    []DiffChange{},
		Warnings:   []Warning{},
	}
	d.Old = d.side("old", oldC, pqc, oldMeta)
	d.New = d.side("new", newC, pqc, newMeta)
	d.matchComponents(oldC, newC)
	d.compareVerdicts()
	d.pairWarnings(oldC, newC)
	return d
}

func (d *Diff) warn(code, format string, a ...any) {
	d.Warnings = append(d.Warnings, Warning{Code: code, Message: fmt.Sprintf(format, a...)})
}

// side assesses one CBOM, named old or new, and warns about the components
// it cannot compare.
func (d *Diff) side(name string, c *CBOM, pqc *rules.RuleSet, m Meta) Side {
	r := Run(c, []*rules.RuleSet{pqc}, m)
	for _, w := range r.Warnings {
		d.warn(w.Code, "%s CBOM: %s", name, w.Message)
	}
	dups, noRef := 0, 0
	for _, comp := range c.Components {
		switch {
		case comp.Ref == "":
			noRef++
		case c.Get(comp.Ref) != comp:
			dups++
		}
	}
	if dups > 0 {
		d.warn("duplicated-bom-ref", "the %s CBOM has %d components whose bom-ref an earlier component already uses; only the first of each is compared", name, dups)
	}
	if noRef > 0 {
		d.warn("no-bom-ref", "the %s CBOM has %d components without a bom-ref, which cannot be compared", name, noRef)
	}
	return Side{CBOM: r.CBOM, Components: len(c.Components), Protocols: r.Protocols}
}

// matchComponents matches the components by bom-ref, the first of each
// only: removed, changed, then added.
func (d *Diff) matchComponents(oldC, newC *CBOM) {
	for _, oc := range oldC.Components {
		if oc.Ref == "" || oldC.Get(oc.Ref) != oc {
			continue
		}
		nc := newC.Get(oc.Ref)
		if nc == nil {
			d.Removed = append(d.Removed, DiffComponent{oc.Ref, oc.Name, oc.AssetType})
			continue
		}
		d.Common++
		if fields := compareComponents(oldC, newC, oc, nc); len(fields) > 0 {
			d.Changed = append(d.Changed, DiffChange{DiffComponent{nc.Ref, nc.Name, nc.AssetType}, fields})
		}
	}
	for _, nc := range newC.Components {
		if nc.Ref != "" && newC.Get(nc.Ref) == nc && oldC.Get(nc.Ref) == nil {
			d.Added = append(d.Added, DiffComponent{nc.Ref, nc.Name, nc.AssetType})
		}
	}
}

// compareVerdicts lists the protocols whose results differ, or that are in
// one CBOM only: in the old CBOM's order, then the new ones.
func (d *Diff) compareVerdicts() {
	oldP, oldOrder := firstByRef(d.Old.Protocols)
	newP, newOrder := firstByRef(d.New.Protocols)
	for _, ref := range oldOrder {
		o := oldP[ref]
		n, ok := newP[ref]
		switch {
		case !ok:
			d.Verdicts = append(d.Verdicts, VerdictChange{BOMRef: ref, Name: o.Name, Old: detail(o)})
		case !detail(o).equal(detail(n)):
			d.Verdicts = append(d.Verdicts, VerdictChange{BOMRef: ref, Name: n.Name, Old: detail(o), New: detail(n)})
		}
	}
	for _, ref := range newOrder {
		if _, ok := oldP[ref]; !ok {
			d.Verdicts = append(d.Verdicts, VerdictChange{BOMRef: ref, Name: newP[ref].Name, New: detail(newP[ref])})
		}
	}
}

// firstByRef keeps one result per bom-ref, so a duplicated protocol ref
// counts once, and returns the refs in order.
func firstByRef(ps []ProtocolResult) (map[string]ProtocolResult, []string) {
	m, order := map[string]ProtocolResult{}, []string{}
	for _, p := range ps {
		if _, ok := m[p.BOMRef]; !ok {
			m[p.BOMRef] = p
			order = append(order, p.BOMRef)
		}
	}
	return m, order
}

// pairWarnings warns about a pair of CBOMs that may not compare well: no
// component in common, another generator, different generators, or the
// new one older than the old.
func (d *Diff) pairWarnings(oldC, newC *CBOM) {
	if d.Common == 0 && len(oldC.Components) > 0 && len(newC.Components) > 0 {
		d.warn("no-common-component", "the CBOMs have no component in common: they may be of different devices, or one was made by a tool or version whose bom-refs differ (cbom-netscan before 0.3.0, or another generator)")
	}
	for i, c := range []*CBOM{oldC, newC} {
		if !ownCBOM(c) {
			d.warn("foreign-cbom", "the %s CBOM was not made by cbom-netscan, so its bom-refs may not stay the same between runs", []string{"old", "new"}[i])
		}
	}
	if oldC.Generator != newC.Generator && oldC.Generator != "" && newC.Generator != "" {
		d.warn("different-generator", "the CBOMs were made by different tools or versions (%s, then %s): some changes may come from the tool, not the configuration", clip(oldC.Generator, 80), clip(newC.Generator, 80))
	}
	if to, err1 := time.Parse(time.RFC3339, oldC.Timestamp); err1 == nil {
		if tn, err2 := time.Parse(time.RFC3339, newC.Timestamp); err2 == nil && tn.Before(to) {
			d.warn("new-is-older", "the new CBOM (%s) is older than the old one (%s): are the two the right way round?", newC.Timestamp, oldC.Timestamp)
		}
	}
}

// compareComponents lists the fields that differ between two components
// with the same bom-ref. References are compared as the sorted names they
// point to, in the CBOM each belongs to.
func compareComponents(oldC, newC *CBOM, o, n *Component) []FieldChange {
	var out []FieldChange
	add := func(field, a, b string) {
		if a != b {
			out = append(out, FieldChange{field, a, b})
		}
	}
	level := func(l *int) string {
		if l == nil {
			return ""
		}
		return strconv.Itoa(*l)
	}
	names := func(c *CBOM, refs ...string) string {
		var ns []string
		for _, r := range refs {
			if r == "" {
				continue
			}
			if x := c.Get(r); x != nil {
				ns = append(ns, x.Name)
			} else {
				ns = append(ns, r)
			}
		}
		slices.Sort(ns)
		return strings.Join(ns, ", ")
	}
	add("name", o.Name, n.Name)
	add("asset type", o.AssetType, n.AssetType)
	add("OID", o.OID, n.OID)
	add("primitive", o.Primitive, n.Primitive)
	add("parameter set", o.ParamSet, n.ParamSet)
	add("mode", o.AlgMode, n.AlgMode)
	add("NIST quantum security level", level(o.QuantumLvl), level(n.QuantumLvl))
	add("protocol type", o.ProtoType, n.ProtoType)
	add("protocol version", o.ProtoVer, n.ProtoVer)
	add("references", names(oldC, o.Refs...), names(newC, n.Refs...))
	add("IKEv2 encryption", names(oldC, o.IKEEncr...), names(newC, n.IKEEncr...))
	add("IKEv2 PRF", names(oldC, o.IKEPRF...), names(newC, n.IKEPRF...))
	add("IKEv2 integrity", names(oldC, o.IKEInteg...), names(newC, n.IKEInteg...))
	add("IKEv2 key exchange", names(oldC, o.IKEKE...), names(newC, n.IKEKE...))
	add("IKEv2 authentication", names(oldC, o.IKEAuth...), names(newC, n.IKEAuth...))
	add("depends on", names(oldC, o.DependsOn...), names(newC, n.DependsOn...))
	add("subject public key", names(oldC, o.CertKey), names(newC, n.CertKey))
	add("signature algorithm", names(oldC, o.CertSigAlg), names(newC, n.CertSigAlg))
	add("subject", o.CertSubject, n.CertSubject)
	add("issuer", o.CertIssuer, n.CertIssuer)
	add("not valid before", o.CertNotBefore, n.CertNotBefore)
	add("not valid after", o.CertNotAfter, n.CertNotAfter)
	add("certificate format", o.CertFormat, n.CertFormat)
	add("material type", o.MaterialType, n.MaterialType)
	add("material algorithm", names(oldC, o.MaterialAlg), names(newC, n.MaterialAlg))
	add("material size", o.MaterialSize, n.MaterialSize)
	add("material state", o.MaterialState, n.MaterialState)

	var keys []string
	for k := range o.Properties {
		keys = append(keys, k)
	}
	for k := range n.Properties {
		if _, ok := o.Properties[k]; !ok {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	for _, k := range keys {
		if !ignoredProperty(k) {
			add("property "+k, o.Properties[k], n.Properties[k])
		}
	}
	return out
}
