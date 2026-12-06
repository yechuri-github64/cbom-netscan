// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package assess

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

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

// VerdictChange is a protocol whose pqc verdicts differ, or that is only in
// one CBOM (the other side's verdicts are then empty).
type VerdictChange struct {
	BOMRef            string `json:"bomRef"`
	Name              string `json:"name"`
	OldKeyExchange    string `json:"oldKeyExchange,omitempty"`
	NewKeyExchange    string `json:"newKeyExchange,omitempty"`
	OldKexLabel       string `json:"oldKeyExchangeLabel,omitempty"`
	NewKexLabel       string `json:"newKeyExchangeLabel,omitempty"`
	OldNISTCategory   int    `json:"oldNistCategory,omitempty"`
	NewNISTCategory   int    `json:"newNistCategory,omitempty"`
	OldAuthentication string `json:"oldAuthentication,omitempty"`
	NewAuthentication string `json:"newAuthentication,omitempty"`
	OldAuthLabel      string `json:"oldAuthenticationLabel,omitempty"`
	NewAuthLabel      string `json:"newAuthenticationLabel,omitempty"`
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
	sides := []*Side{&d.Old, &d.New}
	for i, c := range []*CBOM{oldC, newC} {
		m := []Meta{oldMeta, newMeta}[i]
		r := Run(c, []*rules.RuleSet{pqc}, m)
		*sides[i] = Side{CBOM: r.CBOM, Components: len(c.Components), Protocols: r.Protocols}
	}

	for _, oc := range oldC.Components {
		if oldC.Get(oc.Ref) != oc {
			continue // a duplicated bom-ref: only the first copy is compared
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
		if newC.Get(nc.Ref) == nc && oldC.Get(nc.Ref) == nil {
			d.Added = append(d.Added, DiffComponent{nc.Ref, nc.Name, nc.AssetType})
		}
	}

	oldP := map[string]ProtocolResult{}
	for _, p := range d.Old.Protocols {
		oldP[p.BOMRef] = p
	}
	newP := map[string]ProtocolResult{}
	for _, p := range d.New.Protocols {
		newP[p.BOMRef] = p
	}
	for _, p := range d.Old.Protocols {
		n, ok := newP[p.BOMRef]
		switch {
		case !ok:
			d.Verdicts = append(d.Verdicts, verdictChange(&p, nil))
		case p.KeyExchange.Verdict != n.KeyExchange.Verdict || p.KeyExchange.NISTCategory != n.KeyExchange.NISTCategory || p.Authentication.Verdict != n.Authentication.Verdict:
			d.Verdicts = append(d.Verdicts, verdictChange(&p, &n))
		}
	}
	for _, n := range d.New.Protocols {
		if _, ok := oldP[n.BOMRef]; !ok {
			d.Verdicts = append(d.Verdicts, verdictChange(nil, &n))
		}
	}

	if d.Common == 0 && len(oldC.Components) > 0 && len(newC.Components) > 0 {
		d.Warnings = append(d.Warnings, Warning{Code: "no-common-component", Message: "the CBOMs have no component in common: they may be of different devices, or one was made by a tool or version whose bom-refs differ (cbom-netscan before 0.3.0, or another generator)"})
	}
	for i, c := range []*CBOM{oldC, newC} {
		if !ownCBOM(c) {
			d.Warnings = append(d.Warnings, Warning{Code: "foreign-cbom", Message: fmt.Sprintf("the %s CBOM was not made by cbom-netscan, so its bom-refs may not stay the same between runs", []string{"old", "new"}[i])})
		}
	}
	return d
}

func verdictChange(o, n *ProtocolResult) VerdictChange {
	var v VerdictChange
	if o != nil {
		v.BOMRef, v.Name = o.BOMRef, o.Name
		v.OldKeyExchange, v.OldKexLabel, v.OldNISTCategory = o.KeyExchange.Verdict, o.KeyExchange.Label, o.KeyExchange.NISTCategory
		v.OldAuthentication, v.OldAuthLabel = o.Authentication.Verdict, o.Authentication.Label
	}
	if n != nil {
		v.BOMRef, v.Name = n.BOMRef, n.Name
		v.NewKeyExchange, v.NewKexLabel, v.NewNISTCategory = n.KeyExchange.Verdict, n.KeyExchange.Label, n.KeyExchange.NISTCategory
		v.NewAuthentication, v.NewAuthLabel = n.Authentication.Verdict, n.Authentication.Label
	}
	return v
}

// compareComponents lists the fields that differ between two components
// with the same bom-ref. References are compared as the names they point
// to, in the CBOM each belongs to.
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
	add("material type", o.MaterialType, n.MaterialType)
	add("material algorithm", names(oldC, o.MaterialAlg), names(newC, n.MaterialAlg))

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
