// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package assess

import (
	"cmp"
	"slices"
	"strings"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

// ChangeResult is one change from the change table that applies to the
// assessed CBOM, with everything it applies to.
type ChangeResult struct {
	ID       string          `json:"id"`
	Group    string          `json:"group"`
	Title    string          `json:"title"`
	Change   string          `json:"change"`
	Commands []CommandResult `json:"commands,omitempty"`
	Needs    string          `json:"needs"`
	Affected []Affected      `json:"affected"`
	Sources  []string        `json:"sources"` // the change's citations
}

// CommandResult is CLI lines for the CBOM's firmware. When the firmware is
// not known, every variant is given, and Firmware names the ranges it holds
// on.
type CommandResult struct {
	Firmware string   `json:"firmware,omitempty"`
	Lines    []string `json:"lines"`
}

// Affected is a protocol or other component a change applies to.
type Affected struct {
	Name     string     `json:"name"`
	BOMRef   string     `json:"bomRef"`
	Lines    *LineRange `json:"lines,omitempty"`
	Defaults string     `json:"defaults,omitempty"`
}

// NoChange is something the report finds for which no change applies, and
// why, so a list of changes never reads as complete when it is not.
type NoChange struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// runsFortiOS reports whether a component comes from a FortiOS device: the
// CBOM's metadata says so for all of them, or the component carries a setting
// read from a FortiOS backup, as in a CBOM merged from several tools' output.
// The commands of the change table make sense nowhere else.
func runsFortiOS(c *CBOM, comp *Component) bool {
	return hasFortiOSProperty(c.Properties) || comp != nil && hasFortiOSProperty(comp.Properties)
}

func hasFortiOSProperty(props map[string]string) bool {
	for k := range props {
		if strings.HasPrefix(k, "cbom-netscan:fortios:") {
			return true
		}
	}
	return false
}

// handled marks the protocols of a report that a change covers, by their
// index in it: names and bom-refs can be missing or shared. eap marks the
// tunnels a change would cover if they did not use EAP.
type handled struct {
	protocols, eap []bool
}

// target is where a finding can be changed: the protocol or certificate the
// finding is on or, for a finding on an algorithm, one that uses it. An
// algorithm that nothing in the CBOM uses is its own target.
type target struct {
	finding  int // in the report's findings
	comp     *Component
	lines    *LineRange
	defaults string
	builtIn  bool // a certificate as unusedBuiltIn finds them
	changed  bool // a change covers it
	removed  bool // a change for something else removes it too
}

// unusedBuiltIn finds the certificates that came with the device and that no
// tunnel or service in the CBOM is set to use. FortiOS makes them itself, some
// with a short key to re-sign the certificate of a server that has such a key
// in SSL inspection, so an administrator has none of them to replace.
func unusedBuiltIn(c *CBOM) func(*Component) bool {
	used := map[string]bool{} // by bom-ref: a shared one counts for each
	for _, comp := range c.Components {
		if comp.AssetType != "protocol" {
			continue
		}
		for _, ref := range slices.Concat(comp.DependsOn, strings.Fields(comp.Properties[model.PropAuthRemoteRefs])) {
			used[ref] = true
		}
	}
	return func(comp *Component) bool {
		source := comp.Properties["cbom-netscan:fortios:source:value"]
		return comp.AssetType == "certificate" && (source == "factory" || source == "bundle") && !used[comp.Ref]
	}
}

// targetsOf lists the targets of the findings, by component name.
//
// A protocol refers to the algorithms of its certificate too. They change
// with the certificate, so an algorithm that a certificate has counts for a
// protocol only when the protocol sets it itself.
func targetsOf(c *CBOM, findings []Finding) []target {
	out := []target{}
	onAlgorithm := map[*Component][]int{}
	for i, f := range findings {
		if f.comp.AssetType == "algorithm" {
			onAlgorithm[f.comp] = append(onAlgorithm[f.comp], i)
			continue
		}
		out = append(out, target{finding: i, comp: f.comp, lines: occurrenceRange(f.Occurrences), defaults: f.Defaults})
	}
	// found lists the algorithms with a finding that refs name, each once. A
	// bom-ref that several components have says nothing.
	found := func(refs ...string) []*Component {
		var algs []*Component
		seen := map[*Component]bool{}
		for _, ref := range refs {
			a := c.Get(ref)
			if a == nil || c.Duplicated(ref) || seen[a] || len(onAlgorithm[a]) == 0 {
				continue
			}
			seen[a] = true
			algs = append(algs, a)
		}
		return algs
	}
	used, certified := map[*Component]bool{}, map[*Component]bool{}
	add := func(comp *Component, alg *Component, at Finding) {
		used[alg] = true
		for _, i := range onAlgorithm[alg] {
			out = append(out, target{finding: i, comp: comp, lines: occurrenceRange(at.Occurrences), defaults: at.Defaults})
		}
	}
	for _, comp := range c.Components {
		if comp.AssetType != "certificate" {
			continue
		}
		refs := []string{comp.CertSigAlg}
		if key := c.Get(comp.CertKey); key != nil && !c.Duplicated(comp.CertKey) {
			refs = append(refs, key.MaterialAlg)
		}
		for _, alg := range found(refs...) {
			certified[alg] = true
			add(comp, alg, Finding{Occurrences: comp.Occurrences, Defaults: defaultsTable(comp)})
		}
	}
	for _, comp := range c.Components {
		if comp.AssetType != "protocol" {
			continue
		}
		for n, alg := range found(slices.Concat(comp.Refs, comp.IKEEncr, comp.IKEPRF, comp.IKEInteg, comp.IKEKE, comp.IKEAuth)...) {
			at := Finding{Occurrences: comp.Occurrences, Defaults: defaultsTable(comp)}
			if n < maxPlaced {
				if own, _ := places(comp, []*Component{alg}); certified[alg] && len(own) == 0 {
					continue
				}
				at.describe(comp, []*Component{alg})
			}
			add(comp, alg, at)
		}
	}
	for i, f := range findings {
		if f.comp.AssetType == "algorithm" && !used[f.comp] {
			out = append(out, target{finding: i, comp: f.comp})
		}
	}
	builtIn := unusedBuiltIn(c)
	for i := range out {
		out[i].builtIn = builtIn(out[i].comp)
	}
	slices.SortStableFunc(out, func(a, b target) int {
		return cmp.Or(strings.Compare(a.comp.Name, b.comp.Name), strings.Compare(a.comp.Ref, b.comp.Ref))
	})
	return out
}

// changesFor matches the change table against a report's protocols and
// findings. Changes come in the table's group order, then in table order.
func changesFor(c *CBOM, r *Report, set *rules.ChangeSet) ([]ChangeResult, []NoChange) {
	firmware := c.Properties["cbom-netscan:fortios:firmware"]
	fipsCC := ""
	switch c.Properties["cbom-netscan:fortios:fips-cc:value"] {
	case "enable":
		fipsCC = "on"
	case "disable":
		fipsCC = "off"
	}
	done := handled{protocols: make([]bool, len(r.Protocols)), eap: make([]bool, len(r.Protocols))}
	targets := targetsOf(c, r.Findings)
	protocol := map[*Component]int{} // where in r.Protocols a component is
	for i, p := range r.Protocols {
		protocol[p.comp] = i
	}
	out := []ChangeResult{}
	for _, group := range rules.ChangeGroups {
		for i := range set.Changes {
			ch := &set.Changes[i]
			if ch.Group != group || !ch.Applies(firmware) {
				continue
			}
			w := ch.When
			if w.FIPSCC != "" && w.FIPSCC != fipsCC {
				continue
			}
			var hit []Affected
			at := map[*Component]int{} // where in hit a component is
			kinds := map[string]bool{}
			add := func(comp *Component, a Affected) {
				at[comp] = len(hit)
				kinds[kindOf(comp)] = true
				hit = append(hit, a)
			}
			if len(w.KeyExchange) > 0 {
				for i, p := range r.Protocols {
					if !matchProtocol(w, p) || !runsFortiOS(c, p.comp) {
						continue
					}
					if w.EAP == "off" && p.comp.Properties["cbom-netscan:fortios:eap"] == "enable" {
						done.eap[i] = true
						continue
					}
					add(p.comp, Affected{Name: p.Name, BOMRef: p.BOMRef, Lines: p.Lines, Defaults: p.Defaults})
					done.protocols[i] = true
				}
			}
			for i := range targets {
				t := &targets[i]
				f := &r.Findings[t.finding]
				if t.removed || t.builtIn || !matchTarget(w, f.Rule, t.comp) || !runsFortiOS(c, t.comp) {
					continue
				}
				if j, ok := at[t.comp]; ok {
					hit[j].Lines, hit[j].Defaults = hit[j].Lines.union(t.lines), cmp.Or(hit[j].Defaults, t.defaults)
				} else {
					add(t.comp, Affected{Name: t.comp.Name, BOMRef: t.comp.Ref, Lines: t.lines, Defaults: t.defaults})
				}
				t.changed = true
				// The change for a weak version of TLS removes that version,
				// a protocol of its own, so nothing in it is left to change.
				// Other changes leave the protocol as open to a quantum
				// computer.
				if j, ok := protocol[t.comp]; ok && f.comp == t.comp && t.comp.ProtoType == "tls" && ch.Group != rules.GroupPrecaution {
					done.protocols[j] = true
				}
			}
			if len(hit) == 0 {
				continue
			}
			for i := range targets {
				t := &targets[i]
				if _, ok := at[t.comp]; ok && slices.Contains(ch.AlsoRemoves, r.Findings[t.finding].Rule) {
					t.changed, t.removed = true, true
				}
			}
			res := ChangeResult{ID: ch.ID, Group: ch.Group, Title: ch.Title, Change: ch.Change, Needs: ch.Needs, Affected: hit, Sources: []string{}}
			_, known := rules.FirmwareBefore(firmware, firmware)
			for _, cmd := range ch.CommandsFor(firmware) {
				if len(cmd.On) > 0 && !slices.ContainsFunc(cmd.On, func(on string) bool { return kinds[on] }) {
					continue
				}
				cr := CommandResult{Lines: slices.Clone(cmd.Lines)}
				if !known {
					var rs []string
					for _, fr := range cmd.Firmware {
						rs = append(rs, fr.String())
					}
					cr.Firmware = strings.Join(rs, ", ")
				}
				res.Commands = append(res.Commands, cr)
			}
			for _, s := range ch.Sources {
				res.Sources = append(res.Sources, s.Cite)
			}
			out = append(out, res)
		}
	}
	return out, noChanges(c, r, done, targets, firmware, fipsCC)
}

// matchProtocol reports whether a protocol's verdict and settings meet a
// change's conditions. A phase 2 takes its phase 1's verdict and is changed
// there, so only phase 1 (ike) protocols match an IPsec change.
func matchProtocol(w rules.ChangeWhen, p ProtocolResult) bool {
	switch {
	case p.Type != w.Protocol:
		return false
	case !slices.Contains(w.KeyExchange, p.KeyExchange.Verdict):
		return false
	case w.Service != "" && p.Service != w.Service:
		return false
	case w.IKEVersion != "" && ikeVersion(p.Version) != w.IKEVersion:
		return false
	case len(w.TLSVersions) > 0 && !slices.Contains(w.TLSVersions, p.Version):
		return false
	}
	return true
}

// kindOf is what the change table calls a component: a protocol by its type,
// anything else by its asset type.
func kindOf(comp *Component) string {
	if comp.AssetType == "protocol" {
		return comp.ProtoType
	}
	return comp.AssetType
}

// matchTarget reports whether a finding of rule meets a change's conditions
// at the target comp.
func matchTarget(w rules.ChangeWhen, rule string, comp *Component) bool {
	switch {
	case !slices.Contains(w.Findings, rule):
		return false
	case len(w.FindingOn) > 0 && !slices.Contains(w.FindingOn, kindOf(comp)):
		return false
	case w.Service != "" && tlsService(comp) != w.Service:
		return false
	}
	return true
}

// noChanges lists what the report finds that no change covers: protocols
// whose key exchange is not post-quantum or hybrid, findings, and, once,
// authentication. A phase 2 is left to its phase 1, whose verdict it takes,
// and listed itself only when it has none. A finding that a change covers in
// one place and not in another is listed by the names of the places left, and
// a built-in certificate that nothing uses always by its own name.
func noChanges(c *CBOM, r *Report, done handled, targets []target, firmware, fipsCC string) []NoChange {
	const otherDevice = "the change table covers FortiOS only, and the CBOM does not say that this comes from a FortiOS device"
	fortiOS := hasFortiOSProperty(c.Properties) || slices.ContainsFunc(c.Components, func(x *Component) bool { return hasFortiOSProperty(x.Properties) })
	out := []NoChange{}
	authOpen := false
	for i, p := range r.Protocols {
		if p.Authentication.Verdict != rules.VerdictPQ {
			authOpen = true
		}
		if p.Type == "ipsec" && p.FromPhase1Ref != "" || done.protocols[i] {
			continue
		}
		k := p.KeyExchange
		var why string
		switch {
		case k.Verdict == rules.VerdictPQ || k.Verdict == rules.VerdictHybrid:
			continue
		case k.Verdict == rules.VerdictUnknown:
			why = "the key exchange is unknown, so there is nothing sourced to change yet: " + k.Reason
		case !runsFortiOS(c, p.comp):
			why = otherDevice
		case done.eap[i]:
			why = "the tunnel uses EAP, with which FortiOS " + firmware + " silently does not apply a post-quantum preshared key; FortiOS 7.6.1 and later can add an ML-KEM key exchange instead"
		case k.Verdict == rules.VerdictClassical:
			switch {
			case fipsCC == "on" && slices.Contains(k.Facts, "tls-pq-unavailable-in-fips-cc"):
				why = "FIPS-CC mode makes the post-quantum TLS groups unavailable; no change applies while it is on"
			case firmware == "":
				why = "the CBOM does not record the firmware, which decides what can be changed"
			default:
				why = "no sourced post-quantum change for this protocol on FortiOS " + firmware + " in this version"
			}
		default:
			switch {
			case k.OfferedSource == "firmware-fact":
				why = "the firmware chooses the groups: it offers post-quantum ones and still accepts classical clients, and no setting makes post-quantum required"
			case firmware == "":
				why = "the CBOM does not record the firmware, which decides what can be changed"
			default:
				why = "no sourced post-quantum change for this verdict on FortiOS " + firmware + " in this version"
			}
		}
		out = append(out, NoChange{Name: p.Name, Reason: why})
	}
	changed, left, builtIn := make([]bool, len(r.Findings)), make([][]*Component, len(r.Findings)), make([][]*Component, len(r.Findings))
	for _, t := range targets {
		switch {
		case t.changed:
			changed[t.finding] = true
		case t.builtIn:
			builtIn[t.finding] = append(builtIn[t.finding], t.comp)
		default:
			left[t.finding] = append(left[t.finding], t.comp)
		}
	}
	for i, f := range r.Findings {
		// An algorithm or a certificate need not carry a setting itself.
		foreign := func(x *Component) bool {
			return !fortiOS || x.AssetType == "protocol" && !runsFortiOS(c, x)
		}
		list := func(name, why string) {
			out = append(out, NoChange{Name: name, Reason: "finding " + f.Rule + ": " + why})
		}
		noSource := func(other bool) string {
			if other {
				return otherDevice
			}
			return "no sourced change in this version"
		}
		switch {
		case len(left[i]) == 0:
		case !changed[i]:
			list(f.Component.Name, noSource(!slices.ContainsFunc(left[i], func(x *Component) bool { return !foreign(x) })))
		default:
			for _, x := range left[i] {
				list(x.Name, noSource(foreign(x)))
			}
		}
		for _, x := range builtIn[i] {
			list(x.Name, "built in, and not set for any tunnel or service in this report")
		}
	}
	if authOpen {
		out = append(out, NoChange{Name: "Authentication", Reason: "no change in this version; post-quantum authentication, with ML-DSA or SLH-DSA certificates, is the step after key exchange"})
	}
	return out
}

// union is the range that covers a and b, either of which may be nil.
func (a *LineRange) union(b *LineRange) *LineRange {
	switch {
	case a == nil:
		return b
	case b == nil:
		return a
	}
	return &LineRange{First: min(a.First, b.First), Last: max(a.Last, b.Last)}
}

// occurrenceRange is the first and last configuration line of occurrences,
// or nil when none has a line.
func occurrenceRange(os []Occurrence) *LineRange {
	var lr *LineRange
	for _, o := range os {
		if o.Line <= 0 {
			continue
		}
		if lr == nil {
			lr = &LineRange{First: o.Line, Last: o.Line}
			continue
		}
		lr.First, lr.Last = min(lr.First, o.Line), max(lr.Last, o.Line)
	}
	return lr
}
