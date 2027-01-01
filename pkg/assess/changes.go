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
	Sources  []string        `json:"sources"` // the change's citations, each once
}

// CommandResult is CLI lines for the CBOM's firmware. When the firmware is not
// known, or not exactly enough, every variant is given, and Firmware names the
// ranges it holds on.
type CommandResult struct {
	Firmware string   `json:"firmware,omitempty"`
	Lines    []string `json:"lines"`
}

// Affected is a protocol or other component a change applies to, and where.
type Affected struct {
	Name   string `json:"name"`
	BOMRef string `json:"bomRef"`
	Place
}

// NoChange is something the report finds for which no change applies, and
// why, so a list of changes never reads as complete when it is not.
type NoChange struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// handled marks the protocols of a report that a change covers, by their
// index in it: names and bom-refs can be missing or shared. eap marks the
// tunnels a change would cover if they did not use EAP, and release those that
// one covers on some releases of the firmware's branch, the only thing known.
type handled struct {
	protocols, eap, release []bool
}

// target is where a finding can be changed: the protocol or certificate the
// finding is on or, for a finding on an algorithm, one that uses it. An
// algorithm that nothing in the CBOM uses is its own target.
type target struct {
	finding int // in the report's findings
	comp    *Component
	place   Place
	all     bool // place is that of all of comp's settings
	builtIn bool // a certificate as unusedBuiltIn finds them
	changed bool // a change covers it
	removed bool // a change for something else removes it too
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
		source := fortiOS.property(comp.Properties, "source:value")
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
		out = append(out, target{finding: i, comp: f.comp, place: placeOf(f.Occurrences, f.Defaults)})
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
	add := func(comp *Component, alg *Component, at Finding, all bool) {
		used[alg] = true
		for _, i := range onAlgorithm[alg] {
			out = append(out, target{finding: i, comp: comp, place: placeOf(at.Occurrences, at.Defaults), all: all})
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
			add(comp, alg, Finding{Occurrences: comp.Occurrences, Defaults: defaultsTable(comp)}, true)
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
			add(comp, alg, at, n >= maxPlaced)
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

// addDefaults says on a finding about an algorithm which firmware defaults a
// protocol has it from. The algorithm's own places are only those where the
// configuration sets it.
func addDefaults(findings []Finding, targets []target) {
	for _, t := range targets {
		if f := &findings[t.finding]; !t.all && f.Defaults == "" {
			f.Defaults = t.place.Defaults
		}
	}
}

// changesFor matches the change table of a CBOM's platform against a report's
// protocols and the targets of its findings. Changes come in the table's group
// order, then in table order.
func changesFor(c *CBOM, r *Report, on origin, set *rules.ChangeSet, targets []target) ([]ChangeResult, []NoChange) {
	firmware := on.property(c.Properties, "firmware")
	fipsCC := ""
	switch on.property(c.Properties, "fips-cc:value") {
	case "enable":
		fipsCC = "on"
	case "disable":
		fipsCC = "off"
	}
	done := handled{protocols: make([]bool, len(r.Protocols)), eap: make([]bool, len(r.Protocols)), release: make([]bool, len(r.Protocols))}
	protocol := map[*Component]int{} // where in r.Protocols a component is
	for i, p := range r.Protocols {
		protocol[p.comp] = i
	}
	out := []ChangeResult{}
	for _, group := range rules.ChangeGroups {
		for i := range set.Changes {
			ch := &set.Changes[i]
			w := ch.When
			if ch.Group != group || !ch.MayApply(firmware) || w.FIPSCC != "" && w.FIPSCC != fipsCC {
				continue
			}
			if !ch.Applies(firmware) {
				for i, p := range r.Protocols {
					done.release[i] = done.release[i] || matchProtocol(w, p)
				}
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
			for i, p := range r.Protocols {
				if !matchProtocol(w, p) || !on.has(p.comp) {
					continue
				}
				if w.EAP == "off" && on.property(p.comp.Properties, "eap") == "enable" {
					done.eap[i] = true
					continue
				}
				add(p.comp, Affected{Name: p.Name, BOMRef: p.BOMRef, Place: p.Place})
				done.protocols[i] = true
			}
			for i := range targets {
				t := &targets[i]
				f := &r.Findings[t.finding]
				if t.removed || t.builtIn || !matchTarget(w, f.Rule, t.comp) || !on.has(t.comp) {
					continue
				}
				if j, ok := at[t.comp]; ok {
					hit[j].Place = hit[j].and(t.place)
				} else {
					add(t.comp, Affected{Name: t.comp.Name, BOMRef: t.comp.Ref, Place: t.place})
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
			for _, cmd := range ch.CommandsFor(firmware) {
				if len(cmd.On) > 0 && !slices.ContainsFunc(cmd.On, func(on string) bool { return kinds[on] }) {
					continue
				}
				cr := CommandResult{Lines: slices.Clone(cmd.Lines)}
				if !cmd.Holds(firmware) {
					var rs []string
					for _, fr := range cmd.Firmware {
						rs = append(rs, fr.String())
					}
					cr.Firmware = strings.Join(rs, ", ")
				}
				res.Commands = append(res.Commands, cr)
			}
			for _, s := range ch.Sources { // several can quote one document
				if !slices.Contains(res.Sources, s.Cite) {
					res.Sources = append(res.Sources, s.Cite)
				}
			}
			out = append(out, res)
		}
	}
	return out, noChanges(r, on, done, targets, firmware, fipsCC)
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
	case len(w.TLSVersions) > 0 && !slices.Contains(w.TLSVersions, cmp.Or(p.Version, rules.VersionUnknown)):
		return false
	case w.KEM == "none" && (offersKEM(p.KeyExchange) || p.KeyExchange.unsure != ""):
		return false
	}
	return hasSettings(w, p.comp)
}

// hasSettings reports whether the CBOM says about the settings of a component
// what a change asks for.
func hasSettings(w rules.ChangeWhen, comp *Component) bool {
	for name, values := range w.Settings {
		if !slices.Contains(values, comp.from.property(comp.Properties, name)) {
			return false
		}
	}
	return true
}

// offersKEM reports whether a key exchange has an option with a post-quantum KEM
// that is a NIST standard.
func offersKEM(k KexResult) bool {
	return slices.ContainsFunc(k.Options, func(o KexOption) bool { return o.Class == ClassPQ || o.Class == ClassHybrid })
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
	case w.Service != "" && serviceOf(comp) != w.Service:
		return false
	}
	return hasSettings(w, comp)
}

// noChanges lists what the report finds that no change covers: protocols
// whose key exchange is not post-quantum or hybrid, findings, and, once,
// authentication. A phase 2 is left to its phase 1, whose verdict it takes,
// and listed itself only when it has none; one that can send its traffic without
// encryption is left to the finding that says so. A finding that a change covers in
// one place and not in another is listed by the names of the places left, and
// a built-in certificate that nothing uses always by its own name.
func noChanges(r *Report, on origin, done handled, targets []target, firmware, fipsCC string) []NoChange {
	otherDevice := "the change table covers " + r.OS + " only, and the CBOM does not say that this comes from a " + r.OS + " device"
	if on.platform == nil {
		var names []string
		for _, p := range platforms {
			names = append(names, p.os)
		}
		otherDevice = "there are changes for " + strings.Join(names, " and ") + " only, and the CBOM does not say that this comes from such a device"
	}
	out := []NoChange{}
	authOpen := false
	classical := slices.ContainsFunc(r.RuleSets, func(s RuleSetInfo) bool { return s.ID == "classical" })
	for i, p := range r.Protocols {
		if p.Authentication.Verdict != rules.VerdictPQ {
			authOpen = true
		}
		if rules.InClear(p.KeyExchange.Verdict) {
			if !classical {
				out = append(out, NoChange{Name: p.Name, Reason: "the tunnel can run without encryption; the rule set classical, which this report does not apply, finds that and has the change"})
			}
			continue
		}
		if p.Type == "ipsec" && p.FromPhase1Ref != "" || done.protocols[i] {
			continue
		}
		k := p.KeyExchange
		// Why no change is for this release, or "" when there is no change.
		release := ""
		switch {
		case firmware == "":
			release = "the CBOM does not record the firmware, which decides what can be changed"
		case !rules.NamesRelease(firmware):
			release = "the changes go by releases, and " + on.os + " " + firmware + " is not the name of one"
		case done.release[i]:
			release = "there are changes for some releases of " + on.os + " " + firmware + " only, and the CBOM does not say which release it is"
		}
		var why string
		switch {
		case k.Verdict == rules.VerdictPQ || k.Verdict == rules.VerdictHybrid:
			continue
		case k.Verdict == rules.VerdictUnknown:
			why = "the key exchange is unknown, so there is nothing sourced to change yet: " + k.Reason
		case !on.has(p.comp):
			why = otherDevice
		case done.eap[i]:
			why = "the tunnel uses EAP, with which FortiOS " + firmware + " silently does not apply a post-quantum preshared key; FortiOS 7.6.1 and later can add an ML-KEM key exchange instead"
		case k.Verdict == rules.VerdictClassical:
			switch {
			case fipsCC == "on" && slices.Contains(k.Facts, "tls-pq-unavailable-in-fips-cc"):
				why = "FIPS-CC mode makes the post-quantum TLS groups unavailable; no change applies while it is on"
			case release != "":
				why = release
			default:
				why = "no sourced post-quantum change for this protocol on " + on.os + " " + firmware + " in this version"
			}
		default:
			switch {
			case k.OfferedSource == "firmware-fact":
				why = "the firmware chooses the groups: it offers post-quantum ones and still accepts classical clients, and no setting makes post-quantum required"
			case k.unsure != "":
				why = "a post-quantum preshared key is required, and whether a post-quantum key exchange is offered too is not known: " + k.unsure
			case k.Verdict == rules.VerdictPPK && offersKEM(k):
				why = "a post-quantum preshared key is required, and a post-quantum key exchange is offered too"
			case p.Type == "tls" && offersKEM(k) && on.fallback != "":
				why = "a post-quantum key exchange is offered already, and " + on.fallback
			case release != "":
				why = release
			default:
				why = "no sourced post-quantum change for this verdict on " + on.os + " " + firmware + " in this version"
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
			return on.platform == nil || x.AssetType == "protocol" && !on.has(x)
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
