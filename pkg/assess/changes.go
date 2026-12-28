// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package assess

import (
	"cmp"
	"slices"
	"strings"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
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

// handled marks the protocols and findings of a report that a change covers,
// by their index in it: names and bom-refs can be missing or shared. eap
// marks the tunnels a change would cover if they did not use EAP.
type handled struct {
	protocols, findings, eap []bool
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
	done := handled{protocols: make([]bool, len(r.Protocols)), findings: make([]bool, len(r.Findings)), eap: make([]bool, len(r.Protocols))}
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
			if len(w.KeyExchange) > 0 {
				for i, p := range r.Protocols {
					if !matchProtocol(w, p) || !runsFortiOS(c, p.comp) {
						continue
					}
					if w.EAP == "off" && p.comp.Properties["cbom-netscan:fortios:eap"] == "enable" {
						done.eap[i] = true
						continue
					}
					hit = append(hit, Affected{Name: p.Name, BOMRef: p.BOMRef, Lines: p.Lines, Defaults: p.Defaults})
					done.protocols[i] = true
				}
			}
			found := map[*Component]int{} // where in hit a finding's component is
			for i, f := range r.Findings {
				if !matchFinding(w, f) || !runsFortiOS(c, f.comp) {
					continue
				}
				a := Affected{Name: f.Component.Name, BOMRef: f.Component.BOMRef, Lines: occurrenceRange(f.Occurrences), Defaults: f.Defaults}
				if j, ok := found[f.comp]; ok {
					hit[j].Lines, hit[j].Defaults = hit[j].Lines.union(a.Lines), cmp.Or(hit[j].Defaults, a.Defaults)
				} else {
					found[f.comp] = len(hit)
					hit = append(hit, a)
				}
				done.findings[i] = true
				// The change for a weakness of a protocol, such as TLS 1.1,
				// removes the protocol, so nothing in it is left to change. A
				// longer key leaves it as open to a quantum computer.
				if j, ok := protocol[f.comp]; ok && ch.Group != rules.GroupPrecaution {
					done.protocols[j] = true
				}
			}
			if len(hit) == 0 {
				continue
			}
			res := ChangeResult{ID: ch.ID, Group: ch.Group, Title: ch.Title, Change: ch.Change, Needs: ch.Needs, Affected: hit, Sources: []string{}}
			_, known := rules.FirmwareBefore(firmware, firmware)
			for _, cmd := range ch.CommandsFor(firmware) {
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
	return out, noChanges(c, r, done, firmware, fipsCC)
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

// matchFinding reports whether a finding meets a change's conditions.
func matchFinding(w rules.ChangeWhen, f Finding) bool {
	on := f.comp.AssetType
	if on == "protocol" {
		on = f.comp.ProtoType
	}
	switch {
	case !slices.Contains(w.Findings, f.Rule):
		return false
	case len(w.FindingOn) > 0 && !slices.Contains(w.FindingOn, on):
		return false
	case w.Service != "" && tlsService(f.comp) != w.Service:
		return false
	}
	return true
}

// noChanges lists what the report finds that no change covers: protocols
// whose key exchange is not post-quantum or hybrid, findings, and, once,
// authentication. A phase 2 is left to its phase 1, whose verdict it takes,
// and listed itself only when it has none.
func noChanges(c *CBOM, r *Report, done handled, firmware, fipsCC string) []NoChange {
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
	for i, f := range r.Findings {
		if done.findings[i] {
			continue
		}
		why := "no sourced change in this version"
		// An algorithm or a certificate need not carry a setting itself.
		if !fortiOS || f.Component.Type == "protocol" && !runsFortiOS(c, f.comp) {
			why = otherDevice
		}
		out = append(out, NoChange{Name: f.Component.Name, Reason: "finding " + f.Rule + ": " + why})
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
