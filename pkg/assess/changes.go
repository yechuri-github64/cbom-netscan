// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package assess

import (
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

// CommandResult is CLI lines for the CBOM's firmware; Firmware names the
// ranges they hold on when the firmware is not known and the change has
// variants.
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
	protocols := map[string]ProtocolResult{} // by bom-ref
	for _, p := range r.Protocols {
		protocols[p.BOMRef] = p
	}
	handled := map[string]bool{} // protocol bom-refs and finding keys a change covers
	var out []ChangeResult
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
				for _, p := range r.Protocols {
					if matchProtocol(w, p) {
						hit = append(hit, Affected{Name: p.Name, BOMRef: p.BOMRef, Lines: p.Lines, Defaults: p.Defaults})
						handled[p.BOMRef] = true
					}
				}
			}
			for _, f := range r.Findings {
				if !slices.Contains(w.Findings, f.Rule) {
					continue
				}
				// A finding on a protocol carries the protocol's service.
				p, ok := protocols[f.Component.BOMRef]
				svc := ""
				if ok {
					svc = p.Service
				} else if comp := c.Get(f.Component.BOMRef); comp != nil && comp.AssetType == "protocol" {
					svc = tlsService(comp)
				}
				if w.Service != "" && svc != w.Service {
					continue
				}
				hit = append(hit, Affected{Name: f.Component.Name, BOMRef: f.Component.BOMRef, Lines: occurrenceRange(f.Occurrences), Defaults: f.Defaults})
				handled[findingKey(f)] = true
			}
			if len(hit) == 0 {
				continue
			}
			res := ChangeResult{ID: ch.ID, Group: ch.Group, Title: ch.Title, Change: ch.Change, Needs: ch.Needs, Affected: hit, Sources: []string{}}
			variants := ch.CommandsFor(firmware)
			for _, cmd := range variants {
				cr := CommandResult{Lines: slices.Clone(cmd.Lines)}
				if len(variants) > 1 {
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
	return out, noChanges(r, handled, firmware, fipsCC)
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
	case w.IKEVersion != "" && p.Version != w.IKEVersion:
		return false
	case len(w.TLSVersions) > 0 && !slices.Contains(w.TLSVersions, p.Version):
		return false
	}
	return true
}

// noChanges lists what the report finds that no change covers: protocols
// whose key exchange is not post-quantum or hybrid, findings, and, once,
// authentication.
func noChanges(r *Report, handled map[string]bool, firmware, fipsCC string) []NoChange {
	out := []NoChange{}
	authOpen := false
	for _, p := range r.Protocols {
		if p.Authentication.Verdict != rules.VerdictPQ {
			authOpen = true
		}
		if p.Type == "ipsec" || handled[p.BOMRef] {
			continue
		}
		k := p.KeyExchange
		var why string
		switch k.Verdict {
		case rules.VerdictPQ, rules.VerdictHybrid:
			continue
		case rules.VerdictUnknown:
			why = "the key exchange is unknown, so there is nothing sourced to change yet: " + k.Reason
		case rules.VerdictClassical:
			switch {
			case fipsCC == "on" && slices.Contains(k.Facts, "tls-pq-unavailable-in-fips-cc"):
				why = "FIPS-CC mode makes the post-quantum TLS groups unavailable; no change applies while it is on"
			case firmware == "":
				why = "the CBOM does not record the firmware, which decides what can be changed"
			default:
				why = "no sourced change for this protocol on FortiOS " + firmware + " in this version"
			}
		default:
			switch {
			case k.OfferedSource == "firmware-fact":
				why = "the firmware chooses the groups: it offers post-quantum ones and still accepts classical clients, and no setting makes post-quantum required"
			case firmware == "":
				why = "the CBOM does not record the firmware, which decides what can be changed"
			default:
				why = "no sourced change for this verdict on FortiOS " + firmware + " in this version"
			}
		}
		out = append(out, NoChange{Name: p.Name, Reason: why})
	}
	for _, f := range r.Findings {
		if handled[findingKey(f)] {
			continue
		}
		out = append(out, NoChange{Name: f.Component.Name, Reason: "finding " + f.Rule + ": no sourced change in this version"})
	}
	if authOpen {
		out = append(out, NoChange{Name: "Authentication", Reason: "no change in this version; post-quantum authentication, with ML-DSA or SLH-DSA certificates, is the step after key exchange"})
	}
	return out
}

func findingKey(f Finding) string { return f.Rule + "\x00" + f.Component.BOMRef }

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
