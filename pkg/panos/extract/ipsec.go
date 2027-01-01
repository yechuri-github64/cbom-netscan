// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package extract

import (
	"fmt"
	"slices"

	"github.com/yechuri-github64/cbom-netscan/pkg/internal/algo"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
	"github.com/yechuri-github64/cbom-netscan/pkg/panos/tree"
)

// ipsecProfile is an IPsec crypto profile that a tunnel uses.
type ipsecProfile struct {
	protocol                          value // esp or ah
	encryption, authentication, group value
	rounds                            []value
}

// tunnel adds the component of an IPsec tunnel whose keys come from IKE
// (auto-key). It depends on the phase 1 components of its gateways. When there
// are several, any one of them can protect the tunnel, and when a gateway is
// not in the file, that is recorded instead (model.PropIPsecPhase1).
//
// A tunnel that is disabled, or whose gateways all are, is left out.
func (x *extractor) tunnel(n *tree.Node) {
	auto := n.Get("auto-key")
	if auto == nil || x.full() {
		return // without auto-key: a manual key or a GlobalProtect satellite (tree.NotRead)
	}
	name := "IPsec tunnel " + n.Entry
	if isYes(n.Get("disabled")) {
		x.disabled = append(x.disabled, name)
		return
	}
	a := x.protocol("PAN-OS "+name, "ipsec", "", n.Line)
	gateways := value{field: "ike-gateway", source: unknown, note: "the tunnel names no IKE gateway", sep: ", "}
	for _, e := range auto.Entries("ike-gateway") {
		it := item{e.Entry, x.at(e, "")}
		if gateways.source == unknown {
			gateways.source, gateways.at = configured, it.at
		}
		gateways.items = append(gateways.items, it)
	}
	phases, off := x.phasesOf(a.Name, gateways)
	if off {
		x.disabled = append(x.disabled, name+" (its IKE gateway is)")
		return
	}
	x.record(a, gateways)

	profile := x.name("ipsec-crypto-profile", "", auto.Get("ipsec-crypto-profile")).or(defaultIPsecProfile)
	p := x.ipsecProfileFor(a.Name, n, profile)
	x.record(a, profile, p.protocol)
	if p.protocol.text() != "ah" {
		x.record(a, p.encryption)
	}
	x.record(a, p.authentication, p.group)

	var rs refs
	x.ipsecAlgorithms(a, p, groupUseOf(phases), &rs)
	pq, optional := roundsOf(phases)
	if p.group.text() == noPFS {
		pq = use{state: no, why: "the tunnel has no key exchange of its own (no-pfs)"}
	}
	x.additional(a, p.rounds, pq, optional, &rs)

	missing := false
	for _, ph := range phases {
		if ph.ref == "" {
			missing = true
			continue
		}
		a.DependsOn = append(a.DependsOn, ph.ref)
	}
	a.DependsOn = model.Unique(a.DependsOn)
	switch {
	case missing:
		a.Properties[model.PropIPsecPhase1] = model.UnknownPhase1
	case len(a.DependsOn) > 1:
		a.Properties[model.PropIPsecPhase1] = model.AnyPhase1
	}
	rs.apply(a.Proto, slices.ContainsFunc(phases, func(ph phase1) bool { return ph.version == "2" }))
	x.inv.Add(a)
}

// phasesOf returns the phase 1s of the gateways that a tunnel names. A gateway
// that is not in the file has one of which nothing is known, not even a
// bom-ref: the tunnel may use it, so what holds for the others does not hold
// for the tunnel. off is set when the tunnel cannot come up, because its
// gateways are all disabled.
func (x *extractor) phasesOf(user string, gateways value) (phases []phase1, off bool) {
	disabled := 0
	for _, it := range gateways.items {
		g, ok := x.gateways[it.text]
		switch {
		case !ok:
			x.warn("unknown-gateway", fmt.Sprintf("%s uses the IKE gateway %q, which is not in the file", user, it.text), it.at)
			phases = append(phases, phase1{pq: use{state: unknown, why: "an IKE gateway of the tunnel is not in the file"}})
		case g.disabled:
			disabled++
		default:
			phases = append(phases, g.phase1...)
		}
	}
	return phases, disabled > 0 && disabled == len(gateways.items)
}

// roundsOf says whether a tunnel uses the additional key exchanges of its
// profile, which its phase 1s decide. When only some of them can use them,
// optional says so.
func roundsOf(phases []phase1) (u use, optional string) {
	if len(phases) == 0 {
		return use{state: unknown, why: "its IKE gateway is not known"}, ""
	}
	var without use
	some := false
	for _, ph := range phases {
		switch ph.pq.state {
		case unknown:
			return ph.pq, ""
		case no:
			without = ph.pq
		default:
			some = true
		}
	}
	switch {
	case !some:
		return without, ""
	case without.why != "":
		return use{state: yes}, "a phase 1 of the tunnel cannot use them: " + without.why
	}
	return use{state: yes}, ""
}

// groupUseOf says whether a tunnel can use a post-quantum method that its
// profile has as the DH group: when all its phase 1s can, and not when all are
// IKEv1 (gatewaySettings.groupUse).
func groupUseOf(phases []phase1) use {
	u := use{state: unknown, why: "it is not known that every phase 1 of the tunnel can use them"}
	all := func(test func(phase1) bool) bool {
		return len(phases) > 0 && !slices.ContainsFunc(phases, func(ph phase1) bool { return !test(ph) })
	}
	switch {
	case all(func(ph phase1) bool { return ph.pq.state == yes }):
		u = use{state: yes}
	case all(func(ph phase1) bool { return ph.version == "1" }):
		u = phases[0].pq
	}
	return u
}

func (x *extractor) ipsecProfileFor(user string, tunnel *tree.Node, name value) *ipsecProfile {
	if name.text() == "" {
		return noIPsecProfile("the IPsec crypto profile is not known")
	}
	if p := x.ipsecProfiles[name.text()]; p != nil {
		return p
	}
	p := noIPsecProfile("the IPsec crypto profile is not in the file")
	if n := x.profile("network/ike/crypto-profiles/ipsec-crypto-profiles", name.text()); n != nil {
		p = x.ipsecProfile(n)
	} else {
		x.warnProfile(user, tunnel, name, "IPsec crypto profile")
	}
	x.ipsecProfiles[name.text()] = p
	return p
}

func (x *extractor) ipsecProfile(n *tree.Node) *ipsecProfile {
	in := "IPsec crypto profile " + n.Entry
	p := &ipsecProfile{
		protocol: value{field: "ipsec-protocol", source: unknown, note: "the profile has neither esp nor ah"},
		group:    x.read("dh-group", pfsGroups, in, n.Get("dh-group")).or(defaultPFSGroup),
		rounds:   x.rounds(in, func(ake string) []*tree.Node { return []*tree.Node{n.Get(ake)} }),
	}
	base := "esp"
	if n.Get("esp") == nil && n.Get("ah") != nil {
		base = "ah"
	}
	if b := n.Get(base); b != nil {
		p.protocol = chosen("ipsec-protocol", base, x.at(b, in))
	}
	p.encryption = x.read("encryption", espCiphers, in, n.Members(base+"/encryption")...)
	p.authentication = x.read("authentication", espHashes, in, n.Members(base+"/authentication")...)
	return p
}

func noIPsecProfile(why string) *ipsecProfile {
	return &ipsecProfile{
		protocol:       value{field: "ipsec-protocol", source: unknown, note: why},
		encryption:     value{field: "encryption", source: unknown, note: why},
		authentication: value{field: "authentication", source: unknown, note: why},
		group:          value{field: "dh-group", source: unknown, note: why},
	}
}

// ipsecAlgorithms adds the ciphers, the integrity algorithms and the DH group
// of an IPsec crypto profile. AES-GCM and AES-CCM have their own integrity, so
// an authentication algorithm goes with the other ciphers only, or with AH,
// which has no cipher.
//
// Without PFS (no-pfs) the tunnel has no key exchange of its own: its keys come
// from phase 1.
func (x *extractor) ipsecAlgorithms(a *model.Asset, p *ipsecProfile, pq use, rs *refs) {
	separate := p.protocol.text() == "ah"
	for _, it := range p.encryption.items {
		if name, ok := espCiphers[it.text]; ok {
			separate = separate || algo.Primitive(name) != "ae"
			add(&rs.encr, x.algorithm(name, it)...)
		}
	}
	for _, it := range p.authentication.items {
		name, ok := macs[it.text]
		if it.text == noAuth {
			name, ok = "NULL-MAC", true
		}
		if ok && separate {
			add(&rs.integ, x.algorithm(name, it)...)
		}
	}
	if p.group.text() == noPFS {
		a.Properties[model.PropKexOptions] = model.KexNone
		return
	}
	kexOptions(a, p.group, x.keyExchanges(a, p.group, pq, &rs.ke))
}
