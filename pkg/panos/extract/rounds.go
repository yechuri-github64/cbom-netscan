// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package extract

import (
	"strconv"

	"github.com/yechuri-github64/cbom-netscan/pkg/model"
	"github.com/yechuri-github64/cbom-netscan/pkg/panos/tree"
)

// Additional key exchanges (RFC 9370) are how PAN-OS makes IKEv2 post-quantum:
// a crypto profile has up to seven rounds, ake-1 to ake-7, and the gateway has
// a switch, pq-kem. Both are needed. Rounds that are not used are recorded as
// settings, but their algorithms are not references of the component.

// rounds reads the rounds of a profile that are set. nodes gives the elements
// of one round, named by its path below the profile.
func (x *extractor) rounds(profile string, nodes func(path string) []*tree.Node) []value {
	var out []value
	for i := 1; i <= 7; i++ {
		field := "ake-" + strconv.Itoa(i)
		if v := x.read(field, roundOptions, profile, nodes("ake/"+field)...); v.source == configured {
			out = append(out, v)
		}
	}
	return out
}

// pq says whether a gateway can use additional key exchanges at all with an
// IKE version.
func (g *gatewaySettings) pq(version string) use {
	switch {
	case version == "1":
		return use{state: no, why: "they need IKEv2, and this is IKEv1"}
	case g.kem.text() == no:
		return use{no, "pq-kem is not enabled on the gateway", "ake-not-enabled"}
	case version == "":
		return use{unknown, "they need IKEv2, and the IKE version is not known", "ake-applies-unknown"}
	case g.kem.text() != yes:
		return use{unknown, "pq-kem has an unknown option", "ake-applies-unknown"}
	}
	return use{state: yes}
}

// groupUse says whether a gateway can use a post-quantum method that a profile
// lists as a DH group, as PAN-OS 12.1 can. That needs IKEv2; whether it works
// while pq-kem is off is not documented.
func (g *gatewaySettings) groupUse(version string) use {
	u := g.pq(version)
	if version != "1" && u.state == no {
		u.state = unknown
	}
	return u
}

// roundsUse says whether a gateway uses the rounds of its IKE crypto profile.
func (g *gatewaySettings) roundsUse(version string, p *ikeProfile) use {
	u := g.pq(version)
	switch {
	case version == "1" && g.version.text() == "ikev1" && g.kem.text() == yes:
		u.code = "ake-not-ikev2"
	case u.state == no || p.on.source != configured || p.on.text() == yes:
	case p.on.text() == no:
		u = use{state: no, why: "ake is not enabled in the profile"}
	default:
		u = use{unknown, "ake enabled has an unknown option", "ake-applies-unknown"}
	}
	return u
}

// roundsOptional says why a peer may leave out the rounds of a gateway, or
// nothing when it may not. Palo Alto Networks documents that the firewall
// falls back when the peer does not support these RFCs; only PAN-OS 11.2 has a
// setting that forbids it (research notes §2.4), so the file must say that it
// is from such a release.
func (x *extractor) roundsOptional(g *gatewaySettings) string {
	switch mode := g.kemMode.text(); {
	case mode == "mandatory" && x.release.before(12, 1):
		return ""
	case mode == "mandatory" && !x.release.known:
		return "only PAN-OS 11.2 has pq-kem negotiation-mode mandatory, and the file does not say its release"
	case mode == "preferred":
		return "pq-kem negotiation-mode is preferred"
	}
	return "PAN-OS falls back when the peer does not support RFC 9242 and RFC 9370"
}

// additional records the rounds of a profile on a component and adds their
// algorithms when they are used. optional says why a peer may leave them out;
// it is empty when it may not.
//
// Each round that is used gets model.PropKexAdditional: its options, with
// model.KexNone when it is optional. When it is not known whether the rounds
// are used, the only option is model.KexUnknown.
func (x *extractor) additional(a *model.Asset, rounds []value, u use, optional string, rs *refs) {
	if len(rounds) == 0 {
		return
	}
	x.record(a, rounds...)
	a.Properties[prefix+"ake:used"] = u.state
	if u.why != "" {
		a.Properties[prefix+"ake:used-reason"] = u.why
	}
	if u.code != "" {
		x.warn(u.code, a.Name+": the additional key exchanges of its crypto profile are not counted, because "+u.why, rounds[0].at)
	}
	if u.state == yes && optional != "" {
		a.Properties[prefix+"ake:optional-reason"] = optional
	}
	for _, v := range rounds {
		n, _ := strconv.Atoi(v.field[len("ake-"):])
		key := model.PropKexAdditional(n)
		switch u.state {
		case unknown:
			a.Properties[key] = model.KexUnknown
			notKnown(a, "whether the additional key exchanges are used is not known: "+u.why)
		case yes:
			names := x.keyExchanges(a, v, u, &rs.ke)
			if v.dropped {
				names.Add(model.KexUnknown)
				notKnown(a, v.field+" has a value that is not a valid option")
			}
			if optional != "" {
				names.Add(model.KexNone)
			}
			a.Properties[key] = names.String()
		}
	}
}
