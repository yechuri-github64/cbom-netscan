// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package extract

import (
	"fmt"
	"strings"

	"github.com/yechuri-github64/cbom-netscan/pkg/internal/algo"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
	"github.com/yechuri-github64/cbom-netscan/pkg/panos/tree"
)

// gateway is an IKE gateway as its tunnels see it: one phase 1 for each IKE
// version it can use, or none when it is disabled.
type gateway struct {
	phase1   []phase1
	disabled bool
}

type phase1 struct {
	ref     string // "" for a gateway that is not in the file
	version string // "" when it is not known
	pq      use    // additional key exchanges in the tunnels' own key exchange
}

// use says whether something that is configured is also used: yes, no or
// unknown, and why when it is not yes. code is the warning it deserves, if any.
type use struct{ state, why, code string }

const (
	yes = "yes"
	no  = "no"
)

// gatewaySettings are what one gateway's settings resolve to.
type gatewaySettings struct {
	n             *tree.Node
	label         string
	version, mode value
	profile       map[string]value // the name of the IKE crypto profile, by IKE version
	kem, kemMode  value            // pq-kem
	ppk           ppk
	auth          authentication
}

// gateway adds the components of an IKE gateway. "ikev2-preferred" is IKEv2
// that falls back to IKEv1 when the peer has no IKEv2, possibly with another
// profile, so it gives two.
func (x *extractor) gateway(n *tree.Node) {
	if x.full() {
		return
	}
	name := "IKE gateway " + n.Entry
	if isYes(n.Get("disabled")) {
		x.gateways[n.Entry] = gateway{disabled: true}
		x.disabled = append(x.disabled, name)
		return
	}
	g := x.gatewaySettings(n, "PAN-OS "+name)
	var phases []phase1
	switch g.version.text() {
	case "ikev1":
		phases = append(phases, x.phase1(g, g.label, "1"))
	case "ikev2":
		phases = append(phases, x.phase1(g, g.label, "2"))
	case "ikev2-preferred":
		phases = append(phases, x.phase1(g, g.label, "2"), x.phase1(g, g.label+" (IKEv1 fallback)", "1"))
	default:
		phases = append(phases, x.phase1(g, g.label, ""))
	}
	x.gateways[n.Entry] = gateway{phase1: phases}
}

func (x *extractor) gatewaySettings(n *tree.Node, label string) *gatewaySettings {
	v1, v2 := n.Get("protocol/ikev1"), n.Get("protocol/ikev2")
	if qkd := v2.Get("pq-qkd/enable"); isYes(qkd) {
		x.warn("qkd-not-assessed", label+" uses quantum key distribution (pq-qkd), which the inventory does not cover", x.at(qkd, ""))
	}
	return &gatewaySettings{
		n:       n,
		label:   label,
		version: x.read("version", of("ikev1", "ikev2", "ikev2-preferred"), "", n.Get("protocol/version")).or(x.defaultIKEVersion()),
		mode:    x.read("exchange-mode", of("auto", "main", "aggressive"), "", v1.Get("exchange-mode")).or(defaultExchangeMode),
		profile: map[string]value{
			"1": x.name("ike-crypto-profile", "", v1.Get("ike-crypto-profile")).or(defaultIKEProfile),
			"2": x.name("ike-crypto-profile", "", v2.Get("ike-crypto-profile")).or(defaultIKEProfile),
		},
		kem:     x.read("pq-kem-enable", yesNo, "", v2.Get("pq-kem/enable")).or(defaultPQSwitch),
		kemMode: x.read("pq-kem-negotiation-mode", of("preferred", "mandatory"), "", v2.Get("pq-kem/negotiation-mode")),
		ppk:     x.ppk(label, v2.Get("pq-ppk")),
		auth:    x.authentication(label, n.Get("authentication")),
	}
}

func isYes(n *tree.Node) bool { return n != nil && n.Text == yes }

// phase1 adds the component of a gateway for one IKE version: "1", "2", or ""
// when the version is not known.
func (x *extractor) phase1(g *gatewaySettings, name, version string) phase1 {
	a := x.protocol(name, "ike", version, g.n.Line)
	x.record(a, g.version)
	if version != "2" {
		x.record(a, g.mode) // IKEv2 has no exchange modes
	}
	profileName, p := x.ikeProfileFor(g, version)
	x.record(a, profileName, p.encryption, p.hash, p.group)

	var rs refs
	x.ikeAlgorithms(a, p, version, g.groupUse(version), &rs)
	if version != "1" && (g.kem.source == configured || !x.release.before(11, 2)) {
		x.record(a, g.kem)
	}
	if version != "1" && g.kemMode.source == configured {
		x.record(a, g.kemMode)
	}
	if len(p.rounds) > 0 && p.on.source == configured {
		x.record(a, p.on)
	}
	x.additional(a, p.rounds, g.roundsUse(version, p), x.roundsOptional(g), &rs)
	g.auth.apply(x, a, &rs)
	g.ppk.apply(x, a, version, g.version.text() == "ikev1")

	rs.apply(a.Proto, version == "2")
	return phase1{ref: x.inv.Add(a).ID, version: version, pq: g.pq(version)}
}

// ikeProfile is an IKE crypto profile that a gateway uses.
type ikeProfile struct {
	encryption, hash, group value
	rounds                  []value // ake-1 to ake-7, those that are set
	on                      value   // ake enabled
}

// ikeProfileFor returns the IKE crypto profile that a gateway uses for one IKE
// version. When the version is not known, and IKEv1 and IKEv2 have different
// profiles, the profile is not known either.
func (x *extractor) ikeProfileFor(g *gatewaySettings, version string) (value, *ikeProfile) {
	name := g.profile["2"]
	if version == "1" {
		name = g.profile["1"]
	}
	if version == "" && name.text() != g.profile["1"].text() {
		name = value{field: name.field, source: unknown,
			note: "the gateway names one profile for IKEv1 and another for IKEv2, and its IKE version is not known"}
	}
	if name.text() == "" {
		return name, noIKEProfile("the IKE crypto profile is not known")
	}
	p := x.ikeProfiles[name.text()]
	if p == nil {
		p = x.ikeProfile(name, g)
		x.ikeProfiles[name.text()] = p
	}
	return name, p
}

func (x *extractor) ikeProfile(name value, g *gatewaySettings) *ikeProfile {
	n := x.profile("network/ike/crypto-profiles/ike-crypto-profiles", name.text())
	if n == nil {
		x.warnProfile(g.label, g.n, name, "IKE crypto profile")
		return noIKEProfile("the IKE crypto profile is not in the file")
	}
	in := "IKE crypto profile " + n.Entry
	return &ikeProfile{
		encryption: x.read("encryption", ikeCiphers, in, n.Members("encryption")...),
		hash:       x.read("hash", ikeHashes, in, n.Members("hash")...),
		group:      x.read("dh-group", keyExchanges, in, n.Members("dh-group")...),
		rounds:     x.rounds(in, func(ake string) []*tree.Node { return n.Members(ake) }),
		on:         x.read("ake-enabled", yesNo, in, n.Get("ake/enabled")),
	}
}

func noIKEProfile(why string) *ikeProfile {
	return &ikeProfile{
		encryption: value{field: "encryption", source: unknown, note: why},
		hash:       value{field: "hash", source: unknown, note: why},
		group:      value{field: "dh-group", source: unknown, note: why},
	}
}

// warnProfile warns that a gateway, a tunnel or a service (user, at n) names a
// profile that is not in the file.
func (x *extractor) warnProfile(user string, n *tree.Node, name value, kind string) {
	at := name.at
	if name.source != configured {
		at = x.at(n, "") // the default profile
	}
	x.warn("unknown-profile", fmt.Sprintf("%s uses the %s %q, which is not in the file, so its algorithms are not known", user, kind, name.text()), at)
}

// ikeAlgorithms adds the ciphers, integrity algorithms, pseudorandom functions
// and DH groups of an IKE crypto profile.
//
//   - AES-GCM needs IKEv2 (research notes §2.2), so IKEv1 leaves it out.
//   - A hash is the integrity algorithm of the CBC ciphers and the
//     pseudorandom function of all. AES-GCM has its own integrity (RFC 5282).
//   - With non-auth, the hash option for AES-GCM, PAN-OS takes the hash of the
//     pseudorandom function from the DH group. For some groups it is not
//     documented; the setting "prf" records that.
func (x *extractor) ikeAlgorithms(a *model.Asset, p *ikeProfile, version string, pq use, rs *refs) {
	cbc, gcm := false, false
	for _, it := range p.encryption.items {
		name, ok := ikeCiphers[it.text]
		switch aead := ok && algo.Primitive(name) == "ae"; {
		case !ok:
		case aead && version == "1":
			leaveOut(a, p.encryption.field, "AES-GCM", "it needs IKEv2")
		default:
			cbc, gcm = cbc || !aead, gcm || aead
			add(&rs.encr, x.algorithm(name, it)...)
		}
	}
	for _, it := range p.hash.items {
		if name, ok := macs[it.text]; ok && cbc {
			add(&rs.integ, x.algorithm(name, it)...)
		}
		if name, ok := prfs[it.text]; ok {
			add(&rs.prf, x.algorithm(name, it)...)
		}
		if it.text != nonAuth || !gcm {
			continue
		}
		var missing []string
		for _, group := range p.group.items {
			if name, ok := prfs[groupHash[group.text]]; ok {
				add(&rs.prf, x.algorithm(name, it)...)
			} else {
				missing = append(missing, group.text)
			}
		}
		switch {
		case len(p.group.items) == 0:
			x.record(a, value{field: "prf", source: unknown, note: "with non-auth, its hash comes from the DH group, which is not known"})
		case len(missing) > 0:
			x.record(a, value{field: "prf", source: unknown, note: "with non-auth, its hash comes from the DH group, and is not documented for " + strings.Join(missing, ", ")})
		}
	}
	kexOptions(a, p.group, x.keyExchanges(a, p.group, pq, &rs.ke))
}

// leaveOut records that a component does not use some options of a setting.
func leaveOut(a *model.Asset, field, what, why string) {
	key, text := prefix+field+":left-out", what+", because "+why
	switch old := a.Properties[key]; {
	case old == "":
		a.Properties[key] = text
	case !strings.Contains(old, text):
		a.Properties[key] = old + "; " + text
	}
}

// keyExchanges adds the algorithms of a list of key exchange methods, and
// returns them as options, with model.KexUnknown for one that is not known.
//
// pq says whether the component can use the post-quantum methods of the list.
// Those that it cannot use are no options, and if that is not known, each is
// model.KexUnknown. In a phase 1, some DH groups need IKEv2 as well.
func (x *extractor) keyExchanges(a *model.Asset, v value, pq use, slot *[]string) model.KexList {
	var names model.KexList
	ikev1 := a.Proto.Type == "ike" && a.Proto.Version == "1"
	for _, it := range v.items {
		name := roundOptions[it.text]
		_, kem := kems[it.text]
		switch {
		case it.text == skipped && v.field != "dh-group":
			names.Add(model.KexNone) // only a round has this option
		case name == "":
			names.Add(model.KexUnknown)
			notKnown(a, v.field+" has the option "+it.text+", which cbom-netscan does not know")
		case kem && pq.state == unknown:
			names.Add(model.KexUnknown)
			notKnown(a, "whether the post-quantum methods in "+v.field+" are used is not known: "+pq.why)
		case kem && pq.state == no:
			leaveOut(a, v.field, "post-quantum methods", pq.why)
		case ikev1 && ikev2Groups[it.text]:
			leaveOut(a, v.field, "groups 15, 16 and 21", "they need IKEv2")
		default:
			method := algo.Component(name)
			if id := transformIDs[name]; id != "" {
				method.Properties[prefix+"ike-transform-id"] = id
			}
			add(slot, x.addAlgorithm(method, it))
			names.Add(name)
		}
	}
	return names
}
