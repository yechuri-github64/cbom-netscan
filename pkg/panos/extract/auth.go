// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package extract

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/yechuri-github64/cbom-netscan/pkg/internal/certinfo"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
	"github.com/yechuri-github64/cbom-netscan/pkg/panos/tree"
)

// authentication is how an IKE gateway and its peer authenticate. PAN-OS has
// one setting for both.
type authentication struct {
	method      value  // pre-shared-key or certificate
	key         string // the bom-ref of the pre-shared key, "" when the file has none
	certificate value  // the name of the firewall's own certificate
	own         certinfo.Refs
	profile     value    // the certificate profile, which says who may have issued the peer's
	issuers     []string // the bom-refs of its CA certificates that are in the file
}

// authentication reads the authentication of a gateway, and adds a component
// for its pre-shared key.
func (x *extractor) authentication(label string, n *tree.Node) authentication {
	auth := authentication{method: value{field: "authentication", source: unknown}}
	psk, cert := n.Get("pre-shared-key"), n.Get("certificate")
	switch {
	case psk != nil && cert != nil:
		auth.method.note = "the gateway has both a pre-shared key and a certificate"
	case psk != nil:
		auth.method = chosen("authentication", "pre-shared-key", x.at(psk, ""))
	case cert != nil:
		auth.method = chosen("authentication", "certificate", x.at(cert, ""))
	default:
		auth.method.note = "the gateway has neither a pre-shared key nor a certificate"
	}
	if key := psk.Get("key"); key != nil && key.Form != tree.Empty {
		auth.key = x.secretKey(label+" pre-shared key", "pre-shared-key", "plaintext-psk", key)
	}
	if cert == nil {
		return auth
	}
	auth.certificate = x.name("certificate", "", cert.Get("local-certificate/name"))
	if name := auth.certificate.text(); name != "" {
		auth.own = x.certificateNamed(label, auth.certificate, nil)
	}
	auth.profile = x.name("certificate-profile", "", cert.Get("certificate-profile"))
	if name := auth.profile.text(); name != "" {
		auth.issuers = x.issuers(label, auth.profile)
	}
	return auth
}

// chosen is a setting whose value is which of several elements the file has.
func chosen(field, text string, at model.Evidence) value {
	return value{field: field, source: configured, items: []item{{text, at}}, at: at}
}

// issuers are the CA certificates of a certificate profile that are in the
// file. The peer's certificate may chain to any of them.
func (x *extractor) issuers(label string, name value) []string {
	profile, vsys := x.find("certificate-profile", name.text(), nil)
	if profile == nil {
		x.warn("unknown-profile", fmt.Sprintf("%s uses the certificate profile %q, which is not in the file", label, name.text()), name.at)
		return nil
	}
	var refs []string
	for _, ca := range profile.Entries("CA") {
		at := x.at(ca, "certificate profile "+profile.Entry)
		if c := x.certificateNamed(label, chosen("CA", ca.Entry, at), vsys); c.Cert != "" {
			add(&refs, c.Cert)
		}
	}
	return refs
}

// apply records the authentication on a component of the gateway. The auth
// references are the firewall's own credential; the peer's are properties.
func (auth *authentication) apply(x *extractor, a *model.Asset, rs *refs) {
	x.record(a, auth.method)
	remote, remoteRefs := model.AuthUnknown, []string(nil)
	switch auth.method.text() {
	case "pre-shared-key":
		remote = model.AuthPSK
		a.Properties[prefix+"pre-shared-key"] = "absent"
		if auth.key != "" {
			a.Properties[prefix+"pre-shared-key"] = "present"
			add(&rs.auth, auth.key)
			remoteRefs = []string{auth.key}
		}
	case "certificate":
		remote = model.AuthSignature
		remoteRefs = auth.issuers
		x.record(a, auth.certificate)
		if auth.own.Cert != "" {
			add(&a.DependsOn, auth.own.Cert)
		}
		if auth.own.KeyAlg != "" {
			add(&rs.auth, auth.own.KeyAlg)
		}
		if auth.profile.source == configured {
			x.record(a, auth.profile)
		}
	}
	a.Properties[model.PropAuthRemote] = remote
	if len(remoteRefs) > 0 {
		a.Properties[model.PropAuthRemoteRefs] = strings.Join(remoteRefs, " ")
	}
}

// secretKey adds the component of a secret key and returns its bom-ref. Only
// that it exists and how it is stored is recorded. A key that is not encrypted
// gives a warning with this code.
func (x *extractor) secretKey(name, field, code string, n *tree.Node) string {
	at := x.at(n, "")
	if n.Form != tree.Encrypted && n.Form != tree.Masked {
		x.warn(code, name+" is not encrypted in the file (value not shown); treat it as known to everyone who can read the file", at)
	}
	return x.inv.Add(&model.Asset{
		Type: model.AssetTypeRelatedMaterial,
		Name: name,
		Mat:  &model.Material{Type: "secret-key"},
		Properties: map[string]string{
			prefix + field + ":form": string(n.Form),
			prefix + field + ":line": strconv.Itoa(n.Line),
		},
		Evidence: []model.Evidence{at},
	}).ID
}

// ppk is a gateway's post-quantum preshared key setting (RFC 8784), pq-ppk.
type ppk struct {
	enabled, mode value
	active        []string // the bom-refs of the keys that are activated
}

// ppk reads pq-ppk and adds a component for each key, whether or not it is
// used. A key's name is its key ID, which IKE sends in the clear.
func (x *extractor) ppk(label string, n *tree.Node) ppk {
	p := ppk{
		enabled: x.read("pq-ppk-enabled", yesNo, "", n.Get("enabled")).or(defaultPQSwitch),
		mode:    x.read("pq-ppk-negotiation-mode", of("preferred", "mandatory"), "", n.Get("negotiation-mode")).or(defaultPPKMode),
	}
	for _, k := range n.Entries("keys") {
		key := k.Get("key")
		if key == nil || key.Form == tree.Empty {
			continue
		}
		id := x.secretKey(label+" post-quantum preshared key "+k.Entry, "pq-ppk-key", "plaintext-ppk", key)
		// "New PPKs are activated by default" (research notes §2.3).
		if on := k.Get("enabled"); on == nil || on.Text != no {
			p.active = append(p.active, id)
		}
	}
	return p
}

// apply records the post-quantum preshared key on a component of the gateway.
// model.PropKexPPK says whether the peer must have it. It needs IKEv2: for
// IKEv1 it is left out, with a warning when the gateway has no IKEv2 at all
// (onlyIKEv1), and when the version is not known, neither is whether it is
// used.
func (p *ppk) apply(x *extractor, a *model.Asset, version string, onlyIKEv1 bool) {
	if p.enabled.source != configured && x.release.before(11, 1) {
		return // these releases do not have it
	}
	on := p.enabled.text()
	if version == "1" {
		if on == yes {
			a.Properties[prefix+"pq-ppk:left-out"] = "it needs IKEv2, and this is IKEv1"
		}
		if on == yes && onlyIKEv1 {
			x.warn("ppk-not-ikev2", a.Name+" has post-quantum preshared keys (pq-ppk), but uses IKEv1; they need IKEv2, so they are not counted", p.enabled.at)
		}
		return
	}
	x.record(a, p.enabled)
	if on != yes {
		if on != no {
			a.Properties[model.PropKexPPK] = model.KexUnknown
		}
		return
	}
	x.record(a, p.mode)
	if len(p.active) == 0 {
		a.Properties[prefix+"pq-ppk-key"] = "absent"
		x.warn("ppk-without-key", a.Name+" has pq-ppk enabled, but no post-quantum preshared key that is activated, so none is counted", p.enabled.at)
		return
	}
	a.Properties[prefix+"pq-ppk-key"] = "present"
	for _, id := range p.active {
		if !slices.Contains(a.DependsOn, id) {
			a.DependsOn = append(a.DependsOn, id)
		}
	}
	switch mode := p.mode.text(); {
	case version == "2" && mode == "mandatory":
		a.Properties[model.PropKexPPK] = "required"
	case version == "2" && mode == "preferred":
		a.Properties[model.PropKexPPK] = "optional"
	default:
		a.Properties[model.PropKexPPK] = model.KexUnknown
	}
}
