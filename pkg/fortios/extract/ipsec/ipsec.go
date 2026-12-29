// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

// Package ipsec extracts IKE and IPsec crypto from "config vpn ipsec
// phase1-interface", "phase1", "phase2-interface", and "phase2" (research
// notes §3.3-3.4), in every scope of the tree.
//
// Each phase1 entry becomes one protocol component of type ike, version 1 or
// 2. Each phase2 entry becomes one protocol component of type ipsec that
// depends on its phase1. Both reference shared algorithm components: a
// cipher, MAC, PRF, DH group, or PQC KEM used by several tunnels is one
// component whose evidence lists every place it is configured.
//
// IKEv2 tunnels fill ikev2TransformTypes (encr, integ, prf, ke, auth); IKEv1
// tunnels, and tunnels whose version is unknown, use cryptoRefArray (§3.3).
// Additional key exchanges (addke1-7, RFC 9370) are added to ke and recorded
// per round as properties, since CycloneDX 1.6 has no per-round slot.
//
// Because ke mixes DH alternatives with additional rounds, the options are
// also recorded in vendor-neutral properties: model.PropKexOptions (the DH
// or PFS groups, or none for a phase2 without PFS), model.PropKexAdditional
// (each round's KEMs, with none when the round is optional, RFC 9370
// §2.2.1), and model.PropKexPPK (RFC 8784 PPK required or optional).
//
// Field provenance is recorded as in the global extractor (package field).
// Only allow-listed fields are read. psksecret and ppk-secret are looked at
// only to report whether they are present and in which form (ENC, masked, or
// plaintext); their values are never stored. ppk (RFC 8784) is recorded on
// the tunnel; a present ppk-secret becomes a presence-only secret-key. PPK
// is not an IKE authentication transform.
//
// A tunnel with authmethod signature depends on the local certificates its
// certificate field names, and its auth transform references each
// certificate key's algorithm (package certs gives the bom-refs). Run
// certs.Extract on the same tree so those components exist.
package ipsec

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/defaults"
	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/extract/certs"
	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/extract/internal/algo"
	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/extract/internal/field"
	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/tree"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

// families pairs each phase1 table with the phase2 table that refers to it.
var families = []struct{ phase1, phase2 string }{
	{"vpn ipsec phase1-interface", "vpn ipsec phase2-interface"},
	{"vpn ipsec phase1", "vpn ipsec phase2"},
}

// Extract adds IKE and IPsec components for every tunnel in t to inv.
// location is recorded in evidence occurrences, e.g. the backup's file name.
func Extract(t *tree.Tree, location string, inv *model.Inventory) {
	x := &extractor{
		t:   t,
		inv: inv,
		r:   &field.Resolver{Loc: location, Inv: inv, Defaults: defaults.ForVersion(t.Header.Version)},
	}
	found := false
	for _, scope := range t.Scopes() {
		for _, fam := range families {
			tunnels := map[string]*model.Asset{}
			for _, e := range t.Get(scope, fam.phase1) {
				tunnels[e.Name] = x.phase1(scope, fam.phase1, e)
				found = true
			}
			for _, e := range t.Get(scope, fam.phase2) {
				x.phase2(scope, fam.phase2, e, tunnels)
				found = true
			}
		}
	}
	if found && x.r.Defaults == nil {
		inv.AddWarning(field.NoDefaultsWarning(t.Header.Version, location, t.Header.Line))
	}
}

type extractor struct {
	t   *tree.Tree
	inv *model.Inventory
	r   *field.Resolver
}

// entry is one phase1 or phase2 edit being processed.
type entry struct {
	section string // "vpn ipsec phase1-interface"
	e       *tree.Entry
	ctx     string // evidence context: "", "vdom root", or "global"
	label   string // component name
}

func newEntry(scope tree.Scope, section string, e *tree.Entry) entry {
	table := strings.TrimPrefix(section, "vpn ipsec ")
	return entry{section: section, e: e, ctx: scope.Context(),
		label: fmt.Sprintf("FortiOS IPsec %s %s", table, e.Name) + scope.Suffix()}
}

func (x *extractor) resolve(en entry, name string, sp field.Spec) field.Value {
	sym := en.section + "/" + en.e.Name + "/" + name
	return x.r.Resolve(en.e.Attr(name), en.section, name, sym, en.ctx, sp)
}

// remoteMethod records how the peer authenticates and returns
// model.AuthPSK, AuthSignature, AuthEAP or AuthUnknown (model.PropAuthRemote).
// In IKEv2 each side may use its own method (RFC 7296 §2.15):
// authmethod-remote sets the peer's when present, and eap enable makes it EAP
// (FortiOS taken as the EAP server, as in FortiClient dial-up). Without
// either, the peer is taken to use authmethod, recorded as inferred, since
// FortiOS documents authmethod-remote without a default. IKEv1 negotiates one
// method for both peers (RFC 2409), so there the peer uses authmethod and the
// IKEv2-only settings are ignored. A tunnel whose IKE version is unknown is
// treated as IKEv2 here.
func (x *extractor) remoteMethod(en entry, a *model.Asset, local field.Value) string {
	ikev1 := a.Proto.Version == "1"
	eap := !ikev1 && attrIs(en.e.Attr("eap"), "enable")
	v := x.resolve(en, "authmethod-remote", specAuth)
	if ikev1 || v.Source != field.Configured {
		v = field.Value{Field: v.Field, Symbol: v.Symbol, Context: v.Context, Source: field.Unknown}
		// With EAP the peer's method is EAP, so nothing is inferred.
		if !eap && local.Source != field.Unknown && len(local.Tokens) == 1 {
			v.Tokens, v.Source = local.Tokens, field.Inferred
			v.Note = "authmethod-remote has no set line, so the peer is taken to use authmethod; FortiOS documents no default for it"
			if ikev1 {
				v.Note = "IKEv1 negotiates one authentication method for both peers, so the peer uses authmethod"
			}
		}
	}
	x.r.Record(a, v, true)
	method := model.AuthUnknown
	if len(v.Tokens) == 1 {
		switch v.Tokens[0] {
		case "psk":
			method = model.AuthPSK
		case "signature":
			method = model.AuthSignature
		}
	}
	if eap {
		a.Properties[field.Prefix+"eap"] = "enable"
		method = model.AuthEAP
	}
	a.Properties[model.PropAuthRemote] = method
	return method
}

// remoteCredential records what the configuration holds about the peer's
// credential (model.PropAuthRemoteRefs): for psk, its key (psksecret-remote,
// or else the tunnel's psksecret, one key both ways); for signature, the CA
// its certificate must chain to (peerCA). The peer's own certificate is never
// in a configuration. A psksecret-remote is recorded whenever it is set, like
// psksecret, so a plaintext one is warned about; one the peer does not use
// (another known method, or IKEv1, which has one key) is marked unused. When
// the peer's method is unknown, the key may be in use, so nothing is claimed.
func (x *extractor) remoteCredential(scope tree.Scope, en entry, a *model.Asset, remote, pskID string) {
	ikev1 := a.Proto.Version == "1"
	remoteKey := ""
	if attr := en.e.Attr("psksecret-remote"); hasValue(attr) {
		a.Properties[field.Prefix+"psksecret-remote"] = "present"
		remoteKey = x.secretKey(en, attr, "psksecret-remote", "remote pre-shared key")
		switch {
		case ikev1:
			a.Properties[field.Prefix+"psksecret-remote:unused"] = "IKEv1 uses one key for both peers"
		case remote != model.AuthPSK && remote != model.AuthUnknown:
			a.Properties[field.Prefix+"psksecret-remote:unused"] = "the peer's method is " + remote
		}
	}
	ref := ""
	switch remote {
	case model.AuthPSK:
		ref = pskID
		if remoteKey != "" && !ikev1 {
			ref = remoteKey
		}
	case model.AuthSignature:
		ref = x.peerCA(scope, en, a)
	}
	if ref != "" {
		a.Properties[model.PropAuthRemoteRefs] = ref
	}
}

// peerCA returns the bom-ref of the CA certificate the peer's certificate
// must chain to, when the configuration pins one: peertype peer, a user peer
// (a per-VDOM table) that names a CA in the backup and does not disable
// mandatory-ca-verify, and the local trust store (cert-trust-store not ems).
// Otherwise "": peertype any, one and dialup accept any installed CA,
// including factory ones that are not in the backup. A CA bounds the peer
// only from below: a classical CA key makes the peer's side classical, a
// post-quantum one proves nothing about the peer's own key.
func (x *extractor) peerCA(scope tree.Scope, en entry, a *model.Asset) string {
	if !attrIs(en.e.Attr("peertype"), "peer") || attrIs(en.e.Attr("cert-trust-store"), "ems") {
		return ""
	}
	peer := en.e.Attr("peer")
	if !hasValue(peer) {
		return ""
	}
	for _, e := range x.t.Get(scope, "user peer") {
		if e.Name != peer.Values[0] {
			continue
		}
		ca := e.Attr("ca")
		if attrIs(e.Attr("mandatory-ca-verify"), "disable") || !hasValue(ca) {
			return ""
		}
		r := certs.CARef(x.t, scope, ca.Values[0])
		if r.Missing || r.Ambiguous {
			return ""
		}
		a.Properties[field.Prefix+"peer-ca"] = ca.Values[0]
		return r.Cert
	}
	return ""
}

// attrIs reports whether a is a set line with the single value v.
func attrIs(a *tree.Attr, v string) bool {
	return a != nil && !a.Unset && len(a.Values) == 1 && a.Values[0] == v
}

// hasValue reports whether a is a set line with a non-empty value.
func hasValue(a *tree.Attr) bool {
	return a != nil && !a.Unset && slices.ContainsFunc(a.Values, func(v string) bool { return v != "" })
}

// refs collects algorithm references for one protocol component, in order
// and without duplicates.
type refs struct {
	encr, integ, prf, ke, auth []string
}

func (r *refs) add(slot *[]string, id string) {
	if !slices.Contains(*slot, id) {
		*slot = append(*slot, id)
	}
}

// apply writes the references to p: IKEv2 transform slots when ikev2 is set,
// otherwise one cryptoRefArray.
func (r *refs) apply(p *model.Protocol, ikev2 bool) {
	if ikev2 {
		p.IKEEncr, p.IKEInteg, p.IKEPRF, p.IKEKE, p.IKEAuth = r.encr, r.integ, r.prf, r.ke, r.auth
		return
	}
	seen := map[string]bool{}
	for _, slot := range [][]string{r.encr, r.integ, r.prf, r.ke, r.auth} {
		for _, id := range slot {
			if !seen[id] {
				seen[id] = true
				p.Refs = append(p.Refs, id)
			}
		}
	}
}

// algorithm adds (or reuses) the component for a and returns its bom-ref.
// The bom-ref is fixed from the type and name, not from the first
// evidence, so every tunnel gets the same ref for the same algorithm. A
// configured value adds an evidence occurrence; a default adds none.
func (x *extractor) algorithm(a alg, v field.Value) string {
	alg := a.a
	algo.Complete(a.name, &alg)
	asset := &model.Asset{
		ID:         model.BOMRef(model.AssetTypeAlgorithm, a.name),
		Type:       model.AssetTypeAlgorithm,
		Name:       a.name,
		OID:        algo.OID(a.name),
		Alg:        &alg,
		Properties: map[string]string{},
	}
	for _, props := range []map[string]string{addkeProps[a.name], dhProps[a.name], modeProps[a.name]} {
		for k, v := range props {
			asset.Properties[k] = v
		}
	}
	if v.Source == field.Configured {
		asset.Evidence = []model.Evidence{x.r.Evidence(v)}
	}
	return x.inv.Add(asset).ID
}

// splitProposal returns the cipher and hash of a proposal token.
// Phase1 non-AEAD tokens are <cipher>-<hash>, where hash gives integrity and
// PRF. Phase1 AEAD tokens are <aead>-prf<hash>: hash is the PRF only and prf
// is true. Phase2 tokens are <cipher>-<hash> (either may be null) or a bare
// AEAD name. sm4-sm3 is SM4 with SM3.
func splitProposal(tok string) (cipher, hash string, prf bool) {
	cipher, hash, _ = strings.Cut(tok, "-")
	if strings.HasPrefix(hash, "prf") {
		return cipher, strings.TrimPrefix(hash, "prf"), true
	}
	return cipher, hash, false
}

// proposals adds the algorithms of each proposal token to rs.
//
// NULL encryption and NULL integrity exist only in phase2 (ESP, RFC 2410).
// IKE has no NULL transforms, and FortiOS offers no phase1 NULL proposal, so
// a phase1 token with a null half is not a real proposal: Resolve has already
// warned about it as an unknown option, and it adds no algorithm at all
// (otherwise "aes256-null" would invent a NULL-MAC and a NULL-PRF for IKE).
func (x *extractor) proposals(v field.Value, phase1 bool, rs *refs) {
	for _, tok := range v.Tokens {
		cipher, hash, prfOnly := splitProposal(tok)
		if phase1 && (cipher == "null" || hash == "null") {
			continue
		}
		if c, ok := ciphers[cipher]; ok {
			rs.add(&rs.encr, x.algorithm(c, v))
		}
		h, ok := hashes[hash]
		if !ok {
			continue
		}
		if !prfOnly {
			rs.add(&rs.integ, x.algorithm(macAlg(h.integ), v))
		}
		if phase1 {
			rs.add(&rs.prf, x.algorithm(prfAlg(h.prf), v))
		}
	}
}

// dhGroups adds the DH groups of v to ke and returns them as key exchange
// options, with model.KexUnknown for a token that is kept but not known.
func (x *extractor) dhGroups(v field.Value, rs *refs) model.KexList {
	var opts model.KexList
	for _, tok := range v.Tokens {
		g, ok := dhGroups[tok]
		if !ok {
			opts.Add(model.KexUnknown)
			continue
		}
		rs.add(&rs.ke, x.algorithm(g, v))
		opts.Add(g.name)
	}
	return opts
}

// addkeApplies says whether RFC 9370 additional key exchanges take effect
// for a tunnel with this IKE version: they exist only in IKEv2.
func addkeApplies(ikeVersion string) string {
	switch ikeVersion {
	case "2":
		return "yes"
	case "1":
		return "no"
	}
	return field.Unknown
}

// addke records addke1-7 on a. Their KEMs are added to rs only when applies
// is "yes", so an IKEv1 tunnel, or one whose IKE version is unknown, is never
// reported as using ML-KEM. Rounds that are not set are summarised in one
// addke:source property instead of seven.
//
// Each configured round also gets model.PropKexAdditional: its KEMs, with
// model.KexNone when the round lists none (optional, RFC 9370 §2.2.1), or
// model.KexUnknown alone when the IKE version is unknown, since whether the
// round applies is unknown too. An IKEv1 round gets nothing: it does not
// apply.
func (x *extractor) addke(en entry, a *model.Asset, rs *refs, applies string) {
	configured := false
	line := 0
	for i := 1; i <= 7; i++ {
		name := "addke" + strconv.Itoa(i)
		v := x.resolve(en, name, specAddke)
		if v.Source != field.Configured {
			continue
		}
		if !configured {
			line = v.Line
		}
		configured = true
		x.r.Record(a, v, true)
		if applies == field.Unknown {
			a.Properties[model.PropKexAdditional(i)] = model.KexUnknown
		}
		if applies != "yes" {
			continue
		}
		var opts model.KexList
		for _, tok := range v.Tokens {
			switch k, ok := addkeAlgs[tok]; {
			case ok:
				rs.add(&rs.ke, x.algorithm(k, v))
				opts.Add(k.name)
			case addkeNone[tok]:
				opts.Add(model.KexNone)
			default:
				opts.Add(model.KexUnknown)
			}
		}
		if v.Dropped {
			opts.Add(model.KexUnknown)
		}
		if len(opts) > 0 {
			a.Properties[model.PropKexAdditional(i)] = opts.String()
		}
	}
	if configured {
		switch applies {
		case "no":
			a.Properties[field.Prefix+"addke:applies"] = "no"
			a.Properties[field.Prefix+"addke:applies-reason"] = "RFC 9370 additional key exchanges apply only to IKEv2; this tunnel uses IKEv1"
			x.inv.AddWarning(model.Warning{
				Code:    "addke-not-ikev2",
				Message: en.label + " sets addke on an IKEv1 tunnel; additional key exchanges are IKEv2-only, so they are not counted",
				Ev:      model.Evidence{Location: x.r.Loc, Line: line, Symbol: en.section + "/" + en.e.Name + "/addke", Context: en.ctx},
			})
		case field.Unknown:
			a.Properties[field.Prefix+"addke:applies"] = field.Unknown
			a.Properties[field.Prefix+"addke:applies-reason"] = "the IKE version is unknown, and additional key exchanges apply only to IKEv2; they are not counted"
			// Warned as well: if the tunnel really is IKEv2, it is a
			// post-quantum key exchange the CBOM is not crediting.
			x.inv.AddWarning(model.Warning{
				Code:    "addke-applies-unknown",
				Message: en.label + " sets addke but its IKE version is unknown, so the additional key exchanges are not counted; set ike-version or use a FortiOS version with a defaults table",
				Ev:      model.Evidence{Location: x.r.Loc, Line: line, Symbol: en.section + "/" + en.e.Name + "/addke", Context: en.ctx},
			})
		}
		return
	}
	switch {
	case x.r.Defaults == nil:
		a.Properties[field.Prefix+"addke:source"] = field.Unknown
	default:
		if _, ok := x.r.Defaults.Field(en.section, "addke1"); ok {
			a.Properties[field.Prefix+"addke:source"] = field.Default
		}
	}
}

func (x *extractor) phase1(scope tree.Scope, section string, e *tree.Entry) *model.Asset {
	en := newEntry(scope, section, e)
	a := &model.Asset{
		Type:       model.AssetTypeProtocol,
		Name:       en.label,
		Proto:      &model.Protocol{Type: "ike"},
		Line:       e.Line,
		Properties: map[string]string{},
	}
	field.MarkConfiguredView(a)
	if en.ctx != "" {
		a.Properties[field.Prefix+"scope"] = en.ctx
	}

	ver := x.resolve(en, "ike-version", specIKEVersion)
	prop := x.resolve(en, "proposal", specP1Proposal)
	dh := x.resolve(en, "dhgrp", specDHGroup)
	auth := x.resolve(en, "authmethod", specAuth)
	// No authmethod line and no defaults table, but a pre-shared key is set: a
	// backup writes only settings that differ from the default, and the
	// documented default is psk in every defaults table (7.4.12, 7.6, 8.0).
	// Not with authmethod-remote set: the peer may then authenticate in a way
	// that is not read here.
	if x.r.Defaults == nil && auth.Source == field.Unknown && hasValue(en.e.Attr("psksecret")) && !hasValue(en.e.Attr("authmethod-remote")) {
		auth.Tokens, auth.Source = []string{"psk"}, field.Inferred
		auth.Note = "a psksecret is set and authmethod has no set line; its documented default is psk in every defaults table (7.4.12, 7.6, 8.0)"
	}
	for _, v := range []field.Value{ver, prop, dh, auth} {
		x.r.Record(a, v, true)
	}
	if len(ver.Tokens) == 1 {
		a.Proto.Version = ver.Tokens[0]
	}
	// IKEv1 only: IKEv2 has no main or aggressive mode. Where the version is
	// unknown, the tunnel may be IKEv1.
	if a.Proto.Version != "2" {
		x.r.Record(a, x.resolve(en, "mode", specIKEMode), true)
	}

	var rs refs
	x.proposals(prop, true, &rs)
	field.KexOptions(a, dh, x.dhGroups(dh, &rs))
	x.addke(en, a, &rs, addkeApplies(a.Proto.Version))
	// IKEv2 only (RFC 6023). It can give the first child SA the phase 2's own
	// key exchange, which assess notes.
	if a.Proto.Version != "1" && attrIs(en.e.Attr("childless-ike"), "enable") {
		a.Properties[field.Prefix+"childless-ike"] = "enable"
	}

	method := strings.Join(auth.Tokens, " ")
	remote := x.remoteMethod(en, a, auth)
	if method == "signature" {
		x.r.Record(a, x.resolve(en, "signature-hash-alg", specSigHash), true)
	}
	if cert := x.resolve(en, "certificate", specCertName); cert.Source == field.Configured {
		x.r.Record(a, cert, true)
		if method == "signature" {
			x.certificates(scope, cert, a, &rs)
		}
	}
	// A PSK is reported whenever one is set, even if neither side uses it;
	// it is part of the auth transform only when this side uses psk. The
	// auth transform is this device's credential; the peer's is recorded
	// by remoteCredential.
	pskID := x.psk(en, a, method, remote, a.Proto.Version != "1" && hasValue(en.e.Attr("psksecret-remote")))
	if pskID != "" && method == "psk" {
		rs.add(&rs.auth, pskID)
	}
	x.remoteCredential(scope, en, a, remote, pskID)
	x.ppk(en, a)

	rs.apply(a.Proto, a.Proto.Version == "2")
	return x.inv.Add(a)
}

// certificates links a signature tunnel to the local certificates named in
// cert: the tunnel depends on each certificate, and the certificate key's
// algorithm joins the auth transform. A name with no local certificate in
// the backup (for example a built-in one) gives a warning.
func (x *extractor) certificates(scope tree.Scope, cert field.Value, tunnel *model.Asset, rs *refs) {
	for _, name := range cert.Tokens {
		r := certs.Ref(x.t, scope, name)
		if r.Missing && r.Reported {
			continue // the certificate extractor already warned
		}
		if r.Missing {
			x.inv.AddWarning(model.Warning{
				Code:    "unknown-certificate",
				Message: fmt.Sprintf("%s: certificate %q is not among the local certificates it can use (it may be built in)", tunnel.Name, name),
				Ev:      x.r.Evidence(cert),
			})
			continue
		}
		if r.Ambiguous {
			x.inv.AddWarning(model.Warning{
				Code:    "cert-reference-ambiguous",
				Message: fmt.Sprintf("%s: certificate %q has edit blocks with different certificates; linked to the first, which may not be the one the device uses", tunnel.Name, name),
				Ev:      x.r.Evidence(cert),
			})
		}
		if !slices.Contains(tunnel.DependsOn, r.Cert) {
			tunnel.DependsOn = append(tunnel.DependsOn, r.Cert)
		}
		if r.KeyAlg != "" {
			rs.add(&rs.auth, r.KeyAlg)
		}
	}
}

// psk records whether a pre-shared key is set and returns the bom-ref of a
// presence-only secret-key component for it (secretKey), or "" if none is
// set. It is used when this side uses psk, or when the peer does and has no
// key of its own (remoteKey, psksecret-remote). A key that is needed but not
// set is marked absent; one neither side uses is marked unused. When either
// side's method is unknown, the key may be in use, so unused is not claimed.
func (x *extractor) psk(en entry, tunnel *model.Asset, method, remote string, remoteKey bool) string {
	used := method == "psk" || (remote == model.AuthPSK && !remoteKey)
	attr := en.e.Attr("psksecret")
	if attr == nil || attr.Unset || len(attr.Values) == 0 {
		if used {
			tunnel.Properties[field.Prefix+"psksecret"] = "absent"
		}
		return ""
	}
	tunnel.Properties[field.Prefix+"psksecret"] = "present"
	if !used && method != "" && remote != model.AuthUnknown {
		why := "authmethod is " + method
		if remote == model.AuthPSK {
			why += ", and the peer uses psksecret-remote"
		}
		tunnel.Properties[field.Prefix+"psksecret:unused"] = why
	}
	return x.secretKey(en, attr, "psksecret", "pre-shared key")
}

// secretKey adds a presence-only secret-key component for the key in attr
// (field name, described as what) and returns its bom-ref. The key value is
// never stored: only its first token is inspected, to tell an ENC blob or the
// FortinetPasswordMask placeholder from plaintext. A plaintext key is a
// finding in itself (the backup was taken without encrypting secrets), so it
// also produces a plaintext-psk warning, still without the value.
func (x *extractor) secretKey(en entry, attr *tree.Attr, name, what string) string {
	form := "plaintext"
	switch attr.Values[0] {
	case "ENC":
		form = "ENC"
	case "FortinetPasswordMask":
		form = "masked"
	}
	if form == "plaintext" {
		x.inv.AddWarning(model.Warning{
			Code:    "plaintext-psk",
			Message: en.label + " has a plaintext " + what + " in the backup (value not shown); take backups with secrets encrypted",
			Ev:      model.Evidence{Location: x.r.Loc, Line: attr.Line, Symbol: en.section + "/" + en.e.Name + "/" + name, Context: en.ctx},
		})
	}

	v := field.Value{Field: name, Symbol: en.section + "/" + en.e.Name + "/" + name, Context: en.ctx, Line: attr.Line}
	m := &model.Asset{
		Type: model.AssetTypeRelatedMaterial,
		Name: en.label + " " + what,
		Mat:  &model.Material{Type: "secret-key"},
		Properties: map[string]string{
			field.Prefix + name + ":form": form,
			field.Prefix + name + ":line": strconv.Itoa(attr.Line),
		},
		Evidence: []model.Evidence{x.r.Evidence(v)},
	}
	return x.inv.Add(m).ID
}

// ppk records RFC 8784 post-quantum preshared key settings. ppk is
// disable, allow, or require (default disable). A ppk-secret, when set, is
// a presence-only secret-key; its value is never stored. PPK is not an IKE
// authentication transform: when it is in effect (allow or require) the
// tunnel depends on the secret-key component.
//
// When it is in effect, model.PropKexPPK says whether the PPK is required or
// optional (RFC 8784 §2: whether "this PPK is mandatory"). RFC 8784 is
// IKEv2-only, so an IKEv1 tunnel gets nothing, and a tunnel whose version is
// unknown gets model.KexUnknown.
func (x *extractor) ppk(en entry, tunnel *model.Asset) {
	v := x.resolve(en, "ppk", specPPK)
	x.r.Record(tunnel, v, true)
	mode := strings.Join(v.Tokens, " ")

	attr := en.e.Attr("ppk-secret")
	if attr == nil || attr.Unset || len(attr.Values) == 0 {
		if mode == "allow" || mode == "require" {
			tunnel.Properties[field.Prefix+"ppk-secret"] = "absent"
		}
		return
	}
	form := "plaintext"
	switch attr.Values[0] {
	case "ENC":
		form = "ENC"
	case "FortinetPasswordMask":
		form = "masked"
	}
	tunnel.Properties[field.Prefix+"ppk-secret"] = "present"
	if mode != "allow" && mode != "require" {
		reason := mode
		if reason == "" {
			reason = "unknown"
		}
		tunnel.Properties[field.Prefix+"ppk-secret:unused"] = "ppk is " + reason
	}
	if form == "plaintext" {
		x.inv.AddWarning(model.Warning{
			Code:    "plaintext-ppk",
			Message: en.label + " has a plaintext post-quantum preshared key in the backup (value not shown); take backups with secrets encrypted",
			Ev:      model.Evidence{Location: x.r.Loc, Line: attr.Line, Symbol: en.section + "/" + en.e.Name + "/ppk-secret", Context: en.ctx},
		})
	}

	ev := field.Value{Field: "ppk-secret", Symbol: en.section + "/" + en.e.Name + "/ppk-secret", Context: en.ctx, Line: attr.Line}
	m := &model.Asset{
		Type: model.AssetTypeRelatedMaterial,
		Name: en.label + " post-quantum preshared key",
		Mat:  &model.Material{Type: "secret-key"},
		Properties: map[string]string{
			field.Prefix + "ppk-secret:form": form,
			field.Prefix + "ppk-secret:line": strconv.Itoa(attr.Line),
		},
		Evidence: []model.Evidence{x.r.Evidence(ev)},
	}
	id := x.inv.Add(m).ID
	if mode == "allow" || mode == "require" {
		if !slices.Contains(tunnel.DependsOn, id) {
			tunnel.DependsOn = append(tunnel.DependsOn, id)
		}
		switch {
		case tunnel.Proto.Version == "":
			tunnel.Properties[model.PropKexPPK] = model.KexUnknown
		case tunnel.Proto.Version != "2":
		case mode == "require":
			tunnel.Properties[model.PropKexPPK] = "required"
		default:
			tunnel.Properties[model.PropKexPPK] = "optional"
		}
	}
}

func (x *extractor) phase2(scope tree.Scope, section string, e *tree.Entry, tunnels map[string]*model.Asset) {
	en := newEntry(scope, section, e)
	a := &model.Asset{
		Type:       model.AssetTypeProtocol,
		Name:       en.label,
		Proto:      &model.Protocol{Type: "ipsec"},
		Line:       e.Line,
		Properties: map[string]string{},
	}
	field.MarkConfiguredView(a)
	if en.ctx != "" {
		a.Properties[field.Prefix+"scope"] = en.ctx
	}

	ikev2, parentVersion := false, ""
	if p1 := e.Attr("phase1name"); p1 != nil && len(p1.Values) == 1 {
		a.Properties[field.Prefix+"phase1name"] = p1.Values[0]
		if parent, ok := tunnels[p1.Values[0]]; ok {
			a.DependsOn = append(a.DependsOn, parent.ID)
			parentVersion = parent.Proto.Version
			ikev2 = parentVersion == "2"
		} else {
			x.inv.AddWarning(model.Warning{
				Code:    "unknown-phase1",
				Message: fmt.Sprintf("%s refers to phase1 %q, which is not defined in the same scope", en.label, p1.Values[0]),
				Ev:      model.Evidence{Location: x.r.Loc, Line: p1.Line, Symbol: en.section + "/" + e.Name + "/phase1name", Context: en.ctx},
			})
		}
	}

	prop := x.resolve(en, "proposal", specP2Proposal)
	pfs := x.resolve(en, "pfs", specPFS)
	dh := x.resolve(en, "dhgrp", specDHGroup)
	for _, v := range []field.Value{prop, pfs, dh} {
		x.r.Record(a, v, true)
	}

	var rs refs
	x.proposals(prop, false, &rs)
	// PFS groups apply only when pfs is known to be enabled. Without PFS the
	// child SA's keys come from its phase1 alone (RFC 7296 §2.17), so its key
	// exchange options are none; with pfs unknown they are not recorded.
	switch strings.Join(pfs.Tokens, " ") {
	case "enable":
		field.KexOptions(a, dh, x.dhGroups(dh, &rs))
		x.addke(en, a, &rs, addkeApplies(parentVersion))
	case "disable":
		a.Properties[model.PropKexOptions] = model.KexNone
	}
	rs.apply(a.Proto, ikev2)
	x.inv.Add(a)
}
