// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package ipsec_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/emit/cdx16"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

// TestRemoteAuth: each tunnel records how the peer authenticates
// (cbom-netscan:auth:remote) and what the configuration holds about the
// peer's credential (cbom-netscan:auth:remote-refs).
func TestRemoteAuth(t *testing.T) {
	const name = "FortiOS IPsec phase1-interface t1"
	const psk = "        set psksecret ENC c3ludGhldGljLXBzaw==\n"
	tunnel := func(extra string) string {
		return "config vpn ipsec phase1-interface\n    edit \"t1\"\n        set ike-version 2\n        set proposal aes256-sha256\n        set dhgrp 14\n" +
			extra + "    next\nend\n"
	}
	refs := func(a *model.Asset) string { return a.Properties[model.PropAuthRemoteRefs] }

	// No authmethod-remote: the peer is taken to use authmethod (psk by
	// default), with the same key.
	inv := extract(t, hdr767+tunnel(psk))
	a := find(t, inv, name)
	prop(t, a, "authmethod-remote:source", "inferred")
	prop(t, a, "authmethod-remote:value", "psk")
	if a.Properties[model.PropAuthRemote] != model.AuthPSK || refs(a) != find(t, inv, name+" pre-shared key").ID {
		t.Errorf("same-key peer: remote %q, refs %q", a.Properties[model.PropAuthRemote], refs(a))
	}

	// authmethod-remote signature: the peer's certificate is not in the
	// configuration, and the key is still used by this side.
	a = find(t, extract(t, hdr767+tunnel("        set authmethod-remote signature\n"+psk)), name)
	prop(t, a, "authmethod-remote:source", "configured")
	if a.Properties[model.PropAuthRemote] != model.AuthSignature || refs(a) != "" || a.Properties["cbom-netscan:fortios:psksecret:unused"] != "" {
		t.Errorf("remote signature: %v", a.Properties)
	}

	// A remote key of its own (psksecret-remote), with signature on this side.
	inv = extract(t, hdr767+tunnel("        set authmethod signature\n        set authmethod-remote psk\n        set psksecret-remote ENC cmVtb3RlLXBzaw==\n"))
	a = find(t, inv, name)
	if k := find(t, inv, name+" remote pre-shared key"); a.Properties[model.PropAuthRemote] != model.AuthPSK || refs(a) != k.ID {
		t.Errorf("psksecret-remote: remote %q, refs %q, key %s", a.Properties[model.PropAuthRemote], refs(a), k.ID)
	}

	// EAP: the peer authenticates with EAP.
	a = find(t, extract(t, hdr767+tunnel("        set eap enable\n"+psk)), name)
	if a.Properties[model.PropAuthRemote] != model.AuthEAP || a.Properties["cbom-netscan:fortios:eap"] != "enable" {
		t.Errorf("eap: %v", a.Properties)
	}

	// peertype peer with a user peer that names a CA in the backup: the CA
	// bounds the peer's certificate. Without the CA, with
	// mandatory-ca-verify disable, or with peertype any: no bound.
	ca := "config vpn certificate ca\n    edit \"Lab_CA\"\n        set ca \"" + pemFile(t, "lab-root-ca.pem") + "\"\n    next\nend\n"
	userPeer := func(extra string) string {
		return "config user peer\n    edit \"p1\"\n        set ca \"Lab_CA\"\n" + extra + "    next\nend\n"
	}
	sig := "        set authmethod signature\n        set peertype peer\n        set peer \"p1\"\n"
	inv = extract(t, hdr767+ca+userPeer("")+tunnel(sig))
	a = find(t, inv, name)
	var caCert *model.Asset
	for _, c := range inv.Assets {
		if c.ID == refs(a) {
			caCert = c
		}
	}
	if a.Properties[model.PropAuthRemote] != model.AuthSignature || caCert == nil || caCert.Type != model.AssetTypeCertificate || !strings.Contains(caCert.Name, "Lab_CA") {
		t.Errorf("peer CA: remote %q, refs %q, component %+v", a.Properties[model.PropAuthRemote], refs(a), caCert)
	}
	prop(t, a, "peer-ca", "Lab_CA")
	// The first of two user peers with one name counts.
	prop(t, find(t, extract(t, hdr767+ca+userPeer("")+userPeer("        set ca \"Other_CA\"\n")+tunnel(sig)), name), "peer-ca", "Lab_CA")
	// A user peer of another VDOM does not.
	vdoms := strings.Replace(hdr767, "vdom=0", "vdom=1", 1) + "config global\n" + ca + "end\nconfig vdom\nedit a\n" + userPeer("") + tunnel(sig) + "next\nedit b\n" + tunnel(sig) + "end\n"
	inv = extract(t, vdoms)
	prop(t, find(t, inv, name+" (vdom a)"), "peer-ca", "Lab_CA")
	if b := find(t, inv, name+" (vdom b)"); refs(b) != "" {
		t.Errorf("user peer of another VDOM: refs %q, want none", refs(b))
	}
	for what, cfg := range map[string]string{
		"CA not in the backup":         userPeer("") + tunnel(sig),
		"mandatory-ca-verify disabled": ca + userPeer("        set mandatory-ca-verify disable\n") + tunnel(sig),
		"peertype any":                 ca + userPeer("") + tunnel("        set authmethod signature\n        set peertype any\n        set peer \"p1\"\n"),
		"EMS trust store":              ca + userPeer("") + tunnel(sig+"        set cert-trust-store ems\n"),
	} {
		if a := find(t, extract(t, hdr767+cfg), name); refs(a) != "" {
			t.Errorf("%s: refs %q, want none", what, refs(a))
		}
	}

	// EAP with a local signature (the usual dial-up setup): authmethod-remote
	// is not inferred from authmethod.
	a = find(t, extract(t, hdr767+tunnel("        set authmethod signature\n        set eap enable\n")), name)
	prop(t, a, "authmethod-remote:source", "unknown")
	if a.Properties[model.PropAuthRemote] != model.AuthEAP {
		t.Errorf("eap with signature: remote %q", a.Properties[model.PropAuthRemote])
	}

	// A remote key the peer does not use is still recorded, and warned about
	// when it is plaintext; the value is never stored.
	inv = extract(t, hdr767+tunnel("        set authmethod-remote signature\n        set psksecret-remote hunter2\n"+psk))
	a = find(t, inv, name)
	if a.Properties["cbom-netscan:fortios:psksecret-remote:unused"] != "the peer's method is signature" {
		t.Errorf("unused remote key: %v", a.Properties)
	}
	plain := false
	for _, w := range inv.Warnings {
		plain = plain || (w.Code == "plaintext-psk" && strings.Contains(w.Message, "remote pre-shared key"))
	}
	if !plain {
		t.Errorf("no plaintext-psk warning for the remote key: %v", inv.Warnings)
	}
	noSecrets(t, inv)

	// Both keys, this side signs and the peer uses its own key: psksecret is
	// left over. Only the remote key: psksecret is not "absent".
	inv = extract(t, hdr767+tunnel("        set authmethod signature\n        set authmethod-remote psk\n        set psksecret-remote ENC cmVtb3RlLXBzaw==\n"+psk))
	a = find(t, inv, name)
	propHas(t, a, "psksecret:unused", "the peer uses psksecret-remote")
	if refs(a) != find(t, inv, name+" remote pre-shared key").ID {
		t.Errorf("both keys: refs %q, want the remote key", refs(a))
	}
	noSecrets(t, inv)
	a = find(t, extract(t, hdr767+tunnel("        set authmethod signature\n        set authmethod-remote psk\n        set psksecret-remote ENC cmVtb3RlLXBzaw==\n")), name)
	if v, ok := a.Properties["cbom-netscan:fortios:psksecret"]; ok {
		t.Errorf("only the remote key: psksecret = %q, want no property", v)
	}

	// A token that is not a valid method: configured, and the peer unknown.
	a = find(t, extract(t, hdr767+tunnel("        set authmethod-remote foo\n"+psk)), name)
	prop(t, a, "authmethod-remote:source", "configured")
	if a.Properties[model.PropAuthRemote] != model.AuthUnknown {
		t.Errorf("dropped token: remote %q, want unknown", a.Properties[model.PropAuthRemote])
	}

	// The peer's method unknown: the peer may use either key, so neither is
	// called unused, though both are recorded. With no defaults table, no
	// authmethod line and no psksecret (from which psk would be inferred),
	// both sides are unknown.
	const hdr727 = "#config-version=FGVM64-7.2.7-FW-build1577-240131:opmode=0:vdom=0:user=admin\n"
	for what, c := range map[string]struct{ cfg, psksecret string }{
		"invalid authmethod-remote": {hdr767 + tunnel("        set authmethod signature\n        set authmethod-remote foo\n        set psksecret-remote ENC cmVtb3RlLXBzaw==\n"+psk), "present"},
		"no table":                  {hdr727 + tunnel("        set psksecret-remote ENC cmVtb3RlLXBzaw==\n"), ""},
	} {
		inv = extract(t, c.cfg)
		a = find(t, inv, name)
		if a.Properties[model.PropAuthRemote] != model.AuthUnknown {
			t.Errorf("%s: remote %q, want unknown", what, a.Properties[model.PropAuthRemote])
		}
		for _, k := range []string{"psksecret:unused", "psksecret-remote:unused"} {
			if v, ok := a.Properties["cbom-netscan:fortios:"+k]; ok {
				t.Errorf("%s: %s = %q, want no property", what, k, v)
			}
		}
		if got := a.Properties["cbom-netscan:fortios:psksecret"]; got != c.psksecret {
			t.Errorf("%s: psksecret = %q, want %q", what, got, c.psksecret)
		}
		prop(t, a, "psksecret-remote", "present")
		noSecrets(t, inv)
	}

	// IKEv1 has one method and one key: the IKEv2-only settings are ignored.
	inv = extract(t, hdr767+"config vpn ipsec phase1-interface\n    edit \"t1\"\n        set ike-version 1\n        set proposal aes256-sha256\n        set dhgrp 14\n        set authmethod-remote signature\n        set eap enable\n        set psksecret-remote ENC cmVtb3RlLXBzaw==\n"+psk+"    next\nend\n")
	a = find(t, inv, name)
	propHas(t, a, "authmethod-remote:inferred-from", "IKEv1")
	if a.Properties[model.PropAuthRemote] != model.AuthPSK || refs(a) != find(t, inv, name+" pre-shared key").ID || a.Properties["cbom-netscan:fortios:psksecret-remote:unused"] == "" {
		t.Errorf("IKEv1: %v", a.Properties)
	}
	if _, ok := a.Properties["cbom-netscan:fortios:eap"]; ok {
		t.Errorf("IKEv1: eap recorded, but IKEv1 has no EAP")
	}
	noSecrets(t, inv)

	// A key component's bom-ref does not depend on the key's value, so the
	// CBOM cannot be used to test guesses at it.
	other := strings.Replace(psk, "c3ludGhldGljLXBzaw==", "ZGlmZmVyZW50LXBzaw==", 1)
	id1 := find(t, extract(t, hdr767+tunnel(psk)), name+" pre-shared key").ID
	inv = extract(t, hdr767+tunnel(other))
	if id2 := find(t, inv, name+" pre-shared key").ID; id1 != id2 {
		t.Errorf("the key component's bom-ref changes with the key value: %s, %s", id1, id2)
	}
	noSecrets(t, inv)

	// No defaults table and no authmethod line: neither side is known.
	a = find(t, extract(t, "#config-version=FGVM64-7.2.7-FW-build1577-240131:opmode=0:vdom=0:user=admin\n"+tunnel("        set authmethod-remote signature\n"+psk)), name)
	prop(t, a, "authmethod:source", "unknown")
	if a.Properties[model.PropAuthRemote] != model.AuthSignature {
		t.Errorf("no table, remote signature configured: remote %q", a.Properties[model.PropAuthRemote])
	}
	a = find(t, extract(t, "#config-version=FGVM64-7.2.7-FW-build1577-240131:opmode=0:vdom=0:user=admin\n"+tunnel("")), name)
	if a.Properties[model.PropAuthRemote] != model.AuthUnknown {
		t.Errorf("no table, nothing set: remote %q, want unknown", a.Properties[model.PropAuthRemote])
	}
}

// noSecrets fails if a test key's value reaches a property, a warning or
// evidence, or anywhere in the CBOM written from the inventory.
func noSecrets(t *testing.T, inv *model.Inventory) {
	t.Helper()
	secrets := []string{"hunter2", "c3ludGhldGljLXBzaw==", "cmVtb3RlLXBzaw==", "ZGlmZmVyZW50LXBzaw=="}
	var cbom bytes.Buffer
	if err := (cdx16.Emitter{}).Emit(context.Background(), &cbom, inv, model.Meta{}); err != nil {
		t.Fatalf("emit: %v", err)
	}
	texts := []string{cbom.String()}
	for _, a := range inv.Assets {
		for k, v := range a.Properties {
			texts = append(texts, k, v)
		}
		for _, e := range a.Evidence {
			texts = append(texts, e.Symbol, e.Context)
		}
	}
	for _, w := range inv.Warnings {
		texts = append(texts, w.Message, w.Ev.Symbol, w.Ev.Context)
	}
	for _, s := range secrets {
		for _, x := range texts {
			if i := strings.Index(x, s); i >= 0 {
				t.Fatalf("the test key %q reached the output: …%s…", s, x[max(0, i-80):i])
			}
		}
	}
}
