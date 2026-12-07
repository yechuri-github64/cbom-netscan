// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package ipsec_test

import (
	"strings"
	"testing"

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
