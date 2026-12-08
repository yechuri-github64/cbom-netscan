// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package ipsec_test

import (
	"slices"
	"testing"
)

// TestPSKInferredWithoutDefaults: on firmware with no defaults table, a
// tunnel with a psksecret and no authmethod line authenticates with the
// pre-shared key (the documented default in every table); the value is marked
// inferred, with the reason, and the key joins the authentication. A
// configured authmethod, a missing or empty psksecret, authmethod-remote, or
// firmware with a table are not inferred.
func TestPSKInferredWithoutDefaults(t *testing.T) {
	// 7.2.7 has no defaults table.
	const h727 = "#config-version=FGVM64-7.2.7-FW-build1577-240131:opmode=0:vdom=0:user=admin\n"
	const psk = "        set psksecret ENC c3ludGhldGljLXBzaw==\n"
	config := func(header, extra string) string {
		return header + "config vpn ipsec phase1-interface\n" +
			"    edit \"t1\"\n" +
			"        set proposal aes256-sha256\n" +
			"        set dhgrp 14\n" +
			extra +
			"    next\n" +
			"end\n"
	}
	const name = "FortiOS IPsec phase1-interface t1"

	inv := extract(t, config(h727, psk))
	a := find(t, inv, name)
	prop(t, a, "authmethod:source", "inferred")
	prop(t, a, "authmethod:value", "psk")
	propHas(t, a, "authmethod:inferred-from", "psksecret is set")
	key := find(t, inv, name+" pre-shared key")
	if !slices.Contains(a.Proto.IKEAuth, key.ID) && !slices.Contains(a.Proto.Refs, key.ID) {
		t.Errorf("the pre-shared key %s is not part of the authentication: %+v", key.ID, a.Proto)
	}

	prop(t, find(t, extract(t, config(h727, "")), name), "authmethod:source", "unknown")

	sigInv := extract(t, config(h727, "        set authmethod signature\n"+psk))
	c := find(t, sigInv, name)
	prop(t, c, "authmethod:source", "configured")
	prop(t, c, "authmethod:value", "signature")
	// The key joins the authentication only when it is used.
	if k := find(t, sigInv, name+" pre-shared key"); slices.Contains(c.Proto.IKEAuth, k.ID) || slices.Contains(c.Proto.Refs, k.ID) {
		t.Errorf("with authmethod signature, the pre-shared key %s is part of the authentication: %+v", k.ID, c.Proto)
	}

	prop(t, find(t, extract(t, config(h727, "        set psksecret \"\"\n")), name), "authmethod:source", "unknown")
	prop(t, find(t, extract(t, config(h727, "        set authmethod-remote signature\n"+psk)), name), "authmethod:source", "unknown")

	prop(t, find(t, extract(t, config(hdr767, psk)), name), "authmethod:source", "default")
}
