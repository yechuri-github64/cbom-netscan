// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package ipsec_test

import "testing"

// childless-ike enable is recorded on an IKEv2 tunnel, and on one whose IKE
// version is unknown. IKEv1 has no such thing, and anything but enable
// records nothing: disable is the documented default.
func TestChildlessIKE(t *testing.T) {
	const name = "FortiOS IPsec phase1-interface t1"
	const noTable = "#config-version=FGVMK6-9.9.9-FW-build0001-261001:opmode=0:vdom=0:user=admin\n"
	for _, c := range []struct{ what, header, version, line, want string }{
		{"IKEv2, enabled", hdr767, "        set ike-version 2\n", "        set childless-ike enable\n", "enable"},
		{"IKEv2, disabled", hdr767, "        set ike-version 2\n", "        set childless-ike disable\n", ""},
		{"IKEv2, not set", hdr767, "        set ike-version 2\n", "", ""},
		{"IKEv2, unset", hdr767, "        set ike-version 2\n", "        set childless-ike enable\n        unset childless-ike\n", ""},
		{"IKEv1, enabled", hdr767, "        set ike-version 1\n", "        set childless-ike enable\n", ""},
		{"IKE version unknown, enabled", noTable, "", "        set childless-ike enable\n", "enable"},
	} {
		a := find(t, extract(t, c.header+"config vpn ipsec phase1-interface\n    edit \"t1\"\n"+c.version+
			"        set proposal aes256-sha256\n        set dhgrp 20\n"+c.line+"    next\nend\n"), name)
		if got := a.Properties["cbom-netscan:fortios:childless-ike"]; got != c.want {
			t.Errorf("%s: %q, want %q", c.what, got, c.want)
		}
	}
}
