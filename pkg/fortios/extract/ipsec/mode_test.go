// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package ipsec_test

import "testing"

// The IKE mode is recorded on every tunnel that may be IKEv1, with the line
// that sets it or the documented default. IKEv2 has no such mode, so nothing
// is recorded there, whatever the backup says.
func TestIKEMode(t *testing.T) {
	const noTable = "#config-version=FGVMK6-9.9.9-FW-build0001-261001:opmode=0:vdom=0:user=admin\n"
	const v1, v2 = "        set ike-version 1\n", "        set ike-version 2\n"
	const aggressive = "        set mode aggressive\n"
	for _, table := range []string{"phase1-interface", "phase1"} {
		for _, c := range []struct{ what, header, lines, source, line, value string }{
			{"IKEv1, aggressive", hdr767, v1 + aggressive, "configured", "7", "aggressive"},
			{"IKEv1, main", hdr767, v1 + "        set mode main\n", "configured", "7", "main"},
			{"IKEv1, not set", hdr767, v1, "default", "", "main"},
			{"IKEv1, unset", hdr767, v1 + aggressive + "        unset mode\n", "default", "", "main"},
			{"IKEv1 by default, aggressive", hdr767, aggressive, "configured", "6", "aggressive"},
			{"IKEv1, not a mode", hdr767, v1 + "        set mode fast\n", "configured", "7", ""},
			{"IKEv2, aggressive", hdr767, v2 + aggressive, "", "", ""},
			{"IKEv2, not set", hdr767, v2, "", "", ""},
			{"IKE version unknown, aggressive", noTable, aggressive, "configured", "6", "aggressive"},
			{"IKE version unknown, not set", noTable, "", "unknown", "", ""},
		} {
			a := find(t, extract(t, c.header+"config vpn ipsec "+table+"\n    edit \"t1\"\n        set proposal aes256-sha256\n        set dhgrp 20\n"+
				c.lines+"    next\nend\n"), "FortiOS IPsec "+table+" t1")
			for name, want := range map[string]string{"source": c.source, "line": c.line, "value": c.value} {
				if got := a.Properties["cbom-netscan:fortios:mode:"+name]; got != want {
					t.Errorf("%s, %s: mode:%s is %q, want %q", table, c.what, name, got, want)
				}
			}
		}
	}
}
