// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package global_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

// In FortiOS 7.0 and 7.2 the SSH algorithm settings are in config system
// global: a set line there is read, and the defaults come from the 7.0 and
// 7.2 tables (7.2.8 has the shorter kex list of its CLI reference).
func TestSSHInSystemGlobalBefore74(t *testing.T) {
	const ssh = "FortiOS admin SSH"
	hdr := func(v string) string {
		return "#config-version=FGVM64-" + v + "-FW-build1000-250101:opmode=0:vdom=0:user=admin\n"
	}

	inv := extract(t, hdr("7.2.10")+"config system global\n    set ssh-kex-algo curve25519-sha256@libssh.org\n    set ssh-enc-algo aes256-gcm@openssh.com\nend\n")
	prop(t, inv, ssh, "ssh-kex-algo:source", "configured")
	prop(t, inv, ssh, "ssh-kex-algo:value", "curve25519-sha256@libssh.org")
	prop(t, inv, ssh, "ssh-enc-algo:value", "aes256-gcm@openssh.com")
	prop(t, inv, ssh, "ssh-mac-algo:source", "default")
	prop(t, inv, ssh, "ssh-hsk-algo:source", "unknown")
	if a := find(inv, ssh); a != nil {
		ev := ""
		for _, o := range a.Evidence {
			ev += o.Symbol + " "
		}
		if !strings.Contains(ev, "system global/ssh-kex-algo") {
			t.Errorf("evidence %q does not name system global/ssh-kex-algo", ev)
		}
	}

	for v, want := range map[string]string{
		"7.2.8":  "diffie-hellman-group-exchange-sha256 curve25519-sha256@libssh.org ecdh-sha2-nistp256 ecdh-sha2-nistp384 ecdh-sha2-nistp521",
		"7.2.9":  "diffie-hellman-group14-sha256 diffie-hellman-group16-sha512 diffie-hellman-group18-sha512 diffie-hellman-group-exchange-sha256 curve25519-sha256@libssh.org ecdh-sha2-nistp256 ecdh-sha2-nistp384 ecdh-sha2-nistp521",
		"7.0.15": "diffie-hellman-group-exchange-sha256 curve25519-sha256@libssh.org ecdh-sha2-nistp256 ecdh-sha2-nistp384 ecdh-sha2-nistp521",
	} {
		inv := extract(t, hdr(v)+"config system global\n    set hostname \"fw\"\nend\n")
		prop(t, inv, ssh, "ssh-kex-algo:source", "default")
		prop(t, inv, ssh, "ssh-kex-algo:value", want)
	}
	prop(t, extract(t, hdr("7.0.15")+"config system global\nend\n"), ssh, "ssh-enc-algo:value", "chacha20-poly1305@openssh.com aes256-ctr aes256-gcm@openssh.com")

	// No defaults table (7.2.3): a set line in system global is still read.
	inv = extract(t, hdr("7.2.3")+"config system global\n    set ssh-kex-algo curve25519-sha256@libssh.org\nend\n")
	prop(t, inv, ssh, "ssh-kex-algo:source", "configured")
	prop(t, inv, ssh, "ssh-enc-algo:source", "unknown")

	// No defaults table: a set line under ssh-config is read as well.
	inv = extract(t, hdr("7.2.3")+"config system ssh-config\n    set ssh-kex-algo curve25519-sha256@libssh.org\nend\n")
	prop(t, inv, ssh, "ssh-kex-algo:source", "configured")
}

// With a defaults table, the section it lists a field under decides: a line
// in the other section, which that firmware does not read, is ignored and
// reported. Without a table, a set line in either section is read.
func TestSSHSectionFollowsTable(t *testing.T) {
	const ssh = "FortiOS admin SSH"
	const kex = "    set ssh-kex-algo curve25519-sha256@libssh.org\n"
	hdr72 := "#config-version=FGVM64-7.2.10-FW-build1000-250101:opmode=0:vdom=0:user=admin\n"
	evidence := func(inv *model.Inventory) string {
		s := ""
		if a := find(inv, ssh); a != nil {
			for _, o := range a.Evidence {
				s += o.Symbol + " "
			}
		}
		return s
	}
	ignored := func(inv *model.Inventory, symbol string) bool {
		for _, w := range inv.Warnings {
			if w.Code == "ssh-setting-ignored" && w.Ev.Symbol == symbol && w.Ev.Line > 0 {
				return true
			}
		}
		return false
	}

	// 7.6: ssh-config is read; a stray line under system global is not.
	inv := extract(t, hdr76+"config system ssh-config\n"+kex+"end\n")
	prop(t, inv, ssh, "ssh-kex-algo:source", "configured")
	if ev := evidence(inv); !strings.Contains(ev, "system ssh-config/ssh-kex-algo") {
		t.Errorf("7.6: evidence %q does not name system ssh-config/ssh-kex-algo", ev)
	}
	if slices.Contains(warnCodes(inv), "ssh-setting-ignored") {
		t.Errorf("7.6, line in ssh-config: unexpected warning %v", warnCodes(inv))
	}
	inv = extract(t, hdr76+"config system global\n"+kex+"end\n")
	prop(t, inv, ssh, "ssh-kex-algo:source", "default")
	if !ignored(inv, "system global/ssh-kex-algo") {
		t.Errorf("7.6, line in system global: no ssh-setting-ignored warning: %v", inv.Warnings)
	}

	// 7.2: system global is read; a line under ssh-config is ignored, also
	// when both sections have one.
	inv = extract(t, hdr72+"config system ssh-config\n"+kex+"end\n")
	prop(t, inv, ssh, "ssh-kex-algo:source", "default")
	if !ignored(inv, "system ssh-config/ssh-kex-algo") {
		t.Errorf("7.2, line in ssh-config: no ssh-setting-ignored warning: %v", inv.Warnings)
	}
	inv = extract(t, hdr72+"config system global\n    set ssh-kex-algo diffie-hellman-group14-sha256\nend\nconfig system ssh-config\n"+kex+"end\n")
	prop(t, inv, ssh, "ssh-kex-algo:source", "configured")
	prop(t, inv, ssh, "ssh-kex-algo:value", "diffie-hellman-group14-sha256")
	if !ignored(inv, "system ssh-config/ssh-kex-algo") {
		t.Errorf("7.2, both sections: no ssh-setting-ignored warning: %v", inv.Warnings)
	}

	// 7.2: unset in system global means the default.
	inv = extract(t, hdr72+"config system global\n    unset ssh-kex-algo\nend\n")
	prop(t, inv, ssh, "ssh-kex-algo:source", "default")
}
