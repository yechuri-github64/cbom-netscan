// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package global_test

import (
	"strings"
	"testing"
)

// In FortiOS 7.2 and earlier the SSH algorithm settings are in config system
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

	// 7.4 and later: ssh-config, as before.
	inv = extract(t, hdr76+"config system ssh-config\n    set ssh-kex-algo curve25519-sha256@libssh.org\nend\n")
	prop(t, inv, ssh, "ssh-kex-algo:source", "configured")
}
