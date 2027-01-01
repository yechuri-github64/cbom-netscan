// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package extract_test

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/internal/growth"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

const (
	useSSH = "deviceconfig system ssh mgmt server-profile = s"
	server = "deviceconfig system ssh profiles mgmt-profiles server-profiles/s/"
)

// TestSSHDefaults: without a profile the server offers what the release
// supports, as far as Palo Alto Networks publishes it.
func TestSSHDefaults(t *testing.T) {
	r := run(t, firewall("10.2.9", gatewayKey, ikev2, useProfile, strong))
	r.warnings()
	same(t, r.protocols("PAN-OS admin SSH"), `
		PAN-OS admin SSH: ssh
		refs: curve25519-sha256, diffie-hellman-group14-sha1, diffie-hellman-group14-sha256, diffie-hellman-group16-sha512, diffie-hellman-group-exchange-sha256, ecdh-sha2-nistp256, ecdh-sha2-nistp384, ecdh-sha2-nistp521, AES-128-CTR, AES-192-CTR, AES-256-CTR, AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 (OpenSSH), UMAC-64, UMAC-128, HMAC-SHA1, HMAC-SHA256, HMAC-SHA512, RSA-2048
		options: curve25519-sha256 diffie-hellman-group14-sha1 diffie-hellman-group14-sha256 diffie-hellman-group16-sha512 diffie-hellman-group-exchange-sha256 ecdh-sha2-nistp256 ecdh-sha2-nistp384 ecdh-sha2-nistp521`)
	r.props("PAN-OS admin SSH", map[string]string{"kex:source": "default", "ciphers:source": "default", "mac:source": "default",
		"default-hostkey:value": "RSA 2048", "default-hostkey:source": "default", "server-profile:source": ""})

	for release, recent := range map[string]bool{"10.1.6": false, "10.2": false, "11.0": true, "11.1.4": true, "11.2.7": true, "12.1.7": true, "12.2.3": true} {
		r := run(t, firewall(release, gatewayKey, ikev2, useProfile, strong))
		if !r.has("curve25519-sha256") {
			t.Errorf("%s: there is no default", release)
		}
		if r.has("diffie-hellman-group14-sha384") != recent || r.has("HMAC-SHA384") != recent {
			t.Errorf("%s: the default has the algorithms that PAN-OS 11.0 added: want %v", release, recent)
		}
	}
	for release, why := range map[string]string{
		"":       "every algorithm that the release supports, but the file does not say its release",
		"9.1":    "before PAN-OS 10.0, SSH has settings that cbom-netscan does not read",
		"10.0.4": "every algorithm that the release supports, but cbom-netscan has no list for this release",
		"12.3.1": "every algorithm that the release supports, but cbom-netscan has no list for this release",
	} {
		r := run(t, firewall(release, gatewayKey, ikev2, useProfile, strong))
		same(t, r.protocols("PAN-OS admin SSH"), `
			PAN-OS admin SSH: ssh
			refs: RSA-2048`)
		r.props("PAN-OS admin SSH", map[string]string{"kex:source": "unknown", "ciphers:source": "unknown", "mac:source": "unknown",
			"kex:unknown-reason": why, "ciphers:unknown-reason": why, "mac:unknown-reason": why})
	}
}

// TestOldSSHSettings: PAN-OS 9.1 and earlier have other settings for SSH. What
// they choose is not known, not even the host key.
func TestOldSSHSettings(t *testing.T) {
	const why = "the file has the SSH settings of a release before PAN-OS 10.0, which cbom-netscan does not read"
	for _, setting := range []string{"ciphers mgmt aes256-cbc", "mac mgmt hmac-sha1", "kex mgmt diffie-hellman-group14-sha1", "default-hostkey mgmt key-type ECDSA = 256"} {
		r := run(t, firewall("9.1.3", "deviceconfig system ssh "+setting, gatewayKey, ikev2, useProfile, strong))
		r.warnings("section-not-inventoried")
		same(t, r.protocols("PAN-OS admin SSH"), "PAN-OS admin SSH: ssh")
		for _, field := range []string{"kex", "ciphers", "mac", "default-hostkey"} {
			r.props("PAN-OS admin SSH", map[string]string{field + ":source": "unknown", field + ":unknown-reason": why})
		}
		if got := r.meta[prefix+"sections-not-inventoried"]; got != "deviceconfig system ssh (before PAN-OS 10.0)" {
			t.Errorf("%s: sections-not-inventoried = %q", setting, got)
		}
		if got := r.meta[prefix+"sections-inventoried"]; strings.Contains(got, "ssh") {
			t.Errorf("%s: sections-inventoried = %q", setting, got)
		}
	}
	// A file can still have them after an upgrade. The profile decides then.
	r := run(t, firewall("12.1.7", "deviceconfig system ssh ciphers mgmt aes256-cbc", useSSH, server+"kex = [ ecdh-sha2-nistp384 ]"))
	r.props("PAN-OS admin SSH", map[string]string{"kex:value": "ecdh-sha2-nistp384", "ciphers:source": "default"})
}

// TestSSHProfile: what the profile sets, and the defaults for the rest.
func TestSSHProfile(t *testing.T) {
	r := run(t, firewall("12.1.7", useSSH,
		server+"ciphers = [ aes256-gcm aes128-cbc ]", server+"kex = [ ecdh-sha2-nistp384 ]", server+"mac = [ hmac-sha2-512 hmac-sha1 ]",
		server+"default-hostkey key-type ECDSA = 384"))
	r.warnings()
	same(t, r.protocols("PAN-OS admin SSH"), `
		PAN-OS admin SSH: ssh
		refs: ecdh-sha2-nistp384, AES-256-GCM, AES-128-CBC, HMAC-SHA512, HMAC-SHA1, ecdsa-sha2-nistp384
		options: ecdh-sha2-nistp384`)
	r.props("PAN-OS admin SSH", map[string]string{"server-profile:value": "s", "ciphers:value": "aes256-gcm aes128-cbc", "ciphers:source": "configured",
		"default-hostkey:value": "ECDSA 384", "default-hostkey:source": "configured"})

	t.Run("a list that is left out", func(t *testing.T) {
		r := run(t, firewall("12.1.7", useSSH, server+"kex = [ ecdh-sha2-nistp521 ]"))
		r.props("PAN-OS admin SSH", map[string]string{"kex:value": "ecdh-sha2-nistp521", "mac:source": "default", "ciphers:source": "default", "default-hostkey:source": "default"})
	})
	t.Run("a profile that is not used", func(t *testing.T) {
		r := run(t, firewall("12.1.7", server+"kex = [ ecdh-sha2-nistp521 ]"))
		r.warnings()
		r.props("PAN-OS admin SSH", map[string]string{"kex:source": "default", "server-profile:source": ""})
	})
	t.Run("a profile that is not in the file", func(t *testing.T) {
		r := run(t, firewall("12.1.7", useSSH, gatewayKey, ikev2, useProfile, strong))
		r.warnings("unknown-profile")
		r.props("PAN-OS admin SSH", map[string]string{"server-profile:value": "s", "kex:source": "unknown", "ciphers:source": "unknown", "mac:source": "unknown",
			"kex:unknown-reason": "the SSH service profile is not in the file", "default-hostkey:source": "unknown"})
	})
	t.Run("options that are not documented", func(t *testing.T) {
		r := run(t, firewall("12.1.7", useSSH, server+"kex = [ mlkem768x25519-sha256 ]", server+"ciphers = [ aes256-ctr ]", server+"mac = [ hmac-sha2-256 ]"))
		r.warnings("unknown-token")
		a := r.asset("PAN-OS admin SSH")
		if got := a.Properties[model.PropKexOptions]; got != "mlkem768x25519-sha256" {
			t.Errorf("options = %q", got)
		}
		if got := r.asset("mlkem768x25519-sha256").Alg.Primitive; got != "unknown" {
			t.Errorf("primitive = %q, want unknown", got)
		}
	})
}

// TestLongSSHList: a long list of names is read in one pass, each name once.
func TestLongSSHList(t *testing.T) {
	names := func(n int) string {
		var b strings.Builder
		for i := range n {
			b.WriteString("kex" + strconv.Itoa(i) + " ")
		}
		return b.String()
	}
	growth.Linear(t, 5_000, func(n int) func() {
		cfg := firewall("12.1.7", useSSH, server+"kex = [ "+names(n)+"]", server+"ciphers = [ "+names(n)+"]")
		return func() { run(t, cfg) }
	})

	ssh := run(t, firewall("12.1.7", useSSH, server+"kex = [ "+names(50)+names(99)+"]", server+"ciphers = [ "+names(99)+"]")).asset("PAN-OS admin SSH")
	if got, want := ssh.Properties[model.PropKexOptions]+" ", names(99); got != want {
		t.Errorf("the key exchange options are %s, want %s", got, want)
	}
	refs := slices.Clone(ssh.Proto.Refs)
	slices.Sort(refs)
	if n := len(slices.Compact(refs)); n < 99 || n != len(ssh.Proto.Refs) {
		t.Errorf("%d references to %d algorithms", len(ssh.Proto.Refs), n)
	}
}

// TestSSHHostKeys: the default host key type of the profile.
func TestSSHHostKeys(t *testing.T) {
	const kex = server + "kex = [ ecdh-sha2-nistp384 ]\n" + server + "ciphers = [ aes256-ctr ]\n" + server + "mac = [ hmac-sha2-256 ]\n"
	for _, tc := range []struct{ setting, value, want string }{
		{"RSA = 3072", "RSA 3072", "RSA-3072"},
		{"ECDSA = 256", "ECDSA 256", "ecdsa-sha2-nistp256"},
		{"all", "ECDSA 256, ECDSA 384, ECDSA 521, RSA 2048, RSA 3072, RSA 4096",
			"ecdsa-sha2-nistp256, ecdsa-sha2-nistp384, ecdsa-sha2-nistp521, RSA-2048, RSA-3072, RSA-4096"},
	} {
		r := run(t, firewall("12.1.7", useSSH, kex+server+"default-hostkey key-type "+tc.setting))
		r.warnings()
		r.props("PAN-OS admin SSH", map[string]string{"default-hostkey:value": tc.value, "default-hostkey:source": "configured"})
		same(t, r.protocols("PAN-OS admin SSH"), `
			PAN-OS admin SSH: ssh
			refs: ecdh-sha2-nistp384, AES-256-CTR, HMAC-SHA256, `+tc.want+`
			options: ecdh-sha2-nistp384`)
	}
	for _, tc := range []struct {
		name, settings, value, refs string
		warnings                    []string
	}{
		{"another type", "ED25519 = 256", "ED25519 256", ", ED25519 256", []string{"unknown-token"}},
		{"another size", "ECDSA = 512", "ECDSA 512", ", ECDSA 512", []string{"unknown-token"}},
		{"two types", "RSA = 3072\n" + server + "default-hostkey key-type ED25519 = 256", "RSA 3072, ED25519 256", ", RSA-3072, ED25519 256", []string{"unknown-token"}},
		{"no option at all", "RSA = " + secret, "", "", []string{"unknown-token"}},
		{"an element in it", "RSA bits = 3072", "", "", []string{"unknown-token"}},
	} {
		r := run(t, firewall("12.1.7", useSSH, kex+server+"default-hostkey key-type "+tc.settings))
		r.warnings(tc.warnings...)
		r.props("PAN-OS admin SSH", map[string]string{"default-hostkey:value": tc.value, "default-hostkey:source": "configured"})
		same(t, r.protocols("PAN-OS admin SSH"), `
			PAN-OS admin SSH: ssh
			refs: ecdh-sha2-nistp384, AES-256-CTR, HMAC-SHA256`+tc.refs+`
			options: ecdh-sha2-nistp384`)
		for _, w := range r.inv.Warnings {
			if strings.Contains(w.Message, secret[:8]) {
				t.Errorf("%s: the warning shows the value: %s", tc.name, w.Message)
			}
		}
	}
	// Without a size, a type counts as not there.
	for _, setting := range []string{"default-hostkey key-type RSA", "default-hostkey key-type", "default-hostkey"} {
		r := run(t, firewall("12.1.7", useSSH, kex+server+setting))
		r.warnings()
		r.props("PAN-OS admin SSH", map[string]string{"default-hostkey:value": "RSA 2048", "default-hostkey:source": "default"})
	}
	// An RSA host key and a certificate's RSA key are one component.
	r := run(t, firewall("12.1.7", "shared certificate/web/public-key = "+certificate(t, "vpn-rsa")))
	r.warnings()
	r.asset("RSA-2048")
}
