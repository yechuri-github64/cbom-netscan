// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package extract_test

import (
	"strings"
	"testing"
)

const (
	gatewayKey = "network ike gateway/gw/authentication pre-shared-key key = " + encrypted
	ikev1      = "network ike gateway/gw/protocol version = ikev1"
	ikev2      = "network ike gateway/gw/protocol version = ikev2"
	useProfile = "network ike gateway/gw/protocol ikev2 ike-crypto-profile = p"
	kemOn      = "network ike gateway/gw/protocol ikev2 pq-kem enable = yes"

	// strong is the IKE crypto profile p, for gateways and profiles that a test
	// is not about.
	strong = `
		network ike crypto-profiles ike-crypto-profiles/p/encryption = [ aes-256-gcm ]
		network ike crypto-profiles ike-crypto-profiles/p/hash = [ non-auth ]
		network ike crypto-profiles ike-crypto-profiles/p/dh-group = [ group20 ]`

	// builtIn is the IKE crypto profile that every firewall has.
	builtIn = `
		network ike crypto-profiles ike-crypto-profiles/default/encryption = [ aes-128-cbc 3des ]
		network ike crypto-profiles ike-crypto-profiles/default/hash = [ sha1 ]
		network ike crypto-profiles ike-crypto-profiles/default/dh-group = [ group2 ]`
)

// ikeProfile is the IKE crypto profile p with these lists.
func ikeProfile(encryption, hash, group string) string {
	const p = "\nnetwork ike crypto-profiles ike-crypto-profiles/p/"
	return p + "encryption = [ " + encryption + " ]" + p + "hash = [ " + hash + " ]" + p + "dh-group = [ " + group + " ]"
}

// TestIKEVersion: which IKE version a gateway uses, by release when the file
// does not say it.
func TestIKEVersion(t *testing.T) {
	const gw = "PAN-OS IKE gateway gw"
	for _, tc := range []struct {
		name, release, setting string
		versions               map[string]string // by component
		value, source          string
		warnings               []string
	}{
		{"default of 10.2", "10.2.9", "", map[string]string{gw: "1"}, "ikev1", "default", nil},
		{"default of 11.1", "11.1", "", map[string]string{gw: "1"}, "ikev1", "default", nil},
		{"default of 11.2", "11.2.7", "", map[string]string{gw: "2"}, "ikev2", "default", nil},
		{"default of 12.1", "12.1", "", map[string]string{gw: "2"}, "ikev2", "default", nil},
		{"default without a release", "", "", map[string]string{gw: ""}, "", "unknown", nil},
		{"ikev1", "12.1.7", "ikev1", map[string]string{gw: "1"}, "ikev1", "configured", nil},
		{"ikev2", "10.2.9", "ikev2", map[string]string{gw: "2"}, "ikev2", "configured", nil},
		{"both", "10.2.9", "ikev2-preferred", map[string]string{gw: "2", gw + " (IKEv1 fallback)": "1"}, "ikev2-preferred", "configured", nil},
		{"both, without a release", "", "ikev2-preferred", map[string]string{gw: "2", gw + " (IKEv1 fallback)": "1"}, "ikev2-preferred", "configured", nil},
		{"an unknown option", "12.1.7", "ikev3", map[string]string{gw: ""}, "ikev3", "configured", []string{"unknown-token"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			settings := []string{gatewayKey, strong, builtIn, "network ike gateway/gw/protocol ikev1 ike-crypto-profile = p", useProfile}
			if tc.setting != "" {
				settings = append(settings, "network ike gateway/gw/protocol version = "+tc.setting)
			}
			r := run(t, firewall(tc.release, settings...))
			r.warnings(tc.warnings...)
			components := 0
			for _, a := range r.inv.Assets {
				if a.Proto != nil && a.Proto.Type == "ike" {
					components++
				}
			}
			if components != len(tc.versions) {
				t.Errorf("%d IKE components, want %d", components, len(tc.versions))
			}
			for name, version := range tc.versions {
				if got := r.asset(name).Proto.Version; got != version {
					t.Errorf("%s: IKE version %q, want %q", name, got, version)
				}
				r.props(name, map[string]string{"version:value": tc.value, "version:source": tc.source})
				if tc.source == "unknown" && r.asset(name).Properties[prefix+"version:unknown-reason"] == "" {
					t.Errorf("%s: no reason why the version is unknown", name)
				}
			}
		})
	}
}

// TestGroupsWithoutIKEVersion: when the IKE version is not known, the groups
// that need IKEv2 are options.
func TestGroupsWithoutIKEVersion(t *testing.T) {
	r := run(t, firewall("", gatewayKey, useProfile, "network ike gateway/gw/protocol ikev1 ike-crypto-profile = p", ikeProfile("aes-256-cbc", "sha256", "group21 group14")))
	r.props("PAN-OS IKE gateway gw", map[string]string{"dh-group:left-out": ""})
	if got := r.asset("PAN-OS IKE gateway gw").Properties["cbom-netscan:kex:options"]; got != "ECP-521 MODP-2048" {
		t.Errorf("options = %q", got)
	}
}

// TestExchangeMode: PAN-OS takes main mode and aggressive mode (auto) unless
// the gateway says otherwise. IKEv2 has no exchange modes.
func TestExchangeMode(t *testing.T) {
	r := run(t, firewall("10.2.9", gatewayKey, builtIn, "network ike gateway/gw/protocol version = ikev2-preferred"))
	r.props("PAN-OS IKE gateway gw", map[string]string{"exchange-mode:value": "", "exchange-mode:source": ""})
	r.props("PAN-OS IKE gateway gw (IKEv1 fallback)", map[string]string{"exchange-mode:value": "auto", "exchange-mode:source": "default"})

	r = run(t, firewall("10.2.9", gatewayKey, builtIn, "network ike gateway/gw/protocol ikev1 exchange-mode = aggressive"))
	r.props("PAN-OS IKE gateway gw", map[string]string{"exchange-mode:value": "aggressive", "exchange-mode:source": "configured"})
}

// TestIKEAlgorithms: what the lists of an IKE crypto profile mean.
func TestIKEAlgorithms(t *testing.T) {
	const key = "PAN-OS IKE gateway gw pre-shared key"
	peer := "\npeer: psk (" + key + ")"
	for _, tc := range []struct {
		name, version, profile string
		want                   string
		props                  map[string]string
		warnings               []string
	}{
		{"CBC", ikev2, ikeProfile("aes-256-cbc 3des", "sha384 sha1", "group20 group14 group2"), `
			PAN-OS IKE gateway gw: ike 2
			encr: AES-256-CBC, 3DES-CBC
			integ: HMAC-SHA384, HMAC-SHA1
			prf: PRF-HMAC-SHA384, PRF-HMAC-SHA1
			ke: ECP-384, MODP-2048, MODP-1024
			auth: ` + key + `
			options: ECP-384 MODP-2048 MODP-1024` + peer, nil, nil},
		{"IKEv1 has one list", ikev1, ikeProfile("aes-256-cbc", "sha256", "group14"), `
			PAN-OS IKE gateway gw: ike 1
			refs: AES-256-CBC, HMAC-SHA256, PRF-HMAC-SHA256, MODP-2048, ` + key + `
			options: MODP-2048` + peer, nil, nil},
		{"names of older releases", ikev2, ikeProfile("aes128 aes192 aes256 des", "md5 sha512", "group1 group5 group15 group16"), `
			PAN-OS IKE gateway gw: ike 2
			encr: AES-128-CBC, AES-192-CBC, AES-256-CBC, DES-CBC
			integ: HMAC-MD5, HMAC-SHA512
			prf: PRF-HMAC-MD5, PRF-HMAC-SHA512
			ke: MODP-768, MODP-1536, MODP-3072, MODP-4096
			auth: ` + key + `
			options: MODP-768 MODP-1536 MODP-3072 MODP-4096` + peer, nil, nil},
		{"GCM takes the PRF from group 20", ikev2, ikeProfile("aes-256-gcm", "non-auth", "group20"), `
			PAN-OS IKE gateway gw: ike 2
			encr: AES-256-GCM
			prf: PRF-HMAC-SHA384
			ke: ECP-384
			auth: ` + key + `
			options: ECP-384` + peer, nil, nil},
		{"GCM takes the PRF from groups up to 19", ikev2, ikeProfile("aes-128-gcm", "non-auth", "group19 group14"), `
			PAN-OS IKE gateway gw: ike 2
			encr: AES-128-GCM
			prf: PRF-HMAC-SHA256
			ke: ECP-256, MODP-2048
			auth: ` + key + `
			options: ECP-256 MODP-2048` + peer, nil, nil},
		{"the PRF for group 21 is not documented", ikev2, ikeProfile("aes-256-gcm", "non-auth", "group21"), `
			PAN-OS IKE gateway gw: ike 2
			encr: AES-256-GCM
			ke: ECP-521
			auth: ` + key + `
			options: ECP-521` + peer,
			map[string]string{"prf:source": "unknown", "prf:unknown-reason": "with non-auth, its hash comes from the DH group, and is not documented for group21"}, nil},
		{"the PRF for one of two groups", ikev2, ikeProfile("aes-256-gcm", "non-auth", "group21 group20"), `
			PAN-OS IKE gateway gw: ike 2
			encr: AES-256-GCM
			prf: PRF-HMAC-SHA384
			ke: ECP-521, ECP-384
			auth: ` + key + `
			options: ECP-521 ECP-384` + peer,
			map[string]string{"prf:source": "unknown", "prf:unknown-reason": "with non-auth, its hash comes from the DH group, and is not documented for group21"}, nil},
		{"the PRF without a group", ikev2, ikeProfile("aes-256-gcm", "non-auth", ""), `
			PAN-OS IKE gateway gw: ike 2
			encr: AES-256-GCM
			auth: ` + key + peer,
			map[string]string{"prf:source": "unknown", "prf:unknown-reason": "with non-auth, its hash comes from the DH group, which is not known"}, nil},
		{"GCM and CBC", ikev2, ikeProfile("aes-256-gcm aes-256-cbc", "non-auth sha256", "group20"), `
			PAN-OS IKE gateway gw: ike 2
			encr: AES-256-GCM, AES-256-CBC
			integ: HMAC-SHA256
			prf: PRF-HMAC-SHA384, PRF-HMAC-SHA256
			ke: ECP-384
			auth: ` + key + `
			options: ECP-384` + peer, nil, nil},
		{"GCM with a hash has no separate integrity", ikev2, ikeProfile("aes-256-gcm", "sha512", "group21"), `
			PAN-OS IKE gateway gw: ike 2
			encr: AES-256-GCM
			prf: PRF-HMAC-SHA512
			ke: ECP-521
			auth: ` + key + `
			options: ECP-521` + peer, map[string]string{"prf:source": ""}, nil},
		{"IKEv1 cannot use GCM", ikev1, ikeProfile("aes-256-gcm aes-256-cbc", "sha256", "group14"), `
			PAN-OS IKE gateway gw: ike 1
			refs: AES-256-CBC, HMAC-SHA256, PRF-HMAC-SHA256, MODP-2048, ` + key + `
			options: MODP-2048` + peer,
			map[string]string{"encryption:value": "aes-256-gcm aes-256-cbc", "encryption:left-out": "AES-GCM, because it needs IKEv2"}, nil},
		{"IKEv1 has no pseudorandom function of GCM", ikev1, ikeProfile("aes-256-gcm aes-256-cbc", "non-auth sha256", "group20"), `
			PAN-OS IKE gateway gw: ike 1
			refs: AES-256-CBC, HMAC-SHA256, PRF-HMAC-SHA256, ECP-384, ` + key + `
			options: ECP-384` + peer,
			map[string]string{"hash:value": "non-auth sha256"}, nil},
		{"IKEv1 cannot use groups 15, 16 and 21", ikev1, ikeProfile("aes-256-cbc", "sha256", "group21 group14 group16 group15"), `
			PAN-OS IKE gateway gw: ike 1
			refs: AES-256-CBC, HMAC-SHA256, PRF-HMAC-SHA256, MODP-2048, ` + key + `
			options: MODP-2048` + peer,
			map[string]string{"dh-group:value": "group21 group14 group16 group15", "dh-group:left-out": "groups 15, 16 and 21, because they need IKEv2"}, nil},
		{"IKEv1 with none of its groups", ikev1, ikeProfile("aes-256-cbc", "sha256", "group21"), `
			PAN-OS IKE gateway gw: ike 1
			refs: AES-256-CBC, HMAC-SHA256, PRF-HMAC-SHA256, ` + key + peer,
			map[string]string{"dh-group:value": "group21", "dh-group:left-out": "groups 15, 16 and 21, because they need IKEv2"}, nil},
		{"IKEv2 can use groups 15, 16 and 21", ikev2, ikeProfile("aes-256-cbc", "sha256", "group21 group16 group15"), `
			PAN-OS IKE gateway gw: ike 2
			encr: AES-256-CBC
			integ: HMAC-SHA256
			prf: PRF-HMAC-SHA256
			ke: ECP-521, MODP-4096, MODP-3072
			auth: ` + key + `
			options: ECP-521 MODP-4096 MODP-3072` + peer,
			map[string]string{"dh-group:left-out": ""}, nil},
		{"options that are not documented", ikev2, ikeProfile("aes-512-xts aes-256-cbc", "sha3-256 sha256", "group31 group20"), `
			PAN-OS IKE gateway gw: ike 2
			encr: AES-256-CBC
			integ: HMAC-SHA256
			prf: PRF-HMAC-SHA256
			ke: ECP-384
			auth: ` + key + `
			options: unknown ECP-384` + peer,
			map[string]string{"encryption:value": "aes-512-xts aes-256-cbc", "hash:value": "sha3-256 sha256", "dh-group:value": "group31 group20"},
			[]string{"unknown-token", "unknown-token", "unknown-token"}},
		{"none is an option of a round, not of dh-group", ikev2, ikeProfile("aes-256-cbc", "sha256", "group20 none"), `
			PAN-OS IKE gateway gw: ike 2
			encr: AES-256-CBC
			integ: HMAC-SHA256
			prf: PRF-HMAC-SHA256
			ke: ECP-384
			auth: ` + key + `
			options: ECP-384 unknown` + peer, nil, []string{"unknown-token"}},
		{"values that are no options are not shown", ikev2, ikeProfile("aes-256-cbc", "sha256", "group20 $"+secret), `
			PAN-OS IKE gateway gw: ike 2
			encr: AES-256-CBC
			integ: HMAC-SHA256
			prf: PRF-HMAC-SHA256
			ke: ECP-384
			auth: ` + key + `
			options: ECP-384 unknown` + peer,
			map[string]string{"dh-group:value": "group20"}, []string{"unknown-token"}},
		{"an empty profile", ikev2, "network ike crypto-profiles ike-crypto-profiles/p/hash", `
			PAN-OS IKE gateway gw: ike 2
			auth: ` + key + peer,
			map[string]string{"encryption:source": "unknown", "hash:source": "unknown", "dh-group:source": "unknown"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := run(t, firewall("11.1.4", gatewayKey, tc.version, useProfile, "network ike gateway/gw/protocol ikev1 ike-crypto-profile = p", tc.profile))
			same(t, r.protocols("PAN-OS IKE"), tc.want)
			r.props("PAN-OS IKE gateway gw", tc.props)
			r.warnings(tc.warnings...)
			for _, w := range r.inv.Warnings {
				if strings.Contains(w.Message, secret) {
					t.Errorf("a warning shows a value that is no option: %s", w.Message)
				}
			}
		})
	}
}

// TestIKECryptoProfile: which profile a gateway uses.
func TestIKECryptoProfile(t *testing.T) {
	const gw = "PAN-OS IKE gateway gw"

	t.Run("default", func(t *testing.T) {
		r := run(t, firewall("10.2.9", gatewayKey, builtIn, strong))
		r.warnings()
		r.props(gw, map[string]string{
			"ike-crypto-profile:value": "default", "ike-crypto-profile:source": "default",
			"encryption:value": "aes-128-cbc 3des", "encryption:source": "configured",
			"hash:value": "sha1", "dh-group:value": "group2",
		})
		if r.has("ECP-384") {
			t.Error("a profile that no gateway uses is in the inventory")
		}
	})
	t.Run("one for each version", func(t *testing.T) {
		r := run(t, firewall("10.2.9", gatewayKey, builtIn, strong, useProfile, "network ike gateway/gw/protocol version = ikev2-preferred"))
		r.warnings()
		r.props(gw, map[string]string{"ike-crypto-profile:value": "p", "ike-crypto-profile:source": "configured", "encryption:value": "aes-256-gcm"})
		r.props(gw+" (IKEv1 fallback)", map[string]string{"ike-crypto-profile:value": "default", "ike-crypto-profile:source": "default", "encryption:value": "aes-128-cbc 3des"})
	})
	t.Run("not in the file", func(t *testing.T) {
		const second = "network ike gateway/other/protocol version = ikev2\nnetwork ike gateway/other/protocol ikev2 ike-crypto-profile = p"
		r := run(t, firewall("10.2.9", gatewayKey, ikev2, useProfile, second, "network ike gateway/other/authentication pre-shared-key key = "+encrypted))
		r.warnings("unknown-profile") // once for both gateways
		same(t, r.protocols(gw), `
			PAN-OS IKE gateway gw: ike 2
			auth: PAN-OS IKE gateway gw pre-shared key
			peer: psk (PAN-OS IKE gateway gw pre-shared key)`)
		r.props(gw, map[string]string{
			"ike-crypto-profile:value": "p", "encryption:value": "", "encryption:source": "unknown",
			"encryption:unknown-reason": "the IKE crypto profile is not in the file",
		})
	})
	t.Run("version not known, same profile", func(t *testing.T) {
		r := run(t, firewall("", gatewayKey, strong, useProfile, "network ike gateway/gw/protocol ikev1 ike-crypto-profile = p"))
		r.warnings()
		r.props(gw, map[string]string{"ike-crypto-profile:value": "p", "encryption:value": "aes-256-gcm"})
	})
	t.Run("version not known, two profiles", func(t *testing.T) {
		r := run(t, firewall("", gatewayKey, strong, builtIn, useProfile))
		r.warnings()
		r.props(gw, map[string]string{"ike-crypto-profile:value": "", "ike-crypto-profile:source": "unknown", "encryption:source": "unknown"})
	})
}

// TestDisabledGateway: what is disabled is not in the inventory, but the
// metadata names it.
func TestDisabledGateway(t *testing.T) {
	r := run(t, firewall("10.2.9", gatewayKey, builtIn, "network ike gateway/gw/disabled = yes"))
	r.warnings("disabled-not-inventoried")
	if got := r.protocols("PAN-OS IKE"); got != "" {
		t.Errorf("a disabled gateway is in the inventory:\n%s", got)
	}
	if r.has("PAN-OS IKE gateway gw pre-shared key") || r.has("3DES-CBC") {
		t.Error("the key or the algorithms of a disabled gateway are in the inventory")
	}
	if got := r.meta[prefix+"disabled"]; got != "IKE gateway gw" {
		t.Errorf("disabled = %q", got)
	}
}
