// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package extract_test

import "testing"

const (
	tunnelGateway = "network tunnel ipsec/t/auto-key ike-gateway/gw"
	tunnelProfile = "network tunnel ipsec/t/auto-key ipsec-crypto-profile = e"
	ipsec         = "\nnetwork ike crypto-profiles ipsec-crypto-profiles/e/"
)

// espProfile is the IPsec crypto profile e with ESP and these settings.
func espProfile(encryption, authentication, group string) string {
	return ipsec + "esp encryption = [ " + encryption + " ]" + ipsec + "esp authentication = [ " + authentication + " ]" + ipsec + "dh-group = " + group
}

// TestIPsecAlgorithms: what the settings of an IPsec crypto profile mean.
func TestIPsecAlgorithms(t *testing.T) {
	const depends = "\ndepends on: PAN-OS IKE gateway gw"
	for _, tc := range []struct {
		name, profile string
		want          string
		props         map[string]string
		warnings      []string
	}{
		{"GCM has its own integrity", espProfile("aes-256-gcm", "none", "group20"), `
			PAN-OS IPsec tunnel t: ipsec
			encr: AES-256-GCM
			ke: ECP-384
			options: ECP-384` + depends, map[string]string{"ipsec-protocol:value": "esp", "authentication:value": "none"}, nil},
		{"a hash beside GCM is not used", espProfile("aes-128-gcm aes-128-ccm", "sha1", "group19"), `
			PAN-OS IPsec tunnel t: ipsec
			encr: AES-128-GCM, AES-128-CCM
			ke: ECP-256
			options: ECP-256` + depends, map[string]string{"authentication:value": "sha1"}, nil},
		{"CBC", espProfile("aes-256-cbc 3des", "sha512 sha1", "group14"), `
			PAN-OS IPsec tunnel t: ipsec
			encr: AES-256-CBC, 3DES-CBC
			integ: HMAC-SHA512, HMAC-SHA1
			ke: MODP-2048
			options: MODP-2048` + depends, nil, nil},
		{"CBC without integrity", espProfile("aes-256-cbc", "none", "group14"), `
			PAN-OS IPsec tunnel t: ipsec
			encr: AES-256-CBC
			integ: NULL-MAC
			ke: MODP-2048
			options: MODP-2048` + depends, nil, nil},
		{"no encryption", espProfile("null", "sha256", "group14"), `
			PAN-OS IPsec tunnel t: ipsec
			encr: NULL
			integ: HMAC-SHA256
			ke: MODP-2048
			options: MODP-2048` + depends, nil, nil},
		{"no PFS", espProfile("aes-256-gcm", "none", "no-pfs"), `
			PAN-OS IPsec tunnel t: ipsec
			encr: AES-256-GCM
			options: none` + depends, map[string]string{"dh-group:value": "no-pfs", "dh-group:source": "configured"}, nil},
		{"the default DH group", ipsec + "esp encryption = [ aes-256-gcm ]", `
			PAN-OS IPsec tunnel t: ipsec
			encr: AES-256-GCM
			ke: MODP-1024
			options: MODP-1024` + depends, map[string]string{"dh-group:value": "group2", "dh-group:source": "default", "authentication:source": "unknown"}, nil},
		{"AH", ipsec + "ah authentication = [ sha256 md5 ]" + ipsec + "dh-group = group14", `
			PAN-OS IPsec tunnel t: ipsec
			integ: HMAC-SHA256, HMAC-MD5
			ke: MODP-2048
			options: MODP-2048` + depends, map[string]string{"ipsec-protocol:value": "ah", "encryption:source": ""}, nil},
		{"none is an option of a round, not of dh-group", espProfile("aes-256-gcm", "none", "none"), `
			PAN-OS IPsec tunnel t: ipsec
			encr: AES-256-GCM
			options: unknown` + depends, map[string]string{"dh-group:value": "none"}, []string{"unknown-token"}},
		{"options that are not documented", espProfile("aes-512-xts", "sha3-256", "group31"), `
			PAN-OS IPsec tunnel t: ipsec
			options: unknown` + depends, map[string]string{"dh-group:value": "group31"}, []string{"unknown-token", "unknown-token", "unknown-token"}},
		{"not in the file", "", `
			PAN-OS IPsec tunnel t: ipsec` + depends,
			map[string]string{"ipsec-crypto-profile:value": "e", "encryption:source": "unknown", "dh-group:source": "unknown"}, []string{"unknown-profile"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := run(t, firewall("12.1.7", gatewayKey, ikev2, useProfile, strong, tunnelGateway, tunnelProfile, tc.profile))
			same(t, r.protocols("PAN-OS IPsec"), tc.want)
			r.props("PAN-OS IPsec tunnel t", tc.props)
			r.warnings(tc.warnings...)
		})
	}
}

// TestOddSettings: a setting that does not have the form that PAN-OS writes is
// not known. It does not count as one that the file leaves out, whose default
// would be shown.
func TestOddSettings(t *testing.T) {
	const ike = "network ike crypto-profiles ike-crypto-profiles/p/"
	r := run(t, firewall("10.2.9", gatewayKey, "network ike gateway/gw/protocol version member = ikev2", useProfile, "network ike gateway/gw/protocol ikev1 ike-crypto-profile = p",
		ike+"encryption = [ aes-256-cbc ]", ike+"hash = [ sha256 ]", ike+"dh-group = group14",
		tunnelGateway, tunnelProfile, ipsec+"esp encryption = [ aes-256-gcm ]", ipsec+"dh-group = group14", ipsec+"dh-group member = group2",
		useTLS, settings+"min-version member = tls1-2", useSSH, server+"kex = ecdh-sha2-nistp384", server+"ciphers = [ aes256-ctr ]", server+"mac = [ hmac-sha2-256 ]"))
	r.warnings("unknown-token", "unknown-token", "unknown-token", "unknown-token", "unknown-token")
	same(t, r.protocols("PAN-OS"), `
		PAN-OS IKE gateway gw: ike
		refs: AES-256-CBC, HMAC-SHA256, PRF-HMAC-SHA256, PAN-OS IKE gateway gw pre-shared key
		options: unknown
		peer: psk (PAN-OS IKE gateway gw pre-shared key)
		PAN-OS IPsec tunnel t: ipsec
		refs: AES-256-GCM
		options: unknown
		depends on: PAN-OS IKE gateway gw
		PAN-OS admin HTTPS TLS: tls
		PAN-OS admin SSH: ssh
		refs: AES-256-CTR, HMAC-SHA256, RSA-2048
		options: unknown`)
	r.props("PAN-OS IPsec tunnel t", map[string]string{"dh-group:source": "configured", "dh-group:value": ""})
}

// TestIPsecDefaultProfile: a tunnel without a profile uses the built-in one.
func TestIPsecDefaultProfile(t *testing.T) {
	const p = "network ike crypto-profiles ipsec-crypto-profiles/default/"
	r := run(t, firewall("10.2.9", gatewayKey, builtIn, tunnelGateway,
		p+"esp encryption = [ aes-128-cbc 3des ]", p+"esp authentication = [ sha1 ]", p+"dh-group = group2", espProfile("aes-256-gcm", "none", "group20")))
	r.warnings()
	same(t, r.protocols("PAN-OS IPsec"), `
		PAN-OS IPsec tunnel t: ipsec
		refs: AES-128-CBC, 3DES-CBC, HMAC-SHA1, MODP-1024
		options: MODP-1024
		depends on: PAN-OS IKE gateway gw`)
	r.props("PAN-OS IPsec tunnel t", map[string]string{"ipsec-crypto-profile:value": "default", "ipsec-crypto-profile:source": "default"})
	if r.has("ECP-384") {
		t.Error("a profile that no tunnel uses is in the inventory")
	}
}

// TestIPsecRounds: the rounds of a tunnel's profile count when its gateways can
// use additional key exchanges. They are not optional: both sides must have
// the same.
func TestIPsecRounds(t *testing.T) {
	const (
		rounds = ipsec + "ake ake-1 = ml-kem-768" + ipsec + "ake ake-2 = ml-kem-1024"
		useV1  = "network ike gateway/gw/protocol ikev1 ike-crypto-profile = p"
		head   = `
			PAN-OS IPsec tunnel t: ipsec
			encr: AES-256-GCM`
		depends = "\ndepends on: PAN-OS IKE gateway gw"
	)
	for _, tc := range []struct {
		name     string
		settings []string
		want     string
		props    map[string]string
		warnings []string
	}{
		{"on", []string{ikev2, kemOn, espProfile("aes-256-gcm", "none", "group20") + rounds}, head + `
			ke: ECP-384, ML-KEM-768, ML-KEM-1024
			options: ECP-384
			round 1: ML-KEM-768
			round 2: ML-KEM-1024` + depends, map[string]string{"ake-1:value": "ml-kem-768", "ake:used": "yes", "ake:optional-reason": ""}, nil},
		{"a round that is left out", []string{ikev2, kemOn, espProfile("aes-256-gcm", "none", "group20") + ipsec + "ake ake-1 = ml-kem-768" + ipsec + "ake ake-2 = none"}, head + `
			ke: ECP-384, ML-KEM-768
			options: ECP-384
			round 1: ML-KEM-768
			round 2: none` + depends, nil, nil},
		{"the gateway does not turn them on", []string{ikev2, espProfile("aes-256-gcm", "none", "group20") + rounds}, head + `
			ke: ECP-384
			options: ECP-384` + depends, map[string]string{"ake:used": "no", "ake:used-reason": "pq-kem is not enabled on the gateway"}, []string{"ake-not-enabled"}},
		{"without PFS there is no key exchange", []string{ikev2, kemOn, espProfile("aes-256-gcm", "none", "no-pfs") + rounds}, head + `
			options: none` + depends, map[string]string{"ake:used": "no", "ake:used-reason": "the tunnel has no key exchange of its own (no-pfs)"}, nil},
		{"IKEv1", []string{ikev1, useV1, espProfile("aes-256-gcm", "none", "group20") + rounds}, `
			PAN-OS IPsec tunnel t: ipsec
			refs: AES-256-GCM, ECP-384
			options: ECP-384` + depends, map[string]string{"ake:used": "no", "ake:used-reason": "they need IKEv2, and this is IKEv1"}, nil},
		{"another gateway is not in the file", []string{ikev2, kemOn, espProfile("aes-256-gcm", "none", "group20") + rounds, tunnelGateway + "2"}, head + `
			ke: ECP-384
			options: ECP-384
			round 1: unknown
			round 2: unknown
			phase 1: unknown` + depends, map[string]string{"ake:used": "unknown", "ake:used-reason": "an IKE gateway of the tunnel is not in the file"}, []string{"unknown-gateway"}},
		{"ML-KEM as the DH group, and another gateway is not in the file", []string{ikev2, kemOn, espProfile("aes-256-gcm", "none", "ml-kem-1024"), tunnelGateway + "2"}, head + `
			options: unknown
			phase 1: unknown` + depends, nil, []string{"unknown-gateway"}},
		{"fallback to IKEv1", []string{version + "ikev2-preferred", useV1, kemOn, espProfile("aes-256-gcm", "none", "group20") + rounds}, head + `
			ke: ECP-384, ML-KEM-768, ML-KEM-1024
			options: ECP-384
			round 1: ML-KEM-768 none
			round 2: ML-KEM-1024 none
			phase 1: any
			depends on: PAN-OS IKE gateway gw, PAN-OS IKE gateway gw (IKEv1 fallback)`,
			map[string]string{"ake:used": "yes", "ake:optional-reason": "a phase 1 of the tunnel cannot use them: they need IKEv2, and this is IKEv1"}, nil},
		{"ML-KEM as the DH group", []string{ikev2, kemOn, espProfile("aes-256-gcm", "none", "ml-kem-1024")}, head + `
			ke: ML-KEM-1024
			options: ML-KEM-1024` + depends, nil, nil},
		{"ML-KEM as the DH group, not turned on", []string{ikev2, espProfile("aes-256-gcm", "none", "ml-kem-1024")}, head + `
			options: unknown` + depends, map[string]string{"dh-group:value": "ml-kem-1024"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := run(t, firewall("12.1.7", append(tc.settings, gatewayKey, useProfile, ikeProfile("aes-256-cbc", "sha256", "group20"), tunnelGateway, tunnelProfile)...))
			same(t, r.protocols("PAN-OS IPsec"), tc.want)
			r.props("PAN-OS IPsec tunnel t", tc.props)
			r.warnings(tc.warnings...)
		})
	}
}

// TestTunnelGateways: which phase 1s can protect a tunnel.
func TestTunnelGateways(t *testing.T) {
	const (
		other   = "network ike gateway/other/authentication pre-shared-key key = " + encrypted
		otherV2 = "network ike gateway/other/protocol version = ikev2"
		both    = tunnelGateway + "\nnetwork tunnel ipsec/t/auto-key ike-gateway/other"
		off     = "network ike gateway/gw/disabled = yes"
	)
	esp := tunnelProfile + espProfile("aes-256-gcm", "none", "no-pfs")
	const tunnel = `
		PAN-OS IPsec tunnel t: ipsec
		encr: AES-256-GCM
		options: none`
	for _, tc := range []struct {
		name     string
		settings []string
		want     string
		gateways string
		disabled string
		warnings []string
	}{
		{"two gateways", []string{gatewayKey, ikev2, other, otherV2, builtIn, both}, tunnel + `
			phase 1: any
			depends on: PAN-OS IKE gateway gw, PAN-OS IKE gateway other`, "gw, other", "", nil},
		{"one of two is disabled", []string{gatewayKey, ikev2, off, other, otherV2, builtIn, both}, tunnel + `
			depends on: PAN-OS IKE gateway other`, "gw, other", "IKE gateway gw", []string{"disabled-not-inventoried"}},
		{"the only one is disabled", []string{gatewayKey, ikev2, off, builtIn, tunnelGateway}, "", "",
			"IKE gateway gw, IPsec tunnel t (its IKE gateway is)", []string{"disabled-not-inventoried"}},
		{"the tunnel is disabled", []string{gatewayKey, ikev2, builtIn, tunnelGateway, "network tunnel ipsec/t/disabled = yes"}, "", "",
			"IPsec tunnel t", []string{"disabled-not-inventoried"}},
		{"not in the file", []string{tunnelGateway}, `
			PAN-OS IPsec tunnel t: ipsec
			refs: AES-256-GCM
			options: none
			phase 1: unknown`, "gw", "", []string{"unknown-gateway"}},
		{"one of two is not in the file", []string{gatewayKey, ikev2, builtIn, both}, tunnel + `
			phase 1: unknown
			depends on: PAN-OS IKE gateway gw`, "gw, other", "", []string{"unknown-gateway"}},
		{"one of two is not in the file, and the other falls back to IKEv1", []string{gatewayKey, version + "ikev2-preferred", builtIn, both}, tunnel + `
			phase 1: unknown
			depends on: PAN-OS IKE gateway gw, PAN-OS IKE gateway gw (IKEv1 fallback)`, "gw, other", "", []string{"unknown-gateway"}},
		{"one of two is not in the file, and the other is disabled", []string{gatewayKey, ikev2, off, builtIn, both}, `
			PAN-OS IPsec tunnel t: ipsec
			refs: AES-256-GCM
			options: none
			phase 1: unknown`, "gw, other", "IKE gateway gw", []string{"unknown-gateway", "disabled-not-inventoried"}},
		{"none is named", nil, `
			PAN-OS IPsec tunnel t: ipsec
			refs: AES-256-GCM
			options: none`, "", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := run(t, firewall("12.1.7", append(tc.settings, esp)...))
			same(t, r.protocols("PAN-OS IPsec"), tc.want)
			r.warnings(tc.warnings...)
			if got := r.meta[prefix+"disabled"]; got != tc.disabled {
				t.Errorf("disabled = %q, want %q", got, tc.disabled)
			}
			if tc.want != "" {
				r.props("PAN-OS IPsec tunnel t", map[string]string{"ike-gateway:value": tc.gateways})
			}
		})
	}
}

// TestManualKeyTunnel: a tunnel without IKE is not read, and a warning says so.
func TestManualKeyTunnel(t *testing.T) {
	r := run(t, firewall("12.1.7", "network tunnel ipsec/t/manual-key local-spi = 00000100"))
	r.warnings("no-inventoried-section", "section-not-inventoried")
	if got := r.protocols("PAN-OS IPsec"); got != "" {
		t.Errorf("a tunnel with a manual key is in the inventory:\n%s", got)
	}
	if got := r.meta[prefix+"sections-not-inventoried"]; got != "network tunnel ipsec manual-key" {
		t.Errorf("sections-not-inventoried = %q", got)
	}
}
