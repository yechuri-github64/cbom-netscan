// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package extract

// What PAN-OS uses for a setting that the file leaves out, from Palo Alto
// Networks' documents. docs/panos-parser-research.md §3 quotes them, with
// their addresses.
const (
	docGatewayHelp  = "PAN-OS web interface help, IKE Gateway Advanced Options Tab"
	docGatewaySpec  = "PaloAltoNetworks/pan-os-codegen, specs/network/ike-gateway.yaml"
	docTunnelSpec   = "PaloAltoNetworks/pan-os-codegen, specs/network/tunnels/ipsec.yaml"
	docIPsecSpec    = "PaloAltoNetworks/pan-os-codegen, specs/objects/profiles/ipsec-crypto-profile.yaml"
	docTLSSpec      = "PaloAltoNetworks/pan-os-codegen, specs/objects/profiles/ssl-tls-service.yaml"
	docIKEVersion   = "PAN-OS 11.2 release notes, Changes to Default Behavior"
	docSSHProfile   = "PAN-OS CLI quick start, Refresh SSH Keys and Configure Key Options for Management Interface Connection"
	docSSHSupported = "Palo Alto Networks compatibility matrix, Cipher Suites Supported in PAN-OS: Administrative Sessions"
	docTLSGuide     = "Palo Alto Networks administration guide, Configure an SSL/TLS Service Profile"
	docTLSMode      = "PAN-OS 11.0 new features, TLSv1.3 Support for Management Access"
	docPortal       = "Palo Alto Networks administration guide, Configure Authentication Portal"
	docManagement   = "PAN-OS web interface help, Device > Setup > Management"
)

var (
	defaultExchangeMode   = fallback{[]string{"auto"}, docGatewaySpec}
	defaultIKEProfile     = fallback{[]string{"default"}, docGatewaySpec}
	defaultIPsecProfile   = fallback{[]string{"default"}, docTunnelSpec}
	defaultPFSGroup       = fallback{[]string{"group2"}, docIPsecSpec}
	defaultPQSwitch       = fallback{[]string{no}, docGatewayHelp} // pq-ppk and pq-kem
	defaultPPKMode        = fallback{[]string{"preferred"}, docGatewayHelp}
	defaultPPKActive      = fallback{[]string{yes}, docGatewayHelp} // "New PPKs are activated by default"
	defaultTLSMin         = fallback{[]string{"tls1-0"}, docTLSSpec}
	defaultTLSKeyExchange = fallback{[]string{yes}, docTLSGuide} // RSA, DHE and ECDHE
	defaultPortal         = fallback{[]string{yes}, docPortal}
	defaultAdminProfile   = fallback{[]string{"none"}, docManagement}
	defaultPortalProfile  = fallback{[]string{"none"}, docPortal}
	defaultHostKey        = fallback{[]string{"RSA 2048"}, docSSHProfile}
)

// defaultIKEVersion depends on the release.
func (x *extractor) defaultIKEVersion() fallback {
	switch {
	case x.release.before(11, 2):
		return fallback{[]string{"ikev1"}, docIKEVersion}
	case x.release.from(11, 2):
		return fallback{[]string{"ikev2"}, docIKEVersion}
	}
	return fallback{source: "the default is IKEv1 before PAN-OS 11.2 and IKEv2 from 11.2, and the file does not say its release"}
}

// defaultTLSMax is the newest version. From PAN-OS 11.2 on, max-version has no
// such option, and no document gives the default.
func (x *extractor) defaultTLSMax() fallback {
	if x.release.before(11, 2) {
		return fallback{[]string{newest}, docTLSSpec}
	}
	return fallback{source: "its default is documented only for releases before PAN-OS 11.2"}
}

// sshDefaults are what the SSH server offers without an SSH service profile,
// or for a list that the profile leaves out: everything the release supports.
var sshDefaults = func() map[string]sshLists {
	old := sshLists{
		ciphers: []string{"aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-gcm", "aes256-gcm", "chacha20-poly1305"},
		kex: []string{"curve25519-sha256", "diffie-hellman-group14-sha1", "diffie-hellman-group14-sha256",
			"diffie-hellman-group16-sha512", "diffie-hellman-group-exchange-sha256",
			"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521"},
		macs: []string{"umac-64", "umac-128", "hmac-sha1", "hmac-sha2-256", "hmac-sha2-512"},
	}
	recent := sshLists{
		ciphers: old.ciphers,
		kex: []string{"curve25519-sha256", "diffie-hellman-group14-sha1", "diffie-hellman-group14-sha256",
			"diffie-hellman-group14-sha384", "diffie-hellman-group16-sha512", "diffie-hellman-group-exchange-sha256",
			"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521"},
		macs: []string{"umac-64", "umac-128", "hmac-sha1", "hmac-sha2-256", "hmac-sha2-384", "hmac-sha2-512"},
	}
	return map[string]sshLists{"10.1": old, "10.2": old, "11.0": recent, "11.1": recent, "11.2": recent, "12.1": recent, "12.2": recent}
}()

type sshLists struct{ ciphers, kex, macs []string }

// sshDefault is the default for one of the lists. PAN-OS 9.1 and earlier have no
// SSH service profiles, but other settings, which are not read.
func (x *extractor) sshDefault(list func(sshLists) []string) fallback {
	if d, ok := sshDefaults[x.cfg.Branch()]; ok {
		return fallback{list(d), docSSHSupported}
	}
	const all = "every algorithm that the release supports, "
	switch {
	case !x.release.known:
		return fallback{source: all + "but the file does not say its release"}
	case x.release.before(10, 0):
		return fallback{source: "before PAN-OS 10.0, SSH has settings that cbom-netscan does not read"}
	}
	return fallback{source: all + "but cbom-netscan has no list for this release"}
}
