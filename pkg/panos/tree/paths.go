// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package tree

import (
	"fmt"
	"slices"
	"strings"
)

// The names of the elements that hold a table's entries and a list's values.
const (
	entry  = "entry"
	member = "member"
)

// kept lists the paths the reader keeps, below <config>. Element names are
// those of the PAN-OS command hierarchy (docs/panos-parser-research.md §2).
//
//   - {a,b}  stands for either name, also inside a name: ake-{1,2}
//   - *      stands for the entries of a table
//   - +      stands for any element
//   - !      ends the path of a secret: only its form is kept
//   - ?      ends a path of which only the presence is kept, not the content
//
// What is not listed is dropped while reading, and never stored.
var kept = slices.Concat(
	under("devices/*/network/ike/",
		"gateway/*/disabled",
		"gateway/*/authentication/pre-shared-key/key!",
		"gateway/*/authentication/certificate/local-certificate/name",
		"gateway/*/authentication/certificate/certificate-profile",
		"gateway/*/protocol/version",
		"gateway/*/protocol/ikev1/{exchange-mode,ike-crypto-profile}",
		"gateway/*/protocol/ikev2/ike-crypto-profile",
		"gateway/*/protocol/ikev2/pq-ppk/{enabled,negotiation-mode}",
		"gateway/*/protocol/ikev2/pq-ppk/keys/*/enabled",
		"gateway/*/protocol/ikev2/pq-ppk/keys/*/key!",
		"gateway/*/protocol/ikev2/pq-kem/{enable,negotiation-mode,block-vulnerable-cipher}",
		"gateway/*/protocol/ikev2/pq-qkd/enable",
		"crypto-profiles/ike-crypto-profiles/*/{encryption,hash,dh-group}/member",
		"crypto-profiles/ike-crypto-profiles/*/ake/enabled",
		"crypto-profiles/ike-crypto-profiles/*/ake/ake-{1,2,3,4,5,6,7}/member",
		"crypto-profiles/ipsec-crypto-profiles/*/{esp/encryption,esp/authentication,ah/authentication}/member",
		"crypto-profiles/ipsec-crypto-profiles/*/{dh-group,ake/ake-{1,2,3,4,5,6,7}}",
	),
	under("devices/*/network/tunnel/ipsec/*/",
		"disabled",
		"auto-key/ike-gateway/*",
		"auto-key/ipsec-crypto-profile",
	),
	// Whether the firewall has the management services at all.
	under("devices/*/",
		"deviceconfig/system/service/{disable-https,disable-ssh}",
		"network/profiles/interface-management-profile/*/{https,ssh}",
	),
	under("devices/*/deviceconfig/system/",
		"{ssl-tls-service-profile,tls-mode,certificate}",
		"ssh/mgmt/server-profile",
		"ssh/profiles/mgmt-profiles/server-profiles/*/{ciphers,kex,mac}/member",
		"ssh/profiles/mgmt-profiles/server-profiles/*/default-hostkey/key-type/+",
		// What manages the firewall. The older releases have the names of the
		// servers directly here, and cloud-service need not hold anything.
		"{panorama-server,panorama-server-2,panorama/local-panorama/panorama-server,panorama/local-panorama/panorama-server-2}?",
		"panorama/cloud-service",
	),
	under("devices/*/vsys/*/",
		"captive-portal/{enable-captive-portal,ssl-tls-service-profile}",
		"global-protect/global-protect-gateway/*/ssl-tls-service-profile",
		"global-protect/global-protect-portal/*/portal-config/ssl-tls-service-profile",
	),
	under("{shared,devices/*/vsys/*}/",
		"certificate/*/public-key",
		"certificate/*/private-key!",
		"certificate-profile/*/CA/*",
		"ssl-tls-service-profile/*/certificate",
		"ssl-tls-service-profile/*/protocol-settings/{min-version,max-version}",
		"ssl-tls-service-profile/*/protocol-settings/keyxchg-algo-{rsa,dhe,ecdhe}",
		"ssl-tls-service-profile/*/protocol-settings/enc-algo-{3des,rc4,aes-128-cbc,aes-256-cbc,aes-128-gcm,aes-256-gcm,aes-chacha20-poly1305}",
		"ssl-tls-service-profile/*/protocol-settings/auth-algo-{sha1,sha256,sha384}",
		"ssl-tls-service-profile/*/protocol-settings/post-quantum-cryptography/+",
	),
	presenceOnly(slices.Concat(NotRead, NotReadSettings)),
)

// Section is a part of a configuration that uses cryptography.
type Section struct {
	Name  string // how a report names it: its path in the command hierarchy
	Paths []string
}

// OldSSH are the settings for SSH that PAN-OS had before the service profiles of
// 10.0 (docs/panos-parser-research.md §2.7).
var OldSSH = Section{"deviceconfig system ssh (before PAN-OS 10.0)", []string{"devices/*/deviceconfig/system/ssh/{ciphers,mac,kex,default-hostkey}"}}

// NotRead are the parts whose certificates, keys or protocols no extractor
// reads yet, so they are missing from the inventory. The reader keeps only
// whether the file has them, and a file that does gets a warning.
var NotRead = []Section{
	{"network tunnel ipsec manual-key", []string{"devices/*/network/tunnel/ipsec/*/manual-key"}},
	{"network tunnel ipsec global-protect-satellite", []string{"devices/*/network/tunnel/ipsec/*/global-protect-satellite"}},
	{"network tunnel global-protect-gateway", []string{"devices/*/network/tunnel/global-protect-gateway/*"}},
	{"network tunnel global-protect-site-to-site", []string{"devices/*/network/tunnel/global-protect-site-to-site/*"}},
	{"network macsec", []string{"devices/*/network/macsec/{pre-shared-key-profiles,crypto-profiles,interfaces}/*"}},
	{"network virtual-router protocol ospfv3 auth-profile", []string{"devices/*/network/virtual-router/*/protocol/ospfv3/auth-profile/*"}}, // ESP or AH
	{"network routing-profile ospfv3 auth-profile", []string{"devices/*/network/routing-profile/ospfv3/auth-profile/*"}},
	{"cluster inter-firewall-link macsec", []string{"devices/*/{cluster/*,deviceconfig/cluster}/inter-firewall-link/*/macsec"}},
	{"deviceconfig system management-tunnel", []string{"devices/*/deviceconfig/system/management-tunnel"}},
	{"deviceconfig system ssh ha", []string{"devices/*/deviceconfig/system/ssh/{ha,profiles/ha-profiles}"}},
	OldSSH,
	{"deviceconfig setting quantum qkd", []string{"devices/*/deviceconfig/setting/quantum/qkd"}},
	{"deviceconfig setting conn-pool-settings", []string{"devices/*/deviceconfig/setting/conn-pool-settings/conn-pool/*/{tls-settings,pqc-settings}"}},
	{"deviceconfig high-availability interface ha1 encryption", []string{"devices/*/deviceconfig/high-availability/interface/ha1/encryption"}},
	{"deviceconfig high-availability peer encryption", []string{"devices/*/deviceconfig/high-availability/peer/encryption"}},
	{"profiles decryption", []string{"{shared,devices/*/vsys/*}/profiles/decryption/*"}},
	{"scep", []string{"{shared,devices/*/vsys/*}/scep/*"}},
	{"certificate-management-protocol", []string{"{shared,devices/*/vsys/*}/certificate-management-protocol/*"}},
	{"global-protect clientless-vpn", []string{"devices/*/vsys/*/global-protect/global-protect-portal/*/clientless-vpn"}},
}

// NotReadSettings are settings that use cryptography or hold a key, but set up no
// VPN and no TLS or SSH server of the firewall. They are listed without a
// warning.
var NotReadSettings = []Section{
	{"deviceconfig setting management api key certificate", []string{"devices/*/deviceconfig/setting/management/api/key/certificate"}},
	{"deviceconfig setting management secure-conn-client", []string{"devices/*/deviceconfig/setting/management/secure-conn-client"}},
	{"deviceconfig setting management secure-conn-server", []string{"devices/*/deviceconfig/setting/management/secure-conn-server"}},
	{"deviceconfig setting ssl-decrypt", []string{"devices/*/deviceconfig/setting/ssl-decrypt"}},
	{"deviceconfig setting wildfire private-cloud-secure-conn-client", []string{"devices/*/deviceconfig/setting/wildfire/private-cloud-secure-conn-client"}},
	{"deviceconfig system certificate-profile", []string{"devices/*/deviceconfig/system/certificate-profile"}},
	{"deviceconfig system dns-setting servers encrypted-dns", []string{"devices/*/deviceconfig/system/dns-setting/servers/encrypted-dns"}},
	{"deviceconfig system hsm-settings", []string{"devices/*/deviceconfig/system/hsm-settings/provider/{safenet-network,ncipher-nshield-connect,ciphertrust-manager,aws-cloudhsm}"}},
	{"deviceconfig system ntp-servers", []string{"devices/*/deviceconfig/system/ntp-servers/{primary-ntp-server,secondary-ntp-server}/authentication-type/symmetric-key"}},
	{"deviceconfig system snmp-setting", []string{"devices/*/deviceconfig/system/snmp-setting/access-setting/version/v3"}},
	{"deviceconfig system syslog-certificate", []string{"devices/*/deviceconfig/system/syslog-certificate"}},
	{"global-protect authentication-override", []string{
		"devices/*/vsys/*/global-protect/global-protect-portal/*/client-config/configs/*/authentication-override/cookie-encrypt-decrypt-cert",
		"devices/*/vsys/*/global-protect/global-protect-gateway/*/remote-user-tunnel-configs/*/authentication-override/cookie-encrypt-decrypt-cert"}},
	{"log-settings", []string{"{shared,devices/*/vsys/*}/log-settings/{syslog,http,email,snmptrap}/*"}},
	{"mgt-config users public-key", []string{"mgt-config/users/*/public-key"}},
	{"network dns-proxy encrypted-dns", []string{"devices/*/{network,vsys/*}/dns-proxy/*/encrypted-dns"}},
	{"network routing-profile auth-profile", []string{"devices/*/network/routing-profile/{bgp,ospf,rip}/auth-profile/*", "devices/*/network/routing-profile/multicast/msdp-auth-profile/*"}},
	{"network virtual-router protocol auth-profile", []string{"devices/*/network/virtual-router/*/protocol/{bgp,ospf,rip}/auth-profile/*"}},
	{"ocsp-responder", []string{"{shared,devices/*/vsys/*}/ocsp-responder/*"}},
	{"server-profile", []string{"{shared,devices/*/vsys/*}/server-profile/{ldap,radius,saml-idp,tacplus,kerberos}/*"}},
	{"ssl-decrypt", []string{"{shared,devices/*/vsys/*,devices/*/vsys/*/setting}/ssl-decrypt"}},
	{"url-admin-override", []string{"devices/*/vsys/*/url-admin-override/ssl-tls-service-profile"}},
	{"user-id-ssl-auth", []string{"devices/*/vsys/*/user-id-ssl-auth"}},
}

// panorama are tables that only a Panorama management server has.
var panorama = []string{
	"devices/*/device-group/*", "devices/*/template/*", "devices/*/template-stack/*",
}

func under(base string, paths ...string) []string {
	out := make([]string, len(paths))
	for i, p := range paths {
		out[i] = base + p
	}
	return out
}

func presenceOnly(parts []Section) []string {
	var out []string
	for _, s := range parts {
		out = append(out, s.Paths...)
	}
	out = append(out, panorama...)
	for i := range out {
		out[i] += "?"
	}
	return out
}

// Has reports whether the file has any element of s.
func (c *Config) Has(s Section) bool {
	for _, pattern := range s.Paths {
		if slices.ContainsFunc(expand(pattern), func(path string) bool { return has(c.Root, path) }) {
			return true
		}
	}
	return false
}

// keep says what is kept of an element.
type keep int

const (
	keepGroup    keep = iota // the elements below it
	keepText                 // its text
	keepSecret               // the form of its text
	keepPresence             // that it is there and not empty
)

// rule says what is kept of an element and which elements below it are kept.
type rule struct {
	keep keep
	sub  map[string]*rule // by element name; "+" for any
}

func (r *rule) below(name string) *rule {
	if s := r.sub[name]; s != nil {
		return s
	}
	return r.sub["+"]
}

func (r *rule) isList() bool { return r.sub[member] != nil }

// rules is kept as a tree, which the reader walks along with the file.
var rules = func() *rule {
	root := &rule{sub: map[string]*rule{}}
	for _, pattern := range kept {
		for _, path := range expand(pattern) {
			root.add(path)
		}
	}
	return root
}()

func (r *rule) add(path string) {
	k := keepText
	if p, ok := strings.CutSuffix(path, "!"); ok {
		path, k = p, keepSecret
	} else if p, ok := strings.CutSuffix(path, "?"); ok {
		path, k = p, keepPresence
	}
	names := strings.Split(path, "/")
	for i, name := range names {
		if name == "*" {
			name = entry
		}
		s := r.sub[name]
		if s == nil {
			s = &rule{sub: map[string]*rule{}}
			r.sub[name] = s
		}
		r = s
		if i == len(names)-1 && r.keep == keepGroup {
			r.keep = k
		}
	}
}

// expand resolves the {a,b} alternatives of a path.
func expand(pattern string) []string {
	open := strings.IndexByte(pattern, '{')
	if open < 0 {
		return []string{pattern}
	}
	var alternatives []string
	depth, start := 0, open+1
	for i := open; i < len(pattern); i++ {
		switch pattern[i] {
		case '{':
			depth++
		case ',':
			if depth == 1 {
				alternatives = append(alternatives, pattern[start:i])
				start = i + 1
			}
		case '}':
			if depth--; depth > 0 {
				continue
			}
			alternatives = append(alternatives, pattern[start:i])
			var out []string
			for _, a := range alternatives {
				out = append(out, expand(pattern[:open]+a+pattern[i+1:])...)
			}
			return out
		}
	}
	panic(fmt.Sprintf("path %q has a brace that is not closed", pattern))
}
