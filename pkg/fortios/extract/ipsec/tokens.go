// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package ipsec

import (
	"regexp"
	"strconv"

	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/extract/internal/field"
)

// Option sets come from research notes §3.3-3.4 and the CLI HTML pages
// recorded there. The phase1 proposal list is the research notes' set
// notation expanded; the phase2 list is the verified 7.6.7 list plus the
// 8.0.1-only sm4-sm3.

var (
	p1Ciphers = []string{"des", "3des", "aes128", "aes192", "aes256", "aria128", "aria192", "aria256", "seed"}
	p1Hashes  = []string{"md5", "sha1", "sha256", "sha384", "sha512"}
	aeads     = []string{"aes128gcm", "aes256gcm", "chacha20poly1305"}
	prfs      = []string{"prfsha1", "prfsha256", "prfsha384", "prfsha512"}

	p2Ciphers = []string{"des", "3des", "aes128", "aes192", "aes256", "aria128", "aria192", "aria256", "seed"}
	p2Hashes  = []string{"null", "md5", "sha1", "sha256", "sha384", "sha512"}
)

func phase1Proposals() map[string]bool {
	m := map[string]bool{"sm4-sm3": true}
	for _, c := range p1Ciphers {
		for _, h := range p1Hashes {
			m[c+"-"+h] = true
		}
	}
	for _, a := range aeads {
		for _, p := range prfs {
			m[a+"-"+p] = true
		}
	}
	return m
}

func phase2Proposals() map[string]bool {
	m := map[string]bool{"sm4-sm3": true}
	for _, h := range p2Hashes {
		if h != "null" {
			m["null-"+h] = true // there is no null-null
		}
	}
	for _, c := range p2Ciphers {
		for _, h := range p2Hashes {
			m[c+"-"+h] = true
		}
	}
	for _, a := range aeads {
		m[a] = true
	}
	return m
}

var (
	proposalRE = regexp.MustCompile(`^[a-z0-9]{2,24}(-[a-z0-9]{2,12})?$`)

	specIKEVersion = field.Spec{Known: set("1", "2")}
	specIKEMode    = field.Spec{Known: set("main", "aggressive")}
	specP1Proposal = field.Spec{Known: phase1Proposals(), Pattern: proposalRE}
	specP2Proposal = field.Spec{Known: phase2Proposals(), Pattern: proposalRE}
	specDHGroup    = field.Spec{Known: keys(dhGroups), Pattern: regexp.MustCompile(`^[0-9]{1,4}$`)}
	specAuth       = field.Spec{Known: set("psk", "signature")}
	specPPK        = field.Spec{Known: set("disable", "allow", "require")}
	specSigHash    = field.Spec{Known: set("sha1", "sha2-256", "sha2-384", "sha2-512", "identity")}
	specPFS        = field.Spec{Known: set("enable", "disable")}
	specAddke      = field.Spec{Known: addkeKnown(), Pattern: regexp.MustCompile(`^[a-z0-9-]{1,20}$`)}
	specCertName   = field.Spec{Pattern: regexp.MustCompile(`^[A-Za-z0-9 _.@-]{1,79}$`), Freeform: true}
)

// ciphers names the algorithm of each proposal cipher (package algo defines
// them). The non-AEAD ciphers are CBC, as in every FortiOS proposal that pairs
// a cipher with a separate hash: SEED-CBC is RFC 4196's IPsec SEED, and ARIA
// and SM4 (sm4-sm3, 8.0.1) are taken to be CBC the same way, since FortiOS
// documents only the token ("aria128", "sm4"), not the mode.
var ciphers = map[string]string{
	"des":              "DES-CBC",
	"3des":             "3DES-CBC",
	"aes128":           "AES-128-CBC",
	"aes192":           "AES-192-CBC",
	"aes256":           "AES-256-CBC",
	"aria128":          "ARIA-128-CBC",
	"aria192":          "ARIA-192-CBC",
	"aria256":          "ARIA-256-CBC",
	"seed":             "SEED-CBC",
	"sm4":              "SM4-CBC",
	"aes128gcm":        "AES-128-GCM",
	"aes256gcm":        "AES-256-GCM",
	"chacha20poly1305": "ChaCha20-Poly1305",
	// Phase2-only: null-sha256 and similar. The name is distinct from
	// NULL-MAC below.
	"null": "NULL",
}

// modeProps mark the ciphers whose mode FortiOS does not state: the proposal
// token names only the cipher ("aria128", "sm4"), and CBC is inferred (see
// ciphers). SEED-CBC is not marked: RFC 4196 defines SEED in CBC mode for
// IPsec.
var modeProps = func() map[string]map[string]string {
	m := map[string]map[string]string{}
	for _, name := range []string{"ARIA-128-CBC", "ARIA-192-CBC", "ARIA-256-CBC", "SM4-CBC"} {
		m[name] = map[string]string{field.Prefix + "mode:source": "inferred"}
	}
	return m
}()

// hashes maps a proposal hash to its integrity (HMAC) and PRF algorithms.
// Research notes §7: integrity → mac; PRF → kdf (a mapping choice).
var hashes = map[string]struct{ integ, prf string }{
	"md5":    {"HMAC-MD5", "PRF-HMAC-MD5"},
	"sha1":   {"HMAC-SHA1", "PRF-HMAC-SHA1"},
	"sha256": {"HMAC-SHA256", "PRF-HMAC-SHA256"},
	"sha384": {"HMAC-SHA384", "PRF-HMAC-SHA384"},
	"sha512": {"HMAC-SHA512", "PRF-HMAC-SHA512"},
	"sm3":    {"HMAC-SM3", "PRF-HMAC-SM3"},
	// Phase2-only: aes256-null and similar. Integrity without a MAC; the PRF
	// name is never used (proposals skips phase1 tokens with a null half) but
	// must be non-empty so TestProposalsDecompose can require every hash side
	// to map.
	"null": {"NULL-MAC", "NULL-PRF"},
}

// DH groups are named by algorithm (MODP-2048, ECP-384, X25519), not by IKE
// group number, so a group that another protocol also uses is one component:
// the SSH hybrid key exchange's X25519 is IKE group 31. The tunnel's
// dhgrp:value property keeps the group numbers.
//
// dhGroups follows the IANA IKEv2 group registry as listed in research notes
// §3.3 (Fortinet's docs only say "DH Group N").
var dhGroups = map[string]string{
	"1":  "MODP-768",
	"2":  "MODP-1024",
	"5":  "MODP-1536",
	"14": "MODP-2048",
	"15": "MODP-3072",
	"16": "MODP-4096",
	"17": "MODP-6144",
	"18": "MODP-8192",
	"19": "ECP-256",
	"20": "ECP-384",
	"21": "ECP-521",
	"27": "brainpoolP224r1",
	"28": "brainpoolP256r1",
	"29": "brainpoolP384r1",
	"30": "brainpoolP512r1",
	"31": "X25519",
	"32": "X448",
}

// privateUseFrom is the first IKEv2 transform ID reserved for private use:
// RFC 7296 §3.3.2 reserves 1024-65535 "for private use among mutually
// consenting parties". FortiOS uses 1080-1094 for the Kyber, FrodoKEM, BIKE,
// and HQC key exchanges (research notes §3.3), so those IDs are FortiOS's own,
// not IANA assignments, and their components say so.
const privateUseFrom = 1024

// dhProps gives each DH group component its IKE transform ID (the group
// number), since the component is named by algorithm, not by number.
var dhProps = func() map[string]map[string]string {
	m := map[string]map[string]string{}
	for num, name := range dhGroups {
		m[name] = map[string]string{field.Prefix + "ike-transform-id": num}
	}
	return m
}()

// addkeAlgs maps both addke spellings (numeric up to 7.6.6, named from 7.6.7,
// research notes §3.3 and §8.2) to one algorithm.
// Built by a variable initializer, not init(), because specAddke depends
// on it and package variables are initialized before init functions run.
// addkeProps holds per-algorithm properties, keyed by component name: every
// KEM's IKE transform ID, plus a private-use flag for IDs of 1024 and above.
var addkeAlgs, addkeProps = buildAddke()

func buildAddke() (map[string]string, map[string]map[string]string) {
	m := map[string]string{}
	props := map[string]map[string]string{}
	for _, e := range []struct{ num, named, alg string }{
		{"35", "ml-kem-512", "ML-KEM-512"},
		{"36", "ml-kem-768", "ML-KEM-768"},
		{"37", "ml-kem-1024", "ML-KEM-1024"},
		{"1080", "kyber512", "KYBER-512"},
		{"1081", "kyber768", "KYBER-768"},
		{"1082", "kyber1024", "KYBER-1024"},
		{"1083", "frodo-l1", "FRODO-L1"},
		{"1084", "frodo-l3", "FRODO-L3"},
		{"1085", "frodo-l5", "FRODO-L5"},
		{"1089", "bike-l1", "BIKE-L1"},
		{"1090", "bike-l3", "BIKE-L3"},
		{"1091", "bike-l5", "BIKE-L5"},
		{"1092", "hqc128", "HQC-128"},
		{"1093", "hqc192", "HQC-192"},
		{"1094", "hqc256", "HQC-256"},
	} {
		props[e.alg] = map[string]string{field.Prefix + "ike-transform-id": e.num}
		if n, _ := strconv.Atoi(e.num); n >= privateUseFrom {
			props[e.alg][field.Prefix+"ike-transform-id:private-use"] = "true"
		}
		m[e.num] = e.alg
		m[e.named] = e.alg
	}
	return m, props
}

// addkeNone are the tokens that mean "no additional key exchange".
var addkeNone = set("0", "none")

func addkeKnown() map[string]bool {
	m := keys(addkeAlgs)
	for k := range addkeNone {
		m[k] = true
	}
	return m
}

func set(vals ...string) map[string]bool {
	m := make(map[string]bool, len(vals))
	for _, v := range vals {
		m[v] = true
	}
	return m
}

func keys[V any](m map[string]V) map[string]bool {
	out := make(map[string]bool, len(m))
	for k := range m {
		out[k] = true
	}
	return out
}
