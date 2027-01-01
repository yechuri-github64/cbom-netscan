// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package extract

import "maps"

// The options of the crypto profiles (research notes §2), with the algorithm
// that each stands for. Files of older releases write aes128 for aes-128-cbc.

var cbcCiphers = options{
	"des":         "DES-CBC",
	"3des":        "3DES-CBC",
	"aes-128-cbc": "AES-128-CBC", "aes128": "AES-128-CBC",
	"aes-192-cbc": "AES-192-CBC", "aes192": "AES-192-CBC",
	"aes-256-cbc": "AES-256-CBC", "aes256": "AES-256-CBC",
}

var ikeCiphers = with(cbcCiphers, options{
	"aes-128-gcm": "AES-128-GCM",
	"aes-256-gcm": "AES-256-GCM",
})

var espCiphers = with(ikeCiphers, options{
	"aes-128-ccm": "AES-128-CCM",
	"null":        "NULL",
})

// macs are the hashes of a profile as integrity algorithms. In IKE, a hash is
// also the pseudorandom function (prfs).
var macs = options{
	"md5":    "HMAC-MD5",
	"sha1":   "HMAC-SHA1",
	"sha256": "HMAC-SHA256",
	"sha384": "HMAC-SHA384",
	"sha512": "HMAC-SHA512",
}

var prfs = options{
	"md5":    "PRF-HMAC-MD5",
	"sha1":   "PRF-HMAC-SHA1",
	"sha256": "PRF-HMAC-SHA256",
	"sha384": "PRF-HMAC-SHA384",
	"sha512": "PRF-HMAC-SHA512",
}

// nonAuth is the hash option of an IKE profile that goes with AES-GCM, and
// noAuth the option of an IPsec profile for no integrity algorithm.
const (
	nonAuth = "non-auth"
	noAuth  = "none"
)

// ikev2Groups are the DH groups that an IKE gateway has with IKEv2 only
// (research notes §2.2). IPsec profiles have them without that condition.
var ikev2Groups = map[string]bool{"group15": true, "group16": true, "group21": true}

// groupHash is the hash that PAN-OS takes for the pseudorandom function when
// the hash option is non-auth. It is not documented for group21.
var groupHash = map[string]string{
	"group1": "sha256", "group2": "sha256", "group5": "sha256", "group14": "sha256", "group15": "sha256", "group16": "sha256",
	"group19": "sha256", "group20": "sha384",
}

var (
	ikeHashes = with(macs, of(nonAuth))
	espHashes = with(macs, of(noAuth))
)

// noPFS is the DH group option of an IPsec profile for no key exchange of its
// own; skipped is the option of an additional round that may be left out.
const (
	noPFS   = "no-pfs"
	skipped = "none"
)

// dhGroups are named by algorithm, not by number, so that a group that TLS or
// SSH also uses is one component. The numbers are IANA's (transformIDs).
var dhGroups = options{
	"group1":  "MODP-768",
	"group2":  "MODP-1024",
	"group5":  "MODP-1536",
	"group14": "MODP-2048",
	"group15": "MODP-3072",
	"group16": "MODP-4096",
	"group19": "ECP-256",
	"group20": "ECP-384",
	"group21": "ECP-521",
}

// kems are the post-quantum key exchanges. PAN-OS 11.2 has all but ML-KEM,
// 12.1 also has ML-KEM.
var kems = options{
	"ml-kem-512": "ML-KEM-512", "ml-kem-768": "ML-KEM-768", "ml-kem-1024": "ML-KEM-1024",
	"kyber-512": "KYBER-512", "kyber-768": "KYBER-768", "kyber-1024": "KYBER-1024",
	"bike-L1": "BIKE-L1", "bike-L3": "BIKE-L3", "bike-L5": "BIKE-L5",
	"hqc-128": "HQC-128", "hqc-192": "HQC-192", "hqc-256": "HQC-256",
	"frodokem-640-aes": "FrodoKEM-640-AES", "frodokem-640-shake": "FrodoKEM-640-SHAKE",
	"frodokem-976-aes": "FrodoKEM-976-AES", "frodokem-976-shake": "FrodoKEM-976-SHAKE",
	"frodokem-1344-aes": "FrodoKEM-1344-AES", "frodokem-1344-shake": "FrodoKEM-1344-SHAKE",
	"classic-mceliece-348864": "Classic-McEliece-348864", "classic-mceliece-348864f": "Classic-McEliece-348864f",
	"classic-mceliece-460896": "Classic-McEliece-460896", "classic-mceliece-460896f": "Classic-McEliece-460896f",
	"classic-mceliece-6688128": "Classic-McEliece-6688128", "classic-mceliece-6688128f": "Classic-McEliece-6688128f",
	"classic-mceliece-6960119": "Classic-McEliece-6960119", "classic-mceliece-6960119f": "Classic-McEliece-6960119f",
	"classic-mceliece-8192128": "Classic-McEliece-8192128", "classic-mceliece-8192128f": "Classic-McEliece-8192128f",
	"ntruprime-sntrup761": "sntrup761",
}

var (
	keyExchanges = with(dhGroups, kems)
	pfsGroups    = with(keyExchanges, of(noPFS))
	roundOptions = with(keyExchanges, of(skipped))
)

// transformIDs are the numbers of the IANA registry "Transform Type 4 - Key
// Exchange Method Transform IDs". PAN-OS does not document the numbers it uses
// for the other post-quantum key exchanges, which have none there.
var transformIDs = map[string]string{
	"MODP-768": "1", "MODP-1024": "2", "MODP-1536": "5", "MODP-2048": "14", "MODP-3072": "15", "MODP-4096": "16",
	"ECP-256": "19", "ECP-384": "20", "ECP-521": "21",
	"ML-KEM-512": "35", "ML-KEM-768": "36", "ML-KEM-1024": "37",
}

// The versions of a TLS service profile, oldest first; newest is the option of
// max-version for the newest one that the release has.
var tlsVersions = []string{"tls1-0", "tls1-1", "tls1-2", "tls1-3"}

const newest = "max"

var versionNames = map[string]string{"tls1-0": "1.0", "tls1-1": "1.1", "tls1-2": "1.2", "tls1-3": "1.3"}

// The settings of a TLS service profile for the key exchange, yes or no.
const (
	keyxchgRSA   = "keyxchg-algo-rsa"
	keyxchgDHE   = "keyxchg-algo-dhe"
	keyxchgECDHE = "keyxchg-algo-ecdhe"
)

// tlsGroups are the settings below post-quantum-cryptography, one for each
// group, that are yes or no.
var tlsGroups = options{
	"keyxchg-algo-mlkem512": "ML-KEM-512", "keyxchg-algo-mlkem768": "ML-KEM-768", "keyxchg-algo-mlkem1024": "ML-KEM-1024",
	"keyxchg-algo-x25519-mlkem512": "X25519MLKEM512", "keyxchg-algo-p256-mlkem512": "SecP256r1MLKEM512",
	"keyxchg-algo-x25519-mlkem768": "X25519MLKEM768", "keyxchg-algo-p256-mlkem768": "SecP256r1MLKEM768",
	"keyxchg-algo-x448-mlkem768": "X448MLKEM768", "keyxchg-algo-p384-mlkem768": "SecP384r1MLKEM768",
	"keyxchg-algo-p384-mlkem1024": "SecP384r1MLKEM1024", "keyxchg-algo-p521-mlkem1024": "SecP521r1MLKEM1024",
	"keyxchg-algo-kyber512": "KYBER-512", "keyxchg-algo-kyber768": "KYBER-768", "keyxchg-algo-kyber1024": "KYBER-1024",
	"keyxchg-algo-x25519-kyber512": "X25519Kyber512", "keyxchg-algo-p256-kyber512": "SecP256r1Kyber512",
	"keyxchg-algo-x25519-kyber768": "X25519Kyber768", "keyxchg-algo-p256-kyber768": "SecP256r1Kyber768",
	"keyxchg-algo-x448-kyber768": "X448Kyber768", "keyxchg-algo-p384-kyber768": "SecP384r1Kyber768",
	"keyxchg-algo-p521-kyber1024": "SecP521r1Kyber1024",
}

// tlsAlgorithm is a setting of a TLS service profile, yes or no, for an
// algorithm of its cipher suites, with the TLS versions that can use it.
type tlsAlgorithm struct {
	setting, algorithm string
	from, to           string
}

var tlsAlgorithms = []tlsAlgorithm{
	{"enc-algo-3des", "3DES-CBC", "tls1-0", "tls1-2"},
	{"enc-algo-rc4", "RC4", "tls1-0", "tls1-2"},
	{"enc-algo-aes-128-cbc", "AES-128-CBC", "tls1-0", "tls1-2"},
	{"enc-algo-aes-256-cbc", "AES-256-CBC", "tls1-0", "tls1-2"},
	{"enc-algo-aes-128-gcm", "AES-128-GCM", "tls1-2", "tls1-3"},
	{"enc-algo-aes-256-gcm", "AES-256-GCM", "tls1-2", "tls1-3"},
	{"enc-algo-aes-chacha20-poly1305", "ChaCha20-Poly1305", "tls1-2", "tls1-3"},
	{"auth-algo-sha1", "HMAC-SHA1", "tls1-0", "tls1-2"},
	{"auth-algo-sha256", "HMAC-SHA256", "tls1-2", "tls1-2"},
	{"auth-algo-sha384", "HMAC-SHA384", "tls1-2", "tls1-2"},
}

// The options of an SSH service profile.
var (
	sshCiphers = options{
		"aes128-cbc": "AES-128-CBC", "aes192-cbc": "AES-192-CBC", "aes256-cbc": "AES-256-CBC",
		"aes128-ctr": "AES-128-CTR", "aes192-ctr": "AES-192-CTR", "aes256-ctr": "AES-256-CTR",
		"aes128-gcm": "AES-128-GCM", "aes256-gcm": "AES-256-GCM",
		"chacha20-poly1305": "ChaCha20-Poly1305 (OpenSSH)",
	}
	sshKex = options{
		"diffie-hellman-group14-sha1":          "diffie-hellman-group14-sha1",
		"diffie-hellman-group14-sha256":        "diffie-hellman-group14-sha256",
		"diffie-hellman-group14-sha384":        "diffie-hellman-group14-sha384",
		"diffie-hellman-group16-sha512":        "diffie-hellman-group16-sha512",
		"diffie-hellman-group-exchange-sha256": "diffie-hellman-group-exchange-sha256",
		"ecdh-sha2-nistp256":                   "ecdh-sha2-nistp256",
		"ecdh-sha2-nistp384":                   "ecdh-sha2-nistp384",
		"ecdh-sha2-nistp521":                   "ecdh-sha2-nistp521",
		"curve25519-sha256":                    "curve25519-sha256",
	}
	sshMACs = options{
		"hmac-sha1": "HMAC-SHA1", "hmac-sha2-256": "HMAC-SHA256", "hmac-sha2-384": "HMAC-SHA384", "hmac-sha2-512": "HMAC-SHA512",
		"umac-64": "UMAC-64", "umac-128": "UMAC-128",
	}
)

// hostKey is an option of default-hostkey key-type: a type and a size. For RSA,
// it is the size of the key only, and names no signature algorithm.
type hostKey struct {
	kind, size string
	algorithm  string // of an ECDSA key
	rsa        int    // the bits of an RSA key
}

func (k hostKey) option() string { return k.kind + " " + k.size }

// hostKeyTypes are the options. "all" stands for every one of them.
var hostKeyTypes = []hostKey{
	{kind: "ECDSA", size: "256", algorithm: "ecdsa-sha2-nistp256"},
	{kind: "ECDSA", size: "384", algorithm: "ecdsa-sha2-nistp384"},
	{kind: "ECDSA", size: "521", algorithm: "ecdsa-sha2-nistp521"},
	{kind: "RSA", size: "2048", rsa: 2048},
	{kind: "RSA", size: "3072", rsa: 3072},
	{kind: "RSA", size: "4096", rsa: 4096},
}

// hostKeyType returns the documented option with this text, or nil.
func hostKeyType(option string) *hostKey {
	for i := range hostKeyTypes {
		if hostKeyTypes[i].option() == option {
			return &hostKeyTypes[i]
		}
	}
	return nil
}

// with returns the options of all sets.
func with(sets ...options) options {
	out := options{}
	for _, s := range sets {
		maps.Copy(out, s)
	}
	return out
}
