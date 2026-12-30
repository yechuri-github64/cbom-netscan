// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package global

import (
	"regexp"

	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/extract/internal/field"
)

// Option tokens below are the exact CLI spellings, verified against the
// FortiOS 7.4.12, 7.6.7, and 8.0.0 CLI reference (research notes §3.1-3.2).

var tlsVersions = map[string]string{
	"tlsv1-1": "1.1",
	"tlsv1-2": "1.2",
	"tlsv1-3": "1.3",
}

var tls13Suites = set(
	"TLS-AES-128-GCM-SHA256", "TLS-AES-256-GCM-SHA384", "TLS-CHACHA20-POLY1305-SHA256",
	"TLS-AES-128-CCM-SHA256", "TLS-AES-128-CCM-8-SHA256",
)

var bannedCiphers = set(
	"RSA", "DHE", "ECDHE", "DSS", "ECDSA", "AES", "AESGCM", "CAMELLIA", "3DES",
	"SHA1", "SHA256", "SHA384", "STATIC", "CHACHA20", "ARIA", "AESCCM",
)

var enableDisable = set("enable", "disable")

// The SSH tables name the algorithm of each token (package algo defines them).
// Ciphers and MACs get the name the IPsec extractor uses for the same
// algorithm, so a backup using AES-256-GCM in both SSH and IPsec yields one
// component. The SSH token itself is kept on the SSH protocol component
// (<field>:value).
//
// chacha20-poly1305@openssh.com is OpenSSH's own construction, not the RFC 8439
// AEAD that IPsec uses, so it has a name of its own. rijndael-cbc@lysator.liu.se
// is OpenSSH's alias for aes256-cbc. The -etm variants change how the MAC is
// applied, not the MAC algorithm.
var sshEnc = map[string]string{
	"chacha20-poly1305@openssh.com": "ChaCha20-Poly1305 (OpenSSH)",
	"aes128-ctr":                    "AES-128-CTR",
	"aes192-ctr":                    "AES-192-CTR",
	"aes256-ctr":                    "AES-256-CTR",
	"arcfour256":                    "RC4-256-drop1536",
	"arcfour128":                    "RC4-128-drop1536",
	"arcfour":                       "RC4",
	"aes128-cbc":                    "AES-128-CBC",
	"aes192-cbc":                    "AES-192-CBC",
	"aes256-cbc":                    "AES-256-CBC",
	"3des-cbc":                      "3DES-CBC",
	"blowfish-cbc":                  "Blowfish-CBC",
	"cast128-cbc":                   "CAST-128-CBC",
	"rijndael-cbc@lysator.liu.se":   "AES-256-CBC",
	"aes128-gcm@openssh.com":        "AES-128-GCM",
	"aes256-gcm@openssh.com":        "AES-256-GCM",
}

var sshMac = map[string]string{
	"hmac-md5":                       "HMAC-MD5",
	"hmac-md5-etm@openssh.com":       "HMAC-MD5",
	"hmac-md5-96":                    "HMAC-MD5-96",
	"hmac-md5-96-etm@openssh.com":    "HMAC-MD5-96",
	"hmac-sha1":                      "HMAC-SHA1",
	"hmac-sha1-etm@openssh.com":      "HMAC-SHA1",
	"hmac-sha2-256":                  "HMAC-SHA256",
	"hmac-sha2-256-etm@openssh.com":  "HMAC-SHA256",
	"hmac-sha2-512":                  "HMAC-SHA512",
	"hmac-sha2-512-etm@openssh.com":  "HMAC-SHA512",
	"hmac-ripemd160":                 "HMAC-RIPEMD160",
	"hmac-ripemd160@openssh.com":     "HMAC-RIPEMD160",
	"hmac-ripemd160-etm@openssh.com": "HMAC-RIPEMD160",
	"umac-64@openssh.com":            "UMAC-64",
	"umac-64-etm@openssh.com":        "UMAC-64",
	"umac-128@openssh.com":           "UMAC-128",
	"umac-128-etm@openssh.com":       "UMAC-128",
}

// Key exchange methods and host-key algorithms keep their SSH names (package
// algo says why). mlkem768x25519-sha256 is a hybrid of ML-KEM-768 and X25519.
var (
	sshKex = itself(
		"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group14-sha256",
		"diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
		"diffie-hellman-group-exchange-sha1", "diffie-hellman-group-exchange-sha256",
		"curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
		"mlkem768x25519-sha256",
	)
	sshHsk = itself(
		"ssh-rsa", "ecdsa-sha2-nistp521", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp256",
		"rsa-sha2-256", "rsa-sha2-512", "ssh-ed25519",
	)
)

// itself maps tokens that are their algorithm's name.
func itself(tokens ...string) map[string]string {
	m := make(map[string]string, len(tokens))
	for _, t := range tokens {
		m[t] = t
	}
	return m
}

var (
	specTLSVersions = field.Spec{Known: keys(tlsVersions)}
	specTLS13Suites = field.Spec{Known: tls13Suites, Pattern: regexp.MustCompile(`^TLS-[A-Z0-9-]{1,60}$`)}
	specBanned      = field.Spec{Known: bannedCiphers, Pattern: regexp.MustCompile(`^[A-Z0-9]{1,16}$`)}
	specEnableDis   = field.Spec{Known: enableDisable}
	specCertName    = field.Spec{Pattern: regexp.MustCompile(`^[A-Za-z0-9 _.@-]{1,35}$`), Freeform: true}
	sshTokenRE      = regexp.MustCompile(`^[a-z0-9][a-z0-9@._-]{0,63}$`)
)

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

// strongCryptoAllowed lists, per field, what stays enabled when strong-crypto
// is enable (research notes §3.1a, AG "FortiGate encryption algorithm cipher
// suites"). Anything else configured gets a strong-crypto-may-restrict marker.
// mlkem768x25519-sha256 is kept: the 8.0.1 CLI default includes it although
// the AG table omits it (research notes §9).
var strongCryptoAllowed = map[string]map[string]bool{
	"ssh-enc-algo": set("aes256-gcm@openssh.com", "aes256-ctr"),
	"ssh-kex-algo": set("diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
		"diffie-hellman-group-exchange-sha256", "curve25519-sha256@libssh.org",
		"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "mlkem768x25519-sha256"),
	"ssh-mac-algo": set("hmac-sha2-256", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512", "hmac-sha2-512-etm@openssh.com"),
	"ssh-hsk-algo": set("ecdsa-sha2-nistp521", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp256", "rsa-sha2-256", "rsa-sha2-512", "ssh-ed25519"),
}

// strongCryptoDisabledTLS13 are the admin HTTPS TLS 1.3 suites the AG marks
// "Disabled if strong-crypto enabled" (research notes §3.1a).
var strongCryptoDisabledTLS13 = []string{"TLS-AES-128-CCM-SHA256", "TLS-AES-128-CCM-8-SHA256"}

const strongCryptoReason = "strong-crypto is enable, which disables this per the FortiOS Administration Guide; the CBOM shows the configured set, not the effective one (research notes §3.1a, §8.12)"
