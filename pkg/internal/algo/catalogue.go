// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package algo

import (
	"slices"

	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

// definition is what the catalogue says about one algorithm: the fields that
// Complete does not derive, and for a combiner the algorithms it combines.
type definition struct {
	alg   model.Algorithm
	parts []string
}

// Known reports whether the catalogue defines an algorithm of this name.
func Known(name string) bool {
	_, ok := catalogue[name]
	return ok
}

// Primitive is the CycloneDX primitive of a named algorithm, or "unknown" for
// a name the catalogue does not have.
func Primitive(name string) string {
	return lookup(name).alg.Primitive
}

// Parts names the algorithms a combiner combines, the post-quantum one first;
// it is empty for any other algorithm.
func Parts(name string) []string {
	return slices.Clone(lookup(name).parts)
}

// Component is a new component for a named algorithm. Its bom-ref follows from
// the name, so every place that uses the algorithm refers to one component. A
// name the catalogue does not have gives a component of unknown kind.
//
// The caller adds the evidence, and for a combiner a dependency on the
// components of its Parts.
func Component(name string) *model.Asset {
	return component(name, lookup(name).alg)
}

// Unrecognised is a new component for a token that is kept but not known. It
// is of unknown kind even when an algorithm of another kind has that name.
func Unrecognised(name string) *model.Asset {
	return component(name, model.Algorithm{Primitive: "unknown"})
}

func component(name string, alg model.Algorithm) *model.Asset {
	Complete(name, &alg)
	return &model.Asset{
		ID:         model.BOMRef(model.AssetTypeAlgorithm, name),
		Type:       model.AssetTypeAlgorithm,
		Name:       name,
		OID:        OID(name),
		Alg:        &alg,
		Properties: map[string]string{},
	}
}

// lookup returns a copy, so that a caller cannot change the catalogue.
func lookup(name string) definition {
	d, ok := catalogue[name]
	if !ok {
		return definition{alg: model.Algorithm{Primitive: "unknown"}}
	}
	for _, level := range []**int{&d.alg.NISTQuantumLevel, &d.alg.ClassicalSecurityLevel} {
		if *level != nil {
			n := **level
			*level = &n
		}
	}
	return d
}

// catalogue defines the algorithms of IPsec, SSH and TLS, by component name.
// The algorithms of certificates are named after the certificate's own key and
// signature, so package certinfo defines them.
//
// Names follow the algorithm, not a protocol's or a vendor's word for it: IKE
// group 31 and the X25519 inside an SSH hybrid are both X25519. SSH key
// exchange methods and host-key algorithms keep their SSH names, since a
// method such as ecdh-sha2-nistp256 is a curve plus a hash, not the same thing
// as an IKE Diffie-Hellman group.
var catalogue = func() map[string]definition {
	m := map[string]definition{}
	add := func(name string, a model.Algorithm, parts ...string) {
		m[name] = definition{alg: a, parts: parts}
	}

	block := func(name, mode, bits string) {
		add(name, model.Algorithm{Primitive: "block-cipher", Mode: mode, ParameterSetIdentifier: bits})
	}
	for _, bits := range []string{"128", "192", "256"} {
		block("AES-"+bits+"-CBC", "cbc", bits)
		block("AES-"+bits+"-CTR", "ctr", bits)
		block("ARIA-"+bits+"-CBC", "cbc", bits)
	}
	for _, name := range []string{"DES-CBC", "3DES-CBC", "SEED-CBC", "SM4-CBC", "Blowfish-CBC", "CAST-128-CBC"} {
		block(name, "cbc", "")
	}
	for _, bits := range []string{"128", "256"} {
		add("AES-"+bits+"-GCM", model.Algorithm{Primitive: "ae", Mode: "gcm", ParameterSetIdentifier: bits})
	}
	add("AES-128-CCM", model.Algorithm{Primitive: "ae", Mode: "ccm", ParameterSetIdentifier: "128"})
	add("ChaCha20-Poly1305", model.Algorithm{Primitive: "ae"})
	// OpenSSH's own construction, not the RFC 8439 AEAD that IPsec uses.
	add("ChaCha20-Poly1305 (OpenSSH)", model.Algorithm{Primitive: "ae"})
	// The numbered forms discard the first 1536 bytes of keystream (RFC 4345).
	add("RC4", model.Algorithm{Primitive: "stream-cipher"})
	add("RC4-128-drop1536", model.Algorithm{Primitive: "stream-cipher", ParameterSetIdentifier: "128"})
	add("RC4-256-drop1536", model.Algorithm{Primitive: "stream-cipher", ParameterSetIdentifier: "256"})

	// ESP without encryption (RFC 2410) or without integrity: 0 classical
	// bits. NULL is "other", so that it is not mistaken for a block cipher.
	zero := 0
	add("NULL", model.Algorithm{Primitive: "other", ClassicalSecurityLevel: &zero})
	add("NULL-MAC", model.Algorithm{Primitive: "mac", ClassicalSecurityLevel: &zero})
	for _, name := range []string{
		"HMAC-MD5", "HMAC-MD5-96", "HMAC-SHA1", "HMAC-SHA256", "HMAC-SHA384", "HMAC-SHA512",
		"HMAC-SM3", "HMAC-RIPEMD160", "UMAC-64", "UMAC-128",
	} {
		add(name, model.Algorithm{Primitive: "mac"})
	}
	// Research notes §7: an IKE PRF is recorded as a kdf (a mapping choice).
	for _, hash := range []string{"MD5", "SHA1", "SHA256", "SHA384", "SHA512", "SM3"} {
		add("PRF-HMAC-"+hash, model.Algorithm{Primitive: "kdf"})
	}

	// Diffie-Hellman groups. MODP groups (RFC 2409, RFC 3526) and TLS's FFDHE
	// groups (RFC 7919) are different groups, so their names differ.
	for _, bits := range []string{"768", "1024", "1536", "2048", "3072", "4096", "6144", "8192"} {
		add("MODP-"+bits, model.Algorithm{Primitive: "key-agree", ParameterSetIdentifier: bits})
	}
	for _, bits := range []string{"2048", "3072", "4096", "6144", "8192"} {
		add("FFDHE-"+bits, model.Algorithm{Primitive: "key-agree", ParameterSetIdentifier: bits})
	}
	for name, curve := range map[string]string{
		"ECP-256": "secp256r1", "ECP-384": "secp384r1", "ECP-521": "secp521r1",
		"brainpoolP224r1": "brainpoolP224r1", "brainpoolP256r1": "brainpoolP256r1",
		"brainpoolP384r1": "brainpoolP384r1", "brainpoolP512r1": "brainpoolP512r1",
		"X25519": "x25519", "X448": "x448",
	} {
		add(name, model.Algorithm{Primitive: "key-agree", Curve: curve})
	}

	// Key encapsulation. Only ML-KEM is a NIST standard (FIPS 203), so only it
	// has a NIST category.
	for psi, level := range map[string]int{"512": 1, "768": 3, "1024": 5} {
		add("ML-KEM-"+psi, model.Algorithm{Primitive: "kem", ParameterSetIdentifier: psi, NISTQuantumLevel: &level})
		add("KYBER-"+psi, model.Algorithm{Primitive: "kem", ParameterSetIdentifier: psi})
	}
	for _, level := range []string{"L1", "L3", "L5"} {
		add("FRODO-"+level, model.Algorithm{Primitive: "kem", ParameterSetIdentifier: level})
		add("BIKE-"+level, model.Algorithm{Primitive: "kem", ParameterSetIdentifier: level})
	}
	for _, psi := range []string{"128", "192", "256"} {
		add("HQC-"+psi, model.Algorithm{Primitive: "kem", ParameterSetIdentifier: psi})
	}
	for _, n := range []string{"640", "976", "1344"} {
		for _, variant := range []string{"AES", "SHAKE"} {
			add("FrodoKEM-"+n+"-"+variant, model.Algorithm{Primitive: "kem", ParameterSetIdentifier: n + "-" + variant})
		}
	}
	for _, n := range []string{"348864", "460896", "6688128", "6960119", "8192128"} {
		add("Classic-McEliece-"+n, model.Algorithm{Primitive: "kem", ParameterSetIdentifier: n})
		add("Classic-McEliece-"+n+"f", model.Algorithm{Primitive: "kem", ParameterSetIdentifier: n + "f"})
	}
	add("sntrup761", model.Algorithm{Primitive: "kem", ParameterSetIdentifier: "sntrup761"})

	// Hybrid key exchanges, by their TLS group name (RFC 10024) or SSH method
	// name. The parts are components of their own, so a policy that looks for
	// a post-quantum KEM finds ML-KEM.
	add("X25519MLKEM768", model.Algorithm{Primitive: "combiner"}, "ML-KEM-768", "X25519")
	add("SecP256r1MLKEM768", model.Algorithm{Primitive: "combiner"}, "ML-KEM-768", "ECP-256")
	add("SecP384r1MLKEM1024", model.Algorithm{Primitive: "combiner"}, "ML-KEM-1024", "ECP-384")
	add("mlkem768x25519-sha256", model.Algorithm{Primitive: "combiner"}, "ML-KEM-768", "X25519")
	// TLS groups that vendors offer without a standard name, named the same
	// way after their two parts.
	for curve, group := range map[string]string{"X25519": "X25519", "SecP256r1": "ECP-256"} {
		add(curve+"MLKEM512", model.Algorithm{Primitive: "combiner"}, "ML-KEM-512", group)
		add(curve+"Kyber512", model.Algorithm{Primitive: "combiner"}, "KYBER-512", group)
		add(curve+"Kyber768", model.Algorithm{Primitive: "combiner"}, "KYBER-768", group)
	}
	for curve, group := range map[string]string{"X448": "X448", "SecP384r1": "ECP-384"} {
		add(curve+"MLKEM768", model.Algorithm{Primitive: "combiner"}, "ML-KEM-768", group)
		add(curve+"Kyber768", model.Algorithm{Primitive: "combiner"}, "KYBER-768", group)
	}
	add("SecP521r1MLKEM1024", model.Algorithm{Primitive: "combiner"}, "ML-KEM-1024", "ECP-521")
	add("SecP521r1Kyber1024", model.Algorithm{Primitive: "combiner"}, "KYBER-1024", "ECP-521")
	// TLS key exchange by its kind only, for a setting that does not name the
	// group.
	add("ECDHE", model.Algorithm{Primitive: "key-agree"})
	add("DHE", model.Algorithm{Primitive: "key-agree"})

	// SSH key exchange methods. Group sizes are from RFC 4253 §8 (group1 is the
	// 1024-bit Oakley Group 2, group14 has 2048 bits) and RFC 8268 (group16 has
	// 4096, group18 has 8192). A group exchange does not say its size.
	for name, bits := range map[string]string{
		"diffie-hellman-group1-sha1": "1024", "diffie-hellman-group14-sha1": "2048",
		"diffie-hellman-group14-sha256": "2048", "diffie-hellman-group14-sha384": "2048",
		"diffie-hellman-group16-sha512": "4096",
		"diffie-hellman-group18-sha512": "8192", "diffie-hellman-group-exchange-sha1": "",
		"diffie-hellman-group-exchange-sha256": "",
	} {
		add(name, model.Algorithm{Primitive: "key-agree", ParameterSetIdentifier: bits})
	}
	for name, curve := range map[string]string{
		"curve25519-sha256@libssh.org": "x25519", "curve25519-sha256": "x25519",
		"ecdh-sha2-nistp256": "secp256r1", "ecdh-sha2-nistp384": "secp384r1", "ecdh-sha2-nistp521": "secp521r1",
	} {
		add(name, model.Algorithm{Primitive: "key-agree", Curve: curve})
	}
	// SSH host-key algorithms. An RSA one does not say the key's size.
	for name, curve := range map[string]string{
		"ssh-rsa": "", "rsa-sha2-256": "", "rsa-sha2-512": "", "ssh-ed25519": "ed25519",
		"ecdsa-sha2-nistp256": "secp256r1", "ecdsa-sha2-nistp384": "secp384r1", "ecdsa-sha2-nistp521": "secp521r1",
	} {
		add(name, model.Algorithm{Primitive: "signature", Curve: curve})
	}
	return m
}()
