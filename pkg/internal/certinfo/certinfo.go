// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

// Package certinfo reads the certificates of a configuration and records them
// as CBOM components, in the same way for every vendor's extractor.
//
// Only the public certificate PEM is parsed, with crypto/x509. A field may
// hold several PEM blocks; they are told apart by their BEGIN lines, only the
// first CERTIFICATE block is decoded and parsed, further certificates are
// counted, and a private key block there is warned about without being read.
// For each certificate, Add records:
//
//	certificate component   subject, issuer, validity, format, fingerprint, serial
//	  → public key          related-crypto-material, key size, SPKI fingerprint as id
//	      → key algorithm   e.g. RSA-2048 (pke), ECDSA-P256 (signature)
//	  → signature algorithm e.g. ECDSA-SHA384, SHA256-RSA
//	private key             related-crypto-material, presence only
//
// Certificates are flagged when expired at the reference time (a warning).
// A leaf certificate whose validity exceeds the CA/Browser Forum maximum for
// its issue date (Baseline Requirements §6.3.2; research notes §3.7 note) gets
// exceeds-cabf-max=true, for information only: the limit binds publicly
// trusted TLS server certificates, and certificates for internal VPNs (IPsec,
// SSL VPN with a private CA) are not bound by it. It never gives a warning;
// cabf-applicability says so on each component that carries the flag.
//
// Two details of that check. The limit is chosen by the certificate's start
// date, notBefore: the Baseline Requirements key the limits to the issue
// date, and notBefore is the date the certificate itself carries (CAs set it
// to the issue time; a backdated notBefore selects an earlier, longer limit).
// The validity period is counted as the Baseline Requirements define it,
// from notBefore through notAfter inclusive with any part of a day counting
// as a whole day, so a certificate whose notAfter is exactly 365 days after
// its notBefore has a validity of 366 days (validity-days), and one that is
// valid for at most 365 days ends one second earlier.
package certinfo

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

// Certificate is a parsed certificate plus the algorithm OIDs read from its
// ASN.1, so algorithms crypto/x509 does not know still get an OID.
type Certificate struct {
	cert    *x509.Certificate
	sigOID  string
	keyOID  string
	dsaBits int      // size of a DSA key's prime p; 0 for other keys
	pssBits int      // modulus size of an RSASSA-PSS key, which crypto/x509 does not parse; 0 for other keys
	curve   *ecCurve // the named curve of an EC key crypto/x509 does not implement; nil otherwise
	// lenient says why crypto/x509 refused the certificate when it was read
	// with parseLenient instead; empty when crypto/x509 parsed it.
	lenient string
}

// Raw is the certificate's DER encoding.
func (p *Certificate) Raw() []byte { return p.cert.Raw }

// KeyAlgorithm names the algorithm component of the certificate's key.
func (p *Certificate) KeyAlgorithm() string { return keyAlgorithm(p).name }

// Parse parses the first CERTIFICATE block of a certificate field's text. Blocks
// are told apart by their BEGIN lines first (scanCertField), so only
// certificate text is ever base64-decoded, wherever a key block sits.
//
// A certificate crypto/x509 refuses (a key on a curve Go does not implement,
// a negative serial number) is read with parseLenient, so it keeps its
// details; p.lenient then says why crypto/x509 refused it.
func Parse(text string) (*Certificate, error) {
	if text == "" {
		return nil, fmt.Errorf("no certificate PEM")
	}
	f := scanCertField(text)
	if f.cert == "" && f.nestedCerts > 0 {
		return nil, fmt.Errorf("the CERTIFICATE block contains another PEM block, so it was not decoded")
	}
	if f.cert == "" {
		return nil, fmt.Errorf("no PEM CERTIFICATE block")
	}
	block, _ := pem.Decode([]byte(f.cert))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("PEM CERTIFICATE block does not decode")
	}
	p := &Certificate{}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		if c, p.lenient, err = parseLenient(block.Bytes); err != nil {
			return nil, fmt.Errorf("X.509 parse failed")
		}
	}
	p.cert = c
	var outer struct {
		TBS    asn1.RawValue
		SigAlg pkix.AlgorithmIdentifier
		Sig    asn1.BitString
	}
	if _, err := asn1.Unmarshal(c.Raw, &outer); err == nil {
		p.sigOID = outer.SigAlg.Algorithm.String()
	}
	var spki struct {
		Alg pkix.AlgorithmIdentifier
		Key asn1.BitString
	}
	if _, err := asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &spki); err == nil {
		p.keyOID = spki.Alg.Algorithm.String()
		switch {
		case c.PublicKeyAlgorithm == x509.DSA:
			// The size of a DSA key is that of the prime p in its
			// parameters (Dss-Parms, RFC 3279 §2.3.2), which crypto/x509
			// has already checked. Reading them here avoids crypto/dsa,
			// which is deprecated.
			var params struct{ P, Q, G *big.Int }
			if _, err := asn1.Unmarshal(spki.Alg.Parameters.FullBytes, &params); err == nil && params.P != nil {
				p.dsaBits = params.P.BitLen()
			}
		case p.keyOID == oidRSASSAPSS:
			// An RSA key restricted to RSASSA-PSS (RFC 4055 §1.2) holds the
			// same RSAPublicKey as rsaEncryption; crypto/x509 leaves it
			// unparsed. Only the modulus size is read.
			if k, err := x509.ParsePKCS1PublicKey(spki.Key.RightAlign()); err == nil {
				p.pssBits = k.N.BitLen()
			}
		case p.keyOID == oidECPublicKey && c.PublicKey == nil:
			// Read leniently: an EC key on a named curve crypto/x509 does
			// not implement (RFC 5480 §2.1.1). The curve's name and size
			// come from its OID; the point itself is not read.
			var curve asn1.ObjectIdentifier
			if _, err := asn1.Unmarshal(spki.Alg.Parameters.FullBytes, &curve); err == nil {
				if ec, ok := ecCurves[curve.String()]; ok {
					p.curve = &ec
				}
			}
		}
	}
	return p, nil
}

// alg is an algorithm component definition.
type alg struct {
	name string
	oid  string
	a    model.Algorithm
	bits int // key size, for the public and private key components
}

// rsaAlg is an RSA key.
func rsaAlg(oid string, bits int) alg {
	size := strconv.Itoa(bits)
	return alg{name: "RSA-" + size, oid: oid, bits: bits, a: model.Algorithm{Primitive: "pke", ParameterSetIdentifier: size}}
}

// ed25519Alg is Ed25519 as both a key algorithm and a signature algorithm:
// pure Ed25519 uses one OID (id-Ed25519, 1.3.101.112, RFC 8410) for the key
// and the signature, and crypto/x509 names both "Ed25519". Both uses must
// give the same definition, or the inventory would hold two different
// copies under one bom-ref.
func ed25519Alg(oid string) alg {
	return alg{name: "Ed25519", oid: oid, bits: 256, a: model.Algorithm{Primitive: "signature", Curve: "ed25519"}}
}

// oidEd448 is id-Ed448 (RFC 8410). crypto/x509 does not know Ed448, so it is
// recognised by this OID, as a key and as a signature algorithm.
const oidEd448 = "1.3.101.113"

// ed448Alg is Ed448 as both a key algorithm and a signature algorithm. Like
// Ed25519 it uses one OID for the key and the signature, so both uses must
// give the same definition. Its size is 448 bits, that of the curve
// (edwards448, RFC 8032 §5.2).
func ed448Alg(oid string) alg {
	return alg{name: "Ed448", oid: oid, bits: 448, a: model.Algorithm{Primitive: "signature", Curve: "ed448"}}
}

var curveNames = map[string]string{"P-224": "secp224r1", "P-256": "secp256r1", "P-384": "secp384r1", "P-521": "secp521r1"}

// Key and signature algorithm OIDs crypto/x509 does not turn into a key or a
// signature algorithm of its own.
const (
	// oidRSASSAPSS is id-RSASSA-PSS (RFC 4055): as a key algorithm, an RSA
	// key that may only make PSS signatures; as a signature algorithm, PSS.
	oidRSASSAPSS = "1.2.840.113549.1.1.10"
	// oidECPublicKey is id-ecPublicKey (RFC 5480): an EC key, whose named
	// curve is in the algorithm parameters.
	oidECPublicKey = "1.2.840.10045.2.1"
)

// mlDSA is pure ML-DSA (FIPS 204), by its NIST CSOR OID. Like Ed25519
// and Ed448 it uses one OID for the key and the signature. level is the
// NIST security category FIPS 204 gives each parameter set.
var mlDSA = map[string]struct {
	name, psi string
	level     int
}{
	"2.16.840.1.101.3.4.3.17": {"ML-DSA-44", "44", 2},
	"2.16.840.1.101.3.4.3.18": {"ML-DSA-65", "65", 3},
	"2.16.840.1.101.3.4.3.19": {"ML-DSA-87", "87", 5},
}

// slhDSA are the SLH-DSA parameter sets of FIPS 205, pure and pre-hash, by
// the OIDs NIST registers under sigAlgs (CSOR, 2.16.840.1.101.3.4.3.20 to
// .31 and .35 to .46), with the security category of FIPS 205 Table 2. The
// pqc rule set (version 2 on) lists the same names and OIDs.
var slhDSA = map[string]struct {
	name, psi string
	level     int
}{
	"2.16.840.1.101.3.4.3.20": {"SLH-DSA-SHA2-128s", "SHA2-128s", 1},
	"2.16.840.1.101.3.4.3.21": {"SLH-DSA-SHA2-128f", "SHA2-128f", 1},
	"2.16.840.1.101.3.4.3.22": {"SLH-DSA-SHA2-192s", "SHA2-192s", 3},
	"2.16.840.1.101.3.4.3.23": {"SLH-DSA-SHA2-192f", "SHA2-192f", 3},
	"2.16.840.1.101.3.4.3.24": {"SLH-DSA-SHA2-256s", "SHA2-256s", 5},
	"2.16.840.1.101.3.4.3.25": {"SLH-DSA-SHA2-256f", "SHA2-256f", 5},
	"2.16.840.1.101.3.4.3.26": {"SLH-DSA-SHAKE-128s", "SHAKE-128s", 1},
	"2.16.840.1.101.3.4.3.27": {"SLH-DSA-SHAKE-128f", "SHAKE-128f", 1},
	"2.16.840.1.101.3.4.3.28": {"SLH-DSA-SHAKE-192s", "SHAKE-192s", 3},
	"2.16.840.1.101.3.4.3.29": {"SLH-DSA-SHAKE-192f", "SHAKE-192f", 3},
	"2.16.840.1.101.3.4.3.30": {"SLH-DSA-SHAKE-256s", "SHAKE-256s", 5},
	"2.16.840.1.101.3.4.3.31": {"SLH-DSA-SHAKE-256f", "SHAKE-256f", 5},
	"2.16.840.1.101.3.4.3.35": {"HashSLH-DSA-SHA2-128s-with-SHA256", "SHA2-128s", 1},
	"2.16.840.1.101.3.4.3.36": {"HashSLH-DSA-SHA2-128f-with-SHA256", "SHA2-128f", 1},
	"2.16.840.1.101.3.4.3.37": {"HashSLH-DSA-SHA2-192s-with-SHA512", "SHA2-192s", 3},
	"2.16.840.1.101.3.4.3.38": {"HashSLH-DSA-SHA2-192f-with-SHA512", "SHA2-192f", 3},
	"2.16.840.1.101.3.4.3.39": {"HashSLH-DSA-SHA2-256s-with-SHA512", "SHA2-256s", 5},
	"2.16.840.1.101.3.4.3.40": {"HashSLH-DSA-SHA2-256f-with-SHA512", "SHA2-256f", 5},
	"2.16.840.1.101.3.4.3.41": {"HashSLH-DSA-SHAKE-128s-with-SHAKE128", "SHAKE-128s", 1},
	"2.16.840.1.101.3.4.3.42": {"HashSLH-DSA-SHAKE-128f-with-SHAKE128", "SHAKE-128f", 1},
	"2.16.840.1.101.3.4.3.43": {"HashSLH-DSA-SHAKE-192s-with-SHAKE256", "SHAKE-192s", 3},
	"2.16.840.1.101.3.4.3.44": {"HashSLH-DSA-SHAKE-192f-with-SHAKE256", "SHAKE-192f", 3},
	"2.16.840.1.101.3.4.3.45": {"HashSLH-DSA-SHAKE-256s-with-SHAKE256", "SHAKE-256s", 5},
	"2.16.840.1.101.3.4.3.46": {"HashSLH-DSA-SHAKE-256f-with-SHAKE256", "SHAKE-256f", 5},
}

// slhDSAAlg is SLH-DSA as both a key algorithm and a signature algorithm,
// defined as mlDSAAlg defines ML-DSA.
func slhDSAAlg(oid string) (alg, bool) {
	d, ok := slhDSA[oid]
	if !ok {
		return alg{}, false
	}
	level := d.level
	return alg{name: d.name, oid: oid, a: model.Algorithm{Primitive: "signature", ParameterSetIdentifier: d.psi, NISTQuantumLevel: &level}}, true
}

// mlDSAAlg is ML-DSA as both a key algorithm and a signature algorithm, so
// both uses give the same definition (see ed25519Alg). It is post-quantum, so
// it gets its NIST category and no classical level (no SP 800-57 Table 2 row),
// and no key size: FIPS 204 names keys by parameter set, not by bits.
func mlDSAAlg(oid string) (alg, bool) {
	d, ok := mlDSA[oid]
	if !ok {
		return alg{}, false
	}
	level := d.level
	return alg{name: d.name, oid: oid, a: model.Algorithm{Primitive: "signature", ParameterSetIdentifier: d.psi, NISTQuantumLevel: &level}}, true
}

// ecCurve is a named curve crypto/x509 does not implement, read from an EC
// key's parameters when the certificate is read leniently.
type ecCurve struct {
	label string // in the algorithm name: ECDSA-<label>
	name  string // CycloneDX curve
	bits  int
}

// ecCurves are the named curves of SEC 2 and RFC 5639 that crypto/x509 does
// not implement, by OID. P-192 is labelled like the NIST curves Go has.
var ecCurves = map[string]ecCurve{
	"1.2.840.10045.3.1.1":   {"P192", "secp192r1", 192}, // prime192v1 (X9.62, SEC 2)
	"1.3.132.0.10":          {"secp256k1", "secp256k1", 256},
	"1.3.36.3.3.2.8.1.1.1":  {"brainpoolP160r1", "brainpoolP160r1", 160},
	"1.3.36.3.3.2.8.1.1.3":  {"brainpoolP192r1", "brainpoolP192r1", 192},
	"1.3.36.3.3.2.8.1.1.5":  {"brainpoolP224r1", "brainpoolP224r1", 224},
	"1.3.36.3.3.2.8.1.1.7":  {"brainpoolP256r1", "brainpoolP256r1", 256},
	"1.3.36.3.3.2.8.1.1.9":  {"brainpoolP320r1", "brainpoolP320r1", 320},
	"1.3.36.3.3.2.8.1.1.11": {"brainpoolP384r1", "brainpoolP384r1", 384},
	"1.3.36.3.3.2.8.1.1.13": {"brainpoolP512r1", "brainpoolP512r1", 512},
}

// keyAlgorithm names the certificate key's algorithm. RSA keys are pke (they
// can encrypt as well as sign); EC, Ed25519, DSA, Ed448, RSASSA-PSS, and
// ML-DSA keys are signature keys. DSA is named by the size of its prime p,
// as RSA and RSASSA-PSS are by the size of their modulus.
func keyAlgorithm(p *Certificate) alg {
	// ML-DSA by OID, whatever crypto/x509 makes of the key (Go 1.27 parses it).
	if a, ok := mlDSAAlg(p.keyOID); ok {
		return a
	}
	if a, ok := slhDSAAlg(p.keyOID); ok {
		return a
	}
	switch k := p.cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return rsaAlg(p.keyOID, k.N.BitLen())
	case *ecdsa.PublicKey:
		params := k.Curve.Params()
		return alg{name: "ECDSA-" + strings.ReplaceAll(params.Name, "-", ""), oid: p.keyOID, bits: params.BitSize,
			a: model.Algorithm{Primitive: "signature", Curve: curveNames[params.Name]}}
	case ed25519.PublicKey:
		return ed25519Alg(p.keyOID)
	}
	switch {
	case p.dsaBits > 0:
		bits := strconv.Itoa(p.dsaBits)
		return alg{name: "DSA-" + bits, oid: p.keyOID, bits: p.dsaBits,
			a: model.Algorithm{Primitive: "signature", ParameterSetIdentifier: bits}}
	case p.keyOID == oidEd448:
		return ed448Alg(p.keyOID)
	case p.pssBits > 0:
		// Signature only, so not pke like an rsaEncryption key; the
		// distinct name keeps it apart from RSA-<bits>, which has another OID.
		bits := strconv.Itoa(p.pssBits)
		return alg{name: "RSASSA-PSS-" + bits, oid: p.keyOID, bits: p.pssBits,
			a: model.Algorithm{Primitive: "signature", ParameterSetIdentifier: bits}}
	case p.curve != nil:
		return alg{name: "ECDSA-" + p.curve.label, oid: p.keyOID, bits: p.curve.bits,
			a: model.Algorithm{Primitive: "signature", Curve: p.curve.name}}
	}
	return alg{name: "OID " + p.keyOID, oid: p.keyOID, a: model.Algorithm{Primitive: "unknown"}}
}

func signatureAlgorithm(p *Certificate) alg {
	// ML-DSA first, by OID: Go 1.27's crypto/x509 knows ML-DSA and names it
	// itself, without the NIST category, which would give the signature a
	// definition other than the key's under one name (a merge conflict).
	if a, ok := mlDSAAlg(p.sigOID); ok {
		return a
	}
	if a, ok := slhDSAAlg(p.sigOID); ok {
		return a
	}
	sa := p.cert.SignatureAlgorithm
	if sa == x509.UnknownSignatureAlgorithm {
		if p.sigOID == oidEd448 {
			return ed448Alg(p.sigOID)
		}
		return alg{name: "OID " + p.sigOID, oid: p.sigOID, a: model.Algorithm{Primitive: "unknown"}}
	}
	if sa == x509.PureEd25519 {
		return ed25519Alg(p.sigOID)
	}
	a := model.Algorithm{Primitive: "signature"}
	switch sa {
	case x509.SHA1WithRSA, x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA, x509.MD5WithRSA:
		a.Padding = "pkcs1v15"
	case x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS:
		a.Padding = "other" // CycloneDX 1.6 has no PSS value
	}
	return alg{name: sa.String(), oid: p.sigOID, a: a}
}
