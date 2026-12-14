// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

// Package certs extracts certificates from "config vpn certificate local",
// "ca", and "remote" (and the same tables under "config certificate", which
// 7.6.7 and 8.0.1 also have), per research notes §3.8.
//
// Only the public certificate PEM is parsed, with crypto/x509. A field may
// hold several PEM blocks; they are told apart by their BEGIN lines, only the
// first CERTIFICATE block is decoded and parsed, further certificates are
// counted, and a private key block there is warned about without being read.
// For each certificate it emits:
//
//	certificate component   subject, issuer, validity, format, fingerprint, serial
//	  → public key          related-crypto-material, key size, SPKI fingerprint as id
//	      → key algorithm   e.g. RSA-2048 (pke), ECDSA-P256 (signature)
//	  → signature algorithm e.g. ECDSA-SHA384, SHA256-RSA
//	private key             related-crypto-material, presence only
//
// Local certificates also record enroll-protocol when it is set (none, scep,
// cmpv2, acme2, est).
//
// The private-key value is never parsed, decoded, or emitted: the code only
// checks whether the field is set and, to tell its form, its first token or
// a PEM key's BEGIN line (plus, for traditional RSA/EC/DSA keys, the RFC 1421
// Proc-Type header). An unencrypted PEM key is warned about. The password
// field is never read.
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
//
// In a multi-VDOM backup each VDOM's tables also list the global (factory)
// certificates by name, with range global and no PEM. Such an entry is a
// reference to the global certificate of the same name: it adds no component
// of its own, and the global certificate gets an evidence occurrence and a
// referenced-from property for each VDOM that lists it.
//
// Ref lets other extractors (IPsec, SSL VPN) reference a local certificate by
// name. It computes the same bom-refs Extract uses, so extractor order does
// not matter.
package certs

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/extract/internal/algo"
	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/extract/internal/field"
	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/tree"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

// table is one certificate table and the field holding its PEM.
type table struct {
	path     string // config path
	pemField string
	kind     string // local | ca | remote
}

// tables lists the certificate tables (research notes §3.8). The
// "certificate ..." paths hold the same fields as "vpn certificate ...".
var tables = []table{
	{"vpn certificate local", "certificate", "local"},
	{"vpn certificate ca", "ca", "ca"},
	{"vpn certificate remote", "remote", "remote"},
	{"certificate local", "certificate", "local"},
	{"certificate ca", "ca", "ca"},
	{"certificate remote", "remote", "remote"},
}

// Values recorded as properties when configured; anything else is ignored.
var (
	knownSource = map[string]bool{"factory": true, "user": true, "bundle": true}
	knownRange  = map[string]bool{"global": true, "vdom": true}
	knownEnroll = map[string]bool{"none": true, "scep": true, "cmpv2": true, "acme2": true, "est": true}
)

// Extract adds certificate components for every certificate in every scope
// of t. now is the reference time for the expiry check; if it is zero, expiry
// is recorded as not evaluated.
func Extract(t *tree.Tree, location string, inv *model.Inventory, now time.Time) {
	// First pass: VDOM entries that point at a global certificate. Their
	// occurrences go on the global component, keyed by table kind and name.
	refs := map[string][]model.Evidence{}
	for _, scope := range t.Scopes() {
		for _, tb := range tables {
			for _, e := range t.Get(scope, tb.path) {
				if !globalRef(scope, tb, e) {
					continue
				}
				ev := model.Evidence{Location: location, Line: e.Attr("range").Line, Symbol: tb.path + "/" + e.Name + "/range", Context: scope.Context()}
				if findGlobal(t, tb.kind, e.Name) == nil {
					inv.AddWarning(model.Warning{
						Code:    "cert-reference-missing",
						Message: fmt.Sprintf("vpn certificate %s %q in %s has range global, but the backup has no global certificate of that name", tb.kind, e.Name, ev.Context),
						Ev:      ev,
					})
					continue
				}
				k := tb.kind + "\x00" + e.Name
				refs[k] = append(refs[k], ev)
			}
		}
	}
	for _, scope := range t.Scopes() {
		for _, tb := range tables {
			for _, e := range t.Get(scope, tb.path) {
				if globalRef(scope, tb, e) {
					continue
				}
				var from []model.Evidence
				if scope.Kind == tree.KindGlobal {
					from = refs[tb.kind+"\x00"+e.Name]
				}
				addCert(inv, location, scope, tb, e, now, from)
			}
		}
	}
}

// globalRef reports whether e, in a VDOM, only refers to the global
// certificate of the same name: range global and no PEM.
func globalRef(scope tree.Scope, tb table, e *tree.Entry) bool {
	if scope.Kind != tree.KindVDOM {
		return false
	}
	if a := e.Attr(tb.pemField); a != nil && !a.Unset && len(a.Values) > 0 {
		return false
	}
	r := e.Attr("range")
	return r != nil && !r.Unset && len(r.Values) == 1 && r.Values[0] == "global"
}

// findGlobal returns the global entry of the given kind and name, or nil.
func findGlobal(t *tree.Tree, kind, name string) *tree.Entry {
	for _, tb := range tables {
		if tb.kind != kind {
			continue
		}
		for _, e := range t.Get(tree.ScopeGlobal, tb.path) {
			if e.Name == name {
				return e
			}
		}
	}
	return nil
}

// Refs are the bom-refs another component needs to point at a certificate.
type Refs struct {
	Cert    string // certificate component
	KeyAlg  string // the certificate key's algorithm component; empty if the PEM does not parse
	Missing bool   // no local certificate with that name in the backup
	// Reported is set with Missing when the name is a VDOM reference to a
	// global certificate that is not in the backup. Extract already warns
	// about that (cert-reference-missing), so callers should not warn again.
	Reported bool
	// Ambiguous is set when the table where the name was found has more than
	// one edit block with that name and they carry different certificates.
	// The refs are the first copy's, but FortiOS applies a later edit on top,
	// so callers warn (cert-reference-ambiguous). Identical copies merge into
	// one component, so they are not ambiguous.
	Ambiguous bool
}

// Ref finds the local certificate name for a component in scope, looking in
// scope first and then in the global scope (multi-VDOM backups keep shared
// certificates there). A VDOM entry that only refers to the global
// certificate (range global, no PEM) resolves to the global one. It returns the bom-refs Extract gives that
// certificate, without adding anything to an inventory.
func Ref(t *tree.Tree, scope tree.Scope, name string) Refs {
	return ref(t, scope, name, "local")
}

// CARef is Ref for a CA certificate (vpn certificate ca), such as the CA a
// user peer's certificate must chain to.
func CARef(t *tree.Tree, scope tree.Scope, name string) Refs {
	return ref(t, scope, name, "ca")
}

func ref(t *tree.Tree, scope tree.Scope, name, kind string) Refs {
	scopes := []tree.Scope{scope}
	if scope.Kind == tree.KindVDOM {
		scopes = append(scopes, tree.ScopeGlobal)
	}
	reference := false // a VDOM entry names a global certificate
	for _, s := range scopes {
		for _, tb := range tables {
			if tb.kind != kind {
				continue
			}
			for _, e := range t.Get(s, tb.path) {
				if e.Name != name {
					continue
				}
				if globalRef(s, tb, e) {
					reference = true
					continue
				}
				r := Refs{
					Cert:      model.BOMRef(model.AssetTypeCertificate, certName(s, tb, e)),
					Ambiguous: differentCopies(t.Get(s, tb.path), tb, name),
				}
				if p, err := parsePEM(e.Attr(tb.pemField)); err == nil {
					r.KeyAlg = model.BOMRef(model.AssetTypeAlgorithm, keyAlgorithm(p).name)
				}
				return r
			}
		}
	}
	return Refs{Missing: true, Reported: reference}
}

// differentCopies reports whether more than one entry in es has this name
// and they do not all carry the same certificate (see certValue).
func differentCopies(es []*tree.Entry, tb table, name string) bool {
	var copies []*tree.Entry
	for _, e := range es {
		if e.Name == name {
			copies = append(copies, e)
		}
	}
	if len(copies) < 2 {
		return false
	}
	first := certValue(copies[0], tb)
	for _, e := range copies[1:] {
		if certValue(e, tb) != first {
			return true
		}
	}
	return false
}

// certValue identifies the certificate an entry carries: its DER when the PEM
// parses, so line wrapping does not matter; otherwise the field's text, or ""
// when there is none (a VDOM reference to a global certificate).
func certValue(e *tree.Entry, tb table) string {
	a := e.Attr(tb.pemField)
	if p, err := parsePEM(a); err == nil {
		return "der:" + string(p.cert.Raw)
	}
	if a == nil || a.Unset {
		return ""
	}
	return "text:" + strings.Join(a.Values, "\n")
}

// certName is the component name: table kind, entry name, and scope.
func certName(scope tree.Scope, tb table, e *tree.Entry) string {
	return "FortiOS certificate " + tb.kind + " " + e.Name + scope.Suffix()
}

// parsed is a certificate plus the algorithm OIDs read from its ASN.1, so
// algorithms crypto/x509 does not know still get an OID.
type parsed struct {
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

// pemText is the certificate field's value, or "" if it is not set.
func pemText(attr *tree.Attr) string {
	if attr == nil || attr.Unset || len(attr.Values) == 0 {
		return ""
	}
	return strings.Join(attr.Values, " ")
}

// parsePEM parses the first CERTIFICATE block of a certificate field. Blocks
// are told apart by their BEGIN lines first (scanCertField), so only
// certificate text is ever base64-decoded, wherever a key block sits.
//
// A certificate crypto/x509 refuses (a key on a curve Go does not implement,
// a negative serial number) is read with parseLenient, so it keeps its
// details; p.lenient then says why crypto/x509 refused it.
func parsePEM(attr *tree.Attr) (*parsed, error) {
	text := pemText(attr)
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
	p := &parsed{}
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
func keyAlgorithm(p *parsed) alg {
	// ML-DSA by OID, whatever crypto/x509 makes of the key (Go 1.27 parses it).
	if a, ok := mlDSAAlg(p.keyOID); ok {
		return a
	}
	if a, ok := slhDSAAlg(p.keyOID); ok {
		return a
	}
	switch k := p.cert.PublicKey.(type) {
	case *rsa.PublicKey:
		bits := k.N.BitLen()
		return alg{name: "RSA-" + strconv.Itoa(bits), oid: p.keyOID, bits: bits,
			a: model.Algorithm{Primitive: "pke", ParameterSetIdentifier: strconv.Itoa(bits)}}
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

func signatureAlgorithm(p *parsed) alg {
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

// cabfApplicability qualifies exceeds-cabf-max on every component that has it.
const cabfApplicability = "informational: the CA/Browser Forum limit binds only publicly trusted TLS server certificates; internal VPN certificates are not bound by it"

// cabfMaxDays is the CA/Browser Forum maximum validity for a Subscriber
// Certificate (Baseline Requirements §6.3.2). The rules are keyed to the issue
// date; the certificate's notBefore stands in for it, since that is the date
// the certificate carries.
func cabfMaxDays(notBefore time.Time) (int, string) {
	d := func(y int, m time.Month, day int) time.Time { return time.Date(y, m, day, 0, 0, 0, 0, time.UTC) }
	switch {
	case !notBefore.Before(d(2029, 3, 15)):
		return 47, "notBefore on or after 2029-03-15"
	case !notBefore.Before(d(2027, 3, 15)):
		return 100, "notBefore on or after 2027-03-15"
	case !notBefore.Before(d(2026, 3, 15)):
		return 200, "notBefore on or after 2026-03-15"
	}
	return 398, "notBefore before 2026-03-15"
}

// validityDays counts the validity period the way the Baseline Requirements
// do: notBefore through notAfter inclusive (§1.6.1, "Validity Period"), any
// part of a day as a day (§6.3.2). The +1 second makes notAfter itself part of the
// period, so notAfter = notBefore + 365 days is 366 days, and notAfter =
// notBefore + 365 days - 1 second is 365.
func validityDays(c *x509.Certificate) int {
	secs := c.NotAfter.Sub(c.NotBefore).Seconds() + 1
	return int(math.Ceil(secs / 86400))
}

// addCert adds the components for one certificate entry. from holds the
// occurrences of VDOM entries that refer to this (global) certificate.
func addCert(inv *model.Inventory, location string, scope tree.Scope, tb table, e *tree.Entry, now time.Time, from []model.Evidence) {
	ce := certEntry{inv: inv, location: location, tb: tb, e: e, name: certName(scope, tb, e), ctx: scope.Context(),
		pemAttr: e.Attr(tb.pemField), sym: tb.path + "/" + e.Name + "/" + tb.pemField}
	c, ev := ce.asset(from)
	ce.settings(c)
	ce.scanPEMField(c)

	p, err := parsePEM(ce.pemAttr)
	if err != nil {
		ce.unparseable(c, err)
		return
	}
	if p.lenient != "" {
		c.Properties["cbom-netscan:cert:parse"] = "lenient"
		c.Properties["cbom-netscan:cert:lenient-reason"] = p.lenient
	}
	key, sig := keyAlgorithm(p), signatureAlgorithm(p)
	ce.warnUnknown(key, sig)
	keyID := addAlgorithm(inv, key, ev)
	sigID := addAlgorithm(inv, sig, ev)
	pub := ce.addPublicKey(p.cert, key, keyID, ev)
	fillCert(c.Cert, p.cert, sigID, pub.ID)
	ce.validity(c, p.cert, now)
	inv.Add(c)
	addPrivateKey(inv, location, ce.ctx, tb, e, ce.name, &key, keyID)
}

// certEntry is a certificate entry being added: where it is and what its
// component is called.
type certEntry struct {
	inv      *model.Inventory
	location string
	tb       table
	e        *tree.Entry
	name     string     // component name
	ctx      string     // evidence context: "", "vdom root" or "global"
	pemAttr  *tree.Attr // the certificate field; nil if the entry has none
	sym      string     // evidence symbol of the certificate field
}

// asset is the certificate component before its PEM is parsed, and the
// evidence of its certificate field (none if the entry has no such line).
// VDOM entries that refer to a global certificate add their occurrences.
func (ce *certEntry) asset(from []model.Evidence) (*model.Asset, []model.Evidence) {
	c := &model.Asset{
		ID:         model.BOMRef(model.AssetTypeCertificate, ce.name),
		Type:       model.AssetTypeCertificate,
		Name:       ce.name,
		Cert:       &model.Cert{Format: "X.509", Extension: "pem"},
		Line:       ce.e.Line,
		Properties: map[string]string{field.Prefix + "certificate-kind": ce.tb.kind},
	}
	var ev []model.Evidence
	if ce.pemAttr != nil {
		ev = []model.Evidence{{Location: ce.location, Line: ce.pemAttr.Line, Symbol: ce.sym, Context: ce.ctx}}
	}
	c.Evidence = append(slices.Clone(ev), from...)
	if len(from) > 0 {
		var ctx []string
		for _, f := range from {
			ctx = append(ctx, f.Context)
		}
		slices.Sort(ctx)
		c.Properties[field.Prefix+"referenced-from"] = strings.Join(slices.Compact(ctx), ", ")
	}
	return c, ev
}

// settings records the entry's known enroll-protocol (local certificates
// only), source and range values.
func (ce *certEntry) settings(c *model.Asset) {
	if ce.tb.kind == "local" {
		if a := ce.e.Attr("enroll-protocol"); a != nil && !a.Unset && len(a.Values) == 1 && knownEnroll[a.Values[0]] {
			c.Properties[field.Prefix+"enroll-protocol:value"] = a.Values[0]
			c.Properties[field.Prefix+"enroll-protocol:line"] = strconv.Itoa(a.Line)
		}
	}
	for _, f := range []struct {
		key   string
		known map[string]bool
	}{{"source", knownSource}, {"range", knownRange}} {
		if a := ce.e.Attr(f.key); a != nil && !a.Unset && len(a.Values) == 1 && f.known[a.Values[0]] {
			c.Properties[field.Prefix+f.key+":value"] = a.Values[0]
			c.Properties[field.Prefix+f.key+":line"] = strconv.Itoa(a.Line)
		}
	}
}

// scanPEMField looks at what else the certificate field holds before it is
// parsed. A private key block is counted by its BEGIN line only and warned
// about, never read.
func (ce *certEntry) scanPEMField(c *model.Asset) {
	text := pemText(ce.pemAttr)
	if text == "" {
		return
	}
	f := scanCertField(text)
	if f.keyBlocks > 0 {
		c.Properties["cbom-netscan:cert:key-blocks-in-certificate-field"] = strconv.Itoa(f.keyBlocks)
		ce.inv.AddWarning(model.Warning{
			Code:    "private-key-in-certificate-field",
			Message: fmt.Sprintf("%s: the certificate field also holds a private key block (not read or shown); keys belong in private-key, and this one may be unencrypted in the backup", ce.name),
			Ev:      model.Evidence{Location: ce.location, Line: ce.pemAttr.Line, Symbol: ce.sym, Context: ce.ctx},
		})
	}
	if f.extraCerts > 0 {
		c.Properties["cbom-netscan:cert:additional-certificate-blocks"] = strconv.Itoa(f.extraCerts)
	}
	if f.other > 0 {
		c.Properties["cbom-netscan:cert:other-pem-blocks"] = strconv.Itoa(f.other)
	}
}

// unparseable adds a certificate whose PEM does not parse, without its
// details, and warns.
func (ce *certEntry) unparseable(c *model.Asset, err error) {
	c.Properties["cbom-netscan:cert:parse"] = "failed"
	line := 0
	if ce.pemAttr != nil {
		line = ce.pemAttr.Line
	}
	ce.inv.AddWarning(model.Warning{
		Code:    "cert-unparseable",
		Message: fmt.Sprintf("%s: %v; reported without certificate details", ce.name, err),
		Ev:      model.Evidence{Location: ce.location, Line: line, Symbol: ce.sym, Context: ce.ctx},
	})
	ce.inv.Add(c)
	addPrivateKey(ce.inv, ce.location, ce.ctx, ce.tb, ce.e, ce.name, nil, "")
}

// warnUnknown warns about a key or signature algorithm the tool does not
// recognise.
func (ce *certEntry) warnUnknown(key, sig alg) {
	for _, u := range []struct {
		role string
		a    alg
	}{{"public key", key}, {"signature", sig}} {
		if u.a.a.Primitive == "unknown" {
			ce.inv.AddWarning(model.Warning{
				Code:    "unknown-algorithm",
				Message: fmt.Sprintf("%s: the algorithm of its %s is not one the tool recognises (%s); it is reported as unknown", ce.name, u.role, u.a.name),
				Ev:      model.Evidence{Location: ce.location, Line: ce.e.Line, Symbol: ce.tb.path + "/" + ce.e.Name, Context: ce.ctx},
			})
		}
	}
}

// addPublicKey adds the certificate's public key and returns the stored
// copy: a different key under the same name (a second edit) is split off
// as … (line N), and the certificate must point at it.
func (ce *certEntry) addPublicKey(cert *x509.Certificate, key alg, keyID string, ev []model.Evidence) *model.Asset {
	spki := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return ce.inv.Add(&model.Asset{
		ID:   model.BOMRef(model.AssetTypeRelatedMaterial, ce.name+" public key"),
		Type: model.AssetTypeRelatedMaterial,
		Name: ce.name + " public key",
		Line: ce.e.Line,
		Mat: &model.Material{
			Type: "public-key", ID: "spki-sha256:" + hex.EncodeToString(spki[:]), AlgorithmRef: keyID,
			Size: sizePtr(key.bits),
		},
		Evidence: ev,
	})
}

// fillCert copies the parsed certificate's details into the component.
func fillCert(c *model.Cert, cert *x509.Certificate, sigID, pubID string) {
	nb, na := cert.NotBefore.UTC(), cert.NotAfter.UTC()
	fp := sha256.Sum256(cert.Raw)
	c.SubjectName = cert.Subject.String()
	c.IssuerName = cert.Issuer.String()
	c.NotValidBefore, c.NotValidAfter = &nb, &na
	c.SignatureAlgorithmRef = sigID
	c.SubjectPublicKeyRef = pubID
	c.SHA256 = hex.EncodeToString(fp[:])
	c.Serial = cert.SerialNumber.Text(16)
}

// validity records the validity period against the CA/Browser Forum
// maximum, and whether the certificate has expired (when now is set).
func (ce *certEntry) validity(c *model.Asset, cert *x509.Certificate, now time.Time) {
	nb, na := cert.NotBefore.UTC(), cert.NotAfter.UTC()
	days := validityDays(cert)
	c.Properties["cbom-netscan:cert:is-ca"] = strconv.FormatBool(cert.IsCA)
	c.Properties["cbom-netscan:cert:validity-days"] = strconv.Itoa(days)
	if cert.IsCA {
		c.Properties["cbom-netscan:cert:cabf-max-days"] = "not applicable: CA certificate"
	} else {
		maxDays, rule := cabfMaxDays(nb)
		c.Properties["cbom-netscan:cert:cabf-max-days"] = fmt.Sprintf("%d (%s; Baseline Requirements §6.3.2)", maxDays, rule)
		c.Properties["cbom-netscan:cert:exceeds-cabf-max"] = strconv.FormatBool(days > maxDays)
		c.Properties["cbom-netscan:cert:cabf-applicability"] = cabfApplicability
	}
	if now.IsZero() {
		c.Properties["cbom-netscan:cert:expired"] = "not evaluated"
		return
	}
	expired := now.After(na)
	c.Properties["cbom-netscan:cert:expired"] = strconv.FormatBool(expired)
	c.Properties["cbom-netscan:cert:expiry-checked-at"] = now.UTC().Format(time.RFC3339)
	if expired {
		ce.inv.AddWarning(model.Warning{
			Code:    "cert-expired",
			Message: fmt.Sprintf("%s expired on %s", ce.name, na.Format("2006-01-02")),
			Ev:      model.Evidence{Location: ce.location, Line: ce.pemAttr.Line, Symbol: ce.sym, Context: ce.ctx},
		})
	}
}

// addPrivateKey records a private key's presence and form. The key is never
// read: only the first token, or a PEM key's BEGIN line and Proc-Type
// header, is looked at (see privateKeyForm). A key that is, or may be, unencrypted in the backup gives
// a plaintext-private-key warning, without the value.
func addPrivateKey(inv *model.Inventory, location, ctx string, tb table, e *tree.Entry, certName string, key *alg, keyID string) {
	if tb.kind != "local" {
		return
	}
	a := e.Attr("private-key")
	if a == nil || a.Unset || len(a.Values) == 0 {
		return
	}
	m := &model.Material{Type: "private-key"}
	if key != nil {
		m.AlgorithmRef, m.Size = keyID, sizePtr(key.bits)
	}
	ev := model.Evidence{Location: location, Line: a.Line, Symbol: tb.path + "/" + e.Name + "/private-key", Context: ctx}
	form, warn := privateKeyForm(a.Values)
	if warn {
		msg := "is an unencrypted PEM key"
		if form == formPEMUnknown {
			msg = "is an OpenSSH-format (or other) PEM key that records its encryption inside the key, which is not read, so it may be unencrypted"
		}
		inv.AddWarning(model.Warning{
			Code:    "plaintext-private-key",
			Message: fmt.Sprintf("%s: the private key %s in the backup (value not shown); take backups with secrets encrypted", certName, msg),
			Ev:      ev,
		})
	}
	inv.Add(&model.Asset{
		ID:   model.BOMRef(model.AssetTypeRelatedMaterial, certName+" private key"),
		Type: model.AssetTypeRelatedMaterial,
		Name: certName + " private key",
		Line: e.Line,
		Mat:  m,
		Properties: map[string]string{
			field.Prefix + "private-key":      "present",
			field.Prefix + "private-key:form": form,
		},
		Evidence: []model.Evidence{ev},
	})
}

func addAlgorithm(inv *model.Inventory, a alg, ev []model.Evidence) string {
	def := a.a
	algo.Complete(a.name, &def)
	oid := a.oid
	if oid == "" {
		oid = algo.OID(a.name)
	}
	return inv.Add(&model.Asset{
		ID:       model.BOMRef(model.AssetTypeAlgorithm, a.name),
		Type:     model.AssetTypeAlgorithm,
		Name:     a.name,
		OID:      oid,
		Alg:      &def,
		Evidence: ev,
	}).ID
}

func sizePtr(bits int) *int {
	if bits == 0 {
		return nil
	}
	return &bits
}
