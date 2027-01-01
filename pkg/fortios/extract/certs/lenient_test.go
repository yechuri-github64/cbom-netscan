// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package certs_test

// The certificates here are forged in the test: crypto/x509 builds each one
// for a stand-in key, then its serial number or public key is replaced. Their
// signatures do not verify; the extractor never checks signatures.

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/extract/certs"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

var (
	oidECPublicKey = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidPSS         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
)

// forgery says what to replace in a certificate crypto/x509 makes; nil
// fields keep what x509 made.
type forgery struct {
	signer crypto.Signer           // stand-in key that x509 signs with; default ECDSA P-256
	sigAlg x509.SignatureAlgorithm // default: x509's choice for signer
	serial *big.Int                // replaces the serial number (x509 refuses a negative one)
	spki   []byte                  // replaces the SubjectPublicKeyInfo
	sigOID asn1.ObjectIdentifier   // replaces the signature algorithm, with no parameters
	isCA   bool
}

// forge returns the PEM of a self-signed certificate for CN=forged.example,
// valid 2026-01-01 to 2027-01-01, with the replacements in f.
func forge(t *testing.T, f forgery) string {
	t.Helper()
	signer := f.signer
	if signer == nil {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		signer = key
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(0x1234), Subject: pkix.Name{CommonName: "forged.example", Organization: []string{"Example Lab"}},
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		SignatureAlgorithm: f.sigAlg, IsCA: f.isCA, BasicConstraintsValid: f.isCA,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, signer.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	if f.serial == nil && f.spki == nil && f.sigOID == nil {
		return toPEM(der)
	}
	var cert struct {
		TBS    asn1.RawValue
		SigAlg asn1.RawValue
		Sig    asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &cert); err != nil {
		t.Fatal(err)
	}
	// TBSCertificate fields (RFC 5280 §4.1): version, serialNumber,
	// signature, issuer, validity, subject, subjectPublicKeyInfo, extensions.
	var fields [][]byte
	for rest := cert.TBS.Bytes; len(rest) > 0; {
		var fl asn1.RawValue
		if rest, err = asn1.Unmarshal(rest, &fl); err != nil {
			t.Fatal(err)
		}
		fields = append(fields, fl.FullBytes)
	}
	sigAlg := cert.SigAlg.FullBytes
	if f.sigOID != nil {
		if sigAlg, err = asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: f.sigOID}); err != nil {
			t.Fatal(err)
		}
		fields[2] = sigAlg
	}
	if f.serial != nil {
		if fields[1], err = asn1.Marshal(f.serial); err != nil {
			t.Fatal(err)
		}
	}
	if f.spki != nil {
		fields[6] = f.spki
	}
	tbs, err := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: bytes.Join(fields, nil)})
	if err != nil {
		t.Fatal(err)
	}
	out, err := asn1.Marshal(struct {
		TBS    asn1.RawValue
		SigAlg asn1.RawValue
		Sig    asn1.BitString
	}{asn1.RawValue{FullBytes: tbs}, asn1.RawValue{FullBytes: sigAlg}, cert.Sig})
	if err != nil {
		t.Fatal(err)
	}
	return toPEM(out)
}

func toPEM(der []byte) string {
	return strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
}

// spki is a SubjectPublicKeyInfo with the given algorithm, parameters (nil
// for none), and key bytes.
func spki(t *testing.T, alg asn1.ObjectIdentifier, params any, key []byte) []byte {
	t.Helper()
	ai := pkix.AlgorithmIdentifier{Algorithm: alg}
	if params != nil {
		p, err := asn1.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		ai.Parameters = asn1.RawValue{FullBytes: p}
	}
	der, err := asn1.Marshal(struct {
		Alg pkix.AlgorithmIdentifier
		Key asn1.BitString
	}{ai, asn1.BitString{Bytes: key, BitLength: 8 * len(key)}})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// ecPoint is an uncompressed point's encoding for a curve of the given size;
// the coordinates are not on the curve, which nothing here checks.
func ecPoint(bits int) []byte {
	return append([]byte{0x04}, bytes.Repeat([]byte{0x01}, 2*((bits+7)/8))...)
}

func certConfig(entries map[string]string) string {
	var b strings.Builder
	b.WriteString(hdr + "config vpn certificate local\n")
	for _, name := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		if p, ok := entries[name]; ok {
			b.WriteString("    edit \"" + name + "\"\n        set private-key ENC c3ludGhldGljLWtleQ==\n        set certificate \"" + p + "\"\n    next\n")
		}
	}
	b.WriteString("end\n")
	return b.String()
}

// TestLenientCertificates: certificates crypto/x509 refuses (curves it does
// not implement, a negative serial number) keep their details, read
// leniently: no cert-unparseable warning, parse=lenient with a fixed reason,
// and the subject, validity, serial, key, and signature algorithm.
func TestLenientCertificates(t *testing.T) {
	curve := func(arcs ...int) asn1.ObjectIdentifier { return asn1.ObjectIdentifier(arcs) }
	cases := []struct {
		entry, pem, reason, serial  string
		keyAlg, curveName, keyLevel string
		classical, size             int
		isCA                        bool
	}{
		{"a", forge(t, forgery{spki: spki(t, oidECPublicKey, curve(1, 3, 36, 3, 3, 2, 8, 1, 1, 7), ecPoint(256))}),
			"elliptic curve not implemented by crypto/x509", "1234", "ECDSA-brainpoolP256r1", "brainpoolP256r1", "0", 128, 256, false},
		{"b", forge(t, forgery{spki: spki(t, oidECPublicKey, curve(1, 3, 36, 3, 3, 2, 8, 1, 1, 11), ecPoint(384)), isCA: true}),
			"elliptic curve not implemented by crypto/x509", "1234", "ECDSA-brainpoolP384r1", "brainpoolP384r1", "0", 192, 384, true},
		{"c", forge(t, forgery{spki: spki(t, oidECPublicKey, curve(1, 3, 132, 0, 10), ecPoint(256))}),
			"elliptic curve not implemented by crypto/x509", "1234", "ECDSA-secp256k1", "secp256k1", "0", 128, 256, false},
		{"d", forge(t, forgery{spki: spki(t, oidECPublicKey, curve(1, 2, 840, 10045, 3, 1, 1), ecPoint(192))}),
			"elliptic curve not implemented by crypto/x509", "1234", "ECDSA-P192", "secp192r1", "0", 80, 192, false},
		{"e", forge(t, forgery{serial: big.NewInt(-0x1234)}),
			"negative serial number", "-1234", "ECDSA-P256", "secp256r1", "0", 128, 256, false},
		{"f", forge(t, forgery{serial: big.NewInt(-0x1234), spki: spki(t, oidECPublicKey, curve(1, 3, 36, 3, 3, 2, 8, 1, 1, 7), ecPoint(256))}),
			"negative serial number; elliptic curve not implemented by crypto/x509", "-1234", "ECDSA-brainpoolP256r1", "brainpoolP256r1", "0", 128, 256, false},
	}
	entries := map[string]string{}
	for _, tc := range cases {
		entries[tc.entry] = tc.pem
	}
	_, inv := extract(t, certConfig(entries), now)
	if len(inv.Warnings) != 0 {
		t.Errorf("warnings = %+v, want none", inv.Warnings)
	}
	for _, tc := range cases {
		c := find(t, inv, local+tc.entry)
		prop(t, c, "cbom-netscan:cert:parse", "lenient")
		prop(t, c, "cbom-netscan:cert:lenient-reason", tc.reason)
		prop(t, c, "cbom-netscan:cert:is-ca", map[bool]string{true: "true", false: "false"}[tc.isCA])
		if c.Cert.SubjectName != "CN=forged.example,O=Example Lab" || c.Cert.IssuerName != c.Cert.SubjectName {
			t.Errorf("%s: subject %q issuer %q", tc.entry, c.Cert.SubjectName, c.Cert.IssuerName)
		}
		if c.Cert.NotValidBefore == nil || !c.Cert.NotValidBefore.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) ||
			c.Cert.NotValidAfter == nil || !c.Cert.NotValidAfter.Equal(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)) {
			t.Errorf("%s: validity %v to %v", tc.entry, c.Cert.NotValidBefore, c.Cert.NotValidAfter)
		}
		if c.Cert.Serial != tc.serial || len(c.Cert.SHA256) != 64 {
			t.Errorf("%s: serial %q sha256 %q", tc.entry, c.Cert.Serial, c.Cert.SHA256)
		}
		pub := byID(t, inv, c.Cert.SubjectPublicKeyRef)
		key := byID(t, inv, pub.Mat.AlgorithmRef)
		if key.Name != tc.keyAlg || key.OID != oidECPublicKey.String() || key.Alg.Primitive != "signature" ||
			key.Alg.Curve != tc.curveName || level(key) != tc.keyLevel ||
			key.Alg.ClassicalSecurityLevel == nil || *key.Alg.ClassicalSecurityLevel != tc.classical {
			t.Errorf("%s: key algorithm = %s %s %+v", tc.entry, key.Name, key.OID, *key.Alg)
		}
		if pub.Mat.Size == nil || *pub.Mat.Size != tc.size {
			t.Errorf("%s: public key size = %v, want %d", tc.entry, pub.Mat.Size, tc.size)
		}
		if priv := find(t, inv, local+tc.entry+" private key"); priv.Mat.AlgorithmRef != key.ID {
			t.Errorf("%s: private key algorithm %q, want %s", tc.entry, priv.Mat.AlgorithmRef, key.ID)
		}
		sig := byID(t, inv, c.Cert.SignatureAlgorithmRef)
		if sig.Name != "ECDSA-SHA256" || sig.OID != "1.2.840.10045.4.3.2" {
			t.Errorf("%s: signature algorithm = %s %s", tc.entry, sig.Name, sig.OID)
		}
	}
}

// TestLenientRef: Ref gives a leniently read certificate the bom-refs Extract
// gives it, so IPsec and SSL VPN link to its key algorithm.
func TestLenientRef(t *testing.T) {
	p := forge(t, forgery{spki: spki(t, oidECPublicKey, asn1.ObjectIdentifier{1, 3, 132, 0, 10}, ecPoint(256))})
	tr, inv := extract(t, certConfig(map[string]string{"a": p}), now)
	c := find(t, inv, local+"a")
	r := certs.NewIndex(tr).Ref(tr.Scopes()[0], "a")
	if r.Cert != c.ID || r.KeyAlg != byID(t, inv, c.Cert.SubjectPublicKeyRef).Mat.AlgorithmRef {
		t.Errorf("Ref = %+v, want the certificate %s and its key algorithm", r, c.ID)
	}
}

// TestLenientStillRejectsDamage: lenient reading is not a way around a damaged
// certificate. Each of these has a lenient cause and another fault, or a fault
// that only looks like one, and still gives cert-unparseable and no details:
// truncated, data after it, an invalid date, a P-256 point that is not on the
// curve (a curve Go implements, so not a lenient cause), and a brainpool point
// of the wrong length.
func TestLenientStillRejectsDamage(t *testing.T) {
	brainpool := asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 7}
	p256 := asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
	block, _ := pem.Decode([]byte(forge(t, forgery{serial: big.NewInt(-5)})))
	bpBlock, _ := pem.Decode([]byte(forge(t, forgery{spki: spki(t, oidECPublicKey, brainpool, ecPoint(256))})))
	// The forged notBefore, 2026-01-01, is the UTCTime 260101000000Z.
	badDate := bytes.Replace(bpBlock.Bytes, []byte("260101000000Z"), []byte("26X101000000Z"), 1)
	if bytes.Equal(badDate, bpBlock.Bytes) {
		t.Fatal("notBefore not found in the forged certificate")
	}
	damaged := map[string]string{
		"a": toPEM(block.Bytes[:len(block.Bytes)-10]),
		"b": toPEM(append(bytes.Clone(block.Bytes), 0x05, 0x00)),
		"c": toPEM(badDate),
		"d": forge(t, forgery{spki: spki(t, oidECPublicKey, p256, ecPoint(256))}),
		"e": forge(t, forgery{spki: spki(t, oidECPublicKey, brainpool, ecPoint(384))}),
	}
	_, inv := extract(t, certConfig(damaged), now)
	for name := range damaged {
		c := find(t, inv, local+name)
		prop(t, c, "cbom-netscan:cert:parse", "failed")
		noProp(t, c, "cbom-netscan:cert:lenient-reason")
		if c.Cert.SubjectName != "" || c.Cert.SubjectPublicKeyRef != "" {
			t.Errorf("%s: damaged certificate has details: %+v", name, *c.Cert)
		}
	}
	unparseable := 0
	for _, w := range inv.Warnings {
		if w.Code == "cert-unparseable" {
			unparseable++
		}
	}
	if unparseable != len(damaged) || len(inv.Warnings) != len(damaged) {
		t.Errorf("warnings = %+v, want one cert-unparseable each", inv.Warnings)
	}
}

// TestPostQuantumAndPSSKeys: ML-DSA keys are post-quantum signatures with
// their FIPS 204 category, one component for the key and the signature, and
// no classical level or size; an RSA key restricted to PSS is a signature key
// named by its modulus, quantum-vulnerable (level 0). Neither is a bare OID.
func TestPostQuantumAndPSSKeys(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	mldsa := func(last, keyLen int) string {
		oid := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, last}
		return forge(t, forgery{spki: spki(t, oid, nil, bytes.Repeat([]byte{0x02}, keyLen)), sigOID: oid})
	}
	cfg := certConfig(map[string]string{
		"a": mldsa(17, 1312),
		"b": mldsa(18, 1952),
		"c": mldsa(19, 2592),
		"d": forge(t, forgery{signer: rsaKey, sigAlg: x509.SHA256WithRSAPSS,
			spki: spki(t, oidPSS, nil, x509.MarshalPKCS1PublicKey(&rsaKey.PublicKey))}),
	})
	_, inv := extract(t, cfg, now)
	if len(inv.Warnings) != 0 {
		t.Errorf("warnings = %+v, want none", inv.Warnings)
	}
	for _, tc := range []struct {
		entry, name, oid, psi, level string
	}{
		{"a", "ML-DSA-44", "2.16.840.1.101.3.4.3.17", "44", "2"},
		{"b", "ML-DSA-65", "2.16.840.1.101.3.4.3.18", "65", "3"},
		{"c", "ML-DSA-87", "2.16.840.1.101.3.4.3.19", "87", "5"},
	} {
		c := find(t, inv, local+tc.entry)
		noProp(t, c, "cbom-netscan:cert:parse")
		pub := byID(t, inv, c.Cert.SubjectPublicKeyRef)
		key := byID(t, inv, pub.Mat.AlgorithmRef)
		if key.Name != tc.name || key.OID != tc.oid || key.Alg.Primitive != "signature" || key.Alg.ParameterSetIdentifier != tc.psi ||
			level(key) != tc.level || key.Alg.ClassicalSecurityLevel != nil {
			t.Errorf("%s: key algorithm = %s %s %+v", tc.entry, key.Name, key.OID, *key.Alg)
		}
		if pub.Mat.Size != nil {
			t.Errorf("%s: public key size = %d, want none", tc.entry, *pub.Mat.Size)
		}
		if c.Cert.SignatureAlgorithmRef != key.ID {
			t.Errorf("%s: signature algorithm %s and key algorithm %s differ; want one component", tc.entry, c.Cert.SignatureAlgorithmRef, key.ID)
		}
	}

	c := find(t, inv, local+"d")
	noProp(t, c, "cbom-netscan:cert:parse")
	pub := byID(t, inv, c.Cert.SubjectPublicKeyRef)
	key := byID(t, inv, pub.Mat.AlgorithmRef)
	if key.Name != "RSASSA-PSS-2048" || key.OID != oidPSS.String() || key.Alg.Primitive != "signature" ||
		key.Alg.ParameterSetIdentifier != "2048" || level(key) != "0" ||
		key.Alg.ClassicalSecurityLevel == nil || *key.Alg.ClassicalSecurityLevel != 112 {
		t.Errorf("PSS key algorithm = %s %s %+v", key.Name, key.OID, *key.Alg)
	}
	if pub.Mat.Size == nil || *pub.Mat.Size != 2048 {
		t.Errorf("PSS public key size = %v, want 2048", pub.Mat.Size)
	}
	sig := byID(t, inv, c.Cert.SignatureAlgorithmRef)
	if sig.Name != "SHA256-RSAPSS" || sig.OID != oidPSS.String() || sig.Alg.Padding != "other" || sig.ID == key.ID {
		t.Errorf("PSS signature algorithm = %s %s %+v, want SHA256-RSAPSS apart from the key", sig.Name, sig.OID, *sig.Alg)
	}
	for _, a := range inv.Assets {
		if a.Type == model.AssetTypeAlgorithm && strings.HasPrefix(a.Name, "OID ") {
			t.Errorf("component %s is a bare OID", a.Name)
		}
	}
}

// TestSLHDSAAndUnknownAlgorithms: SLH-DSA keys and signatures (FIPS 205, pure
// and pre-hash) are named with their parameter set and category instead of a
// bare OID; an algorithm the tool does not know stays a bare OID and gets an
// unknown-algorithm warning for the key and for the signature.
func TestSLHDSAAndUnknownAlgorithms(t *testing.T) {
	cert := func(oid asn1.ObjectIdentifier, keyLen int) string {
		return forge(t, forgery{spki: spki(t, oid, nil, bytes.Repeat([]byte{0x02}, keyLen)), sigOID: oid})
	}
	cfg := certConfig(map[string]string{
		"a": cert(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 20}, 32),
		"b": cert(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 46}, 64),
		"c": cert(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}, 32),
	})
	_, inv := extract(t, cfg, now)
	for _, tc := range []struct{ entry, name, psi, level string }{
		{"a", "SLH-DSA-SHA2-128s", "SHA2-128s", "1"},
		{"b", "HashSLH-DSA-SHAKE-256f-with-SHAKE256", "SHAKE-256f", "5"},
	} {
		c := find(t, inv, local+tc.entry)
		key := byID(t, inv, byID(t, inv, c.Cert.SubjectPublicKeyRef).Mat.AlgorithmRef)
		if key.Name != tc.name || key.Alg.Primitive != "signature" || key.Alg.ParameterSetIdentifier != tc.psi || level(key) != tc.level {
			t.Errorf("%s: key algorithm = %s %+v", tc.entry, key.Name, *key.Alg)
		}
		if c.Cert.SignatureAlgorithmRef != key.ID {
			t.Errorf("%s: signature algorithm %s, want the key's %s", tc.entry, c.Cert.SignatureAlgorithmRef, key.ID)
		}
	}
	var unknown []string
	for _, w := range inv.Warnings {
		if w.Code == "unknown-algorithm" {
			unknown = append(unknown, w.Message)
		}
	}
	if len(unknown) != 2 || !strings.Contains(unknown[0], local+"c") || !strings.Contains(unknown[0], "OID 1.3.6.1.4.1.99999.1") {
		t.Errorf("unknown-algorithm warnings = %q, want two (key and signature) for c only", unknown)
	}
}
