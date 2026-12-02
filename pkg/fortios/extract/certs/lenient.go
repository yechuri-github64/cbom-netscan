// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package certs

import (
	"bytes"
	"crypto/ecdh"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"sync"
)

// Lenient reading. crypto/x509 refuses two kinds of certificate that are
// otherwise sound and worth inventorying: a key on a named curve Go does not
// implement (brainpool, secp256k1, P-192; see ecCurves), and a negative
// serial number, which RFC 5280 §4.1.2.2 forbids and Go rejects. Without
// their details the CBOM would show such a certificate with no subject,
// validity, or key.
//
// parseLenient takes only those two causes, and checks that the cause is the
// certificate's only fault: it replaces just that field (the key with a
// stand-in P-256 key, the serial number with its absolute value) and hands
// the result back to crypto/x509. If crypto/x509 still refuses it, the
// certificate is damaged in some other way and is reported unparseable, as
// before; nothing is accepted that crypto/x509 would not accept but for the
// one cause. The details then come from crypto/x509 itself, with the real
// serial number and key put back, so they are exactly what a strict parse
// would give. Like the strict path, nothing is verified: no signature,
// chain, or extension is checked.

// Reasons recorded in cbom-netscan:cert:lenient-reason. They are fixed
// strings, not Go's error text, so the output does not change with Go.
const (
	reasonNegativeSerial = "negative serial number"
	reasonCurve          = "elliptic curve not implemented by crypto/x509"
)

// errNotLenient: crypto/x509 refused the certificate for a reason lenient
// reading does not cover, or for that reason and another fault.
var errNotLenient = errors.New("not a certificate lenient reading covers")

// rawCert is the Certificate structure (RFC 5280 §4.1) with every part kept
// as encoded, so a patched copy re-encodes the untouched parts byte for byte.
type rawCert struct {
	TBS    asn1.RawValue
	SigAlg asn1.RawValue
	Sig    asn1.RawValue
}

// tbsFields splits a TBSCertificate into its encoded fields and returns the
// index of serialNumber (0, or 1 after an explicit version); the
// subjectPublicKeyInfo is five fields later (RFC 5280 §4.1).
func tbsFields(tbs asn1.RawValue) ([][]byte, int, error) {
	if tbs.Class != asn1.ClassUniversal || tbs.Tag != asn1.TagSequence || !tbs.IsCompound {
		return nil, 0, errNotLenient
	}
	var fields [][]byte
	for rest := tbs.Bytes; len(rest) > 0; {
		var f asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &f); err != nil {
			return nil, 0, err
		}
		fields = append(fields, f.FullBytes)
	}
	serial := 0
	if len(fields) > 0 {
		var first asn1.RawValue
		if _, err := asn1.Unmarshal(fields[0], &first); err == nil && first.Class == asn1.ClassContextSpecific && first.Tag == 0 {
			serial = 1
		}
	}
	if len(fields) < serial+6 {
		return nil, 0, errNotLenient
	}
	return fields, serial, nil
}

// patchTBS re-encodes the certificate with the serialNumber and
// subjectPublicKeyInfo fields replaced (nil keeps one), leaving every other
// byte as it was.
func patchTBS(c rawCert, serialDER, spkiDER []byte) ([]byte, error) {
	fields, i, err := tbsFields(c.TBS)
	if err != nil {
		return nil, err
	}
	if serialDER != nil {
		fields[i] = serialDER
	}
	if spkiDER != nil {
		fields[i+5] = spkiDER
	}
	tbs, err := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: bytes.Join(fields, nil)})
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true,
		Bytes: bytes.Join([][]byte{tbs, c.SigAlg.FullBytes, c.Sig.FullBytes}, nil)})
}

// standInSPKI is a valid P-256 SubjectPublicKeyInfo (the base point, private
// scalar 1), put in place of a key on a curve crypto/x509 does not implement
// so that crypto/x509 checks the rest of the certificate.
var standInSPKI = sync.OnceValues(func() ([]byte, error) {
	one := make([]byte, 32)
	one[31] = 1
	k, err := ecdh.P256().NewPrivateKey(one)
	if err != nil {
		return nil, err
	}
	return x509.MarshalPKIXPublicKey(k.PublicKey())
})

// unsupportedCurve reports whether a SubjectPublicKeyInfo is an EC key on a
// curve in ecCurves whose point is encoded with that curve's length (SEC 1
// §2.3.3: 04 then both coordinates, or 02/03 then one). The point itself is
// not checked: that needs the curve's arithmetic, which Go does not have.
func unsupportedCurve(spkiDER []byte) bool {
	var spki struct {
		Alg pkix.AlgorithmIdentifier
		Key asn1.BitString
	}
	if rest, err := asn1.Unmarshal(spkiDER, &spki); err != nil || len(rest) > 0 || spki.Alg.Algorithm.String() != oidECPublicKey {
		return false
	}
	var curve asn1.ObjectIdentifier
	if rest, err := asn1.Unmarshal(spki.Alg.Parameters.FullBytes, &curve); err != nil || len(rest) > 0 {
		return false
	}
	ec, ok := ecCurves[curve.String()]
	if !ok || spki.Key.BitLength != 8*len(spki.Key.Bytes) || len(spki.Key.Bytes) == 0 {
		return false
	}
	n, k := (ec.bits+7)/8, spki.Key.Bytes
	return (k[0] == 0x04 && len(k) == 1+2*n) || ((k[0] == 0x02 || k[0] == 0x03) && len(k) == 1+n)
}

// parseLenient reads a certificate crypto/x509 refused, if the refusal is
// one lenient reading covers (see above). It returns the certificate and why
// crypto/x509 refused it, or an error, and then the certificate is reported
// unparseable as before.
func parseLenient(der []byte) (*x509.Certificate, string, error) {
	var c rawCert
	if rest, err := asn1.Unmarshal(der, &c); err != nil || len(rest) > 0 {
		return nil, "", errNotLenient
	}
	fields, i, err := tbsFields(c.TBS)
	if err != nil {
		return nil, "", errNotLenient
	}
	var serial *big.Int
	if rest, err := asn1.Unmarshal(fields[i], &serial); err != nil || len(rest) > 0 {
		return nil, "", errNotLenient
	}
	spkiDER := fields[i+5]

	var reasons []string
	var serialPatch, spkiPatch []byte
	if serial.Sign() < 0 {
		reasons = append(reasons, reasonNegativeSerial)
		if serialPatch, err = asn1.Marshal(new(big.Int).Neg(serial)); err != nil {
			return nil, "", errNotLenient
		}
	}
	if unsupportedCurve(spkiDER) {
		reasons = append(reasons, reasonCurve)
		if spkiPatch, err = standInSPKI(); err != nil {
			return nil, "", errNotLenient
		}
	}
	if len(reasons) == 0 {
		return nil, "", errNotLenient
	}
	patched, err := patchTBS(c, serialPatch, spkiPatch)
	if err != nil {
		return nil, "", errNotLenient
	}
	cert, err := x509.ParseCertificate(patched)
	if err != nil {
		return nil, "", errNotLenient // damaged in another way too
	}

	// Put back what was replaced. Raw and RawSubjectPublicKeyInfo are what
	// the fingerprint, the SPKI id, and the key algorithm are read from.
	cert.Raw, cert.RawTBSCertificate = der, c.TBS.FullBytes
	cert.SerialNumber = serial
	if spkiPatch != nil {
		cert.RawSubjectPublicKeyInfo = spkiDER
		cert.PublicKey = nil // parsePEM names the curve from its OID
	}
	reason := reasons[0]
	for _, r := range reasons[1:] {
		reason += "; " + r
	}
	return cert, reason, nil
}
