// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package certs

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/tree"
)

// TestCABFMaxDays checks each step of Baseline Requirements §6.3.2 at the
// last second before it and the first second of it.
func TestCABFMaxDays(t *testing.T) {
	at := func(s string) time.Time {
		v, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, tc := range []struct {
		issued string
		want   int
	}{
		{"2020-09-01T00:00:00Z", 398},
		{"2026-03-14T23:59:59Z", 398},
		{"2026-03-15T00:00:00Z", 200},
		{"2027-03-14T23:59:59Z", 200},
		{"2027-03-15T00:00:00Z", 100},
		{"2029-03-14T23:59:59Z", 100},
		{"2029-03-15T00:00:00Z", 47},
		{"2035-01-01T00:00:00Z", 47},
		// A notBefore in another zone is compared as an instant.
		{"2027-03-15T01:00:00+02:00", 200},
	} {
		if got, _ := cabfMaxDays(at(tc.issued)); got != tc.want {
			t.Errorf("cabfMaxDays(%s) = %d, want %d", tc.issued, got, tc.want)
		}
	}
}

// TestValidityDays: the period is inclusive and any part of a day counts, so
// a certificate whose notAfter is exactly N days after notBefore is valid
// for N+1 days, and one second less is N days.
func TestValidityDays(t *testing.T) {
	nb := time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		after time.Duration
		want  int
	}{
		{0, 1},
		{time.Second, 1},
		{24*time.Hour - time.Second, 1},
		{24 * time.Hour, 2},
		{100*24*time.Hour - time.Second, 100}, // the longest certificate allowed from 2027-03-15
		{100 * 24 * time.Hour, 101},           // one second too long
	} {
		c := &x509.Certificate{NotBefore: nb, NotAfter: nb.Add(tc.after)}
		if got := validityDays(c); got != tc.want {
			t.Errorf("validityDays(notAfter = notBefore + %v) = %d, want %d", tc.after, got, tc.want)
		}
	}
}

// TestSignatureNamesDoNotShadowKeyNames: key and signature algorithm
// components share one namespace of bom-refs, so a signature algorithm may
// share a key algorithm's name only if it is the same algorithm with the
// same definition (pure Ed25519, Ed448, and ML-DSA). Covers every signature
// algorithm crypto/x509 knows, and Ed448 and ML-DSA, which it does not.
func TestSignatureNamesDoNotShadowKeyNames(t *testing.T) {
	dsaKeyName := regexp.MustCompile(`^DSA-[0-9]+$`) // DSA-SHA256 is a signature name
	keyPrefixes := []string{"RSA-", "RSASSA-PSS-", "ECDSA-P", "ECDSA-secp", "ECDSA-brainpool", "ML-DSA-", "OID "}
	for sa := x509.SignatureAlgorithm(1); sa < 64; sa++ {
		name := sa.String()
		if _, err := strconv.Atoi(name); err == nil {
			continue // not a known algorithm
		}
		got := signatureAlgorithm(&parsed{cert: &x509.Certificate{SignatureAlgorithm: sa}, sigOID: "oid"})
		if got.name == "Ed25519" {
			if want := ed25519Alg("oid"); !reflect.DeepEqual(got, want) {
				t.Errorf("Ed25519 signature = %+v, key = %+v; want one definition", got, want)
			}
			continue
		}
		if strings.HasPrefix(got.name, "ML-DSA-") {
			// Go 1.27 knows ML-DSA. A real certificate carries the ML-DSA
			// OID, which signatureAlgorithm checks first, so it gets the
			// key's definition; the OID loop below checks that.
			continue
		}
		for _, p := range keyPrefixes {
			if strings.HasPrefix(got.name, p) {
				t.Errorf("signature algorithm %v is named %q, like a key algorithm", sa, got.name)
			}
		}
		if dsaKeyName.MatchString(got.name) {
			t.Errorf("signature algorithm %v is named %q, like a key algorithm", sa, got.name)
		}
	}
	for _, oid := range []string{oidEd448, "2.16.840.1.101.3.4.3.17", "2.16.840.1.101.3.4.3.18", "2.16.840.1.101.3.4.3.19"} {
		// Whatever crypto/x509 makes of the signature algorithm: unknown
		// (Go 1.26), or any constant (Go 1.27 has ML-DSA ones).
		for sa := x509.SignatureAlgorithm(0); sa < 64; sa++ {
			p := &parsed{cert: &x509.Certificate{SignatureAlgorithm: sa}, sigOID: oid, keyOID: oid}
			if oid == oidEd448 && sa != x509.UnknownSignatureAlgorithm {
				break // Ed448 is recognised only when Go does not know the algorithm
			}
			if sig, key := signatureAlgorithm(p), keyAlgorithm(p); strings.HasPrefix(sig.name, "OID ") || !reflect.DeepEqual(sig, key) {
				t.Errorf("%s (x509 %v): signature = %+v, key = %+v; want one definition", oid, sa, sig, key)
			}
		}
	}
}

// fixtureDER returns the DER of every test certificate, by file name.
func fixtureDER(t *testing.T) map[string][]byte {
	t.Helper()
	files, err := filepath.Glob("testdata/*.pem")
	if err != nil || len(files) == 0 {
		t.Fatalf("no test certificates: %v", err)
	}
	out := map[string][]byte{}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(data)
		if block == nil {
			t.Fatalf("%s: no PEM block", f)
		}
		out[f] = block.Bytes
	}
	return out
}

// withSerial re-encodes a certificate with another serial number.
func withSerial(t *testing.T, der []byte, serial *big.Int) []byte {
	t.Helper()
	var c rawCert
	if _, err := asn1.Unmarshal(der, &c); err != nil {
		t.Fatal(err)
	}
	s, err := asn1.Marshal(serial)
	if err != nil {
		t.Fatal(err)
	}
	out, err := patchTBS(c, s, nil)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestLenientMatchesStrict: every test certificate, given a negative serial
// number, is read leniently and described exactly as crypto/x509 describes
// the original, except for the serial number's sign and the raw bytes.
// Certificates crypto/x509 accepts are not read leniently at all.
func TestLenientMatchesStrict(t *testing.T) {
	for f, der := range fixtureDER(t) {
		strict, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("%s: crypto/x509: %v", f, err)
		}
		if _, _, err := parseLenient(der); err == nil {
			t.Errorf("%s: parseLenient accepted a certificate with no lenient cause", f)
		}
		neg := withSerial(t, der, new(big.Int).Neg(strict.SerialNumber))
		if _, err := x509.ParseCertificate(neg); err == nil {
			t.Fatalf("%s: crypto/x509 accepted a negative serial number; the test needs another cause", f)
		}
		lenient, reason, err := parseLenient(neg)
		if err != nil || reason != reasonNegativeSerial {
			t.Fatalf("%s: parseLenient = %v, %q; want the negative serial read", f, err, reason)
		}
		for _, d := range []struct {
			what      string
			got, want any
		}{
			{"subject", lenient.Subject.String(), strict.Subject.String()},
			{"issuer", lenient.Issuer.String(), strict.Issuer.String()},
			{"serial", lenient.SerialNumber.Text(16), "-" + strict.SerialNumber.Text(16)},
			{"notBefore", lenient.NotBefore.UTC(), strict.NotBefore.UTC()},
			{"notAfter", lenient.NotAfter.UTC(), strict.NotAfter.UTC()},
			{"is-ca", lenient.IsCA, strict.IsCA},
			{"signature algorithm", lenient.SignatureAlgorithm, strict.SignatureAlgorithm},
			{"key algorithm", lenient.PublicKeyAlgorithm, strict.PublicKeyAlgorithm},
			{"version", lenient.Version, strict.Version},
			{"raw", string(lenient.Raw), string(neg)},
			{"spki", string(lenient.RawSubjectPublicKeyInfo), string(strict.RawSubjectPublicKeyInfo)},
			{"public key present", lenient.PublicKey != nil, strict.PublicKey != nil},
		} {
			if !reflect.DeepEqual(d.got, d.want) {
				t.Errorf("%s: %s: lenient %v, crypto/x509 %v", f, d.what, d.got, d.want)
			}
		}
	}
}

// TestLenientRejectsCorruption flips every byte of every test certificate
// three ways. Lenient reading may take a corrupted certificate only when the
// corruption makes the serial number negative and nothing else is wrong:
// the serial's sign is the one change crypto/x509 refuses and lenient
// reading covers on a certificate whose key Go implements.
func TestLenientRejectsCorruption(t *testing.T) {
	for f, der := range fixtureDER(t) {
		var tried, refused, lenient int
		for i := range der {
			for _, mask := range []byte{0x01, 0x80, 0xff} {
				m := bytes.Clone(der)
				m[i] ^= mask
				if _, err := x509.ParseCertificate(m); err == nil {
					continue
				}
				tried++
				c, reason, err := parseLenient(m)
				if err != nil {
					refused++
					continue
				}
				lenient++
				if reason != reasonNegativeSerial || c.SerialNumber.Sign() >= 0 {
					t.Errorf("%s: byte %d ^ %#x read leniently as %q (serial %v); only a negative serial may be", f, i, mask, reason, c.SerialNumber)
				}
				if _, err := x509.ParseCertificate(withSerial(t, m, new(big.Int).Neg(c.SerialNumber))); err != nil {
					t.Errorf("%s: byte %d ^ %#x read leniently, but is damaged beyond its serial: %v", f, i, mask, err)
				}
			}
		}
		t.Logf("%s: %d corruptions crypto/x509 refused: %d refused leniently too, %d read as a negative serial", f, tried, refused, lenient)
	}
}

// FuzzScanCertField: the block scanner must end on any text, and the
// certificate text it returns must be one complete CERTIFICATE block with
// no other BEGIN line inside.
func FuzzScanCertField(f *testing.F) {
	f.Add("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----")
	f.Add("-----BEGIN PRIVATE KEY-----\nx\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----")
	f.Add("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n-----BEGIN RSA PRIVATE KEY-----")
	f.Add("-----BEGIN -----\n-----END -----")
	f.Fuzz(func(t *testing.T, text string) {
		c := scanCertField(text)
		if c.cert == "" {
			return
		}
		lines := strings.Split(c.cert, "\n")
		if pemLabel(lines[0]) != "CERTIFICATE" || !isEndLine(lines[len(lines)-1], "CERTIFICATE") {
			t.Fatalf("certificate text is not one complete CERTIFICATE block")
		}
		for _, l := range lines[1:] {
			if pemLabel(l) != "" {
				t.Fatalf("certificate text contains another BEGIN line, so it could decode an inner block")
			}
		}
	})
}

// TestDocumentedCountingExamples pins the examples in the package
// documentation: a certificate whose notAfter is exactly 365 days after its
// notBefore counts as 366 days, one second less as 365; and the limit is
// chosen by notBefore alone, however late notAfter is.
func TestDocumentedCountingExamples(t *testing.T) {
	nb := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	year := 365 * 24 * time.Hour
	if got := validityDays(&x509.Certificate{NotBefore: nb, NotAfter: nb.Add(year)}); got != 366 {
		t.Errorf("notAfter = notBefore + 365 days: %d days, want 366", got)
	}
	if got := validityDays(&x509.Certificate{NotBefore: nb, NotAfter: nb.Add(year - time.Second)}); got != 365 {
		t.Errorf("notAfter = notBefore + 365 days - 1s: %d days, want 365", got)
	}
	// Started a second before 2026-03-15 and ending years later: still the
	// 398-day rule, because only notBefore is used.
	start := time.Date(2026, 3, 14, 23, 59, 59, 0, time.UTC)
	if max, rule := cabfMaxDays(start); max != 398 || rule != "notBefore before 2026-03-15" {
		t.Errorf("cabfMaxDays(%s) = %d %q", start, max, rule)
	}
}

// TestPEMLabel: the label is read from a BEGIN line even with text after the
// closing dashes; anything else is not a BEGIN line.
func TestPEMLabel(t *testing.T) {
	for line, want := range map[string]string{
		"-----BEGIN PRIVATE KEY-----":            "PRIVATE KEY",
		"  -----BEGIN CERTIFICATE-----\r":        "CERTIFICATE",
		"-----BEGIN PRIVATE KEY----- trailing":   "PRIVATE KEY",
		"-----BEGIN RSA PRIVATE KEY-----x":       "RSA PRIVATE KEY",
		"-----BEGIN PRIVATE KEY":                 "",
		"x -----BEGIN PRIVATE KEY-----":          "",
		"-----BEGIN -----":                       "",
		"-----END PRIVATE KEY-----":              "",
		"c3ludGhldGlj":                           "",
		"-----BEGIN ENCRYPTED PRIVATE KEY-----z": "ENCRYPTED PRIVATE KEY",
		"\uFEFF-----BEGIN PRIVATE KEY-----":      "PRIVATE KEY",
	} {
		if got := pemLabel(line); got != want {
			t.Errorf("pemLabel(%q) = %q, want %q", line, got, want)
		}
	}
	if !isEndLine("-----END PRIVATE KEY----- trailing", "PRIVATE KEY") || isEndLine("-----END RSA PRIVATE KEY-----", "PRIVATE KEY") {
		t.Errorf("isEndLine does not match the END line with trailing text, or matches another label")
	}
	// A byte order mark before the END line is skipped, as before BEGIN.
	if !isEndLine("\uFEFF-----END PRIVATE KEY-----", "PRIVATE KEY") || !isEndLine(" \uFEFF\uFEFF-----END CERTIFICATE-----\r", "CERTIFICATE") {
		t.Errorf("isEndLine does not skip a leading byte order mark")
	}
}

// TestNestedCertificateNotDecoded: a CERTIFICATE block with a BEGIN line
// inside is never handed to pem.Decode, so the inner block's body is never
// decoded; parsePEM says why.
func TestNestedCertificateNotDecoded(t *testing.T) {
	text := "-----BEGIN CERTIFICATE-----\nMIIB\n-----BEGIN EC PRIVATE KEY-----\nc3ludGhldGlj\n-----END EC PRIVATE KEY-----\nMIIB\n-----END CERTIFICATE-----"
	f := scanCertField(text)
	if f.cert != "" || f.nestedCerts != 1 || f.keyBlocks != 1 {
		t.Errorf("scanCertField = %+v, want no certificate text, 1 nested certificate, 1 key", f)
	}
	_, err := parsePEM(&tree.Attr{Values: []string{text}})
	if err == nil || !strings.Contains(err.Error(), "not decoded") {
		t.Errorf("parsePEM error = %v", err)
	}
}
