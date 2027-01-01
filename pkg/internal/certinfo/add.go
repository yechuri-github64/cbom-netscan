// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package certinfo

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"maps"
	"math"
	"strconv"
	"time"

	"github.com/yechuri-github64/cbom-netscan/pkg/internal/algo"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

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

// Entry is one certificate of a configuration, with the private key stored
// with it, if any.
type Entry struct {
	Name string // the component's name, such as "FortiOS certificate local web"
	PEM  string // the certificate field's text, "" when it is not set
	// At is where the entry is, and Field where its certificate field is, with
	// line 0 when the entry has no such line.
	At, Field model.Evidence
	// Also are other places that refer to the certificate.
	Also       []model.Evidence
	Properties map[string]string // the vendor's own properties
	Key        *PrivateKey       // nil when no key is set
}

// PrivateKey is the private key stored with a certificate. Only its presence
// and form are recorded, never the key.
type PrivateKey struct {
	At         model.Evidence
	Properties map[string]string
	// Exposed says why the key is, or may be, readable in the backup, such as
	// "is an unencrypted PEM key"; it is empty for an encrypted key.
	Exposed string
}

// Refs are the bom-refs of a certificate's components, for what uses it.
type Refs struct {
	Cert   string
	KeyAlg string // the algorithm of its key; empty when the PEM does not parse
}

// Add adds the components of one certificate to inv. now is the reference
// time for the expiry check; if it is zero, expiry is recorded as not
// evaluated.
func Add(inv *model.Inventory, e Entry, now time.Time) Refs {
	b := builder{inv: inv, Entry: e}
	c := b.asset()
	b.scan(c)
	p, err := Parse(e.PEM)
	if err != nil {
		return Refs{Cert: b.unparseable(c, err)}
	}
	if p.lenient != "" {
		c.Properties["cbom-netscan:cert:parse"] = "lenient"
		c.Properties["cbom-netscan:cert:lenient-reason"] = p.lenient
	}
	key, sig := keyAlgorithm(p), signatureAlgorithm(p)
	b.warnUnknown(key, sig)
	keyID := b.algorithm(key)
	sigID := b.algorithm(sig)
	pub := b.publicKey(p.cert, key, keyID)
	fillCert(c.Cert, p.cert, sigID, pub.ID)
	b.validity(c, p.cert, now)
	c = inv.Add(c)
	b.privateKey(&key, keyID)
	return Refs{Cert: c.ID, KeyAlg: keyID}
}

// builder is an Entry whose components are being added.
type builder struct {
	inv *model.Inventory
	Entry
}

// evidence is where the certificate field is, or nothing if the entry has no
// such line.
func (b *builder) evidence() []model.Evidence {
	if b.Field.Line == 0 {
		return nil
	}
	return []model.Evidence{b.Field}
}

// asset is the certificate component before its PEM is parsed.
func (b *builder) asset() *model.Asset {
	c := &model.Asset{
		ID:         model.BOMRef(model.AssetTypeCertificate, b.Name),
		Type:       model.AssetTypeCertificate,
		Name:       b.Name,
		Cert:       &model.Cert{Format: "X.509", Extension: "pem"},
		Line:       b.At.Line,
		Properties: maps.Clone(b.Properties),
		Evidence:   append(b.evidence(), b.Also...),
	}
	if c.Properties == nil {
		c.Properties = map[string]string{}
	}
	return c
}

// scan looks at what else the certificate field holds before it is parsed. A
// private key block is counted by its BEGIN line only and warned about, never
// read.
func (b *builder) scan(c *model.Asset) {
	if b.PEM == "" {
		return
	}
	f := scanCertField(b.PEM)
	if f.keyBlocks > 0 {
		c.Properties["cbom-netscan:cert:key-blocks-in-certificate-field"] = strconv.Itoa(f.keyBlocks)
		b.warn("private-key-in-certificate-field",
			fmt.Sprintf("%s: the certificate field also holds a private key block (not read or shown); keys belong in private-key, and this one may be unencrypted in the backup", b.Name), b.Field)
	}
	if f.extraCerts > 0 {
		c.Properties["cbom-netscan:cert:additional-certificate-blocks"] = strconv.Itoa(f.extraCerts)
	}
	if f.other > 0 {
		c.Properties["cbom-netscan:cert:other-pem-blocks"] = strconv.Itoa(f.other)
	}
}

func (b *builder) warn(code, message string, at model.Evidence) {
	b.inv.AddWarning(model.Warning{Code: code, Message: message, Ev: at})
}

// unparseable adds a certificate whose PEM does not parse, without its
// details, warns, and returns its bom-ref.
func (b *builder) unparseable(c *model.Asset, err error) string {
	c.Properties["cbom-netscan:cert:parse"] = "failed"
	b.warn("cert-unparseable", fmt.Sprintf("%s: %v; reported without certificate details", b.Name, err), b.Field)
	c = b.inv.Add(c)
	b.privateKey(nil, "")
	return c.ID
}

// warnUnknown warns about a key or signature algorithm the tool does not
// recognise.
func (b *builder) warnUnknown(key, sig alg) {
	for _, u := range []struct {
		role string
		a    alg
	}{{"public key", key}, {"signature", sig}} {
		if u.a.a.Primitive == "unknown" {
			b.warn("unknown-algorithm",
				fmt.Sprintf("%s: the algorithm of its %s is not one the tool recognises (%s); it is reported as unknown", b.Name, u.role, u.a.name), b.At)
		}
	}
}

// algorithm adds the component of a key or signature algorithm and returns
// its bom-ref.
func (b *builder) algorithm(a alg) string {
	c := a.component()
	c.Evidence = b.evidence()
	return b.inv.Add(c).ID
}

// component is a new component for a key or signature algorithm.
func (a alg) component() *model.Asset {
	def := a.a
	algo.Complete(a.name, &def)
	oid := a.oid
	if oid == "" {
		oid = algo.OID(a.name)
	}
	return &model.Asset{
		ID:   model.BOMRef(model.AssetTypeAlgorithm, a.name),
		Type: model.AssetTypeAlgorithm,
		Name: a.name,
		OID:  oid,
		Alg:  &def,
	}
}

// RSAKey is a new component for an RSA key of this many bits, the same as that
// of a certificate's key, for a setting that names only the kind of key.
func RSAKey(bits int) *model.Asset { return rsaAlg("", bits).component() }

// publicKey adds the certificate's public key and returns the stored copy: a
// different key under the same name (a second edit) is split off as
// … (line N), and the certificate must point at it.
func (b *builder) publicKey(cert *x509.Certificate, key alg, keyID string) *model.Asset {
	spki := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return b.inv.Add(&model.Asset{
		ID:   model.BOMRef(model.AssetTypeRelatedMaterial, b.Name+" public key"),
		Type: model.AssetTypeRelatedMaterial,
		Name: b.Name + " public key",
		Line: b.At.Line,
		Mat: &model.Material{
			Type: "public-key", ID: "spki-sha256:" + hex.EncodeToString(spki[:]), AlgorithmRef: keyID,
			Size: sizePtr(key.bits),
		},
		Evidence: b.evidence(),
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
func (b *builder) validity(c *model.Asset, cert *x509.Certificate, now time.Time) {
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
		b.warn("cert-expired", fmt.Sprintf("%s expired on %s", b.Name, na.Format("2006-01-02")), b.Field)
	}
}

// privateKey records a private key's presence and form. A key that is, or may
// be, unencrypted in the backup gives a plaintext-private-key warning, without
// the value. key is the certificate's key algorithm, nil when it is not known.
func (b *builder) privateKey(key *alg, keyID string) {
	if b.Key == nil {
		return
	}
	m := &model.Material{Type: "private-key"}
	if key != nil {
		m.AlgorithmRef, m.Size = keyID, sizePtr(key.bits)
	}
	if b.Key.Exposed != "" {
		b.warn("plaintext-private-key",
			fmt.Sprintf("%s: the private key %s in the backup (value not shown); take backups with secrets encrypted", b.Name, b.Key.Exposed), b.Key.At)
	}
	b.inv.Add(&model.Asset{
		ID:         model.BOMRef(model.AssetTypeRelatedMaterial, b.Name+" private key"),
		Type:       model.AssetTypeRelatedMaterial,
		Name:       b.Name + " private key",
		Line:       b.At.Line,
		Mat:        m,
		Properties: b.Key.Properties,
		Evidence:   []model.Evidence{b.Key.At},
	})
}

func sizePtr(bits int) *int {
	if bits == 0 {
		return nil
	}
	return &bits
}
