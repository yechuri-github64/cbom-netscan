// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// The verdict and note IDs the pqc logic produces (docs/proposals/assess.md
// §4). They are part of the JSON report's interface; the pqc rule-set file
// gives each a label or text, and must give exactly these.
const (
	VerdictPQ         = "pq"
	VerdictHybrid     = "hybrid"
	VerdictOtherPQ    = "other-pq"
	VerdictPPK        = "ppk"
	VerdictPQOptional = "pq-optional"
	VerdictClassical  = "classical"
	VerdictPSK        = "psk"
	VerdictUnknown    = "unknown"
	// An IPsec tunnel that can send its traffic without encryption has one of
	// these, for no key exchange keeps that traffic secret.
	VerdictEncryptionOptional = "encryption-optional"
	VerdictUnencrypted        = "unencrypted"

	NoteMLKEMAlone     = "mlkem-alone"
	NoteLowestCategory = "lowest-category"
	NoteOtherKEM       = "other-kem"
	NotePPK            = "ppk"
	NotePPKEAP         = "ppk-eap"
	NoteIKEv1PSK       = "ikev1-psk"
	NoteAddKEResponder = "addke-responder"
	// NoteAddKEFallback is on a PAN-OS tunnel whose additional key exchanges
	// count as optional, because the firewall falls back without them.
	NoteAddKEFallback = "addke-fallback"
	// NoteChildlessIKE is a phase 2's note: its phase 1's verdict stands,
	// but its own, better key exchange may be used from the start.
	NoteChildlessIKE = "childless-ike"
	// NoteCertNotInBackup is an authentication note: the configuration
	// names a certificate the backup does not hold.
	NoteCertNotInBackup = "cert-not-in-backup"
	// NoteCertNotInConfig is the same for PAN-OS, where Panorama may have the
	// certificate.
	NoteCertNotInConfig = "cert-not-in-config"
)

// The IDs a key exchange verdict, an authentication verdict and a note take.
var (
	KeyExchangeVerdicts    = []string{VerdictPQ, VerdictHybrid, VerdictOtherPQ, VerdictPPK, VerdictPQOptional, VerdictClassical, VerdictUnknown, VerdictEncryptionOptional, VerdictUnencrypted}
	AuthenticationVerdicts = []string{VerdictPQ, VerdictClassical, VerdictPSK, VerdictUnknown}
	PQCNotes               = []string{NoteMLKEMAlone, NoteLowestCategory, NoteOtherKEM, NotePPK, NotePPKEAP, NoteIKEv1PSK, NoteAddKEResponder, NoteAddKEFallback, NoteChildlessIKE, NoteCertNotInBackup, NoteCertNotInConfig}
)

// InClear reports whether a key exchange verdict says that a tunnel can send its
// traffic without encryption, whatever its key exchange is.
func InClear(verdict string) bool {
	return verdict == VerdictUnencrypted || verdict == VerdictEncryptionOptional
}

// PQCData is the data of the pqc rule set. The verdict logic is code (package
// assess); this holds what it looks up and what reports print.
type PQCData struct {
	// KEMs are the post-quantum KEMs that count as post-quantum, with their
	// NIST security categories. A KEM not listed is named in a note but not
	// counted.
	KEMs []PQAlgorithm `json:"kems"`
	// Signatures are the post-quantum signature algorithms that count as
	// post-quantum authentication.
	Signatures []PQAlgorithm `json:"signatures"`
	// Classical recognises the classical public-key and signature algorithms
	// (RSA, ECDSA, EdDSA, DSA) that authentication can use. An algorithm
	// that is neither listed here nor a post-quantum signature is unknown.
	Classical ClassicalKeys `json:"classicalPublicKey"`
	// Unencrypted selects what encrypts nothing: an algorithm that stands for
	// no encryption, or an IPsec tunnel whose protocol has none.
	Unencrypted    []Matcher `json:"unencrypted"`
	KeyExchange    []Verdict `json:"keyExchangeVerdicts"`
	Authentication []Verdict `json:"authenticationVerdicts"`
	Notes          []Note    `json:"notes"`
	// Basis cites the sources of the verdict logic itself, such as why a
	// phase 2 takes its phase 1's protection.
	Basis []Basis `json:"basis"`
}

// PQAlgorithm is a standardised post-quantum algorithm, recognised by OID or,
// in a CBOM without OIDs, by name.
type PQAlgorithm struct {
	Name     string   `json:"name"`
	OID      string   `json:"oid"`
	Category int      `json:"category"`
	Standard string   `json:"standard"`
	Sources  []Source `json:"sources"`
}

// ClassicalKeys recognises classical public-key algorithms by exact OID, or,
// for algorithms without one (SSH host-key methods), by name.
type ClassicalKeys struct {
	OIDs         []string `json:"oids"`
	Names        []string `json:"names"`
	NamePrefixes []string `json:"namePrefixes"`
}

// IsClassical reports whether an algorithm with this OID and name is a listed
// classical public-key algorithm.
func (d *PQCData) IsClassical(oid, name string) bool {
	if oid != "" {
		return slices.Contains(d.Classical.OIDs, oid)
	}
	if slices.Contains(d.Classical.Names, name) {
		return true
	}
	for _, p := range d.Classical.NamePrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// EncryptsNothing reports whether s is an algorithm, or a tunnel, that the rule
// set lists as one without encryption.
func (d *PQCData) EncryptsNothing(s Subject) bool {
	return slices.ContainsFunc(d.Unencrypted, func(m Matcher) bool { return m.matches(s) })
}

// Verdict is the label and meaning reports give a verdict ID.
type Verdict struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	Meaning string `json:"meaning"`
}

// Note is a text attached to a verdict, with its sources.
type Note struct {
	ID      string   `json:"id"`
	Text    string   `json:"text"`
	Sources []Source `json:"sources"`
}

// Basis is one point of the verdict logic and the sources it rests on.
type Basis struct {
	ID      string   `json:"id"`
	About   string   `json:"about"`
	Sources []Source `json:"sources"`
}

// KEM returns the listed KEM with the given OID, or with the given name when
// oid is empty, and whether there is one.
func (d *PQCData) KEM(oid, name string) (PQAlgorithm, bool) { return lookup(d.KEMs, oid, name) }

// Signature returns the listed signature algorithm, as KEM does.
func (d *PQCData) Signature(oid, name string) (PQAlgorithm, bool) {
	return lookup(d.Signatures, oid, name)
}

func lookup(list []PQAlgorithm, oid, name string) (PQAlgorithm, bool) {
	for _, a := range list {
		if (oid != "" && a.OID == oid) || (oid == "" && a.Name == name) {
			return a, true
		}
	}
	return PQAlgorithm{}, false
}

// Label returns the label of verdict id in vs, or id itself.
func Label(vs []Verdict, id string) string {
	for _, v := range vs {
		if v.ID == id {
			return v.Label
		}
	}
	return id
}

// Note returns the note with the given ID, and whether there is one.
func (d *PQCData) Note(id string) (Note, bool) {
	for _, n := range d.Notes {
		if n.ID == id {
			return n, true
		}
	}
	return Note{}, false
}

func (d *PQCData) validate(rs *RuleSet) error {
	if err := validAlgorithms("kems", d.KEMs, rs); err != nil {
		return err
	}
	if err := validAlgorithms("signatures", d.Signatures, rs); err != nil {
		return err
	}
	if err := d.Classical.validate(d.Signatures); err != nil {
		return err
	}
	if len(d.Unencrypted) == 0 {
		return errors.New("pqc.unencrypted is empty")
	}
	for i, m := range d.Unencrypted {
		if err := m.validate(); err != nil {
			return fmt.Errorf("pqc.unencrypted: matcher %d: %w", i+1, err)
		}
	}
	if err := d.validVerdicts(); err != nil {
		return err
	}
	if err := validNotes(d.Notes, rs); err != nil {
		return err
	}
	return validBasis(d.Basis, rs)
}

// validAlgorithms checks a list of post-quantum algorithms: not empty, and
// each with a unique name, a dotted OID, a category of 1 to 5, a standard
// and sources.
func validAlgorithms(what string, algs []PQAlgorithm, rs *RuleSet) error {
	if len(algs) == 0 {
		return fmt.Errorf("pqc.%s is empty", what)
	}
	names := map[string]bool{}
	for _, a := range algs {
		switch {
		case a.Name == "" || names[a.Name]:
			return fmt.Errorf("pqc.%s: missing or repeated name %q", what, a.Name)
		case !oidRE.MatchString(a.OID):
			return fmt.Errorf("pqc.%s %s: %q is not a dotted OID", what, a.Name, a.OID)
		case a.Category < 1 || a.Category > 5:
			return fmt.Errorf("pqc.%s %s: category must be 1 to 5", what, a.Name)
		case a.Standard == "":
			return fmt.Errorf("pqc.%s %s: standard is required", what, a.Name)
		}
		names[a.Name] = true
		if err := validSources(a.Sources, rs.Date); err != nil {
			return fmt.Errorf("pqc.%s %s: %w", what, a.Name, err)
		}
	}
	return nil
}

// validate checks the classical keys: OIDs and names given, each OID
// dotted, and none of them a post-quantum signature's.
func (c ClassicalKeys) validate(signatures []PQAlgorithm) error {
	if len(c.OIDs) == 0 || len(c.Names)+len(c.NamePrefixes) == 0 {
		return errors.New("pqc.classicalPublicKey needs oids and names")
	}
	for _, o := range c.OIDs {
		if !oidRE.MatchString(o) {
			return fmt.Errorf("pqc.classicalPublicKey: %q is not a dotted OID", o)
		}
		for _, a := range signatures {
			if a.OID == o {
				return fmt.Errorf("pqc.classicalPublicKey lists %s, a post-quantum signature", o)
			}
		}
	}
	return nil
}

// validVerdicts checks that the verdicts are exactly the IDs the pqc logic
// gives, each with a label and a meaning.
func (d *PQCData) validVerdicts() error {
	if err := sameIDs("keyExchangeVerdicts", verdictIDs(d.KeyExchange), KeyExchangeVerdicts); err != nil {
		return err
	}
	if err := sameIDs("authenticationVerdicts", verdictIDs(d.Authentication), AuthenticationVerdicts); err != nil {
		return err
	}
	for _, v := range append(slices.Clone(d.KeyExchange), d.Authentication...) {
		if v.Label == "" || v.Meaning == "" {
			return fmt.Errorf("verdict %s needs a label and a meaning", v.ID)
		}
	}
	return nil
}

// validNotes checks that every note has a text and sources, and that the
// notes are exactly the IDs the pqc logic gives.
func validNotes(notes []Note, rs *RuleSet) error {
	var ids []string
	for _, n := range notes {
		ids = append(ids, n.ID)
		if n.Text == "" {
			return fmt.Errorf("note %s has no text", n.ID)
		}
		if err := validSources(n.Sources, rs.Date); err != nil {
			return fmt.Errorf("note %s: %w", n.ID, err)
		}
	}
	return sameIDs("notes", ids, PQCNotes)
}

// validBasis checks that there is a basis, and that each point has an ID,
// an about and sources.
func validBasis(basis []Basis, rs *RuleSet) error {
	if len(basis) == 0 {
		return errors.New("pqc.basis is empty")
	}
	for _, b := range basis {
		if !idRE.MatchString(b.ID) || b.About == "" {
			return fmt.Errorf("basis %q needs an id and an about", b.ID)
		}
		if err := validSources(b.Sources, rs.Date); err != nil {
			return fmt.Errorf("basis %s: %w", b.ID, err)
		}
	}
	return nil
}

func verdictIDs(vs []Verdict) []string {
	var out []string
	for _, v := range vs {
		out = append(out, v.ID)
	}
	return out
}

// sameIDs checks that got lists exactly the IDs in want, each once.
func sameIDs(what string, got, want []string) error {
	g, w := slices.Clone(got), slices.Clone(want)
	slices.Sort(g)
	slices.Sort(w)
	if !slices.Equal(g, w) {
		return fmt.Errorf("%s must be exactly %q, got %q", what, want, got)
	}
	return nil
}

// texts lists every text a report shows, for plainTexts.
func (d *PQCData) texts() []string {
	var out []string
	for _, a := range append(slices.Clone(d.KEMs), d.Signatures...) {
		out = append(out, a.Name, a.Standard)
		out = append(out, sourceTexts(a.Sources)...)
	}
	for _, v := range append(slices.Clone(d.KeyExchange), d.Authentication...) {
		out = append(out, v.Label, v.Meaning)
	}
	for _, n := range d.Notes {
		out = append(out, n.Text)
		out = append(out, sourceTexts(n.Sources)...)
	}
	for _, b := range d.Basis {
		out = append(out, b.About)
		out = append(out, sourceTexts(b.Sources)...)
	}
	return out
}

func sourceTexts(ss []Source) []string {
	var out []string
	for _, s := range ss {
		out = append(out, s.Cite, s.Quote)
	}
	return out
}
