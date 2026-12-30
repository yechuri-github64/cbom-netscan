// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

// Package assess checks a CycloneDX 1.6 CBOM against rule sets and builds a
// report (docs/proposals/assess.md). It reads the CBOM and never changes it.
// What it has to know about one vendor's devices is in platform.go and in the
// tables of the rules package.
package assess

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

// CBOM is the part of a CycloneDX BOM that assessment reads: its
// identification and its cryptographic assets.
type CBOM struct {
	SerialNumber string
	Timestamp    string
	Generator    string // name and version of the first tool in metadata
	// Properties are the metadata properties, the first value of each name,
	// such as the device and coverage a cbom-netscan CBOM records.
	Properties map[string]string
	Components []*Component // cryptographic assets, nested ones included, in document order
	Warnings   []Warning    // what could not be read

	byRef map[string]*Component // the first component with each bom-ref
	dup   map[string]bool       // bom-refs used by more than one component
}

// Duplicated reports whether more than one component uses bom-ref ref.
func (c *CBOM) Duplicated(ref string) bool { return c.dup[ref] }

// Get returns the component with bom-ref ref, or nil.
func (c *CBOM) Get(ref string) *Component { return c.byRef[ref] }

// Component is one cryptographic asset.
type Component struct {
	Ref         string
	Name        string
	AssetType   string // algorithm, certificate, protocol, related-crypto-material
	OID         string
	Primitive   string // algorithms
	ParamSet    string // algorithms: parameterSetIdentifier
	Curve       string // algorithms: the elliptic curve
	QuantumLvl  *int   // algorithms: nistQuantumSecurityLevel, nil when absent
	ProtoType   string // protocols
	ProtoVer    string // protocols
	Properties  map[string]string
	Occurrences []Occurrence

	// from is the platform whose extractor recorded some of Properties, or nil.
	from *platform

	// Refs are a protocol's cryptoRefArray, and IKEv2 its transforms; the
	// cipher suites' algorithms are added to Refs.
	Refs                      []string
	IKEEncr, IKEPRF, IKEInteg []string
	IKEKE, IKEAuth            []string
	DependsOn                 []string // from the BOM's dependencies
	CertKey                   string   // certificates: subjectPublicKeyRef
	CertSigAlg                string   // certificates: signatureAlgorithmRef
	CertSubject, CertIssuer   string   // certificates: subjectName, issuerName
	MaterialType, MaterialAlg string   // related crypto material: type and algorithmRef

	// Compared by diff only, as text: an algorithm's mode, a certificate's
	// validity and format, and related material's size and state. Values of
	// an unexpected JSON type are kept as their JSON text.
	AlgMode                     string
	CertNotBefore, CertNotAfter string
	CertFormat                  string
	MaterialSize, MaterialState string
}

// Occurrence is one evidence occurrence: where a component is configured.
type Occurrence struct {
	Location string `json:"location,omitempty"`
	Line     int    `json:"line,omitempty"`
	Symbol   string `json:"symbol,omitempty"`
	Context  string `json:"context,omitempty"`
}

// Warning is something the assessment could not read or judge. Messages
// never quote more than a component's name or bom-ref.
type Warning struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// subject is what a rule matcher sees of c. An IKE version is 1 or 2 there,
// however the CBOM writes it.
func (c *Component) subject() rules.Subject {
	version := c.ProtoVer
	if c.ProtoType == "ike" {
		version = cmp.Or(ikeVersion(version), version)
	}
	return rules.Subject{
		AssetType:       c.AssetType,
		Name:            c.Name,
		OID:             c.OID,
		Primitive:       c.Primitive,
		ParameterSet:    c.ParamSet,
		Curve:           c.Curve,
		ProtocolType:    c.ProtoType,
		ProtocolVersion: version,
		Properties:      c.Properties,
	}
}

// The JSON shapes read, only the fields used. Unknown fields are ignored, as
// CycloneDX allows; a field of the wrong type is an error.
type (
	rawBOM struct {
		BOMFormat    string         `json:"bomFormat"`
		SpecVersion  string         `json:"specVersion"`
		SerialNumber string         `json:"serialNumber"`
		Metadata     *rawMetadata   `json:"metadata"`
		Components   []rawComponent `json:"components"`
		Dependencies []struct {
			Ref       string   `json:"ref"`
			DependsOn []string `json:"dependsOn"`
		} `json:"dependencies"`
	}
	rawMetadata struct {
		Timestamp  string          `json:"timestamp"`
		Tools      json.RawMessage `json:"tools"`
		Properties []rawProperty   `json:"properties"`
	}
	rawTool struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	rawComponent struct {
		BOMRef     string         `json:"bom-ref"`
		Type       string         `json:"type"`
		Name       string         `json:"name"`
		Crypto     *rawCrypto     `json:"cryptoProperties"`
		Properties []rawProperty  `json:"properties"`
		Evidence   *rawEvidence   `json:"evidence"`
		Components []rawComponent `json:"components"`
	}
	rawCrypto struct {
		AssetType string `json:"assetType"`
		OID       string `json:"oid"`
		Algorithm *struct {
			Primitive  string          `json:"primitive"`
			ParamSet   string          `json:"parameterSetIdentifier"`
			Curve      json.RawMessage `json:"curve"`
			QuantumLvl *int            `json:"nistQuantumSecurityLevel"`
			Mode       json.RawMessage `json:"mode"`
		} `json:"algorithmProperties"`
		Protocol *struct {
			Type         string   `json:"type"`
			Version      string   `json:"version"`
			CryptoRefs   []string `json:"cryptoRefArray"`
			CipherSuites []struct {
				Algorithms []string `json:"algorithms"`
			} `json:"cipherSuites"`
			IKEv2 *struct {
				Encr  refList `json:"encr"`
				PRF   refList `json:"prf"`
				Integ refList `json:"integ"`
				KE    refList `json:"ke"`
				Auth  refList `json:"auth"`
			} `json:"ikev2TransformTypes"`
		} `json:"protocolProperties"`
		Certificate *struct {
			SubjectPublicKeyRef   string          `json:"subjectPublicKeyRef"`
			SignatureAlgorithmRef string          `json:"signatureAlgorithmRef"`
			SubjectName           string          `json:"subjectName"`
			IssuerName            string          `json:"issuerName"`
			NotValidBefore        json.RawMessage `json:"notValidBefore"`
			NotValidAfter         json.RawMessage `json:"notValidAfter"`
			CertificateFormat     json.RawMessage `json:"certificateFormat"`
		} `json:"certificateProperties"`
		Material *struct {
			Type         string          `json:"type"`
			AlgorithmRef string          `json:"algorithmRef"`
			Size         json.RawMessage `json:"size"`
			State        json.RawMessage `json:"state"`
		} `json:"relatedCryptoMaterialProperties"`
	}
	rawProperty struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	rawEvidence struct {
		Occurrences []struct {
			Location string `json:"location"`
			Line     *int   `json:"line"`
			Symbol   string `json:"symbol"`
			Context  string `json:"additionalContext"`
		} `json:"occurrences"`
	}
)

// Read decodes a CycloneDX JSON BOM and collects its cryptographic assets.
// Anything but a CycloneDX 1.6 BOM is refused. Errors never quote the input
// beyond a short, cleaned specVersion.
func Read(data []byte) (*CBOM, error) {
	var doc rawBOM
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, jsonError(err)
	}
	if doc.BOMFormat != "CycloneDX" {
		return nil, errors.New("not a CycloneDX BOM: bomFormat is not \"CycloneDX\"")
	}
	if doc.SpecVersion != "1.6" {
		return nil, fmt.Errorf("CycloneDX %q is not supported: assess reads CycloneDX 1.6", clip(doc.SpecVersion, 16))
	}
	c := &CBOM{SerialNumber: doc.SerialNumber, Properties: map[string]string{}}
	if m := doc.Metadata; m != nil {
		c.Timestamp = m.Timestamp
		c.Generator = generator(m.Tools)
		for _, p := range m.Properties {
			if _, dup := c.Properties[p.Name]; !dup {
				c.Properties[p.Name] = p.Value
			}
		}
	}
	seen := map[string]bool{}
	c.walk(doc.Components, seen)
	c.byRef = map[string]*Component{}
	for _, comp := range c.Components {
		if _, dup := c.byRef[comp.Ref]; comp.Ref != "" && !dup {
			c.byRef[comp.Ref] = comp
		}
	}
	for _, d := range doc.Dependencies {
		if comp := c.byRef[d.Ref]; comp != nil {
			comp.DependsOn = append(comp.DependsOn, d.DependsOn...)
		}
	}
	return c, nil
}

// refList is a list of bom-refs in an IKEv2 transform type. CycloneDX 1.6
// writes each as a string; anything else (the 1.7 objects) is skipped.
type refList []string

func (l *refList) UnmarshalJSON(data []byte) error {
	var raw []json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	for _, r := range raw {
		var s string
		if json.Unmarshal(r, &s) == nil {
			*l = append(*l, s)
		}
	}
	return nil
}

// walk collects the cryptographic assets of cs and of the components nested
// in them. A repeated bom-ref is assessed but warned about, since a reference
// to it is ambiguous.
func (c *CBOM) walk(cs []rawComponent, seen map[string]bool) {
	for i := range cs {
		r := &cs[i]
		if r.Type == "cryptographic-asset" && r.Crypto != nil {
			comp := newComponent(r)
			c.noteRef(comp.Ref, seen)
			c.Components = append(c.Components, comp)
		}
		c.walk(r.Components, seen)
	}
}

// newComponent reads one cryptographic asset. Of a repeated property name,
// the first value counts.
func newComponent(r *rawComponent) *Component {
	comp := &Component{
		Ref:        r.BOMRef,
		Name:       r.Name,
		AssetType:  r.Crypto.AssetType,
		OID:        r.Crypto.OID,
		Properties: map[string]string{},
	}
	comp.readCrypto(r.Crypto)
	for _, p := range r.Properties {
		if _, dup := comp.Properties[p.Name]; !dup {
			comp.Properties[p.Name] = p.Value
		}
	}
	comp.from = platformWith(comp.Properties)
	if r.Evidence != nil {
		comp.Occurrences = occurrences(r.Evidence)
	}
	return comp
}

// readCrypto copies the algorithm, protocol, certificate and related
// material properties that assess uses.
func (comp *Component) readCrypto(cr *rawCrypto) {
	if a := cr.Algorithm; a != nil {
		comp.Primitive, comp.ParamSet, comp.QuantumLvl = a.Primitive, a.ParamSet, a.QuantumLvl
		comp.Curve, comp.AlgMode = rawText(a.Curve), rawText(a.Mode)
	}
	if p := cr.Protocol; p != nil {
		comp.ProtoType, comp.ProtoVer = p.Type, p.Version
		comp.Refs = append(comp.Refs, p.CryptoRefs...)
		for _, cs := range p.CipherSuites {
			comp.Refs = append(comp.Refs, cs.Algorithms...)
		}
		if t := p.IKEv2; t != nil {
			comp.IKEEncr, comp.IKEPRF, comp.IKEInteg, comp.IKEKE, comp.IKEAuth = t.Encr, t.PRF, t.Integ, t.KE, t.Auth
		}
	}
	if cp := cr.Certificate; cp != nil {
		comp.CertKey, comp.CertSigAlg = cp.SubjectPublicKeyRef, cp.SignatureAlgorithmRef
		comp.CertSubject, comp.CertIssuer = cp.SubjectName, cp.IssuerName
		comp.CertNotBefore, comp.CertNotAfter, comp.CertFormat = rawText(cp.NotValidBefore), rawText(cp.NotValidAfter), rawText(cp.CertificateFormat)
	}
	if m := cr.Material; m != nil {
		comp.MaterialType, comp.MaterialAlg = m.Type, m.AlgorithmRef
		comp.MaterialSize, comp.MaterialState = rawText(m.Size), rawText(m.State)
	}
}

// occurrences reads the evidence occurrences, sorted; a line of 0 or less
// counts as none.
func occurrences(e *rawEvidence) []Occurrence {
	var out []Occurrence
	for _, o := range e.Occurrences {
		occ := Occurrence{Location: o.Location, Symbol: o.Symbol, Context: o.Context}
		if o.Line != nil && *o.Line > 0 {
			occ.Line = *o.Line
		}
		out = append(out, occ)
	}
	slices.SortFunc(out, compareOccurrence)
	return out
}

// noteRef records a component's bom-ref, and warns about one already seen.
func (c *CBOM) noteRef(ref string, seen map[string]bool) {
	if ref == "" {
		return
	}
	if seen[ref] {
		if c.dup == nil {
			c.dup = map[string]bool{}
		}
		c.dup[ref] = true
		c.Warnings = append(c.Warnings, Warning{
			Code:    "duplicate-bom-ref",
			Message: fmt.Sprintf("bom-ref %q is used by more than one component; references to it are ambiguous", clip(ref, 80)),
		})
	}
	seen[ref] = true
}

func compareOccurrence(a, b Occurrence) int {
	if n := strings.Compare(a.Location, b.Location); n != 0 {
		return n
	}
	if a.Line != b.Line {
		return a.Line - b.Line
	}
	if n := strings.Compare(a.Symbol, b.Symbol); n != 0 {
		return n
	}
	return strings.Compare(a.Context, b.Context)
}

// generator names the first tool in metadata.tools, which CycloneDX 1.6
// allows as an object with components (current) or as an array (legacy).
func generator(raw json.RawMessage) string {
	var tools []rawTool
	var current struct {
		Components []rawTool `json:"components"`
		Services   []rawTool `json:"services"`
	}
	if json.Unmarshal(raw, &current) == nil {
		tools = append(current.Components, current.Services...)
	} else if json.Unmarshal(raw, &tools) != nil {
		return ""
	}
	if len(tools) == 0 {
		return ""
	}
	return strings.TrimSpace(tools[0].Name + " " + tools[0].Version)
}

// jsonError describes a decoding error by position or field, never by the
// text that failed to parse.
func jsonError(err error) error {
	var syn *json.SyntaxError
	var typ *json.UnmarshalTypeError
	switch {
	case errors.As(err, &syn):
		return fmt.Errorf("not a JSON CycloneDX BOM: invalid JSON at byte %d", syn.Offset)
	case errors.As(err, &typ) && typ.Field == "":
		return fmt.Errorf("not a JSON CycloneDX BOM: the document is a JSON %s, not an object", typ.Value)
	case errors.As(err, &typ):
		return fmt.Errorf("not a JSON CycloneDX BOM: %s has the wrong JSON type (%s)", typ.Field, typ.Value)
	}
	return errors.New("not a JSON CycloneDX BOM")
}

// clip returns at most n bytes of s, cut at a rune boundary, so a message
// never carries a long string from the input.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	i := n
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i] + "…"
}

// rawText gives a JSON value as text: a string without its quotes, anything
// else (a number, or a value of an unexpected type) as its JSON, and "" for
// an absent value or null.
func rawText(m json.RawMessage) string {
	if len(m) == 0 || string(m) == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(m, &s) == nil {
		return s
	}
	return string(m)
}
