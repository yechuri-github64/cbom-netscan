// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

// Package assess checks a CycloneDX 1.6 CBOM against rule sets and builds a
// report (docs/proposals/assess.md). It reads the CBOM and never changes it.
// It knows nothing about FortiOS: the only vendor-specific things it looks
// at are the properties a rule names.
package assess

import (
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
	Generator    string       // name and version of the first tool in metadata
	Components   []*Component // cryptographic assets, nested ones included, in document order
	Warnings     []Warning    // what could not be read
}

// Component is one cryptographic asset.
type Component struct {
	Ref         string
	Name        string
	AssetType   string // algorithm, certificate, protocol, related-crypto-material
	OID         string
	Primitive   string // algorithms
	ParamSet    string // algorithms: parameterSetIdentifier
	ProtoType   string // protocols
	ProtoVer    string // protocols
	Properties  map[string]string
	Occurrences []Occurrence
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

// subject is what a rule matcher sees of c.
func (c *Component) subject() rules.Subject {
	return rules.Subject{
		AssetType:       c.AssetType,
		Name:            c.Name,
		OID:             c.OID,
		Primitive:       c.Primitive,
		ParameterSet:    c.ParamSet,
		ProtocolType:    c.ProtoType,
		ProtocolVersion: c.ProtoVer,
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
	}
	rawMetadata struct {
		Timestamp string          `json:"timestamp"`
		Tools     json.RawMessage `json:"tools"`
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
			Primitive string `json:"primitive"`
			ParamSet  string `json:"parameterSetIdentifier"`
		} `json:"algorithmProperties"`
		Protocol *struct {
			Type    string `json:"type"`
			Version string `json:"version"`
		} `json:"protocolProperties"`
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
	c := &CBOM{SerialNumber: doc.SerialNumber}
	if m := doc.Metadata; m != nil {
		c.Timestamp = m.Timestamp
		c.Generator = generator(m.Tools)
	}
	seen := map[string]bool{}
	c.walk(doc.Components, seen)
	return c, nil
}

// walk collects the cryptographic assets of cs and of the components nested
// in them. A repeated bom-ref is assessed but warned about, since a reference
// to it is ambiguous.
func (c *CBOM) walk(cs []rawComponent, seen map[string]bool) {
	for i := range cs {
		r := &cs[i]
		if r.Type == "cryptographic-asset" && r.Crypto != nil {
			comp := &Component{
				Ref:        r.BOMRef,
				Name:       r.Name,
				AssetType:  r.Crypto.AssetType,
				OID:        r.Crypto.OID,
				Properties: map[string]string{},
			}
			if a := r.Crypto.Algorithm; a != nil {
				comp.Primitive, comp.ParamSet = a.Primitive, a.ParamSet
			}
			if p := r.Crypto.Protocol; p != nil {
				comp.ProtoType, comp.ProtoVer = p.Type, p.Version
			}
			for _, p := range r.Properties {
				if _, dup := comp.Properties[p.Name]; !dup {
					comp.Properties[p.Name] = p.Value
				}
			}
			if r.Evidence != nil {
				for _, o := range r.Evidence.Occurrences {
					occ := Occurrence{Location: o.Location, Symbol: o.Symbol, Context: o.Context}
					if o.Line != nil && *o.Line > 0 {
						occ.Line = *o.Line
					}
					comp.Occurrences = append(comp.Occurrences, occ)
				}
				slices.SortFunc(comp.Occurrences, compareOccurrence)
			}
			if comp.Ref != "" {
				if seen[comp.Ref] {
					c.Warnings = append(c.Warnings, Warning{
						Code:    "duplicate-bom-ref",
						Message: fmt.Sprintf("bom-ref %q is used by more than one component; references to it are ambiguous", clip(comp.Ref, 80)),
					})
				}
				seen[comp.Ref] = true
			}
			c.Components = append(c.Components, comp)
		}
		c.walk(r.Components, seen)
	}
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
