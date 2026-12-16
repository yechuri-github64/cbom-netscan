// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package assess

import (
	"slices"
	"strings"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

// ReportFormat names the JSON report format. It changes only when a change
// would break a reader; fields may be added without changing it.
const ReportFormat = "cbom-netscan/assessment/v1"

// Report is the result of an assessment, written as Markdown or JSON.
type Report struct {
	ReportFormat string `json:"reportFormat"`
	Tool         Tool   `json:"tool"`
	// AssessedAt is the assessment time (RFC 3339), omitted when the report
	// is reproducible and no SOURCE_DATE_EPOCH is set.
	AssessedAt string        `json:"assessedAt,omitempty"`
	CBOM       CBOMInfo      `json:"cbom"`
	RuleSets   []RuleSetInfo `json:"ruleSets"`
	// Protocols are the pqc verdicts, one per protocol; absent when the pqc
	// rule set was not applied.
	Protocols []ProtocolResult `json:"protocols,omitempty"`
	Findings  []Finding        `json:"findings"`
	Warnings  []Warning        `json:"warnings"`
}

// Tool names the program that wrote the report.
type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// CBOMInfo identifies the assessed CBOM.
type CBOMInfo struct {
	File         string `json:"file"`
	SHA256       string `json:"sha256"`
	SerialNumber string `json:"serialNumber,omitempty"`
	Timestamp    string `json:"timestamp,omitempty"`
	Generator    string `json:"generator,omitempty"`
}

// RuleSetInfo names an applied rule set exactly.
type RuleSetInfo struct {
	ID      string `json:"id"`
	Version int    `json:"version"`
	Date    string `json:"date"`
	Title   string `json:"title"`
	SHA256  string `json:"sha256"`
}

// Finding is one component that matches one rule.
type Finding struct {
	RuleSet     string       `json:"ruleSet"`
	Rule        string       `json:"rule"`
	Status      string       `json:"status"`
	Summary     string       `json:"summary"`
	Component   ComponentRef `json:"component"`
	Occurrences []Occurrence `json:"occurrences"`
	// Defaults names the firmware defaults table some of the component's
	// values come from, such as "7.4", next to any configuration lines.
	Defaults string   `json:"defaults,omitempty"`
	Sources  []string `json:"sources"` // the rule's citations
}

// ComponentRef identifies a CBOM component in a finding.
type ComponentRef struct {
	BOMRef string `json:"bomRef"`
	Name   string `json:"name"`
	Type   string `json:"type"`
}

// Meta is what the report says about its own making.
type Meta struct {
	File        string // the CBOM's file name, or "stdin"
	SHA256      string // hex SHA-256 of the CBOM's bytes
	ToolVersion string
	AssessedAt  string // RFC 3339, or empty to omit
}

// Run applies the rule sets to c, in the order given. Findings are ordered
// by rule set, then by rule as the rule set lists them, then by component
// name and bom-ref, so the same CBOM always gives the same report.
func Run(c *CBOM, sets []*rules.RuleSet, m Meta) *Report {
	r := &Report{
		ReportFormat: ReportFormat,
		Tool:         Tool{Name: "cbom-netscan", Version: m.ToolVersion},
		AssessedAt:   m.AssessedAt,
		CBOM: CBOMInfo{
			File:         m.File,
			SHA256:       m.SHA256,
			SerialNumber: c.SerialNumber,
			Timestamp:    c.Timestamp,
			Generator:    c.Generator,
		},
		RuleSets: []RuleSetInfo{},
		Findings: []Finding{},
		Warnings: append([]Warning{}, c.Warnings...),
	}
	comps := slices.Clone(c.Components)
	slices.SortStableFunc(comps, func(a, b *Component) int {
		if n := strings.Compare(a.Name, b.Name); n != 0 {
			return n
		}
		return strings.Compare(a.Ref, b.Ref)
	})
	for _, rs := range sets {
		r.RuleSets = append(r.RuleSets, RuleSetInfo{ID: rs.ID, Version: rs.Version, Date: rs.Date, Title: rs.Title, SHA256: rs.SHA256})
		if rs.PQC != nil {
			r.Protocols = runPQC(c, rs)
			continue
		}
		for i := range rs.Rules {
			rule := &rs.Rules[i]
			var cites []string
			for _, s := range rule.Sources {
				cites = append(cites, s.Cite)
			}
			for _, comp := range comps {
				if !rule.Matches(comp.subject()) {
					continue
				}
				r.Findings = append(r.Findings, Finding{
					RuleSet:     rs.ID,
					Rule:        rule.ID,
					Status:      rule.Status,
					Summary:     rule.Summary,
					Component:   ComponentRef{BOMRef: comp.Ref, Name: comp.Name, Type: comp.AssetType},
					Occurrences: append([]Occurrence{}, comp.Occurrences...),
					Defaults:    defaultsTable(comp),
					Sources:     cites,
				})
			}
		}
	}
	return r
}
