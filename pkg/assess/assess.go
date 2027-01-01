// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package assess

import (
	"cmp"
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
	AssessedAt string   `json:"assessedAt,omitempty"`
	CBOM       CBOMInfo `json:"cbom"`
	// Device is the device the CBOM describes, as its metadata records it;
	// absent when it records none, as in a CBOM from another tool or from a
	// cbom-netscan version before 0.7.0.
	Device *Device `json:"device,omitempty"`
	// Coverage says what the CBOM, and so the report, covers.
	Coverage *Coverage     `json:"coverage,omitempty"`
	RuleSets []RuleSetInfo `json:"ruleSets"`
	// FactTable names the firmware fact table the pqc rule set consulted,
	// so a verdict that rests on a fact can be repeated; absent without pqc.
	FactTable *RuleSetInfo `json:"factTable,omitempty"`
	// Changes are the changes from the change table that apply, exposed-now
	// first; NoChange is what the report finds that none covers, and why.
	// ChangeTable names the table.
	Changes     []ChangeResult `json:"changes"`
	NoChange    []NoChange     `json:"noChange"`
	ChangeTable *RuleSetInfo   `json:"changeTable,omitempty"`
	// Protocols are the pqc verdicts, one per protocol; absent when the pqc
	// rule set was not applied.
	Protocols []ProtocolResult `json:"protocols,omitempty"`
	Findings  []Finding        `json:"findings"`
	Warnings  []Warning        `json:"warnings"`

	// OS is the operating system that the change table and the fact table
	// are for, such as "FortiOS".
	OS string `json:"-"`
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

// Device is the device a CBOM describes: for a FortiOS backup, what its
// #config-version= header says.
type Device struct {
	OS       string `json:"os"` // such as "FortiOS"
	Model    string `json:"model,omitempty"`
	Firmware string `json:"firmware,omitempty"`
	Build    string `json:"build,omitempty"`
	VDOMMode string `json:"vdomMode,omitempty"` // "single" or "multi"
}

// Coverage says which parts of the configuration the CBOM covers, so a
// reader can tell what a clean report leaves out.
type Coverage struct {
	// SectionsRecorded is false when the CBOM does not say which
	// configuration sections were read; the three lists are then empty and
	// what the CBOM leaves out is unknown.
	SectionsRecorded bool     `json:"sectionsRecorded"`
	SectionsRead     []string `json:"sectionsRead"`
	// SectionsNotRead hold cryptography that this version does not read
	// yet: nothing in them is in the CBOM or the report.
	SectionsNotRead []string `json:"sectionsNotRead"`
	// SettingsNotAssessed hold cryptographic settings, such as the TLS
	// options of log forwarding, that the CBOM records by section name only.
	SettingsNotAssessed []string `json:"settingsNotAssessed"`
	// Incomplete says why the configuration may lack settings that the device
	// has, or is "": something manages the device, and what comes from there
	// is not in the configuration.
	Incomplete   string `json:"incomplete,omitempty"`
	Protocols    int    `json:"protocols"`    // protocol components in the CBOM
	Certificates int    `json:"certificates"` // certificate components in the CBOM
}

// RuleSetInfo names an applied rule set exactly.
type RuleSetInfo struct {
	ID      string `json:"id"`
	Version int    `json:"version"`
	Date    string `json:"date"`
	Title   string `json:"title"`
	// Advice marks a rule set whose findings are precautions, not weaknesses.
	Advice bool `json:"advice,omitempty"`
	// Note is what a change table says about all its commands.
	Note   string `json:"note,omitempty"`
	SHA256 string `json:"sha256"`
}

// Finding is one component that matches one rule.
type Finding struct {
	RuleSet   string       `json:"ruleSet"`
	Rule      string       `json:"rule"`
	Status    string       `json:"status"`
	Summary   string       `json:"summary"`
	Component ComponentRef `json:"component"`
	// Algorithms are the ones the component matched for, when it matched
	// because it uses them; Occurrences are then where it sets them.
	Algorithms  []string     `json:"algorithms,omitempty"`
	Occurrences []Occurrence `json:"occurrences"`
	// Defaults names the firmware defaults table some of the component's
	// values come from, such as "7.4", next to any configuration lines. For
	// an algorithm, it is the one that a protocol has it from.
	Defaults string   `json:"defaults,omitempty"`
	Sources  []string `json:"sources"` // the rule's citations

	comp *Component // the component in the CBOM
}

// Protocol is the type of the protocol a finding is on, such as "ike", or ""
// when it is on something else.
func (f *Finding) Protocol() string {
	if f.comp == nil {
		return ""
	}
	return f.comp.ProtoType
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
	on := originOf(c)
	tables := cmp.Or(on.platform, fortiOS) // another tool's CBOM has nothing they apply to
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
		OS:       tables.os,
		Device:   deviceOf(c, on.platform),
		Coverage: coverageOf(c, on.platform),
		RuleSets: []RuleSetInfo{},
		Changes:  []ChangeResult{},
		NoChange: []NoChange{},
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
	uses := newUsage(c)
	for _, rs := range sets {
		r.RuleSets = append(r.RuleSets, RuleSetInfo{ID: rs.ID, Version: rs.Version, Date: rs.Date, Title: rs.Title, Advice: rs.Advice, SHA256: rs.SHA256})
		if rs.PQC != nil {
			facts, err := tables.facts()
			if err != nil {
				// Embedded and tested, so this does not happen; without the
				// table, verdicts are what the CBOM alone supports.
				r.Warnings = append(r.Warnings, Warning{Code: "fact-table", Message: "the firmware fact table could not be loaded: " + err.Error()})
				facts = nil
			} else {
				r.FactTable = &RuleSetInfo{ID: facts.ID, Version: facts.Version, Date: facts.Date, Title: facts.Title, SHA256: facts.SHA256}
			}
			r.Protocols = runPQC(c, rs, on, facts)
			continue
		}
		for i := range rs.Rules {
			rule := &rs.Rules[i]
			var cites []string
			for _, s := range rule.Sources {
				cites = append(cites, s.Cite)
			}
			for _, comp := range comps {
				used := uses.matching(rule, comp)
				if len(used) == 0 && !rule.Matches(comp.subject()) {
					continue
				}
				f := Finding{
					RuleSet:     rs.ID,
					Rule:        rule.ID,
					Status:      rule.Status,
					Summary:     rule.Summary,
					Component:   ComponentRef{BOMRef: comp.Ref, Name: comp.Name, Type: comp.AssetType},
					Occurrences: append([]Occurrence{}, comp.Occurrences...),
					Defaults:    defaultsTable(comp),
					Sources:     cites,
					comp:        comp,
				}
				if len(used) > 0 {
					f.describe(comp, used)
				} else if settings := rule.Settings(comp.subject()); len(settings) > 0 {
					f.narrow(settings)
				}
				r.Findings = append(r.Findings, f)
			}
		}
	}
	targets := targetsOf(c, r.Findings)
	addDefaults(r.Findings, targets)
	if cs, err := tables.changes(); err != nil {
		r.Warnings = append(r.Warnings, Warning{Code: "change-table", Message: "the change table could not be loaded: " + err.Error()})
	} else {
		r.ChangeTable = &RuleSetInfo{ID: cs.ID, Version: cs.Version, Date: cs.Date, Title: cs.Title, Note: cs.Note, SHA256: cs.SHA256}
		r.Changes, r.NoChange = changesFor(c, r, on, cs, targets)
	}
	return r
}

// deviceOf reads the device from the CBOM's metadata properties, or returns
// nil when it records none.
func deviceOf(c *CBOM, p *platform) *Device {
	get := func(key string) string { return p.property(c.Properties, key) }
	d := &Device{Model: get("model"), Firmware: get("firmware"), Build: get("build"), VDOMMode: get("vdom-mode")}
	if *d == (Device{}) {
		return nil
	}
	d.OS = p.os
	return d
}

// coverageOf reads which sections the CBOM covers from its metadata
// properties, and counts its protocols and certificates.
func coverageOf(c *CBOM, p *platform) *Coverage {
	list := func(key string) ([]string, bool) {
		v, ok := p.lookup(c.Properties, key)
		out := []string{}
		for _, s := range strings.Split(v, ",") {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
		return out, ok
	}
	cov := &Coverage{}
	var ok1, ok2, ok3 bool
	cov.SectionsRead, ok1 = list("sections-inventoried")
	cov.SectionsNotRead, ok2 = list("sections-not-inventoried")
	cov.SettingsNotAssessed, ok3 = list("settings-not-inventoried")
	cov.SectionsRecorded = ok1 || ok2 || ok3
	cov.Incomplete = p.incomplete(c.Properties)
	for _, comp := range c.Components {
		switch comp.AssetType {
		case "protocol":
			cov.Protocols++
		case "certificate":
			cov.Certificates++
		}
	}
	return cov
}
