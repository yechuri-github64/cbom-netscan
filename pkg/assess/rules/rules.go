// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

// Package rules holds the rule sets of the assess command as data: one JSON
// file per rule set, embedded in the binary (docs/proposals/assess.md §6).
// Names, OIDs, thresholds, statuses, texts and sources live in the files;
// this package holds only the loader, its validation, and the matchers.
//
// Every rule set has an integer version and a date, and a report names
// both, so an assessment can be repeated. Any change that can change a
// report bumps the version; rules_test.go records each file's SHA-256 per
// version, so an edit without a bump fails the tests.
package rules

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

//go:embed *.json
var files embed.FS

// IDs are the built-in rule sets, in the order reports list them.
var IDs = []string{"pqc", "classical", "precaution"}

// RuleSet is one rule-set file.
type RuleSet struct {
	ID      string `json:"id"`
	Version int    `json:"version"`
	Date    string `json:"date"` // YYYY-MM-DD
	Title   string `json:"title"`
	// About says, in one paragraph, what the rule set checks.
	About string `json:"about"`
	// Advice marks a rule set whose findings are not weak today: its sources
	// advise to replace them ahead of time. Reports keep them apart from
	// weaknesses.
	Advice bool `json:"advice,omitempty"`
	// Statuses explains each status a rule may have, in the source's terms.
	Statuses map[string]string `json:"statuses"`
	// NotJudged lists what the rule set deliberately does not check.
	NotJudged []string `json:"notJudged"`
	// Rules are the checks of a rule set of findings, such as classical.
	Rules []Rule `json:"rules,omitempty"`
	// PQC is the data of the pqc rule set, which gives verdicts per
	// protocol instead of findings; nil for a rule set of findings.
	PQC *PQCData `json:"pqc,omitempty"`

	// SHA256 is the hex SHA-256 of the file, so a report can name exactly
	// which rules it applied.
	SHA256 string `json:"-"`
}

// Rule is one check. A component matches the rule if any of its matchers
// matches.
type Rule struct {
	ID      string    `json:"id"`
	Status  string    `json:"status"`
	Summary string    `json:"summary"`
	Match   []Matcher `json:"match"`
	Sources []Source  `json:"sources"`
}

// Source is a cited document, with a verbatim quote and the date it was
// last read.
type Source struct {
	Cite    string `json:"cite"`
	URL     string `json:"url"`
	Quote   string `json:"quote"`
	Checked string `json:"checked"` // YYYY-MM-DD
}

// Matcher selects components. Exactly one of its fields is set.
type Matcher struct {
	Algorithm *AlgorithmMatch `json:"algorithm,omitempty"`
	Protocol  *ProtocolMatch  `json:"protocol,omitempty"`
	Property  *PropertyMatch  `json:"property,omitempty"`
	// Uses selects the protocols and certificates that use such an algorithm
	// by itself, instead of the algorithm. A CBOM lists the X25519 inside
	// X25519MLKEM768 as an algorithm too, and that one is not used by itself.
	// Which algorithms a component uses is not in a Subject: see MatchesUse.
	Uses *AlgorithmMatch `json:"uses,omitempty"`
}

// AlgorithmMatch selects algorithm components. The component's OID must be
// in OIDs, its name in Names or starting with one of NamePrefixes, or its
// curve in Curves; and every other condition given must hold.
type AlgorithmMatch struct {
	OIDs         []string `json:"oids,omitempty"`
	Names        []string `json:"names,omitempty"`
	NamePrefixes []string `json:"namePrefixes,omitempty"`
	// Curves are elliptic curves, in upper or lower case.
	Curves []string `json:"curves,omitempty"`
	// Primitives, when given, must contain the component's primitive.
	Primitives []string `json:"primitives,omitempty"`
	// SizeFrom and SizeBelow, when given, require a parameterSetIdentifier
	// that is a number, at least SizeFrom and below SizeBelow. A component
	// without one does not match: its size is not known.
	SizeFrom  int `json:"sizeFrom,omitempty"`
	SizeBelow int `json:"sizeBelow,omitempty"`
}

// ProtocolMatch selects protocol components of a type, optionally of some
// versions and with some properties.
type ProtocolMatch struct {
	Type       string          `json:"type"`
	Versions   []string        `json:"versions,omitempty"`
	Properties []PropertyMatch `json:"properties,omitempty"`
	// Settings are the settings of FortiOS and PAN-OS that decide whether a
	// protocol matches. A finding gives the lines of these, not all of the
	// protocol's.
	Settings []string `json:"settings,omitempty"`
}

// PropertyMatch holds when the component property Name has Token among its
// space-separated values, or, with Not, when it does not (or is absent).
type PropertyMatch struct {
	Name  string `json:"name"`
	Token string `json:"token"`
	Not   bool   `json:"not,omitempty"`
}

// Subject is what a matcher sees of a CBOM component.
type Subject struct {
	AssetType       string // algorithm, certificate, protocol, related-crypto-material
	Name            string
	OID             string
	Primitive       string // algorithms
	ParameterSet    string // algorithms: parameterSetIdentifier
	Curve           string // algorithms: the elliptic curve
	ProtocolType    string // protocols
	ProtocolVersion string // protocols
	Properties      map[string]string
}

// Matches reports whether s matches the rule.
func (r *Rule) Matches(s Subject) bool {
	for _, m := range r.Match {
		if m.matches(s) {
			return true
		}
	}
	return false
}

// Settings are the settings that make s, a protocol, match the rule, or none
// when the rule does not name them.
func (r *Rule) Settings(s Subject) []string {
	for _, m := range r.Match {
		if m.Protocol != nil && m.Protocol.matches(s) {
			return m.Protocol.Settings
		}
	}
	return nil
}

// MatchesUse reports whether the rule matches a component because it uses
// algorithm alg by itself.
func (r *Rule) MatchesUse(alg Subject) bool {
	return slices.ContainsFunc(r.Match, func(m Matcher) bool { return m.Uses != nil && m.Uses.matches(alg) })
}

func (m Matcher) matches(s Subject) bool {
	switch {
	case m.Algorithm != nil:
		return m.Algorithm.matches(s)
	case m.Protocol != nil:
		return m.Protocol.matches(s)
	case m.Property != nil:
		return m.Property.holds(s.Properties)
	}
	return false
}

func (a *AlgorithmMatch) matches(s Subject) bool {
	if s.AssetType != "algorithm" {
		return false
	}
	named := (s.OID != "" && slices.Contains(a.OIDs, s.OID)) || slices.Contains(a.Names, s.Name) ||
		slices.ContainsFunc(a.Curves, func(c string) bool { return strings.EqualFold(c, s.Curve) })
	for _, p := range a.NamePrefixes {
		named = named || strings.HasPrefix(s.Name, p)
	}
	if !named {
		return false
	}
	if len(a.Primitives) > 0 && !slices.Contains(a.Primitives, s.Primitive) {
		return false
	}
	if a.SizeFrom > 0 || a.SizeBelow > 0 {
		n, err := strconv.Atoi(s.ParameterSet)
		if err != nil || n <= 0 || n < a.SizeFrom || a.SizeBelow > 0 && n >= a.SizeBelow {
			return false
		}
	}
	return true
}

func (p *ProtocolMatch) matches(s Subject) bool {
	if s.AssetType != "protocol" || s.ProtocolType != p.Type {
		return false
	}
	if len(p.Versions) > 0 && !slices.Contains(p.Versions, s.ProtocolVersion) {
		return false
	}
	for _, c := range p.Properties {
		if !c.holds(s.Properties) {
			return false
		}
	}
	return true
}

func (c *PropertyMatch) holds(props map[string]string) bool {
	return slices.Contains(strings.Fields(props[c.Name]), c.Token) != c.Not
}

// Builtin returns the built-in rule sets, in the order of IDs.
func Builtin() ([]*RuleSet, error) {
	var out []*RuleSet
	for _, id := range IDs {
		rs, err := Get(id)
		if err != nil {
			return nil, err
		}
		out = append(out, rs)
	}
	return out, nil
}

// Get loads and validates the built-in rule set id.
func Get(id string) (*RuleSet, error) {
	if !slices.Contains(IDs, id) {
		return nil, fmt.Errorf("unknown rule set %q; built in: %s", id, strings.Join(IDs, ", "))
	}
	data, err := files.ReadFile(id + ".json")
	if err != nil {
		return nil, err
	}
	rs, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("rule set %s: %w", id, err)
	}
	if rs.ID != id {
		return nil, fmt.Errorf("rule set file %s.json has id %q", id, rs.ID)
	}
	return rs, nil
}

// Parse decodes and validates one rule-set file. Unknown fields are refused,
// so a misspelt field cannot silently disable a check.
func Parse(data []byte) (*RuleSet, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var rs RuleSet
	if err := dec.Decode(&rs); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("data after the rule set")
	}
	if err := rs.validate(); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	rs.SHA256 = hex.EncodeToString(sum[:])
	return &rs, nil
}

var (
	idRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,39}$`)
	oidRE = regexp.MustCompile(`^[0-9]+(\.[0-9]+)+$`)
	// settingRE is a setting as the last part of a symbol names it: one word
	// in FortiOS, and the words below the entry in PAN-OS.
	settingRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*( [a-z0-9][a-z0-9.-]*)*$`)
)

func validDate(s string) bool {
	_, err := time.Parse(time.DateOnly, s)
	return err == nil
}

func (rs *RuleSet) validate() error {
	switch {
	case !idRE.MatchString(rs.ID):
		return fmt.Errorf("id %q is not a lower-case identifier", rs.ID)
	case rs.Version < 1:
		return errors.New("version must be 1 or more")
	case !validDate(rs.Date):
		return fmt.Errorf("date %q is not YYYY-MM-DD", rs.Date)
	case rs.Title == "" || rs.About == "":
		return errors.New("title and about are required")
	case len(rs.Rules) == 0 && rs.PQC == nil:
		return errors.New("no rules")
	case len(rs.Rules) > 0 && rs.PQC != nil:
		return errors.New("a rule set has rules or pqc data, not both")
	}
	if err := rs.plainTexts(); err != nil {
		return err
	}
	for name, text := range rs.Statuses {
		if !idRE.MatchString(name) || text == "" {
			return fmt.Errorf("status %q needs a lower-case name and a meaning", name)
		}
	}
	seen := map[string]bool{}
	for i, r := range rs.Rules {
		if err := r.validate(rs); err != nil {
			return fmt.Errorf("rule %d (%s): %w", i+1, r.ID, err)
		}
		if seen[r.ID] {
			return fmt.Errorf("rule id %q is used twice", r.ID)
		}
		seen[r.ID] = true
	}
	if rs.PQC != nil {
		return rs.PQC.validate(rs)
	}
	return nil
}

// plainTexts checks that every text a report shows is plain: printable, and
// free of anything Markdown would turn into markup, so reports can print it
// as it is and stay readable as plain text.
func (rs *RuleSet) plainTexts() error {
	texts := []string{rs.Title, rs.About}
	for _, t := range rs.Statuses {
		texts = append(texts, t)
	}
	texts = append(texts, rs.NotJudged...)
	for _, r := range rs.Rules {
		texts = append(texts, r.Summary)
		for _, s := range r.Sources {
			texts = append(texts, s.Cite, s.Quote)
		}
	}
	if rs.PQC != nil {
		texts = append(texts, rs.PQC.texts()...)
	}
	for _, t := range texts {
		if err := plainText(t); err != nil {
			return fmt.Errorf("text %q: %w", t, err)
		}
	}
	return nil
}

// markupRE finds Markdown that plain text must not contain: code, emphasis
// with "*" or "~~", a link, an HTML tag or comment, an entity, a URL that
// would become a link, or "_" at a word edge.
var markupRE = regexp.MustCompile("`" + `|\*|~~|\]\(|<[A-Za-z/!?]|&#?[A-Za-z0-9]+;|://|www\.|(^|[^A-Za-z0-9])_|_($|[^A-Za-z0-9])`)

func plainText(s string) error {
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return errors.New("has a character that is not printable")
		}
	}
	if m := markupRE.FindString(s); m != "" {
		return fmt.Errorf("has Markdown markup (%q); rule-set texts are shown as they are", m)
	}
	return nil
}

func (r *Rule) validate(rs *RuleSet) error {
	switch {
	case !idRE.MatchString(r.ID):
		return errors.New("id is not a lower-case identifier")
	case rs.Statuses[r.Status] == "":
		return fmt.Errorf("status %q is not one of the rule set's statuses", r.Status)
	case r.Summary == "":
		return errors.New("summary is required")
	case len(r.Match) == 0:
		return errors.New("no matchers")
	}
	for i, m := range r.Match {
		if err := m.validate(); err != nil {
			return fmt.Errorf("matcher %d: %w", i+1, err)
		}
	}
	return validSources(r.Sources, rs.Date)
}

// validSources checks the sources of a rule, note, algorithm or basis: at
// least one, each with a cite, a verbatim quote, an https URL, and a checked
// date no later than the date of the file that holds them.
func validSources(ss []Source, date string) error {
	if len(ss) == 0 {
		return errors.New("no sources: every rule cites one")
	}
	for i, s := range ss {
		switch {
		case s.Cite == "" || s.Quote == "":
			return fmt.Errorf("source %d needs a cite and a verbatim quote", i+1)
		case !strings.HasPrefix(s.URL, "https://"):
			return fmt.Errorf("source %d needs an https URL", i+1)
		case !validDate(s.Checked):
			return fmt.Errorf("source %d: checked %q is not YYYY-MM-DD", i+1, s.Checked)
		case s.Checked > date:
			return fmt.Errorf("source %d was checked after the file's date", i+1)
		}
	}
	return nil
}

func (m Matcher) validate() error {
	n := 0
	for _, set := range []bool{m.Algorithm != nil, m.Protocol != nil, m.Property != nil, m.Uses != nil} {
		if set {
			n++
		}
	}
	if n != 1 {
		return errors.New("set exactly one of algorithm, protocol, property, uses")
	}
	switch {
	case m.Algorithm != nil:
		return m.Algorithm.validate()
	case m.Uses != nil:
		return m.Uses.validate()
	case m.Protocol != nil:
		if m.Protocol.Type == "" {
			return errors.New("protocol needs a type")
		}
		for _, c := range m.Protocol.Properties {
			if c.Name == "" || c.Token == "" {
				return errors.New("a property condition needs a name and a token")
			}
		}
		for _, name := range m.Protocol.Settings {
			if !settingRE.MatchString(name) || strings.HasPrefix(name, "set ") {
				return fmt.Errorf("setting %q is not the name of a setting, such as ike-version or protocol version", name)
			}
		}
	case m.Property != nil:
		if m.Property.Name == "" || m.Property.Token == "" {
			return errors.New("property needs a name and a token")
		}
	}
	return nil
}

func (a *AlgorithmMatch) validate() error {
	if len(a.OIDs)+len(a.Names)+len(a.NamePrefixes)+len(a.Curves) == 0 {
		return errors.New("an algorithm needs oids, names, namePrefixes or curves")
	}
	for _, o := range a.OIDs {
		if !oidRE.MatchString(o) {
			return fmt.Errorf("%q is not a dotted OID", o)
		}
	}
	// An empty entry would match every component without a name or curve.
	for _, l := range [][]string{a.Names, a.NamePrefixes, a.Curves} {
		if slices.Contains(l, "") {
			return errors.New("an algorithm has an empty name, name prefix or curve")
		}
	}
	if a.SizeFrom < 0 || a.SizeBelow < 0 || a.SizeBelow > 0 && a.SizeFrom >= a.SizeBelow {
		return errors.New("sizeFrom and sizeBelow must be positive, and sizeFrom the smaller")
	}
	return nil
}
