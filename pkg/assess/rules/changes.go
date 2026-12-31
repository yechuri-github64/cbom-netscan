// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
)

// ChangeSet is a table of changes that remove what a report finds: for each,
// when it applies, what to change, the settings to change per firmware, what
// else must support it, and its sources. Like a rule set it has an integer
// version and a date, and any change to it bumps the version.
type ChangeSet struct {
	ID      string `json:"id"`
	Version int    `json:"version"`
	Date    string `json:"date"` // YYYY-MM-DD
	Title   string `json:"title"`
	About   string `json:"about"`
	// Note says what holds for the commands of every change, such as how to
	// enter them. A report gives it once.
	Note    string   `json:"note,omitempty"`
	Changes []Change `json:"changes"`

	// SHA256 is the hex SHA-256 of the file.
	SHA256 string `json:"-"`
}

// Change is one change. It applies to the protocols or findings When
// selects, on the firmware ranges listed (any firmware, including an unknown
// one, when there are none).
type Change struct {
	ID string `json:"id"`
	// Group orders the report: exposed-now (classical weaknesses, open to
	// attack today) before post-quantum (traffic recorded today) before
	// outdated (given up by the standards, or soon to be, with no practical
	// attack known) before precaution (longer keys, which agencies advise
	// until then).
	Group string     `json:"group"`
	Title string     `json:"title"`
	When  ChangeWhen `json:"when"`
	// AlsoRemoves are rules whose findings the change takes away as well,
	// wherever it applies: a new list of Diffie-Hellman groups replaces the
	// whole old one. No later change is suggested for them there.
	AlsoRemoves []string        `json:"alsoRemoves,omitempty"`
	Firmware    []FirmwareRange `json:"firmware,omitempty"`
	Change      string          `json:"change"`
	// Commands are the settings to change; a command with firmware ranges
	// holds only on them, as when a setting's values differ by version.
	Commands []ChangeCommands `json:"commands,omitempty"`
	Needs    string           `json:"needs"`
	Sources  []Source         `json:"sources"`
}

// ChangeWhen selects what a change applies to: protocols by their pqc
// verdict (KeyExchange), the findings of rules (Findings), or either. Protocol,
// IKEVersion, TLSVersions, KEM and EAP narrow KeyExchange, FindingOn narrows
// Findings, and Service, Settings and FIPSCC narrow both.
type ChangeWhen struct {
	// Protocol is the protocol type, ike, tls or ssh; required with
	// KeyExchange.
	Protocol string `json:"protocol,omitempty"`
	// Service is a TLS service, one of FactServices.
	Service string `json:"service,omitempty"`
	// Settings are what the CBOM has to say about settings of a component, by
	// the name of the property without the prefix of the platform, such as
	// "tls-mode:value": one of the values listed. The value "" is for a
	// property that the CBOM does not have.
	Settings   map[string][]string `json:"settings,omitempty"`
	IKEVersion string              `json:"ikeVersion,omitempty"`
	// TLSVersions are the versions, "1.0" to "1.3"; "unknown" is for a
	// service whose versions the CBOM does not say.
	TLSVersions []string `json:"tlsVersions,omitempty"`
	KeyExchange []string `json:"keyExchange,omitempty"`
	// KEM is "none" when the change adds a post-quantum key exchange, so that
	// it does nothing for a protocol that offers a standard one already. A
	// protocol of which that is not known is left out too.
	KEM      string   `json:"kem,omitempty"`
	Findings []string `json:"findings,omitempty"`
	// FindingOn, when given, narrows Findings to such components: a protocol
	// type, or certificate. The finding is on the component itself or on an
	// algorithm it uses.
	FindingOn []string `json:"findingOn,omitempty"`
	// FIPSCC is "on" or "off" when the change applies only in or only
	// outside FIPS-CC mode.
	FIPSCC string `json:"fipsCC,omitempty"`
	// EAP is "off" when the change does nothing for an IKE tunnel that uses
	// EAP.
	EAP string `json:"eap,omitempty"`
}

// ChangeCommands are CLI lines, for the firmware ranges given or, without
// them, for all of the change's. When every command has ranges and the
// firmware is in none of them, the change is shown without commands.
type ChangeCommands struct {
	// On, when given, are the components the lines are for, as in FindingOn:
	// lines for a phase 2 are of no use to a change of phase 1 alone.
	On       []string        `json:"on,omitempty"`
	Firmware []FirmwareRange `json:"firmware,omitempty"`
	Lines    []string        `json:"lines"`
}

// The groups of changes. GroupOutdated is for what the standards have given up,
// or are about to, although no practical attack on it is known, and
// GroupPrecaution for keys that are long enough but better longer.
const (
	GroupExposed     = "exposed-now"
	GroupPostQuantum = "post-quantum"
	GroupOutdated    = "outdated"
	GroupPrecaution  = "precaution"
)

// ChangeGroups are the groups, in report order.
var ChangeGroups = []string{GroupExposed, GroupPostQuantum, GroupOutdated, GroupPrecaution}

// findingComponents are the values of ChangeWhen.FindingOn and
// ChangeCommands.On.
var findingComponents = []string{"ike", "ipsec", "tls", "ssh", "certificate"}

// VersionUnknown stands in ChangeWhen.TLSVersions for a version that the CBOM
// does not say.
const VersionUnknown = "unknown"

// changeTLSVersions are the values of ChangeWhen.TLSVersions.
var changeTLSVersions = []string{"1.0", "1.1", "1.2", "1.3", VersionUnknown}

// FortiOSChanges loads and validates the built-in FortiOS change table.
func FortiOSChanges() (*ChangeSet, error) { return builtinChanges("fortios-changes") }

// PANOSChanges loads and validates the built-in PAN-OS change table.
func PANOSChanges() (*ChangeSet, error) { return builtinChanges("panos-changes") }

// builtinChanges loads and validates a built-in change table. The finding IDs
// it names are checked against the built-in rule sets.
func builtinChanges(id string) (*ChangeSet, error) {
	data, err := files.ReadFile(id + ".json")
	if err != nil {
		return nil, err
	}
	sets, err := Builtin()
	if err != nil {
		return nil, err
	}
	var findings []string
	for _, rs := range sets {
		for _, r := range rs.Rules {
			findings = append(findings, r.ID)
		}
	}
	cs, err := ParseChanges(data, findings)
	if err != nil {
		return nil, fmt.Errorf("change table %s: %w", id, err)
	}
	if cs.ID != id {
		return nil, fmt.Errorf("change table file %s.json has id %q", id, cs.ID)
	}
	return cs, nil
}

// ParseChanges decodes and validates one change table; findings are the rule
// IDs its changes may name. Unknown fields are refused, so a misspelt
// condition cannot silently widen a change.
func ParseChanges(data []byte, findings []string) (*ChangeSet, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var cs ChangeSet
	if err := dec.Decode(&cs); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("data after the change table")
	}
	switch {
	case !idRE.MatchString(cs.ID):
		return nil, fmt.Errorf("id %q is not a lower-case identifier", cs.ID)
	case cs.Version < 1:
		return nil, errors.New("version must be 1 or more")
	case !validDate(cs.Date):
		return nil, fmt.Errorf("date %q is not YYYY-MM-DD", cs.Date)
	case cs.Title == "" || cs.About == "":
		return nil, errors.New("title and about are required")
	case len(cs.Changes) == 0:
		return nil, errors.New("no changes")
	}
	for _, t := range []string{cs.Title, cs.About, cs.Note} {
		if err := plainText(t); err != nil {
			return nil, fmt.Errorf("text %q: %w", t, err)
		}
	}
	seen := map[string]bool{}
	for i := range cs.Changes {
		c := &cs.Changes[i]
		if err := c.validate(cs.Date, findings); err != nil {
			return nil, fmt.Errorf("change %d (%s): %w", i+1, c.ID, err)
		}
		if seen[c.ID] {
			return nil, fmt.Errorf("change id %q is used twice", c.ID)
		}
		seen[c.ID] = true
	}
	sum := sha256.Sum256(data)
	cs.SHA256 = hex.EncodeToString(sum[:])
	return &cs, nil
}

func (c *Change) validate(date string, findings []string) error {
	w := c.When
	switch {
	case !idRE.MatchString(c.ID):
		return errors.New("id is not a lower-case identifier")
	case !slices.Contains(ChangeGroups, c.Group):
		return fmt.Errorf("group %q is not one of %s", c.Group, strings.Join(ChangeGroups, ", "))
	case c.Title == "" || c.Change == "" || c.Needs == "":
		return errors.New("title, change and needs are required")
	case len(w.KeyExchange) == 0 && len(w.Findings) == 0:
		return errors.New("when needs keyExchange or findings")
	case len(w.KeyExchange) > 0 && !slices.Contains([]string{"ike", "tls", "ssh"}, w.Protocol):
		return fmt.Errorf("protocol %q is not ike, tls or ssh", w.Protocol)
	case len(w.KeyExchange) == 0 && (w.Protocol != "" || w.IKEVersion != "" || len(w.TLSVersions) > 0 || w.KEM != "" || w.EAP != ""):
		return errors.New("protocol, ikeVersion, tlsVersions, kem and eap need keyExchange")
	case w.Service != "" && !slices.Contains(FactServices, w.Service):
		return fmt.Errorf("service %q is not one of %s", w.Service, strings.Join(FactServices, ", "))
	case w.IKEVersion != "" && w.IKEVersion != "1" && w.IKEVersion != "2":
		return fmt.Errorf("ikeVersion %q is not 1 or 2", w.IKEVersion)
	case w.KEM != "" && w.KEM != "none":
		return fmt.Errorf("kem %q is not none or empty", w.KEM)
	case w.FIPSCC != "" && w.FIPSCC != "on" && w.FIPSCC != "off":
		return fmt.Errorf("fipsCC %q is not on, off or empty", w.FIPSCC)
	case w.EAP != "" && (w.EAP != "off" || w.Protocol != "ike"):
		return fmt.Errorf("eap %q is not off for protocol ike, or empty", w.EAP)
	case len(w.FindingOn) > 0 && len(w.Findings) == 0:
		return errors.New("findingOn needs findings")
	case len(c.AlsoRemoves) > 0 && len(w.Findings) == 0:
		return errors.New("alsoRemoves needs findings")
	}
	for name, values := range w.Settings {
		setting, what, _ := strings.Cut(name, ":")
		switch {
		case !idRE.MatchString(setting) || what != "value" && what != "source":
			return fmt.Errorf("settings: %q is not the value or the source of a setting", name)
		case len(values) == 0:
			return fmt.Errorf("settings: %s has no values", name)
		}
	}
	for _, v := range w.KeyExchange {
		if !slices.Contains(KeyExchangeVerdicts, v) {
			return fmt.Errorf("keyExchange %q is not a pqc verdict", v)
		}
	}
	for _, v := range w.TLSVersions {
		if !slices.Contains(changeTLSVersions, v) {
			return fmt.Errorf("tlsVersions %q is not one of %s", v, strings.Join(changeTLSVersions, ", "))
		}
	}
	for _, f := range w.Findings {
		if !slices.Contains(findings, f) {
			return fmt.Errorf("finding %q is not a rule", f)
		}
	}
	for _, f := range c.AlsoRemoves {
		if !slices.Contains(findings, f) || slices.Contains(w.Findings, f) {
			return fmt.Errorf("alsoRemoves %q is not another rule", f)
		}
	}
	for _, on := range w.FindingOn {
		if !slices.Contains(findingComponents, on) {
			return fmt.Errorf("findingOn %q is not one of %s", on, strings.Join(findingComponents, ", "))
		}
	}
	if err := validRanges(c.Firmware); err != nil {
		return err
	}
	for i, cmd := range c.Commands {
		if len(cmd.Lines) == 0 {
			return fmt.Errorf("commands %d have no lines", i+1)
		}
		for _, on := range cmd.On {
			if !slices.Contains(w.FindingOn, on) {
				return fmt.Errorf("commands %d are for %q, which is not in findingOn", i+1, on)
			}
		}
		if err := validRanges(cmd.Firmware); err != nil {
			return fmt.Errorf("commands %d: %w", i+1, err)
		}
		for _, r := range cmd.Firmware {
			if len(c.Firmware) > 0 && !slices.ContainsFunc(c.Firmware, func(q FirmwareRange) bool { return q.covers(r) }) {
				return fmt.Errorf("commands %d: firmware %s is outside the change's firmware", i+1, r)
			}
		}
		for _, l := range cmd.Lines {
			if err := commandLine(l); err != nil {
				return fmt.Errorf("commands %d: line %q: %w", i+1, l, err)
			}
		}
	}
	texts := []string{c.Title, c.Change, c.Needs}
	for _, s := range c.Sources {
		texts = append(texts, s.Cite, s.Quote)
	}
	for _, t := range texts {
		if err := plainText(t); err != nil {
			return fmt.Errorf("text %q: %w", t, err)
		}
	}
	return validSources(c.Sources, date)
}

// validRanges checks firmware ranges: each within one branch, none
// overlapping.
func validRanges(rs []FirmwareRange) error {
	for i, r := range rs {
		if err := r.validate(); err != nil {
			return fmt.Errorf("firmware range %d: %w", i+1, err)
		}
		for _, q := range rs[:i] {
			if r.overlaps(q) {
				return fmt.Errorf("firmware ranges %s and %s overlap", q, r)
			}
		}
	}
	return nil
}

// covers reports whether r has all of q.
func (r FirmwareRange) covers(q FirmwareRange) bool {
	s, err := q.span()
	return err == nil && r.has(s)
}

// commandLine checks a CLI line, which reports show in a code block: ASCII
// printable characters only, and no backtick, which could end the block.
func commandLine(l string) error {
	for _, r := range l {
		if r > unicode.MaxASCII || !unicode.IsPrint(r) {
			return errors.New("has a character that is not printable ASCII")
		}
	}
	if strings.Contains(l, "`") {
		return errors.New("has a backtick")
	}
	return nil
}

// Applies reports whether the change holds on firmware version (such as
// "7.6.4"): always when it lists no ranges, never on an unknown version when
// it does.
func (c *Change) Applies(version string) bool {
	return len(c.Firmware) == 0 || holdOn(c.Firmware, version)
}

// MayApply reports whether the change holds on some release that a device with
// firmware version can run. That is less than Applies says when only the
// release branch is known, and the change is not for all of its releases.
func (c *Change) MayApply(version string) bool {
	v, err := parseFirmware(version)
	return len(c.Firmware) == 0 || err == nil && slices.ContainsFunc(c.Firmware, func(r FirmwareRange) bool { return r.meets(v) })
}

// CommandsFor returns the commands that can hold on firmware version: those
// without ranges, and those with a range that has it. On an unknown version it
// returns them all, and on one of which only the branch is known those for any
// of its releases, so a reader sees each variant; see Holds.
func (c *Change) CommandsFor(version string) []ChangeCommands {
	v, err := parseFirmware(version)
	if err != nil {
		return c.Commands
	}
	var out []ChangeCommands
	for _, cmd := range c.Commands {
		if len(cmd.Firmware) == 0 || slices.ContainsFunc(cmd.Firmware, func(r FirmwareRange) bool { return r.meets(v) }) {
			out = append(out, cmd)
		}
	}
	return out
}

// Holds reports whether the commands are certain to hold on firmware version.
// Where they are not, a reader needs their ranges.
func (cmd *ChangeCommands) Holds(version string) bool {
	return len(cmd.Firmware) == 0 || holdOn(cmd.Firmware, version)
}
