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
	"strconv"
	"strings"
)

// FactSet is a table of documented firmware capabilities that a
// configuration backup does not show, such as whether a service can offer a
// post-quantum TLS key exchange at all. Like a rule set it has an integer
// version and a date, and any change bumps the version, so an assessment
// that uses a fact can name exactly which table it came from.
type FactSet struct {
	ID      string `json:"id"`
	Version int    `json:"version"`
	Date    string `json:"date"` // YYYY-MM-DD
	Title   string `json:"title"`
	About   string `json:"about"`
	Facts   []Fact `json:"facts"`

	// SHA256 is the hex SHA-256 of the file.
	SHA256 string `json:"-"`
}

// Fact is one documented capability. It holds for each of its services, on
// each firmware version within one of its ranges, and only under its FIPS-CC
// condition.
type Fact struct {
	ID       string   `json:"id"`
	Services []string `json:"services"`
	// KeyExchange is what the service's key exchange is where the fact
	// holds: "classical" (no post-quantum option exists) or "pq-optional"
	// (a post-quantum option is offered and classical-only peers are still
	// accepted).
	KeyExchange string `json:"keyExchange"`
	// OffersAtLeast names options the sources say are offered, for
	// "pq-optional"; the full list may be longer.
	OffersAtLeast []string `json:"offersAtLeast,omitempty"`
	// FIPSCC is "on" or "off" when the fact holds only in or only outside
	// FIPS-CC mode, and empty when it holds in both.
	FIPSCC   string          `json:"fipsCC,omitempty"`
	Firmware []FirmwareRange `json:"firmware"`
	Summary  string          `json:"summary"`
	// Note says how far the sources reach, or when to check them again.
	Note    string   `json:"note,omitempty"`
	Sources []Source `json:"sources"`
}

// FirmwareRange is an inclusive range of FortiOS versions within one release
// branch, such as 7.6.0 to 7.6.4. A document about one branch says nothing
// about another, so a range never crosses branches.
type FirmwareRange struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// FactServices are the services a fact can be about.
var FactServices = []string{"ssl-vpn-tls", "admin-https-tls"}

// factKeyExchanges are the values of Fact.KeyExchange.
var factKeyExchanges = []string{"classical", "pq-optional"}

// factTables are the built-in fact tables, one for each operating system.
var factTables = []string{"fortios-facts"}

// FortiOSFacts loads and validates the built-in FortiOS fact table.
func FortiOSFacts() (*FactSet, error) { return builtinFacts("fortios-facts") }

func builtinFacts(id string) (*FactSet, error) {
	data, err := files.ReadFile(id + ".json")
	if err != nil {
		return nil, err
	}
	fs, err := ParseFacts(data)
	if err != nil {
		return nil, fmt.Errorf("fact table %s: %w", id, err)
	}
	if fs.ID != id {
		return nil, fmt.Errorf("fact table file %s.json has id %q", id, fs.ID)
	}
	return fs, nil
}

// FindFact returns the built-in fact with the given ID, which only one table
// has, and that table; both are nil when there is none.
func FindFact(id string) (*FactSet, *Fact) {
	for _, table := range factTables {
		fs, err := builtinFacts(table)
		if err != nil {
			continue // embedded and tested, so this does not happen
		}
		for i := range fs.Facts {
			if fs.Facts[i].ID == id {
				return fs, &fs.Facts[i]
			}
		}
	}
	return nil, nil
}

// ParseFacts decodes and validates one fact table. Unknown fields are
// refused, so a misspelt condition cannot silently widen a fact.
func ParseFacts(data []byte) (*FactSet, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var fs FactSet
	if err := dec.Decode(&fs); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("data after the fact table")
	}
	if err := fs.validate(); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	fs.SHA256 = hex.EncodeToString(sum[:])
	return &fs, nil
}

func (fs *FactSet) validate() error {
	switch {
	case !idRE.MatchString(fs.ID):
		return fmt.Errorf("id %q is not a lower-case identifier", fs.ID)
	case fs.Version < 1:
		return errors.New("version must be 1 or more")
	case !validDate(fs.Date):
		return fmt.Errorf("date %q is not YYYY-MM-DD", fs.Date)
	case fs.Title == "" || fs.About == "":
		return errors.New("title and about are required")
	case len(fs.Facts) == 0:
		return errors.New("no facts")
	}
	for _, t := range []string{fs.Title, fs.About} {
		if err := plainText(t); err != nil {
			return fmt.Errorf("text %q: %w", t, err)
		}
	}
	seen := map[string]bool{}
	for i := range fs.Facts {
		f := &fs.Facts[i]
		if err := f.validate(fs.Date); err != nil {
			return fmt.Errorf("fact %d (%s): %w", i+1, f.ID, err)
		}
		if seen[f.ID] {
			return fmt.Errorf("fact id %q is used twice", f.ID)
		}
		seen[f.ID] = true
	}
	return fs.noContradictions()
}

func (f *Fact) validate(date string) error {
	switch {
	case !idRE.MatchString(f.ID):
		return errors.New("id is not a lower-case identifier")
	case len(f.Services) == 0:
		return errors.New("no services")
	case !slices.Contains(factKeyExchanges, f.KeyExchange):
		return fmt.Errorf("keyExchange %q is not one of %s", f.KeyExchange, strings.Join(factKeyExchanges, ", "))
	case f.KeyExchange == "pq-optional" && len(f.OffersAtLeast) == 0:
		return errors.New("a pq-optional fact names at least one option it offers")
	case f.KeyExchange != "pq-optional" && len(f.OffersAtLeast) > 0:
		return errors.New("only a pq-optional fact names offered options")
	case f.FIPSCC != "" && f.FIPSCC != "on" && f.FIPSCC != "off":
		return fmt.Errorf("fipsCC %q is not on, off or empty", f.FIPSCC)
	case len(f.Firmware) == 0:
		return errors.New("no firmware ranges")
	case f.Summary == "":
		return errors.New("summary is required")
	}
	for _, s := range f.Services {
		if !slices.Contains(FactServices, s) {
			return fmt.Errorf("service %q is not one of %s", s, strings.Join(FactServices, ", "))
		}
	}
	for _, o := range f.OffersAtLeast {
		if o == "" {
			return errors.New("an offered option is empty")
		}
	}
	for i, r := range f.Firmware {
		if err := r.validate(); err != nil {
			return fmt.Errorf("firmware range %d: %w", i+1, err)
		}
		for _, q := range f.Firmware[:i] {
			if r.overlaps(q) {
				return fmt.Errorf("firmware ranges %s and %s overlap", q, r)
			}
		}
	}
	texts := []string{f.Summary, f.Note}
	for _, s := range f.Sources {
		texts = append(texts, s.Cite, s.Quote)
	}
	for _, t := range texts {
		if err := plainText(t); err != nil {
			return fmt.Errorf("text %q: %w", t, err)
		}
	}
	return validSources(f.Sources, date)
}

// noContradictions refuses two facts that can hold for the same service, on
// the same firmware, under the same FIPS-CC condition, but say different
// things. Where documents disagree, the table leaves the case out, so the
// answer stays unknown.
func (fs *FactSet) noContradictions() error {
	for i := range fs.Facts {
		for j := range fs.Facts[:i] {
			a, b := &fs.Facts[i], &fs.Facts[j]
			if a.KeyExchange == b.KeyExchange || !fipsCCOverlap(a.FIPSCC, b.FIPSCC) {
				continue
			}
			if !slices.ContainsFunc(a.Services, func(s string) bool { return slices.Contains(b.Services, s) }) {
				continue
			}
			for _, ra := range a.Firmware {
				for _, rb := range b.Firmware {
					if ra.overlaps(rb) {
						return fmt.Errorf("facts %s and %s contradict each other on %s", b.ID, a.ID, ra)
					}
				}
			}
		}
	}
	return nil
}

func fipsCCOverlap(a, b string) bool { return a == "" || b == "" || a == b }

// Holds reports whether the fact applies to service on firmware version (such
// as "7.6.4") with FIPS-CC fipsCC ("on", "off", or "" when the CBOM does not
// say). A fact limited to one FIPS-CC mode never holds when the mode is not
// known.
func (f *Fact) Holds(service, version, fipsCC string) bool {
	if !slices.Contains(f.Services, service) {
		return false
	}
	if f.FIPSCC != "" && f.FIPSCC != fipsCC {
		return false
	}
	v, err := parseFirmware(version)
	if err != nil {
		return false
	}
	return slices.ContainsFunc(f.Firmware, func(r FirmwareRange) bool { return r.contains(v) })
}

func (r FirmwareRange) String() string {
	if r.From == r.To {
		return r.From
	}
	return r.From + "–" + r.To
}

func (r FirmwareRange) validate() error {
	from, err := parseFirmware(r.From)
	if err != nil {
		return err
	}
	to, err := parseFirmware(r.To)
	if err != nil {
		return err
	}
	switch {
	case from[0] != to[0] || from[1] != to[1]:
		return fmt.Errorf("%s crosses release branches", r)
	case compareFirmware(from, to) > 0:
		return fmt.Errorf("%s ends before it starts", r)
	}
	return nil
}

func (r FirmwareRange) contains(v [3]int) bool {
	from, err1 := parseFirmware(r.From)
	to, err2 := parseFirmware(r.To)
	return err1 == nil && err2 == nil && compareFirmware(from, v) <= 0 && compareFirmware(v, to) <= 0
}

func (r FirmwareRange) overlaps(q FirmwareRange) bool {
	rf, _ := parseFirmware(r.From)
	rt, _ := parseFirmware(r.To)
	qf, _ := parseFirmware(q.From)
	qt, _ := parseFirmware(q.To)
	return compareFirmware(rf, qt) <= 0 && compareFirmware(qf, rt) <= 0
}

// parseFirmware reads a FortiOS version "major.minor.patch".
func parseFirmware(s string) ([3]int, error) {
	var v [3]int
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return v, fmt.Errorf("version %q is not major.minor.patch", s)
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || p != strconv.Itoa(n) {
			return v, fmt.Errorf("version %q is not major.minor.patch", s)
		}
		v[i] = n
	}
	return v, nil
}

// FirmwareBefore reports whether FortiOS version is older than limit; known is
// false when version is not a FortiOS version, such as one a CBOM does not
// record.
func FirmwareBefore(version, limit string) (before, known bool) {
	v, err1 := parseFirmware(version)
	l, err2 := parseFirmware(limit)
	if err1 != nil || err2 != nil {
		return false, false
	}
	return compareFirmware(v, l) < 0, true
}

func compareFirmware(a, b [3]int) int {
	for i := range a {
		if a[i] != b[i] {
			return a[i] - b[i]
		}
	}
	return 0
}
