// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"slices"
	"strings"
	"testing"
)

// pinnedFacts records each fact table's SHA-256 per version, as pinned does
// for rule sets: an edit without a version bump fails here. When you change
// a table, bump its version and date, add the new hash, keep the old ones,
// and note the change in the CHANGELOG.
var pinnedFacts = map[string]map[int]string{
	"fortios-facts": {
		1: "fb6415800b8fa37bdc6f912cc8fe2ea6406fdef1de2c7a98c24999af8ffcd299",
	},
	"panos-facts": {
		1: "480eb124657e195fc2a4735c6b8186c2b0239014101662dbe9963825e42d83dc",
	},
}

func TestFactTables(t *testing.T) {
	table := map[string]string{} // by fact: a report names a fact alone
	for _, id := range factTables {
		fs, err := builtinFacts(id)
		if err != nil {
			t.Fatal(err)
		}
		switch want := pinnedFacts[id][fs.Version]; {
		case want == "":
			t.Errorf("%s version %d has no pinned hash; pin %s", id, fs.Version, fs.SHA256)
		case fs.SHA256 != want:
			t.Errorf("%s.json changed (SHA-256 %s) but is still version %d; bump its version and date, and pin the new hash", id, fs.SHA256, fs.Version)
		}
		for i := range fs.Facts {
			fact := &fs.Facts[i]
			if other, ok := table[fact.ID]; ok {
				t.Errorf("%s and %s both have a fact %s", other, id, fact.ID)
			}
			table[fact.ID] = id
			if in, found := FindFact(fact.ID); found == nil || in.ID != id || found.Summary != fact.Summary {
				t.Errorf("FindFact(%q) does not find the fact of %s", fact.ID, id)
			}
		}
	}
	if len(pinnedFacts) != len(factTables) {
		t.Errorf("%d fact tables are pinned, and there are %d", len(pinnedFacts), len(factTables))
	}
	if in, found := FindFact("no-such-fact"); in != nil || found != nil {
		t.Error("FindFact finds a fact that no table has")
	}
}

// factCase is what the facts of a table say about one service.
type factCase struct {
	service, version, fipsCC string
	want                     string // the key exchange, or "" when no fact holds
}

func checkFacts(t *testing.T, table func() (*FactSet, error), cases []factCase) {
	t.Helper()
	fs, err := table()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		var got []string
		for i := range fs.Facts {
			if fs.Facts[i].Holds(c.service, c.version, c.fipsCC) {
				got = append(got, fs.Facts[i].KeyExchange)
			}
		}
		switch {
		case c.want == "" && len(got) != 0:
			t.Errorf("%s %s fipsCC=%q: facts %v hold, want none", c.service, c.version, c.fipsCC, got)
		case c.want != "" && (len(got) != 1 || got[0] != c.want):
			t.Errorf("%s %s fipsCC=%q: got %v, want exactly [%s]", c.service, c.version, c.fipsCC, got, c.want)
		}
	}
}

// TestFortiOSFactsHold pins what the built-in table says, so a change to it
// shows up as a test change too.
func TestFortiOSFactsHold(t *testing.T) {
	checkFacts(t, FortiOSFacts, []factCase{
		// Before 7.6.5 neither service has a post-quantum option, in any
		// FIPS-CC mode.
		{"ssl-vpn-tls", "7.6.0", "", "classical"},
		{"ssl-vpn-tls", "7.6.4", "off", "classical"},
		{"admin-https-tls", "7.6.4", "on", "classical"},
		// From 7.6.5 the SSL VPN follows its configuration, so no fact
		// holds outside FIPS-CC mode.
		{"ssl-vpn-tls", "7.6.5", "off", ""},
		{"ssl-vpn-tls", "7.6.5", "on", "classical"},
		{"admin-https-tls", "7.6.5", "off", "pq-optional"},
		{"admin-https-tls", "8.0.1", "off", "pq-optional"},
		{"admin-https-tls", "8.0.1", "on", "classical"},
		// A fact limited to one FIPS-CC mode needs that mode to be known.
		{"admin-https-tls", "7.6.5", "", ""},
		// 7.4 has no documented answer, and versions past the documented
		// ranges are not guessed.
		{"ssl-vpn-tls", "7.4.12", "off", ""},
		{"admin-https-tls", "7.4.12", "off", ""},
		{"admin-https-tls", "7.6.9", "off", "pq-optional"},
		{"admin-https-tls", "8.0.3", "off", "pq-optional"},
		{"admin-https-tls", "8.0.3", "on", "classical"},
		{"admin-https-tls", "7.6.10", "off", ""},
		{"admin-https-tls", "8.0.4", "off", ""},
		{"admin-https-tls", "not a version", "off", ""},
		{"admin-ssh", "7.6.4", "off", ""},
	})
}

// Before the release that first has post-quantum groups, no PAN-OS service
// offers any, whatever the FIPS-CC mode, which its file does not show. From
// that release on, the profile decides.
func TestPANOSFactsHold(t *testing.T) {
	var cases []factCase
	for _, branch := range []string{"6.1", "7.0", "7.1", "8.0", "8.1", "9.0", "9.1", "10.0", "10.1", "10.2", "11.0", "11.1", "11.2"} {
		for _, version := range []string{branch, branch + ".0", branch + ".31", branch + ".4-h2"} {
			for _, service := range []string{"admin-https-tls", "auth-portal-tls", "globalprotect-tls"} {
				cases = append(cases, factCase{service, version, "", "classical"})
			}
		}
	}
	checkFacts(t, PANOSFacts, append(cases, []factCase{
		{"admin-https-tls", "12.1.1", "", "classical"},
		{"admin-https-tls", "12.1.1-h9", "", "classical"},
		{"admin-https-tls", "12.1.2", "", ""},
		{"auth-portal-tls", "12.1.1", "", "classical"},
		{"auth-portal-tls", "12.1.11", "", "classical"},
		{"auth-portal-tls", "12.1", "", "classical"},
		{"auth-portal-tls", "12.2.0", "", ""},
		{"globalprotect-tls", "12.1.2", "", "classical"},
		{"globalprotect-tls", "12.1.7-h1", "", "classical"},
		{"globalprotect-tls", "12.1.8", "", ""},
		// Any release of the branch can be the one.
		{"admin-https-tls", "12.1", "", ""},
		{"globalprotect-tls", "12.1", "", ""},
		{"admin-https-tls", "12.2.3", "", ""},
		{"globalprotect-tls", "12.2.3", "", ""},
		{"admin-https-tls", "", "", ""},
		{"ssl-vpn-tls", "10.2.9", "", ""},
	}...))
}

// validFacts is a minimal fact table that ParseFacts accepts; each case below
// breaks it in one way.
const validFacts = `{
  "id": "x", "version": 1, "date": "2026-12-17", "title": "T", "about": "A.",
  "facts": [{
    "id": "f", "services": ["admin-https-tls"], "keyExchange": "classical",
    "firmware": [{"from": "7.6.0", "to": "7.6.4"}],
    "summary": "S.",
    "sources": [{"cite": "C", "url": "https://example.org/", "quote": "Q.", "checked": "2026-12-17"}]
  }]
}`

const secondFact = `, {
    "id": "g", "services": ["admin-https-tls"], "keyExchange": "pq-optional", "offersAtLeast": ["X25519MLKEM768"],
    "firmware": [{"from": "7.6.4", "to": "7.6.8"}],
    "summary": "S.",
    "sources": [{"cite": "C", "url": "https://example.org/", "quote": "Q.", "checked": "2026-12-17"}]
  }]`

func TestParseFactsRefuses(t *testing.T) {
	if _, err := ParseFacts([]byte(validFacts)); err != nil {
		t.Fatalf("valid fact table refused: %v", err)
	}
	cases := []struct{ name, from, to, want string }{
		{"unknown field", `"summary": "S."`, `"summary": "S.", "fips": "on"`, "unknown field"},
		{"version 0", `"version": 1`, `"version": 0`, "version"},
		{"no facts", `"facts": [{`, `"facts": [], "x": [{`, ""},
		{"unknown service", `["admin-https-tls"]`, `["admin-ssh"]`, "not one of"},
		{"unknown key exchange", `"keyExchange": "classical"`, `"keyExchange": "pq"`, "not one of"},
		{"pq-optional without offers", `"keyExchange": "classical"`, `"keyExchange": "pq-optional"`, "at least one option"},
		{"offers on a classical fact", `"keyExchange": "classical"`, `"keyExchange": "classical", "offersAtLeast": ["X"]`, "only a pq-optional"},
		{"bad FIPS-CC", `"keyExchange": "classical"`, `"keyExchange": "classical", "fipsCC": "maybe"`, "fipsCC"},
		{"no firmware", `[{"from": "7.6.0", "to": "7.6.4"}]`, `[]`, "no firmware"},
		{"not a version", `"to": "7.6.4"`, `"to": "7.6"`, "major.minor.patch"},
		{"a range from no release in particular", `"from": "7.6.0"`, `"from": "7.6.x"`, "major.minor.patch"},
		{"a range to the end of no branch", `"to": "7.6.4"`, `"to": "7.x"`, "major.minor.patch"},
		{"a range to a hotfix", `"to": "7.6.4"`, `"to": "7.6.4-h1"`, "major.minor.patch"},
		{"leading zero", `"to": "7.6.4"`, `"to": "7.6.04"`, "major.minor.patch"},
		{"crosses branches", `"to": "7.6.4"`, `"to": "8.0.1"`, "crosses release branches"},
		{"goes on into another branch", `"to": "7.6.4"`, `"to": "8.0.x"`, "crosses release branches"},
		{"backwards", `"from": "7.6.0"`, `"from": "7.6.5"`, "ends before it starts"},
		{"overlapping ranges", `{"from": "7.6.0", "to": "7.6.4"}`, `{"from": "7.6.0", "to": "7.6.4"}, {"from": "7.6.3", "to": "7.6.6"}`, "overlap"},
		{"overlapping the rest of a branch", `{"from": "7.6.0", "to": "7.6.4"}`, `{"from": "7.6.0", "to": "7.6.x"}, {"from": "7.6.30", "to": "7.6.31"}`, "overlap"},
		{"contradiction", `}]
}`, `}` + secondFact + `
}`, "contradict"},
		{"no sources", `"sources": [{"cite": "C", "url": "https://example.org/", "quote": "Q.", "checked": "2026-12-17"}]`, `"sources": []`, "cites one"},
		{"checked after date", `"checked": "2026-12-17"`, `"checked": "2026-12-18"`, "checked after"},
		{"markup in summary", `"summary": "S."`, "\"summary\": \"`S`\"", "markup"},
		{"duplicate fact", `"facts": [{`, `"facts": [{"id": "f", "services": ["ssl-vpn-tls"], "keyExchange": "classical", "firmware": [{"from": "7.4.0", "to": "7.4.1"}], "summary": "S.", "sources": [{"cite": "C", "url": "https://example.org/", "quote": "Q.", "checked": "2026-12-17"}]}, {`, "used twice"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if !strings.Contains(validFacts, c.from) {
				t.Fatalf("case does not apply: %q not in the valid fact table", c.from)
			}
			_, err := ParseFacts([]byte(strings.Replace(validFacts, c.from, c.to, 1)))
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %q, want it to mention %q", err, c.want)
			}
		})
	}
	// The same pair of facts is no contradiction when their FIPS-CC
	// conditions exclude each other.
	ok := strings.Replace(validFacts, `"keyExchange": "classical"`, `"keyExchange": "classical", "fipsCC": "on"`, 1)
	ok = strings.Replace(ok, `}]
}`, `}`+strings.Replace(secondFact, `"keyExchange": "pq-optional"`, `"keyExchange": "pq-optional", "fipsCC": "off"`, 1)+`
}`, 1)
	if _, err := ParseFacts([]byte(ok)); err != nil {
		t.Errorf("facts with exclusive FIPS-CC conditions refused: %v", err)
	}
}

// A device's firmware can be known to its branch only, as in a PAN-OS file from
// before 10.1. Then a range holds only when it has every release of the branch,
// and what may hold is for the reader to tell.
func TestFirmwareRanges(t *testing.T) {
	early, late, branch := FirmwareRange{"12.1.0", "12.1.1"}, FirmwareRange{"12.1.2", "12.1.x"}, FirmwareRange{"10.2.0", "10.2.x"}
	cases := []struct {
		version             string
		early, late, branch bool // the ranges that hold
		can                 int  // how many of the three can hold
	}{
		{"12.1.0", true, false, false, 1},
		{"12.1.1", true, false, false, 1},
		{"12.1.1-h4", true, false, false, 1},
		{"12.1.2", false, true, false, 1},
		{"12.1.40", false, true, false, 1},
		{"12.1", false, false, false, 2},
		{"10.2.14", false, false, true, 1},
		{"10.2", false, false, true, 1},
		{"12.2.0", false, false, false, 0},
		{"12", false, false, false, 3}, // as for a version that is not known
		{"", false, false, false, 3},
		{"12.1.x", false, false, false, 3},
		{"12.1.1-h", false, false, false, 3},
		{"12.1.1-h01", false, false, false, 3},
		{"12.1.1-b2", false, false, false, 3}, // a beta: what it has is in no document
		{"12.01", false, false, false, 3},
		{"-12.1", false, false, false, 3},
	}
	for _, c := range cases {
		f := Fact{Services: []string{"admin-https-tls"}}
		change := Change{}
		var got []bool
		for _, r := range []FirmwareRange{early, late, branch} {
			f.Firmware, change.Firmware = []FirmwareRange{r}, []FirmwareRange{r}
			change.Commands = append(change.Commands, ChangeCommands{Firmware: change.Firmware})
			holds := f.Holds("admin-https-tls", c.version, "")
			if change.Applies(c.version) != holds || (&ChangeCommands{Firmware: change.Firmware}).Holds(c.version) != holds {
				t.Errorf("%q in %s: a fact, a change and a command disagree", c.version, r)
			}
			got = append(got, holds)
		}
		if !slices.Equal(got, []bool{c.early, c.late, c.branch}) {
			t.Errorf("%q: holds %v, want %v", c.version, got, []bool{c.early, c.late, c.branch})
		}
		if n := len(change.CommandsFor(c.version)); n != c.can {
			t.Errorf("%q: %d ranges can hold, want %d", c.version, n, c.can)
		}
	}
	if s := late.String(); s != "12.1.2–12.1.x" {
		t.Errorf("String() = %q", s)
	}
	for _, c := range []struct {
		version       string
		before, known bool
	}{
		{"7.6.9", true, true}, {"8.0.0", false, true}, {"8.0.1-h2", false, true}, {"7.6", true, true}, {"8.0", false, true}, {"8.2", false, true}, {"", false, false}, {"new", false, false},
	} {
		if before, known := FirmwareBefore(c.version, "8.0.0"); before != c.before || known != c.known {
			t.Errorf("FirmwareBefore(%q, 8.0.0) = %v, %v, want %v, %v", c.version, before, known, c.before, c.known)
		}
	}
	if before, known := FirmwareBefore("8.0", "8.0.2"); before || known {
		t.Error("whether some release of 8.0 is older than 8.0.2 is known")
	}
}
