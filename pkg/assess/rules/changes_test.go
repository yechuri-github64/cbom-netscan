// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

// pinnedChanges records the change table's SHA-256 per version, as pinned
// does for rule sets: an edit without a version bump fails here.
var pinnedChanges = map[int]string{
	1: "9f5dfd5502d26d015d1df08dfa014df87af56405c5735f5be5de2165aaad55b7",
	2: "9b322a9d09bb0152d15d32a4fdd0d3fb0d9f056cc041fd1b2a4d905bf587484c",
	3: "22c4f1bd07d255cb263dee450d61aa58f214ff9fc02a6ecf99e95ccb2d96c9ab",
}

func TestFortiOSChanges(t *testing.T) {
	cs, err := FortiOSChanges()
	if err != nil {
		t.Fatal(err)
	}
	want, ok := pinnedChanges[cs.Version]
	if !ok || want == "" {
		t.Fatalf("fortios-changes version %d has no pinned hash; pin %s", cs.Version, cs.SHA256)
	}
	if cs.SHA256 != want {
		t.Errorf("fortios-changes.json changed (SHA-256 %s) but is still version %d; bump its version and date, and pin the new hash", cs.SHA256, cs.Version)
	}
	// The ML-KEM change gives the numeric token up to 7.6.6 and the name from
	// 7.6.7, as the CLI references do.
	for _, c := range cs.Changes {
		// Going back to a default can bring back what an administrator
		// removed, so no command does it.
		for _, cmd := range c.Commands {
			if strings.Contains(strings.Join(cmd.Lines, "\n"), "unset ") {
				t.Errorf("%s has a command that goes back to a default: %q", c.ID, cmd.Lines)
			}
		}
		// IKEv2 alone would drop the protection a strong preshared key gives
		// in IKEv1, so no command sets it without a post-quantum option.
		if c.ID == "ipsec-ikev2" {
			for v, want := range map[string]string{"7.0.14": "set ppk require", "7.4.12": "set ppk require", "7.6.0": "set ppk require", "7.6.1": "set addke1 37", "7.6.7": "set addke1 ml-kem-1024", "7.6.9": "set addke1 ml-kem-1024", "8.0.3": "set addke1 ml-kem-1024"} {
				cmds := c.CommandsFor(v)
				if len(cmds) != 1 || !strings.Contains(strings.Join(cmds[0].Lines, "\n"), want) {
					t.Errorf("ipsec-ikev2 CommandsFor(%s) = %v, want one block with %q", v, cmds, want)
				}
			}
			for _, cmd := range c.CommandsFor("") {
				if s := strings.Join(cmd.Lines, "\n"); len(cmd.Firmware) == 0 || !strings.Contains(s, "set addke1 ") && !strings.Contains(s, "set ppk require") {
					t.Errorf("ipsec-ikev2 gives IKEv2 without a post-quantum option, or for no firmware in particular: %q", s)
				}
			}
			if !c.Applies("7.0.5") || len(c.CommandsFor("7.0.5")) != 0 {
				t.Error("on a firmware no command is documented for, ipsec-ikev2 applies without commands")
			}
		}
		if c.ID != "ipsec-mlkem-addke" {
			continue
		}
		for v, want := range map[string]string{"7.6.1": "set addke1 37", "7.6.6": "set addke1 37", "7.6.7": "set addke1 ml-kem-1024", "8.0.0": "set addke1 ml-kem-1024", "7.6.9": "set addke1 ml-kem-1024", "8.0.3": "set addke1 ml-kem-1024"} {
			cmds := c.CommandsFor(v)
			if len(cmds) != 1 || !strings.Contains(strings.Join(cmds[0].Lines, "\n"), want) {
				t.Errorf("CommandsFor(%s) = %v, want one block with %q", v, cmds, want)
			}
		}
		if len(c.CommandsFor("")) != 2 {
			t.Error("on an unknown firmware, both variants are shown")
		}
		if c.Applies("7.6.0") || c.Applies("7.4.12") || !c.Applies("7.6.1") || c.Applies("") {
			t.Error("ipsec-mlkem-addke applies from 7.6.1 only, never on an unknown firmware")
		}
	}
}

// A change names its findings by rule ID alone, so no two rule sets share one.
// The status of the rule decides the group: only what a source disallows is
// listed as exposed now, not what it still allows, and not a key that no
// attack breaks. Every rule has a change, and no command sets what its change
// is to replace.
func TestFindingChanges(t *testing.T) {
	sets, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	group := map[string]string{}
	for _, rs := range sets {
		if rs.Advice != (rs.ID == "precaution") {
			t.Errorf("rule set %s has advice = %v", rs.ID, rs.Advice)
		}
		for _, r := range rs.Rules {
			if _, twice := group[r.ID]; twice {
				t.Errorf("rule %s is in two rule sets", r.ID)
			}
			group[r.ID] = map[string]string{"disallowed": GroupExposed, "deprecated": GroupDeprecated, "precaution": GroupPrecaution}[r.Status]
		}
	}
	cs, err := FortiOSChanges()
	if err != nil {
		t.Fatal(err)
	}
	// What the rules are about, as FortiOS writes it.
	weak := regexp.MustCompile(`^(1|2|5|22|(3?des|.*-3?des)(-.*)?|.*md5.*|.*sha1(-.*)?|ssh-rsa|tls-?v?1-[01]|dtls1-0)$`)
	short := []string{"14", "19", "23", "24", "27", "28", "31", "X25519", "P-256", "P256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256",
		"diffie-hellman-group14-sha256", "ecdsa-sha2-nistp256", "ssh-ed25519"}
	covered, checked := map[string]bool{}, map[string]int{}
	for _, c := range cs.Changes {
		if len(c.When.Findings) == 0 {
			if c.Group != "post-quantum" {
				t.Errorf("%s is in group %s for no rule", c.ID, c.Group)
			}
			continue
		}
		for _, f := range c.When.Findings {
			covered[f] = true
			if c.Group != group[f] {
				t.Errorf("%s in group %s is for rule %s, of group %s", c.ID, c.Group, f, group[f])
			}
		}
		longer := c.Group == GroupPrecaution
		for _, f := range c.AlsoRemoves {
			if slices.Index(ChangeGroups, group[f]) < slices.Index(ChangeGroups, c.Group) {
				t.Errorf("%s in group %s also removes %s, which a change before it lists", c.ID, c.Group, f)
			}
			longer = longer || group[f] == GroupPrecaution
		}
		for _, cmd := range c.Commands {
			for _, line := range cmd.Lines {
				// A comment can have a command too, as an alternative.
				_, set, ok := strings.Cut(line, "set ")
				words := strings.Fields(set)
				if !ok || len(words) < 2 {
					continue
				}
				checked[c.Group]++
				for _, w := range words[1:] {
					if words[0] != "ike-version" && weak.MatchString(w) || longer && slices.Contains(short, w) {
						t.Errorf("%s leaves %s in %q", c.ID, w, line)
					}
				}
			}
		}
	}
	if checked[GroupExposed] < 20 || checked[GroupDeprecated] < 14 || checked[GroupPrecaution] < 6 {
		t.Errorf("checked %v set commands, want those of every group", checked)
	}
	for id, g := range group {
		if g == "" || !covered[id] {
			t.Errorf("no change says what to do about %s (group %q)", id, g)
		}
	}
}

// validChanges is a minimal change table that ParseChanges accepts; each case
// below breaks it in one way.
const validChanges = `{
  "id": "x", "version": 1, "date": "2026-12-17", "title": "T", "about": "A.",
  "changes": [{
    "id": "c", "group": "exposed-now", "title": "T", "change": "C.", "needs": "N.",
    "when": {"findings": ["dtls-1.0"], "service": "ssl-vpn-tls"},
    "firmware": [{"from": "7.4.4", "to": "7.4.14"}],
    "commands": [{"lines": ["config vpn ssl settings", "end"]}],
    "sources": [{"cite": "C", "url": "https://example.org/", "quote": "Q.", "checked": "2026-12-17"}]
  }]
}`

func TestParseChangesRefuses(t *testing.T) {
	findings := []string{"dtls-1.0"}
	if _, err := ParseChanges([]byte(validChanges), findings); err != nil {
		t.Fatalf("valid change table refused: %v", err)
	}
	cases := []struct{ name, from, to, want string }{
		{"unknown field", `"needs": "N."`, `"needs": "N.", "need": "N."`, "unknown field"},
		{"unknown group", `"group": "exposed-now"`, `"group": "later"`, "group"},
		{"no needs", `"needs": "N."`, `"needs": ""`, "required"},
		{"both selectors", `"findings": ["dtls-1.0"]`, `"findings": ["dtls-1.0"], "keyExchange": ["classical"], "protocol": "tls"`, "exactly one"},
		{"no selector", `"findings": ["dtls-1.0"], `, ``, "exactly one"},
		{"unknown finding", `["dtls-1.0"]`, `["dtls-9"]`, "is not a rule"},
		{"unknown verdict", `"findings": ["dtls-1.0"]`, `"keyExchange": ["broken"], "protocol": "tls"`, "not a pqc verdict"},
		{"verdict without protocol", `"findings": ["dtls-1.0"]`, `"keyExchange": ["classical"]`, "protocol"},
		{"unknown service", `"service": "ssl-vpn-tls"`, `"service": "web"`, "service"},
		{"finding on something unknown", `"findings": ["dtls-1.0"]`, `"findings": ["dtls-1.0"], "findingOn": ["vpn"]`, "findingOn"},
		{"finding on, without findings", `"findings": ["dtls-1.0"], "service"`, `"keyExchange": ["classical"], "protocol": "tls", "findingOn": ["tls"], "service"`, "findingOn needs findings"},
		{"also removes something unknown", `"needs": "N."`, `"needs": "N.", "alsoRemoves": ["dtls-9"]`, "alsoRemoves"},
		{"also removes its own finding", `"needs": "N."`, `"needs": "N.", "alsoRemoves": ["dtls-1.0"]`, "alsoRemoves"},
		{"also removes, without findings", `"findings": ["dtls-1.0"], "service": "ssl-vpn-tls"}`, `"keyExchange": ["classical"], "protocol": "tls"}, "alsoRemoves": ["dtls-1.0"]`, "alsoRemoves needs findings"},
		{"commands for something else", `"commands": [{"lines"`, `"commands": [{"on": ["ike"], "lines"`, "not in findingOn"},
		{"bad FIPS-CC", `"service": "ssl-vpn-tls"`, `"service": "ssl-vpn-tls", "fipsCC": "yes"`, "fipsCC"},
		{"EAP on another protocol", `"service": "ssl-vpn-tls"`, `"service": "ssl-vpn-tls", "eap": "off"`, "eap"},
		{"range across branches", `"to": "7.4.14"`, `"to": "7.6.1"`, "crosses release branches"},
		{"commands outside the change's firmware", `"commands": [{"lines"`, `"commands": [{"firmware": [{"from": "7.6.0", "to": "7.6.1"}], "lines"`, "outside the change's firmware"},
		{"no command lines", `"lines": ["config vpn ssl settings", "end"]`, `"lines": []`, "no lines"},
		{"backtick in a command", `"config vpn ssl settings"`, "\"config `x`\"", "backtick"},
		{"non-ASCII in a command", `"config vpn ssl settings"`, `"config vpn ssl settings "`, "printable ASCII"},
		{"markup in a text", `"change": "C."`, `"change": "[C](https://evil.example)"`, "markup"},
		{"no sources", `"sources": [{"cite": "C", "url": "https://example.org/", "quote": "Q.", "checked": "2026-12-17"}]`, `"sources": []`, "cites one"},
		{"duplicate change", `"changes": [{`, `"changes": [{"id": "c", "group": "exposed-now", "title": "T", "change": "C.", "needs": "N.", "when": {"findings": ["dtls-1.0"]}, "sources": [{"cite": "C", "url": "https://example.org/", "quote": "Q.", "checked": "2026-12-17"}]}, {`, "used twice"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if !strings.Contains(validChanges, c.from) {
				t.Fatalf("case does not apply: %q not in the valid change table", c.from)
			}
			_, err := ParseChanges([]byte(strings.Replace(validChanges, c.from, c.to, 1)), findings)
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %q, want it to mention %q", err, c.want)
			}
		})
	}
}
