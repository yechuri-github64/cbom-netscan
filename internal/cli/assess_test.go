// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	assessCBOM   = "../../pkg/testdata/golden/fortios-fgvm-multivdom-7.6.cdx.json"
	assessGolden = "../../pkg/assess/testdata/golden/fortios-fgvm-multivdom-7.6.assessment"
)

// The command writes exactly the golden reports that pkg/assess/report
// checks, in both formats.
func TestAssess_GoldenReports(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "")
	for _, c := range []struct {
		ext   string
		flags []string
	}{{".md", nil}, {".json", []string{"-f", "json"}}} {
		stdout, stderr, err := run(t, append([]string{"assess", "--reproducible", assessCBOM}, c.flags...)...)
		if err != nil {
			t.Fatalf("%s: %v\n%s", c.ext, err, stderr)
		}
		if stderr != "" {
			t.Errorf("%s: stderr = %q, want none", c.ext, stderr)
		}
		want, err := os.ReadFile(assessGolden + c.ext)
		if err != nil {
			t.Fatal(err)
		}
		if stdout != string(want) {
			t.Errorf("%s output differs from %s%s", c.ext, assessGolden, c.ext)
		}
	}
}

// assessJSON runs assess with -f json and decodes the report.
func assessJSON(t *testing.T, args ...string) map[string]any {
	t.Helper()
	stdout, stderr, err := run(t, append([]string{"assess", "-f", "json"}, args...)...)
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	var r map[string]any
	if err := json.Unmarshal([]byte(stdout), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestAssess_AssessedAt(t *testing.T) {
	old := assessNow
	t.Cleanup(func() { assessNow = old })
	assessNow = func() time.Time { return time.Date(2026, 12, 6, 10, 0, 0, 0, time.FixedZone("IST", 19800)) }

	if got := assessJSON(t, assessCBOM)["assessedAt"]; got != "2026-12-06T04:30:00Z" {
		t.Errorf("assessedAt = %v, want the current time in UTC", got)
	}
	t.Setenv("SOURCE_DATE_EPOCH", "1765000000")
	if got := assessJSON(t, "--reproducible", assessCBOM)["assessedAt"]; got != "2025-12-06T05:46:40Z" {
		t.Errorf("reproducible assessedAt = %v, want SOURCE_DATE_EPOCH", got)
	}
	t.Setenv("SOURCE_DATE_EPOCH", "")
	if _, ok := assessJSON(t, "--reproducible", assessCBOM)["assessedAt"]; ok {
		t.Error("reproducible report without SOURCE_DATE_EPOCH has an assessedAt")
	}
	t.Setenv("SOURCE_DATE_EPOCH", "yesterday")
	if _, _, err := run(t, "assess", "--reproducible", assessCBOM); err == nil {
		t.Error("a malformed SOURCE_DATE_EPOCH was accepted")
	}
}

func TestAssess_OutputFile(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "")
	dir := t.TempDir()
	out := filepath.Join(dir, "report.md")
	if _, stderr, err := run(t, "assess", "--reproducible", assessCBOM, "-o", out); err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := os.ReadFile(assessGolden + ".md")
	if string(got) != string(want) {
		t.Error("-o did not write the report")
	}
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(out); info.Mode().Perm() != 0o600 {
			t.Errorf("report mode = %v, want 0600", info.Mode().Perm())
		}
	}
	if _, _, err := run(t, "assess", assessCBOM, "-o", out); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Errorf("overwrite without --force: %v", err)
	}
	if _, _, err := run(t, "assess", assessCBOM, "-o", out, "--force"); err != nil {
		t.Errorf("--force: %v", err)
	}
	if _, _, err := run(t, "assess", assessCBOM, "-o", ""); err == nil || !strings.Contains(err.Error(), "needs a file name") {
		t.Errorf(`-o "": %v`, err)
	}
	cbom := filepath.Join(dir, "in.cdx.json")
	data, _ := os.ReadFile(assessCBOM)
	writeFile(t, cbom, string(data))
	if _, _, err := run(t, "assess", cbom, "-o", cbom, "--force"); err == nil || !strings.Contains(err.Error(), "is the input") {
		t.Errorf("output over the input: %v", err)
	}
}

func TestAssess_Stdin(t *testing.T) {
	data, err := os.ReadFile(assessCBOM)
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr, err := runStdin(t, string(data), "assess", "-f", "json", "-")
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	var r struct {
		CBOM     struct{ File string }
		Findings []struct{ Rule string }
	}
	if err := json.Unmarshal([]byte(stdout), &r); err != nil {
		t.Fatal(err)
	}
	if r.CBOM.File != "stdin" || len(r.Findings) != 13 {
		t.Errorf("stdin report: file %q, %d findings; want stdin, 13", r.CBOM.File, len(r.Findings))
	}
}

func TestAssess_Errors(t *testing.T) {
	dir := t.TempDir()
	backup := filepath.Join(dir, "fw.conf")
	writeFile(t, backup, "#config-version=FGVMH6-7.6.7-FW-build3704-260601:opmode=0:vdom=0:user=admin\nconfig system global\nend\n")
	old := filepath.Join(dir, "old.cdx.json")
	writeFile(t, old, `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}`)
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"assess"}, "accepts 1 arg"},
		{[]string{"assess", "a", "b"}, "accepts 1 arg"},
		{[]string{"assess", "--list-rule-sets", "x"}, "unknown command"},
		{[]string{"assess", "-r", "nope", assessCBOM}, `unknown rule set "nope"; built in: pqc, classical, precaution`},
		{[]string{"assess", "-r", "", assessCBOM}, "names no rule set"},
		{[]string{"assess", "-f", "pdf", assessCBOM}, "markdown, html, text or json"},
		{[]string{"assess", "--max-size", "0", assessCBOM}, "--max-size"},
		{[]string{"assess", backup}, "not a JSON CycloneDX BOM"},
		{[]string{"assess", old}, `CycloneDX "1.5" is not supported`},
		{[]string{"assess", filepath.Join(dir, "missing.json")}, "missing.json"},
	}
	for _, c := range cases {
		_, _, err := run(t, c.args...)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: error %v, want %q", c.args, err, c.want)
		}
	}
}

func TestAssess_ListRuleSets(t *testing.T) {
	stdout, _, err := run(t, "assess", "--list-rule-sets")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stdout, "pqc\tversion 7\t2027-01-01\tverdicts per protocol\tPost-quantum key exchange and authentication\tsha256:") ||
		!strings.Contains(stdout, "\nclassical\tversion 6\t2027-01-01\t22 rules\tClassical weaknesses\tsha256:") ||
		!strings.Contains(stdout, "\nprecaution\tversion 1\t2026-12-28\t3 rules\tPrecautions\tsha256:") {
		t.Errorf("--list-rule-sets = %q", stdout)
	}
}

// Warnings name things from the CBOM, so they are escaped on stderr and
// listed in the report.
func TestAssess_WarningsEscaped(t *testing.T) {
	cbom := filepath.Join(t.TempDir(), "dup.cdx.json")
	writeFile(t, cbom, `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
{"bom-ref":"r\u001b[2J","type":"cryptographic-asset","name":"A","cryptoProperties":{"assetType":"algorithm"}},
{"bom-ref":"r\u001b[2J","type":"cryptographic-asset","name":"B","cryptoProperties":{"assetType":"algorithm"}}]}`)
	stdout, stderr, err := run(t, "assess", cbom)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr, `dup.cdx.json: warning: bom-ref "r\x1b[2J" is used by more than one component`) || strings.Contains(stderr, "\x1b") {
		t.Errorf("stderr = %q", stderr)
	}
	if !strings.Contains(stdout, "## Could not assess") || !strings.Contains(stdout, "(`duplicate-bom-ref`)") || strings.Contains(stdout, "\x1b") {
		t.Errorf("report does not list the warning safely:\n%s", stdout)
	}
}

// TestAssess_DefaultsBesideLines: an SSL VPN on 7.4 that sets only its
// certificate gets DTLS 1.0 from the firmware defaults. The report must say
// so, and not point at the servercert line, which configures no DTLS.
func TestAssess_DefaultsBesideLines(t *testing.T) {
	dir := t.TempDir()
	in, cbom := filepath.Join(dir, "lab-7.4.conf"), filepath.Join(dir, "lab.cdx.json")
	writeFile(t, in, "#config-version=FGVMH6-7.4.10-FW-build2829-260601:opmode=0:vdom=0:user=admin\n"+
		"config vpn ssl settings\n    set servercert \"Fortinet_Factory\"\nend\n")
	if _, stderr, err := run(t, "fortios", in, "-o", cbom); err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	md, stderr, err := run(t, "assess", "--reproducible", cbom)
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	for _, want := range []string{
		"| FortiOS SSL VPN DTLS 1.0 | Not recorded; classical before TLS 1.3 | Classical only | — |",
		"| 3; defaults (7.4) |",
		"| `dtls-1.0` | disallowed | FortiOS SSL VPN DTLS 1.0 | firmware defaults (7.4) | — |",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	if strings.Contains(md, "| FortiOS SSL VPN DTLS 1.0 | vpn ssl settings/servercert |") {
		t.Error("the finding DTLS 1.0 points at the certificate")
	}
	js, _, err := run(t, "assess", "--reproducible", "-f", "json", cbom)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(js, `"defaults": "7.4"`) {
		t.Error(`JSON report lacks "defaults": "7.4"`)
	}
}

// A 7.4 tunnel with EAP and a required post-quantum preshared key, end to
// end: 7.4 does not apply the key with EAP, so the tunnel is classical. The
// same configuration on 8.0 counts, and so does 7.4 without EAP.
func TestAssess_PPKWithEAP(t *testing.T) {
	for _, c := range []struct{ version, eap, want string }{
		{"7.4.10", "enable", "Classical only"},
		{"7.4.10", "disable", "Classical + post-quantum preshared key"},
		{"8.0.0", "enable", "Classical + post-quantum preshared key"},
	} {
		dir := t.TempDir()
		in, cbom := filepath.Join(dir, "lab.conf"), filepath.Join(dir, "lab.cdx.json")
		writeFile(t, in, "#config-version=FGVMH6-"+c.version+"-FW-build2829-260601:opmode=0:vdom=0:user=admin\n"+
			"config vpn ipsec phase1-interface\n    edit \"lab\"\n        set interface \"port1\"\n        set ike-version 2\n"+
			"        set proposal aes256-sha256\n        set dhgrp 20\n        set eap "+c.eap+"\n        set ppk require\n"+
			"        set ppk-secret ENC SCRUBBED\n        set psksecret ENC SCRUBBED\n    next\nend\n")
		if _, stderr, err := run(t, "fortios", in, "-o", cbom); err != nil {
			t.Fatalf("%v\n%s", err, stderr)
		}
		md, stderr, err := run(t, "assess", "--reproducible", cbom)
		if err != nil {
			t.Fatalf("%v\n%s", err, stderr)
		}
		row := ""
		for _, line := range strings.Split(md, "\n") {
			if strings.HasPrefix(line, "| FortiOS IPsec phase1-interface lab |") {
				row = line
				break
			}
		}
		if !strings.Contains(row, "| "+c.want+" (note 1) |") {
			t.Errorf("FortiOS %s, eap %s: row %q, want %q", c.version, c.eap, row, c.want)
		}
		notApplied := c.want == "Classical only"
		if strings.Contains(row, "a post-quantum preshared key is set but not applied") != notApplied ||
			strings.Contains(md, "FortiOS leaves the key out of such a tunnel") != notApplied {
			t.Errorf("FortiOS %s, eap %s: says the key is not applied: %v, want %v; row %q", c.version, c.eap, !notApplied, notApplied, row)
		}
	}
}

// A phase 2 that requires ML-KEM under a classical phase 1, end to end: with
// childless-ike the verdict is still the phase 1's, and a note says that the
// phase 2 may be better protected.
func TestAssess_ChildlessIKE(t *testing.T) {
	for _, set := range []string{"enable", "disable"} {
		dir := t.TempDir()
		in, cbom := filepath.Join(dir, "lab.conf"), filepath.Join(dir, "lab.cdx.json")
		writeFile(t, in, "#config-version=FGVMH6-7.6.7-FW-build3704-260601:opmode=0:vdom=0:user=admin\n"+
			"config vpn ipsec phase1-interface\n    edit \"lab\"\n        set interface \"port1\"\n        set ike-version 2\n"+
			"        set proposal aes256-sha256\n        set dhgrp 20\n        set childless-ike "+set+"\n"+
			"        set psksecret ENC SCRUBBED\n    next\nend\n"+
			"config vpn ipsec phase2-interface\n    edit \"lab2\"\n        set phase1name \"lab\"\n        set proposal aes256gcm\n"+
			"        set dhgrp 20\n        set addke1 ml-kem-1024\n    next\nend\n")
		if _, stderr, err := run(t, "fortios", in, "-o", cbom); err != nil {
			t.Fatalf("%v\n%s", err, stderr)
		}
		md, stderr, err := run(t, "assess", "--reproducible", cbom)
		if err != nil {
			t.Fatalf("%v\n%s", err, stderr)
		}
		row := ""
		for _, line := range strings.Split(md, "\n") {
			if strings.HasPrefix(line, "| FortiOS IPsec phase2-interface lab2 |") {
				row = line
				break
			}
		}
		note := ""
		for _, line := range strings.Split(md, "\n") {
			if n, ok := strings.CutSuffix(strings.SplitAfter(line+" ", ". ")[0], ". "); ok && strings.Contains(line, "The phase 1 has childless-ike enabled") {
				note = " (note " + n + ")"
			}
		}
		if (note != "") != (set == "enable") {
			t.Errorf("childless-ike %s: note %q", set, note)
		}
		if want := "| ECP-384, then ML-KEM-1024 | Classical only, from phase 1 FortiOS IPsec phase1-interface lab" + note + " | — |"; !strings.Contains(row, want) {
			t.Errorf("childless-ike %s: row %q, want %q", set, row, want)
		}
	}
}

// The same 7.4 backup, end to end: its DTLS 1.0 finding gets the sourced
// change, with the command that exists on 7.4, under "Exposed now"; the
// verdicts nothing can change yet are listed with their reasons.
func TestAssess_WhatToChange(t *testing.T) {
	dir := t.TempDir()
	in, cbom := filepath.Join(dir, "lab-7.4.conf"), filepath.Join(dir, "lab.cdx.json")
	writeFile(t, in, "#config-version=FGVMH6-7.4.10-FW-build2829-260601:opmode=0:vdom=0:user=admin\n"+
		"config vpn ssl settings\n    set servercert \"Fortinet_Factory\"\nend\n")
	if _, stderr, err := run(t, "fortios", in, "-o", cbom); err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	md, stderr, err := run(t, "assess", "--reproducible", cbom)
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	for _, want := range []string{
		"## What to change",
		"### Exposed now",
		"#### 1. Allow only DTLS 1.2 on the SSL VPN (`sslvpn-dtls-min-1.2`)",
		"- **Applies to:** FortiOS SSL VPN DTLS 1.0 (defaults 7.4)",
		"    set dtls-min-proto-ver dtls1-2",
		"### No change suggested",
		"| Change table `fortios-changes` | version 6",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	if strings.Index(md, "## What to change") > strings.Index(md, "## Coverage") {
		t.Error("What to change comes after Coverage")
	}
	js, _, err := run(t, "assess", "--reproducible", "-f", "json", cbom)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(js, `"id": "sslvpn-dtls-min-1.2"`) || !strings.Contains(js, `"noChange": [`) {
		t.Error("JSON report lacks the change or the noChange list")
	}
}

// setLines does in a backup what pasted commands do: it replaces a setting, or
// adds it, with its section when the backup has none. names are the entries
// that TUNNEL and PHASE2 stand for.
func setLines(t *testing.T, backup string, commands []string, names map[string]string) string {
	t.Helper()
	section, entry := "", ""
	for _, line := range commands {
		words := strings.Fields(line)
		switch words[0] {
		case "config":
			section, entry = line+"\n", ""
		case "edit":
			entry = names[words[1]]
			if entry == "" {
				t.Fatalf("the test has no name for %q", line)
			}
		case "set":
			before, rest, ok := strings.Cut(backup, section)
			if !ok {
				backup += section + line + "\nend\n"
				continue
			}
			rest, after, _ := strings.Cut(rest, "\nend\n")
			if entry != "" {
				head, own, ok := strings.Cut(rest, `edit "`+entry+`"`+"\n")
				if !ok {
					t.Fatalf("the backup has no %s %q", section, entry)
				}
				before, rest = before+section+head+`edit "`+entry+`"`+"\n", own
			} else {
				before += section
			}
			old := regexp.MustCompile(`(?m)^ *set ` + regexp.QuoteMeta(words[1]) + ` .*$`).FindString(rest)
			if old == "" {
				rest = line + "\n" + rest
			} else {
				rest = strings.Replace(rest, old, line, 1)
			}
			backup = before + rest + "\nend\n" + after
		}
	}
	return backup
}

// An IKEv1 tunnel in aggressive mode, with a preshared key or a certificate,
// end to end: the finding gives the line that sets the mode, and after the
// commands of its change alone, the tunnel is in main mode and only IKEv1
// itself is left.
func TestAssess_AggressiveMode(t *testing.T) {
	t.Run("psk", func(t *testing.T) {
		aggressiveMode(t, "psksecret ENC SCRUBBED", "ikev1-aggressive-psk", "ipsec-aggressive-mode", "ipsec-aggressive-mode ipsec-ikev2")
	})
	t.Run("signature", func(t *testing.T) {
		aggressiveMode(t, "authmethod signature", "ikev1-aggressive-cert", "ipsec-main-mode", "ipsec-ikev2 ipsec-main-mode")
	})
}

func aggressiveMode(t *testing.T, authentication, rule, change, all string) {
	backup := "#config-version=FGVMH6-7.4.10-FW-build2829-260601:opmode=0:vdom=0:user=admin\n" +
		"config vpn ipsec phase1-interface\n    edit \"dial\"\n        set type dynamic\n        set interface \"port1\"\n        set mode aggressive\n" +
		"        set peertype any\n        set proposal aes256-sha256\n        set dhgrp 20\n        set " + authentication + "\n    next\nend\n"
	type report struct {
		Findings []struct {
			Rule        string
			Occurrences []struct{ Line int }
		}
		Changes []struct {
			ID       string
			Commands []struct{ Lines []string }
		}
	}
	for i, want := range []struct{ findings, changes string }{
		{rule + ":6 ikev1", all},
		{"ikev1", "ipsec-ikev2"},
	} {
		dir := t.TempDir()
		in, cbom := filepath.Join(dir, "fw.conf"), filepath.Join(dir, "fw.cdx.json")
		writeFile(t, in, backup)
		if _, stderr, err := run(t, "fortios", in, "-o", cbom); err != nil {
			t.Fatalf("%v\n%s", err, stderr)
		}
		js, stderr, err := run(t, "assess", "-r", "classical", "-f", "json", cbom)
		if err != nil {
			t.Fatalf("%v\n%s", err, stderr)
		}
		var r report
		if err := json.Unmarshal([]byte(js), &r); err != nil {
			t.Fatal(err)
		}
		var findings, changes []string
		for _, f := range r.Findings {
			for _, o := range f.Occurrences {
				f.Rule += fmt.Sprintf(":%d", o.Line)
			}
			findings = append(findings, f.Rule)
		}
		for _, ch := range r.Changes {
			changes = append(changes, ch.ID)
		}
		if got := strings.Join(findings, " "); got != want.findings {
			t.Errorf("report %d: findings %q, want %q", i, got, want.findings)
		}
		if got := strings.Join(changes, " "); got != want.changes {
			t.Fatalf("report %d: changes %q, want %q", i, got, want.changes)
		}
		if n := slices.Index(changes, change); n >= 0 {
			backup = setLines(t, backup, r.Changes[n].Commands[0].Lines, map[string]string{"TUNNEL": "dial"})
		}
	}
}

// Doing what the report says takes away what it lists. After the commands for
// weak settings, IKEv1 among them, and precautions, given to each tunnel and
// service they apply to, a device has none left.
func TestAssess_ChangesDoneAreGone(t *testing.T) {
	type report struct {
		Findings []struct {
			RuleSet, Rule string
			Component     struct{ Name string }
			Algorithms    []string
		}
		Changes []struct {
			ID, Group string
			Affected  []struct{ Name string }
			Commands  []struct{ Lines []string }
		}
	}
	const ssh = "FortiOS admin SSH"
	tunnel := func(name string, set ...string) string {
		return "    edit \"" + name + "\"\n        set " + strings.Join(set, "\n        set ") + "\n    next\n"
	}
	tunnels := func(phase1, phase2 string) string {
		return "config vpn ipsec phase1-interface\n" + phase1 + "end\nconfig vpn ipsec phase2-interface\n" + phase2 + "end\n"
	}
	// Keys that are only short, and a device with everything the rules know
	// that a tunnel or SSH can have.
	short := tunnels(tunnel("lab", `interface "port1"`, "ike-version 2", "proposal aes256-sha256", "dhgrp 19 14", "psksecret ENC SCRUBBED"),
		tunnel("lab2", `phase1name "lab"`, "proposal aes256gcm", "dhgrp 31"))
	weak := tunnels(
		tunnel("lab", `interface "port1"`, "ike-version 2", "authmethod signature", "signature-hash-alg sha1 sha2-256", "proposal aes128gcm-prfsha1 aes256-sha1", "dhgrp 14 5")+
			tunnel("dial", `interface "port1"`, "ike-version 1", "mode aggressive", "proposal aes256-sha256", "dhgrp 20", "psksecret ENC SCRUBBED")+
			tunnel("cert", `interface "port1"`, "ike-version 1", "mode aggressive", "authmethod signature", "proposal aes256-sha256", "dhgrp 20")+
			tunnel("old", `interface "port1"`, "proposal des-md5 3des-sha1 aes128-sha256", "dhgrp 2", "psksecret ENC SCRUBBED"),
		tunnel("lab2", `phase1name "lab"`, "proposal 3des-md5 aes128-sha1", "dhgrp 5")+
			tunnel("old2", `phase1name "old"`, "proposal des-sha256 3des-md5 aes256-sha1", "pfs disable")+
			tunnel("old3", `phase1name "old"`, "proposal aes256-md5 aes256-sha256", "pfs disable")+
			tunnel("clear", `phase1name "old"`, "proposal null-sha256 des-md5", "pfs disable")+
			tunnel("unchecked", `phase1name "old"`, "proposal aes256-null", "pfs disable"))
	sshLists := func(section, hostKeys string) string {
		return "config system " + section + "\n    set ssh-kex-algo diffie-hellman-group1-sha1 diffie-hellman-group14-sha1 ecdh-sha2-nistp256\n" +
			"    set ssh-enc-algo arcfour arcfour256 3des-cbc blowfish-cbc cast128-cbc aes256-ctr\n    set ssh-mac-algo hmac-md5 hmac-sha1 hmac-sha2-256\n" + hostKeys + "end\n"
	}
	inGlobal, inConfig := sshLists("global", ""), sshLists("ssh-config", "    set ssh-hsk-algo ssh-rsa ssh-ed25519\n")
	allShort, allWeak := []string{"lab", "lab2", ssh}, []string{"lab", "lab2", "dial", "cert", "old", "old2", "old3", "clear", "unchecked", ssh}
	for _, c := range []struct {
		version, groups string // groups of the SSL VPN, "" where there is no such setting
		backup          string
		before          []string // what the findings or their changes name
	}{
		{"7.0.19", "", short, allShort},
		{"7.2.14", "", short, allShort},
		{"7.4.14", "", short, allShort},
		{"7.6.7", "P-256 X25519 FFDHE2048", short, append([]string{"TLS 1.2", "TLS 1.3"}, allShort...)},
		{"8.0.3", "X25519-MLKEM768 X25519", short, append([]string{"TLS 1.2", "TLS 1.3"}, allShort...)},
		{"7.0.14", "", weak + inGlobal, allWeak},
		{"7.2.14", "", weak + inGlobal, allWeak},
		{"7.4.4", "", weak + inConfig, allWeak},
		{"7.6.0", "", weak + inConfig, allWeak},
		{"8.0.3", "", weak + inConfig, allWeak},
	} {
		backup := "#config-version=FGVMH6-" + c.version + "-FW-build3704-260601:opmode=0:vdom=0:user=admin\n" + c.backup
		if c.groups != "" {
			backup += "config vpn ssl settings\n    set servercert \"lab\"\n    set tls-groups " + c.groups + "\nend\n"
		}
		read := func(backup string) (r report, findings []string) {
			dir := t.TempDir()
			in, cbom := filepath.Join(dir, "lab.conf"), filepath.Join(dir, "lab.cdx.json")
			writeFile(t, in, backup)
			if _, stderr, err := run(t, "fortios", in, "-o", cbom); err != nil {
				t.Fatalf("%v\n%s\n%s", err, stderr, backup)
			}
			js, stderr, err := run(t, "assess", "-f", "json", cbom)
			if err != nil {
				t.Fatalf("%v\n%s", err, stderr)
			}
			if err := json.Unmarshal([]byte(js), &r); err != nil {
				t.Fatal(err)
			}
			for _, f := range r.Findings {
				findings = append(findings, f.Rule+" "+f.Component.Name+": "+strings.Join(f.Algorithms, " "))
			}
			return r, findings
		}
		first, before := read(backup)
		done, named := 0, ""
		for _, ch := range first.Changes {
			if ch.Group == "post-quantum" && ch.ID != "ipsec-ikev2" {
				continue
			}
			done++
			for _, a := range ch.Affected {
				named += a.Name + "\n"
				words := strings.Fields(a.Name)
				table, entry := words[len(words)-2], words[len(words)-1]
				given := 0
				for _, cmd := range ch.Commands {
					if text := strings.Join(cmd.Lines, "\n"); strings.Contains(text, " edit ") && !strings.HasPrefix(text, "config vpn ipsec "+table+"\n") {
						continue // for the other phase
					}
					backup = setLines(t, backup, cmd.Lines, map[string]string{"TUNNEL": entry, "PHASE2": entry})
					given++
				}
				if given != 1 {
					t.Errorf("FortiOS %s: %s has %d blocks of commands for %s, want 1", c.version, ch.ID, given, a.Name)
				}
			}
		}
		for _, name := range c.before {
			if !strings.Contains(named, name+"\n") {
				t.Errorf("FortiOS %s: no change for %s; the changes name\n%s", c.version, name, named)
			}
		}
		if last, after := read(backup); done < 2 || len(before) < 4 || len(after) != 0 {
			t.Errorf("FortiOS %s: of %d findings %q are left after %d changes, and %d changes; the backup is now\n%s", c.version, len(before), after, done, len(last.Changes), backup)
		}
	}
}
