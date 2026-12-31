// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"html"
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
	exampleBackup = "../../docs/example/branch-fw01.conf"
	exampleReport = "../../docs/example/branch-fw01-report" // .html, and .txt with --text
	certsBackup   = "../../pkg/fortios/extract/sslvpn/testdata/certs-sslvpn-7.6.conf"
)

// checkAt sets the time a report records.
func checkAt(t *testing.T, at time.Time) {
	t.Helper()
	old := assessNow
	t.Cleanup(func() { assessNow = old })
	assessNow = func() time.Time { return at }
}

// absolute returns the absolute path of a test file, for tests that change
// the working directory.
func absolute(t *testing.T, path string) string {
	t.Helper()
	abs, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

// The example reports in docs/example are what check writes for the example
// backup, so the README never shows something the tool does not do.
func TestCheck_Example(t *testing.T) {
	checkAt(t, time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC))
	for file, args := range map[string][]string{
		exampleReport + ".html": {"check", exampleBackup, "-o", "-"},
		exampleReport + ".txt":  {"check", exampleBackup, "--text"},
	} {
		page, stderr, err := runVersion(t, "", args...)
		if err != nil || stderr != "" {
			t.Fatalf("err %v, stderr %q", err, stderr)
		}
		if *update {
			if err := os.WriteFile(file, []byte(page), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("read golden (run with -update to create it): %v", err)
		}
		if page != string(want) {
			t.Errorf("output differs from %s; run go test ./internal/cli -run Check_Example -update and review the diff", file)
		}
	}
}

// With --text the report goes to the terminal and no file is written, unless
// -o names one. It is the report assess -f text gives for the same backup.
func TestCheck_Text(t *testing.T) {
	checkAt(t, time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC))
	in := absolute(t, exampleBackup)
	dir := t.TempDir()
	t.Chdir(dir)
	text, stderr, err := run(t, "check", in, "--text")
	if err != nil || stderr != "" || !strings.HasPrefix(text, "branch-fw01.conf\nFortiOS 7.6.7 ") {
		t.Fatalf("err %v, stderr %q, stdout %.60q", err, stderr, text)
	}
	if files, _ := os.ReadDir(dir); len(files) != 0 {
		t.Errorf("--text wrote %v", files)
	}
	if again, _, err := run(t, "check", in, "--text", "-o", "-"); err != nil || again != text {
		t.Errorf("-o - differs from no -o: %v", err)
	}
	stdout, _, err := run(t, "check", in, "--text", "-o", "fw.txt")
	if got, _ := os.ReadFile("fw.txt"); err != nil || string(got) != text {
		t.Errorf("-o wrote %.60q, %v; want the same text", got, err)
	}
	if !strings.HasSuffix(stdout, "\n\nReport: fw.txt\nIt lists the device's weak spots, so keep it private.\n") {
		t.Errorf("stdout %q", stdout)
	}
	if _, _, err := run(t, "check", in, "--text", "-o", "fw.txt"); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Errorf("a second run: %v, want an error that names --force", err)
	}

	if _, _, err := run(t, "fortios", in, "-o", "branch-fw01.conf"); err != nil { // so that both reports name the same file
		t.Fatal(err)
	}
	if two, _, err := run(t, "assess", "-f", "text", "branch-fw01.conf"); err != nil || two != text {
		t.Errorf("assess -f text differs from check --text: %v", err)
	}
}

// Without -o the report is named after the backup and goes to the current
// folder, not next to the backup.
func TestCheck_WritesReport(t *testing.T) {
	in := absolute(t, exampleBackup)
	dir := t.TempDir()
	t.Chdir(dir)
	stdout, stderr, err := run(t, "check", in)
	if err != nil || stderr != "" {
		t.Fatalf("err %v, stderr %q", err, stderr)
	}
	want := `branch-fw01.conf: FortiOS 7.6.7 build 3704 on FG100F, single-VDOM

  5 of 12 protocols can use post-quantum key exchange; 2 require it.
  Also found: 7 weak settings, 2 precautions and 9 suggested changes.

Report: branch-fw01-report.html
Open it in a browser, or add --text to read it here. It lists the device's weak spots, so keep it private.
`
	if stdout != want {
		t.Errorf("stdout:\n%s\nwant:\n%s", stdout, want)
	}
	const name = "branch-fw01-report.html"
	first, err := os.ReadFile(name)
	if err != nil || !strings.HasPrefix(string(first), "<!DOCTYPE html>") || !strings.HasSuffix(string(first), "</html>\n") {
		t.Fatalf("the report: %v, %.40q", err, first)
	}
	if fi, err := os.Stat(name); runtime.GOOS != "windows" && (err != nil || fi.Mode().Perm() != 0o600) {
		t.Errorf("mode %v, %v, want 0600", fi.Mode(), err)
	}

	// A second run refuses to overwrite it, and says how to.
	writeFile(t, name, "mine")
	if stdout, _, err := run(t, "check", in); err == nil || !strings.Contains(err.Error(), "--force") || stdout != "" {
		t.Errorf("a second run: err %v, stdout %q; want an error that names --force", err, stdout)
	}
	if got, _ := os.ReadFile(name); string(got) != "mine" {
		t.Error("the second run changed the file")
	}
	if _, _, err := run(t, "check", in, "--force"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(name); !strings.HasPrefix(string(got), "<!DOCTYPE html>") {
		t.Error("--force did not write the report")
	}
	noTempFiles(t, dir)
}

// check is fortios and assess in one step: its page says the same as theirs,
// from the answer to the meanings of the verdicts.
func TestCheck_SameAsTwoSteps(t *testing.T) {
	cbom := filepath.Join(t.TempDir(), "fw.cdx.json")
	if _, _, err := run(t, "fortios", certsBackup, "-o", cbom); err != nil {
		t.Fatal(err)
	}
	two, stderr, err := run(t, "assess", "-f", "html", cbom)
	if err != nil || stderr != "" {
		t.Fatalf("err %v, stderr %q", err, stderr)
	}
	one, _, err := run(t, "check", certsBackup, "-o", "-")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"answer", "tunnels", "weak-0", "weak-1", "changes", "read"} {
		a, b := section(one, id), section(two, id)
		if a == "" || a != b {
			t.Errorf("section %s differs between check (%d bytes) and fortios with assess (%d bytes)", id, len(a), len(b))
		}
	}
	// Only check knows the backup: its warnings and its hash.
	if !strings.Contains(one, "<dt>Configuration backup</dt>") || !strings.Contains(two, "<dt>CBOM</dt>") {
		t.Error("the pages do not name what they were made from")
	}
	if section(two, "warnings") != "" {
		t.Error("assess shows warnings that the CBOM does not hold")
	}
}

// section is one part of a page.
func section(page, id string) string {
	_, rest, ok := strings.Cut(page, ` id="`+id+`">`)
	if !ok {
		return ""
	}
	body, _, _ := strings.Cut(rest, "</section>")
	return body
}

// What could not be read is warned about on stderr and in the page.
func TestCheck_Warnings(t *testing.T) {
	page, stderr, err := run(t, "check", certsBackup, "-o", "-")
	if err != nil {
		t.Fatal(err)
	}
	warnings := section(page, "warnings")
	for _, w := range []struct{ line, text string }{
		{"89", "FortiOS certificate local broken: X.509 parse failed; reported without certificate details"},
		{"146", `FortiOS IPsec phase1-interface partner-sig: certificate "Fortinet_Factory" is not among the local certificates it can use (it may be built in)`},
	} {
		if !strings.Contains(stderr, "certs-sslvpn-7.6.conf:"+w.line+": warning: "+w.text) {
			t.Errorf("stderr lacks the warning for line %s:\n%s", w.line, stderr)
		}
		if !strings.Contains(html.UnescapeString(warnings), "<li>line "+w.line+": "+w.text+"</li>") {
			t.Errorf("the page lacks the warning for line %s:\n%s", w.line, warnings)
		}
	}
}

func TestCheck_Stdin(t *testing.T) {
	data, err := os.ReadFile(exampleBackup)
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	stdout, _, err := runStdin(t, string(data), "check", "-")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stdout, "stdin: FortiOS 7.6.7") || !strings.Contains(stdout, "Report: stdin-report.html\n") {
		t.Errorf("stdout %q", stdout)
	}
	if _, err := os.Stat("stdin-report.html"); err != nil {
		t.Error(err)
	}
}

// A backup saved with its passwords masked gives the same report: FortiOS puts
// the same word in place of every secret, and check needs none of them.
func TestCheck_MaskedPasswords(t *testing.T) {
	const mask = "FortinetPasswordMask"
	b, err := os.ReadFile(exampleBackup)
	if err != nil {
		t.Fatal(err)
	}
	masked := regexp.MustCompile(`(?m) ENC \S+$`).ReplaceAllString(string(b), " "+mask)
	if !strings.Contains(masked, "set psksecret "+mask) || strings.Contains(masked, " ENC ") {
		t.Fatal("the secrets of the example are not masked")
	}
	in := filepath.Join(t.TempDir(), "branch-fw01.conf")
	writeFile(t, in, masked)
	page, stderr, err := run(t, "check", in, "-o", "-")
	if err != nil || stderr != "" {
		t.Fatalf("err %v, stderr %q", err, stderr)
	}
	want, _, err := run(t, "check", exampleBackup, "-o", "-")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"answer", "tunnels", "weak-0", "weak-1", "changes"} {
		if a, b := section(page, id), section(want, id); a == "" || a != b {
			t.Errorf("section %s differs when the passwords are masked", id)
		}
	}
	if strings.Contains(page, mask) {
		t.Error("the report shows the mask")
	}
}

// check sees by itself that a file is a PAN-OS configuration, and writes the
// report of panos and assess.
func TestCheck_PANOS(t *testing.T) {
	for _, name := range []string{"branch-10.2", "kyber-11.2", "mlkem-12.1"} {
		t.Run(name, func(t *testing.T) {
			in := absolute(t, panosFixtures+name+".xml")
			t.Chdir(t.TempDir())
			stdout, stderr, err := run(t, "check", in)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(stdout, name+".xml: PAN-OS "+name[len(name)-4:]) || !strings.Contains(stdout, "Report: "+name+"-report.html\n") {
				t.Errorf("stdout %q", stdout)
			}
			if strings.Contains(stdout, ".\n  This report may be incomplete. Panorama manages this firewall, ") != (name == "kyber-11.2") {
				t.Errorf("whether the report may be incomplete: stdout %q", stdout)
			}
			one, err := os.ReadFile(name + "-report.html")
			if err != nil {
				t.Fatal(err)
			}
			_, warnings, err := run(t, "panos", in, "-o", "fw.cdx.json")
			if err != nil || warnings != stderr {
				t.Errorf("err %v, warnings of panos:\n%s\nof check:\n%s", err, warnings, stderr)
			}
			two, _, err := run(t, "assess", "-f", "html", "fw.cdx.json")
			if err != nil {
				t.Fatal(err)
			}
			for _, id := range []string{"answer", "tunnels", "changes", "read"} {
				if a, b := section(string(one), id), section(two, id); a == "" || a != b {
					t.Errorf("section %s differs between check and panos with assess", id)
				}
			}
		})
	}
}

// Which reader check gives a file to.
func TestCheck_Maker(t *testing.T) {
	const (
		forti = "#config-version=FG100F-7.6.7-FW-build3704-260601:opmode=0:vdom=0:user=admin\nconfig system global\nend\n"
		pan   = `<config version="12.1.0"><devices><entry name="localhost.localdomain"/></devices></config>`
	)
	for _, c := range []struct{ content, headline string }{
		{forti, "FortiOS 7.6.7"},
		{"\uFEFF\n# a comment\n" + forti, "FortiOS 7.6.7"},
		{pan, "PAN-OS 12.1"},
		{"\uFEFF\r\n \t<?xml version=\"1.0\"?>\n" + pan, "PAN-OS 12.1"},
		{`<response status="success"><result>` + pan + "</result></response>", "PAN-OS 12.1"},
	} {
		stdout, _, err := runStdin(t, c.content, "check", "-", "-o", filepath.Join(t.TempDir(), "r.html"))
		if err != nil || !strings.HasPrefix(stdout, "stdin: "+c.headline) {
			t.Errorf("%.40q: err %v, stdout %.60q; want %q", c.content, err, stdout, c.headline)
		}
	}
	const neither = "stdin: fortios lexer: not a FortiOS config backup: unrecognised format; as a PAN-OS file: "
	for content, want := range map[string]string{
		"set network ike\n":    neither + "these are set commands, not XML; ",
		"\x1f\x8b\x08\x00":     neither + "this is a compressed file, ",
		"hostname router1\n":   neither + "this is not a PAN-OS configuration, ",
		"<config><devices>":    "stdin: line 1: the file ends in the middle of the configuration",
		"---\nconfig: x\n":     "stdin: fortios lexer: not a FortiOS config backup: looks like YAML",
		"config system global": "stdin: fortios lexer: not a FortiOS config backup: config blocks without a #config-version= header",
	} {
		_, _, err := runStdin(t, content, "check", "-", "-o", "-")
		if err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("%q: err %v, want %q", content, err, want)
		}
		if err != nil && strings.HasPrefix(want, neither) != strings.Contains(err.Error(), "PAN-OS file") {
			t.Errorf("%q: err %v", content, err)
		}
	}
	// The option for headerless CLI output does not change that.
	if _, _, err := runStdin(t, "hostname router1\n", "check", "--no-header", "-", "-o", "-"); err == nil || !strings.Contains(err.Error(), "as a PAN-OS file: ") {
		t.Errorf("--no-header: err %v", err)
	}
	if _, _, err := runStdin(t, pan, "check", "--no-header", "-", "-o", "-"); err != nil {
		t.Errorf("--no-header: err %v", err)
	}
}

func TestCheck_Refusals(t *testing.T) {
	example := absolute(t, exampleBackup)
	t.Chdir(t.TempDir())
	writeFile(t, "empty.conf", "")
	writeFile(t, "other.conf", "hostname router1\n")
	writeFile(t, "header.conf", "#config-version=FG100F-7.6.7-FW-build3704-260601:opmode=0:vdom=0:user=admin\n")
	writeFile(t, "output.txt", "config system global\n    set admin-https-ssl-versions tlsv1-3\nend\n")
	before, _ := filepath.Glob("*")
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"check"}, "accepts 1 arg"},
		{[]string{"check", "missing.conf"}, "missing.conf"},
		{[]string{"check", "empty.conf"}, "empty.conf"},
		{[]string{"check", "other.conf"}, "other.conf"},
		{[]string{"check", "header.conf"}, "no configuration"},
		{[]string{"check", "output.txt"}, "--no-header"},
		{[]string{"check", example, "-o", ""}, "needs a file name"},
		{[]string{"check", example, "--max-size", "0"}, "--max-size"},
		{[]string{"check", example, "--max-components", "3"}, "--max-components"},
		{[]string{"check", example, "-o", filepath.Join("no", "such", "folder", "r.html")}, "r.html"},
	} {
		stdout, _, err := run(t, c.args...)
		if err == nil || !strings.Contains(err.Error(), c.want) || stdout != "" {
			t.Errorf("%q: err %v, stdout %q; want an error with %q", c.args, err, stdout, c.want)
		}
	}
	if after, _ := filepath.Glob("*"); !slices.Equal(before, after) {
		t.Errorf("files after the refusals: %q, want %q", after, before)
	}
	// With --no-header the same output gives a report.
	if stdout, _, err := run(t, "check", "--no-header", "output.txt"); err != nil || !strings.Contains(stdout, "Report: output-report.html\n") {
		t.Errorf("--no-header: err %v, stdout %q", err, stdout)
	}
}

func TestReportName(t *testing.T) {
	for in, want := range map[string]string{
		"fw01.conf":              "fw01-report.html",
		"backups/fw01.CONF":      "fw01-report.html",
		"running-config.xml":     "running-config-report.html",
		"fw01.txt":               "fw01-report.html",
		"fw01_7-6_3704_20261228": "fw01_7-6_3704_20261228-report.html",
		"fw01.example.com":       "fw01.example.com-report.html",
		"fw01.example.com.cfg":   "fw01.example.com-report.html",
		".conf":                  ".conf-report.html",
		"-":                      "stdin-report.html",
	} {
		if got := reportName(filepath.FromSlash(in)); got != want {
			t.Errorf("reportName(%q) = %q, want %q", in, got, want)
		}
	}
}

// The page gives IKE groups by the numbers the configuration uses, for every
// group FortiOS has.
func TestCheck_DHGroupNumbers(t *testing.T) {
	const groups = "1 2 5 14 15 16 17 18 19 20 21 27 28 29 30 31 32"
	in := filepath.Join(t.TempDir(), "fw.conf")
	writeFile(t, in, "#config-version=FG100F-7.6.7-FW-build3704-260601:opmode=0:vdom=0:user=admin\nconfig vpn ipsec phase1-interface\n    edit \"all\"\n        set ike-version 2\n        set proposal aes256-sha256\n        set dhgrp "+groups+"\n        set psksecret ENC AAAA\n    next\nend\n")
	page, _, err := run(t, "check", in, "-o", "-")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`<small>DH groups ([0-9, ]+)</small>`).FindStringSubmatch(page)
	if m == nil {
		t.Fatal("the page gives no group numbers")
	}
	got, want := strings.Split(m[1], ", "), strings.Fields(groups)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("groups %q, want %q", got, want)
	}
}

// A backup's name can hold anything; it neither reaches the terminal raw nor
// adds markup to the page.
func TestCheck_HostileFileName(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not allow such a file name")
	}
	data, err := os.ReadFile(exampleBackup)
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	const name = "a\x1b[31m<img src=x>.conf"
	writeFile(t, name, string(data))
	stdout, _, err := run(t, "check", name)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stdout, "\x1b") || !strings.Contains(stdout, `Report: a\x1b[31m<img src=x>-report.html`) {
		t.Errorf("stdout %q", stdout)
	}
	page, err := os.ReadFile("a\x1b[31m<img src=x>-report.html")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(page), "\x1b") || strings.Contains(string(page), "<img") || !strings.Contains(string(page), `<h1>a\x1b[31m&lt;img src=x&gt;.conf</h1>`) {
		t.Error("the page does not show the file name as text")
	}
}
