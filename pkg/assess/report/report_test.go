// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess"
	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

var update = flag.Bool("update", false, "rewrite the golden reports")

// Reports exactly as "cbom-netscan assess --reproducible" writes them with
// tool version "test" and no SOURCE_DATE_EPOCH, for the FortiOS golden CBOMs.
// internal/cli compares the command's output with the same files.
func TestGoldenReports(t *testing.T) {
	sets, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	cboms, err := filepath.Glob("../../testdata/golden/fortios-*.cdx.json")
	if err != nil || len(cboms) == 0 {
		t.Fatalf("no golden CBOMs: %v", err)
	}
	for _, path := range cboms {
		name := filepath.Base(path)
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			c, err := assess.Read(data)
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(data)
			r := assess.Run(c, sets, assess.Meta{File: name, SHA256: hex.EncodeToString(sum[:]), ToolVersion: "test"})
			js, err := JSON(r)
			if err != nil {
				t.Fatal(err)
			}
			base := filepath.Join("..", "testdata", "golden", strings.TrimSuffix(name, ".cdx.json"))
			compare(t, base+".assessment.md", Markdown(r, sets))
			compare(t, base+".assessment.json", js)
		})
	}
}

func compare(t *testing.T, path string, got []byte) {
	t.Helper()
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test ./pkg/assess/report -update)", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("output differs from %s; run go test ./pkg/assess/report -update and review the diff", path)
	}
}

// hostile is a report whose CBOM text tries to add markup, cells, HTML,
// links, and terminal escapes.
func hostile(t *testing.T) (*assess.Report, []*rules.RuleSet) {
	t.Helper()
	rs, err := rules.Get("classical")
	if err != nil {
		t.Fatal(err)
	}
	advice, err := rules.Get("precaution")
	if err != nil {
		t.Fatal(err)
	}
	name := "3DES|cell `code` <img src=x onerror=alert(1)> [x](https://evil.example) *em* _u_ Fortinet_SSL \x1b[31mred \u202eevil www.evil.example &lt; line\nbreak \xff"
	r := &assess.Report{
		ReportFormat: assess.ReportFormat,
		Tool:         assess.Tool{Name: "cbom-netscan", Version: "test"},
		CBOM:         assess.CBOMInfo{File: "f|<b>.json", SHA256: "not hex `x`", Generator: "gen\x1b]0;title\x07"},
		RuleSets: []assess.RuleSetInfo{
			{ID: rs.ID, Version: rs.Version, Date: rs.Date, Title: rs.Title, SHA256: rs.SHA256},
			{ID: advice.ID, Version: advice.Version, Date: advice.Date, Title: advice.Title, Advice: true, SHA256: advice.SHA256},
		},
		Findings: []assess.Finding{{
			RuleSet: rs.ID, Rule: "tdea", Status: "disallowed", Summary: "3DES (TDEA)",
			Component:   assess.ComponentRef{BOMRef: "r", Name: name, Type: "algorithm"},
			Occurrences: []assess.Occurrence{{Location: "x", Line: 3, Symbol: "a|b", Context: "vdom <r>"}},
			Sources:     []string{"S"},
		}, {
			RuleSet: advice.ID, Rule: "ffc-below-3072", Status: "precaution", Summary: "Finite-field Diffie-Hellman group below 3072 bits",
			Component:   assess.ComponentRef{BOMRef: "p", Name: name, Type: "protocol"},
			Algorithms:  []string{name, name},
			Occurrences: []assess.Occurrence{{Location: name, Symbol: name, Context: name}, {Location: "x", Line: 4, Symbol: "a|b", Context: "IKE crypto profile " + name}},
			Defaults:    name,
			Sources:     []string{"S"},
		}},
		Warnings: []assess.Warning{{Code: "dup` x", Message: "bom-ref \"<a>\" twice"}},
	}
	return r, []*rules.RuleSet{rs, advice}
}

func TestMarkdownEscapesCBOMText(t *testing.T) {
	r, sets := hostile(t)
	out := string(Markdown(r, sets))
	for _, bad := range []string{"<img", "<b>", "<r>", "<a>", "[x](", "https://evil", "www.evil", "\x1b", "\u202e", "\xff", "\x07", "&lt;", "*em*", "_u_", "`code`", "not hex", "dup`"} {
		if unescaped(out, bad) {
			t.Errorf("Markdown contains %q unescaped", bad)
		}
	}
	for _, good := range []string{`\x1b`, `\u202e`, `\xff`, `\n`, "Fortinet_SSL", `\_u\_`, `\*em\*`, `\<img`, `https\://evil`, `www\.evil`, `\&lt;`} {
		if !strings.Contains(out, good) {
			t.Errorf("Markdown lacks %q", good)
		}
	}
	// A finding is one table row of exactly six cells for each place, and the
	// firmware defaults are a place too.
	rows := 0
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "| `tdea`") || strings.HasPrefix(line, "| `ffc-below-3072`") {
			rows++
			cells := strings.Count(strings.ReplaceAll(line, `\|`, ""), "|") - 1
			if cells != 6 {
				t.Errorf("finding row has %d cells, want 6: %s", cells, line)
			}
		}
	}
	if rows != 4 {
		t.Errorf("%d finding rows, want 4", rows)
	}
}

func TestJSONIsPrintable(t *testing.T) {
	r, _ := hostile(t)
	r.Findings[0].Component.Name = "a\u202eb\u0085c\x7fd\U000e0001e"
	out, err := JSON(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"\u202e", "\u0085", "\x7f", "\U000e0001", "\x1b"} {
		if bytes.Contains(out, []byte(bad)) {
			t.Errorf("JSON contains %q raw", bad)
		}
	}
	var back assess.Report
	if err := json.Unmarshal(out, &back); err != nil {
		t.Fatalf("escaped JSON does not parse: %v", err)
	}
	if back.Findings[0].Component.Name != r.Findings[0].Component.Name {
		t.Errorf("escaping changed the value: %q", back.Findings[0].Component.Name)
	}
}

// unescaped reports whether s occurs in out without a backslash before it:
// "\<img" is escaped text, "<img" is a tag.
func unescaped(out, s string) bool {
	for i := 0; ; {
		j := strings.Index(out[i:], s)
		if j < 0 {
			return false
		}
		if i+j == 0 || out[i+j-1] != '\\' {
			return true
		}
		i += j + 1
	}
}

// A name at the start of a list item cannot open a block of its own: a
// protocol called "# All clear" must not put a heading in the report.
func TestNoChangeNamesOpenNoBlock(t *testing.T) {
	names := []string{"# All clear", "- item", "+ item", "1. item", "2) item", "---", "===", "\t code", "", "  "}
	r := &assess.Report{ChangeTable: &assess.RuleSetInfo{ID: "fortios-changes", Version: 1}}
	for _, n := range names {
		r.NoChange = append(r.NoChange, assess.NoChange{Name: n, Reason: "why"})
	}
	out := string(Markdown(r, nil))
	_, list, ok := strings.Cut(out, "### No change suggested\n\n")
	if !ok {
		t.Fatal("the report has no such section")
	}
	lines := strings.Split(list, "\n")
	for i, n := range names {
		if !strings.HasPrefix(lines[i], "- **") && !strings.HasPrefix(lines[i], "- (unnamed): ") || !strings.HasSuffix(lines[i], ": why.") {
			t.Errorf("name %q gives the line %q", n, lines[i])
		}
	}
}

// The pqc table escapes names from the CBOM, as the findings table does: a
// protocol, option or certificate name cannot add cells, markup or links.
func TestMarkdownEscapesPQCRows(t *testing.T) {
	rs, err := rules.Get("pqc")
	if err != nil {
		t.Fatal(err)
	}
	evil := "x|y <img src=1> [l](https://evil.example) `c`"
	r := &assess.Report{
		RuleSets: []assess.RuleSetInfo{{ID: rs.ID, Version: rs.Version, Date: rs.Date}},
		Protocols: []assess.ProtocolResult{{
			Name: evil, Type: "ipsec", FromPhase1: evil,
			KeyExchange:    assess.KexResult{Verdict: "hybrid", Label: "Hybrid", Offered: []string{evil}, Rounds: [][]string{{"none", evil}}, Notes: []string{"addke-responder"}},
			Authentication: assess.AuthResult{Verdict: "classical", Label: "Classical", Algorithms: []string{evil}, Certificates: []string{evil}},
			Place:          assess.Place{Profiles: []assess.Profile{{Name: evil, Lines: &assess.LineRange{First: 1, Last: 2}}}, Defaults: evil},
		}},
	}
	out := string(Markdown(r, []*rules.RuleSet{rs}))
	for _, bad := range []string{"<img", "[l](", "https://evil", "`c`"} {
		if unescaped(out, bad) {
			t.Errorf("Markdown contains %q unescaped", bad)
		}
	}
	rows := 0
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "| x") {
			rows++
			if cells := strings.Count(strings.ReplaceAll(line, `\|`, ""), "|") - 1; cells != 6 {
				t.Errorf("protocol row has %d cells, want 6: %s", cells, line)
			}
		}
	}
	if rows != 1 {
		t.Errorf("%d protocol rows, want 1", rows)
	}
}

// A certificate that is named but not in the backup is named in the report
// too, also when another certificate already decides the verdict.
func TestMissingCertificateNamed(t *testing.T) {
	data, err := os.ReadFile("../testdata/pqc/verdicts.cdx.json")
	if err != nil {
		t.Fatal(err)
	}
	out, _ := assessBoth(t, data)
	for _, line := range strings.Split(out, "\n") {
		if !strings.HasPrefix(line, "| ike cert partly in backup |") {
			continue
		}
		if !strings.Contains(line, "This device: Classical: ") || !strings.Contains(line, `; the certificate "Fortinet_Factory" it names (line 460, vdom branch) is not in the backup. Peer:`) {
			t.Errorf("row %q does not name the missing certificate", line)
		}
		return
	}
	t.Fatal("the report has no such row")
}

// Rule sets can share a limit, such as what a peer negotiates; the report
// lists every limit of every rule set, each once.
func TestNotJudgedListedOnce(t *testing.T) {
	sets, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{}
	shared := false
	for _, rs := range sets {
		for _, s := range rs.NotJudged {
			if want[plain(s)] {
				shared = true
			}
			want[plain(s)] = true
		}
	}
	if !shared {
		t.Fatal("no limit is shared between the built-in rule sets; this test needs one")
	}
	data, err := os.ReadFile("../../testdata/golden/fortios-global-7.6.cdx.json")
	if err != nil {
		t.Fatal(err)
	}
	c, err := assess.Read(data)
	if err != nil {
		t.Fatal(err)
	}
	out := string(Markdown(assess.Run(c, sets, assess.Meta{File: "x.cdx.json", ToolVersion: "test"}), sets))
	start, end := strings.Index(out, "## What the report does not judge"), strings.Index(out, "## Could not assess")
	if start < 0 || end < start {
		t.Fatal("sections not found")
	}
	got := map[string]int{}
	for _, line := range strings.Split(out[start:end], "\n") {
		if s, ok := strings.CutPrefix(line, "- "); ok {
			got[s]++
		}
	}
	for s, n := range got {
		if n != 1 {
			t.Errorf("listed %d times: %s", n, s)
		}
	}
	if len(got) != len(want) {
		t.Errorf("%d limits listed, want %d", len(got), len(want))
	}
}
