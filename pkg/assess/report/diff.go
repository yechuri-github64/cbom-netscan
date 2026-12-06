// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess"
)

// DiffJSON returns a comparison as indented JSON with a final newline.
func DiffJSON(d *assess.Diff) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(d); err != nil {
		return nil, err
	}
	return printable(buf.Bytes()), nil
}

// DiffMarkdown writes a comparison of two CBOMs for reading: the two CBOMs,
// the post-quantum summary before and after, the protocols whose verdicts
// changed, and the components added, removed and changed.
func DiffMarkdown(d *assess.Diff) []byte {
	var b bytes.Buffer
	w := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	o, n := d.Old, d.New

	w("# CBOM comparison: %s and %s\n\n", text(o.CBOM.File), text(n.CBOM.File))
	w("| | Old | New |\n|---|---|---|\n")
	w("| CBOM | %s | %s |\n", text(o.CBOM.File), text(n.CBOM.File))
	sha := func(s string) string {
		if h := hexOnly(s); h != "" {
			return "`" + h + "`"
		}
		return "—"
	}
	w("| SHA-256 | %s | %s |\n", sha(o.CBOM.SHA256), sha(n.CBOM.SHA256))
	made := func(s assess.Side) string {
		m := text(s.CBOM.Timestamp)
		if s.CBOM.Generator != "" {
			m = strings.TrimSpace(m + " by " + text(s.CBOM.Generator))
		}
		if m == "" {
			return "—"
		}
		return m
	}
	w("| Made | %s | %s |\n", made(o), made(n))
	w("| Components | %d | %d |\n", o.Components, n.Components)
	w("| Rule set | `%s` version %d (%s) | the same |\n", idOnly(d.RuleSet.ID), d.RuleSet.Version, text(d.RuleSet.Date))
	tool := "cbom-netscan"
	if d.Tool.Version != "" {
		tool += " " + text(d.Tool.Version)
	}
	w("| Tool | %s | |\n\n", tool)

	w("**Before:** %s\n\n", summary(o.Protocols))
	w("**After:** %s\n\n", summary(n.Protocols))

	for _, wr := range d.Warnings {
		w("> **Warning** (`%s`): %s\n\n", idOnly(wr.Code), text(wr.Message))
	}

	w("## Verdict changes (`pqc`)\n\n")
	if len(d.Verdicts) == 0 {
		w("No protocol's verdict changed.\n\n")
	} else {
		w("| Protocol | Key exchange | NIST category | Authentication |\n|---|---|---|---|\n")
		label := func(s string) string {
			if s == "" {
				return "absent"
			}
			return plain(s)
		}
		cat := func(c int, verdict string) string {
			if verdict == "" {
				return "absent"
			}
			if c == 0 {
				return "—"
			}
			return fmt.Sprint(c)
		}
		for _, v := range d.Verdicts {
			w("| %s | %s → %s | %s → %s | %s → %s |\n", text(v.Name),
				label(v.OldKexLabel), label(v.NewKexLabel),
				cat(v.OldNISTCategory, v.OldKeyExchange), cat(v.NewNISTCategory, v.NewKeyExchange),
				label(v.OldAuthLabel), label(v.NewAuthLabel))
		}
		w("\n")
	}

	list := func(title string, cs []assess.DiffComponent) {
		w("## %s (%d)\n\n", title, len(cs))
		if len(cs) == 0 {
			w("None.\n\n")
			return
		}
		w("| Component | Type |\n|---|---|\n")
		for _, c := range cs {
			w("| %s | %s |\n", text(c.Name), text(c.AssetType))
		}
		w("\n")
	}
	list("Added", d.Added)
	list("Removed", d.Removed)

	w("## Changed (%d)\n\n", len(d.Changed))
	if len(d.Changed) == 0 {
		w("None.\n\n")
	} else {
		w("| Component | Type | What changed |\n|---|---|---|\n")
		val := func(s string) string {
			if s == "" {
				return "absent"
			}
			return text(s)
		}
		for _, c := range d.Changed {
			var parts []string
			for _, f := range c.Fields {
				parts = append(parts, fmt.Sprintf("%s: %s → %s", text(f.Field), val(f.Old), val(f.New)))
			}
			w("| %s | %s | %s |\n", text(c.Name), text(c.AssetType), strings.Join(parts, "; "))
		}
		w("\n")
	}

	w("## How to read it\n\n")
	w("- **Components are matched by bom-ref**, which cbom-netscan derives from a component's type and name since version 0.3.0, so a renamed component shows as removed and added.\n")
	w("- **Configuration line numbers are not compared**: they move when unrelated lines change. Neither are the sources of firmware defaults.\n")
	w("- **The verdicts are those of the `pqc` rule set**; `cbom-netscan assess` explains them for each CBOM.\n")
	w("- **Treat it as confidential**, like the CBOMs.\n")
	return b.Bytes()
}
