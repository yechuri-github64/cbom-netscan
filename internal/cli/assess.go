// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"time"

	"github.com/spf13/cobra"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess"
	"github.com/yechuri-github64/cbom-netscan/pkg/assess/report"
	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

// defaultRuleSets are applied when --rule-set is not given.
var defaultRuleSets = []string{"pqc", "classical", "precaution"}

type assessOpts struct {
	ruleSets     []string
	format       string
	out          string
	force        bool
	reproducible bool
	maxSizeMiB   int64
	list         bool
	version      string
	stdin        io.Reader
}

// assessNow is the assessment time recorded in a report; tests replace it.
var assessNow = time.Now

// assessedAt is the assessment time a report records: now, or with
// --reproducible the time SOURCE_DATE_EPOCH gives, and none without it.
func assessedAt(reproducible bool) (string, error) {
	if !reproducible {
		return assessNow().UTC().Format(time.RFC3339), nil
	}
	t, ok, err := sourceDateEpoch()
	if err != nil || !ok {
		return "", err
	}
	return t.Format(time.RFC3339), nil
}

// writeResult writes a report to stdout, or to the file out when one is
// given.
func writeResult(stdout io.Writer, out string, data []byte, force bool) error {
	if out == "" {
		_, err := stdout.Write(data)
		return err
	}
	return writeOutput(out, data, force)
}

func newAssessCmd(version string) *cobra.Command {
	o := assessOpts{version: version}
	cmd := &cobra.Command{
		Use:   "assess <cbom.json | ->",
		Short: "Check a CBOM against rule sets and write a report",
		Long: `Reads a CycloneDX 1.6 CBOM, such as one written by "cbom-netscan fortios",
checks it against built-in rule sets, and writes a report: Markdown for
auditors (the default), one HTML file for a browser, text for a terminal, or
JSON for tools. With - as the CBOM, it is read from standard input. To go from a
backup to an HTML or text report in one step, use check.

Each rule set is a data file with a version and a date, and every rule cites
its source with a verbatim quote. The report names the rule sets' versions,
dates and SHA-256 and the tool version, so an assessment can be repeated.
--list-rule-sets prints them.

The report describes the configuration recorded in the CBOM, not what a peer
negotiates, and it is not a compliance verdict: it applies the cited rules,
nothing more. The CBOM is not changed.

The exit status is zero when the report is written, whatever it finds, and
non-zero when the CBOM cannot be read or the report cannot be written.
Things that could not be assessed are warned about on stderr and listed in
the report.

The report is as confidential as the CBOM: it lists the device's weak spots.
Files written with -o are created with mode 0600; stdout is not protected.`,
		Example: `  cbom-netscan assess fw01.cdx.json -o fw01-assessment.md
  cbom-netscan assess -f json fw01.cdx.json | jq '.findings[] | select(.status == "disallowed")'
  cbom-netscan fortios fw01.conf | cbom-netscan assess -     # backup to report in one pipe
  cbom-netscan assess --list-rule-sets`,
		Args: func(cmd *cobra.Command, args []string) error {
			if o.list {
				return cobra.NoArgs(cmd, args)
			}
			return cobra.ExactArgs(1)(cmd, args)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if o.list {
				return listRuleSets(cmd.OutOrStdout())
			}
			if cmd.Flags().Changed("output") && o.out == "" {
				return errors.New("-o/--output needs a file name; leave it out to write the report to stdout")
			}
			// -o - means stdout, as for the input.
			if o.out == stdinArg {
				o.out = ""
			}
			o.stdin = cmd.InOrStdin()
			return runAssess(cmd.OutOrStdout(), cmd.ErrOrStderr(), args[0], o)
		},
	}
	cmd.Flags().StringSliceVarP(&o.ruleSets, "rule-set", "r", defaultRuleSets, "rule sets to apply, comma-separated (see --list-rule-sets)")
	cmd.Flags().StringVarP(&o.format, "format", "f", "markdown", "report format: markdown, html, text or json")
	cmd.Flags().StringVarP(&o.out, "output", "o", "", "write the report to this file instead of stdout (- means stdout)")
	cmd.Flags().BoolVar(&o.force, "force", false, "overwrite the output file if it already exists")
	cmd.Flags().BoolVar(&o.reproducible, "reproducible", false, "take the assessment time from SOURCE_DATE_EPOCH, or omit it")
	cmd.Flags().Int64Var(&o.maxSizeMiB, "max-size", 256, "refuse CBOMs larger than this many MiB")
	cmd.Flags().BoolVar(&o.list, "list-rule-sets", false, "print the built-in rule sets and exit")
	return cmd
}

func listRuleSets(w io.Writer) error {
	sets, err := rules.Builtin()
	if err != nil {
		return err
	}
	for _, rs := range sets {
		kind := fmt.Sprintf("%d rules", len(rs.Rules))
		if rs.PQC != nil {
			kind = "verdicts per protocol"
		}
		fmt.Fprintf(w, "%s\tversion %d\t%s\t%s\t%s\tsha256:%s\n", rs.ID, rs.Version, rs.Date, kind, rs.Title, rs.SHA256)
	}
	return nil
}

func runAssess(stdout, stderr io.Writer, in string, o assessOpts) error {
	if o.maxSizeMiB <= 0 {
		return fmt.Errorf("--max-size must be a positive number of MiB, got %d", o.maxSizeMiB)
	}
	if !slices.Contains([]string{"markdown", "html", "text", "json"}, o.format) {
		return fmt.Errorf("--format must be markdown, html, text or json, got %q", o.format)
	}
	var sets []*rules.RuleSet
	for _, id := range o.ruleSets {
		if slices.ContainsFunc(sets, func(rs *rules.RuleSet) bool { return rs.ID == id }) {
			continue
		}
		rs, err := rules.Get(id)
		if err != nil {
			return err
		}
		sets = append(sets, rs)
	}
	if len(sets) == 0 {
		return errors.New("--rule-set names no rule set")
	}

	display, inPath := filepath.Base(in), in
	if in == stdinArg {
		display, inPath = stdinName, ""
	}
	if o.out != "" {
		if err := checkOutput(inPath, o.out, o.force); err != nil {
			return err
		}
	}
	var data []byte
	var err error
	if inPath == "" {
		data, err = readLimitedFrom(o.stdin, stdinName, o.maxSizeMiB, -1)
	} else {
		data, err = readLimited(inPath, o.maxSizeMiB)
	}
	if err != nil {
		return err
	}
	c, err := assess.Read(data)
	if err != nil {
		return fmt.Errorf("%s: %w", in, err)
	}

	at, err := assessedAt(o.reproducible)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	r := assess.Run(c, sets, assess.Meta{
		File:        display,
		SHA256:      hex.EncodeToString(sum[:]),
		ToolVersion: o.version,
		AssessedAt:  at,
	})
	for _, wr := range r.Warnings {
		fmt.Fprintf(stderr, "%s: warning: %s [%s]\n", terminalSafe(display), terminalSafe(wr.Message), terminalSafe(wr.Code))
	}

	var out []byte
	switch o.format {
	case "json":
		out, err = report.JSON(r)
	case "html":
		out, err = report.HTML(r, sets, report.Backup{})
	case "text":
		out = report.Text(r, sets, report.Backup{})
	default:
		out = report.Markdown(r, sets)
	}
	if err != nil {
		return err
	}
	return writeResult(stdout, o.out, out, o.force)
}
