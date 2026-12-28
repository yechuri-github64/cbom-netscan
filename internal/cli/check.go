// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess"
	"github.com/yechuri-github64/cbom-netscan/pkg/assess/report"
	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

func newCheckCmd(version string) *cobra.Command {
	o := fortiosOpts{version: version}
	asText := false
	cmd := &cobra.Command{
		Use:   "check <backup.conf | ->",
		Short: "Check a FortiGate backup and write a report for your browser or terminal",
		Long: `Reads a FortiOS configuration backup and writes one HTML file to open in a
browser. It says which VPN tunnels and services a future quantum computer could
break using traffic recorded today, which settings are weak now, and what to
change, with the commands and the configuration lines.

The report is written next to where you run the command: fw01.conf gives
fw01-report.html. An existing file is only overwritten with --force. The page
has no script and loads nothing, so it can be opened offline and sent as one
file. It is confidential: it lists the device's weak spots. The file is created
with mode 0600.

Without a browser, --text prints the report in the terminal instead, 80
characters wide, and writes no file unless -o names one. It gives the same
verdicts and changes, without the sources.

This is fortios and assess in one step. Use those two to keep the CBOM, or to
get the report as Markdown or JSON. With - as the backup, it is read from
standard input; with -o -, the report is written to standard output.

The exit status is zero when the report is written, whatever it finds. Things
that could not be read are warned about on stderr and listed in the report.`,
		Example: `  cbom-netscan check fw01.conf                 # writes fw01-report.html
  cbom-netscan check fw01.conf -o today.html
  cbom-netscan check fw01.conf --text | less   # no browser needed
  cbom-netscan check --no-header fw01.txt      # output of show full-configuration`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("output") && o.out == "" {
				return errors.New("-o/--output needs a file name; leave it out to name the report after the backup")
			}
			o.stdin = cmd.InOrStdin()
			return runCheck(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), args[0], asText, o)
		},
	}
	cmd.Flags().StringVarP(&o.out, "output", "o", "", "write the report to this file (- means stdout; default: named after the backup, in the current folder)")
	cmd.Flags().BoolVar(&asText, "text", false, "print the report as text for a terminal instead of writing a page")
	cmd.Flags().BoolVar(&o.force, "force", false, "overwrite the output file if it already exists")
	addReadFlags(cmd, &o)
	return cmd
}

// reportName is the default file name of a backup's report, in the current
// folder: fw01.conf gives fw01-report.html.
func reportName(backup string) string {
	name := filepath.Base(backup)
	if backup == stdinArg {
		name = stdinName
	}
	ext := filepath.Ext(name)
	switch strings.ToLower(ext) {
	case ".conf", ".cfg", ".config", ".txt", ".log", ".bak":
		if ext != name {
			name = strings.TrimSuffix(name, ext)
		}
	}
	return name + "-report.html"
}

func runCheck(ctx context.Context, stdout, stderr io.Writer, in string, asText bool, o fortiosOpts) error {
	toStdout := o.out == stdinArg || asText && o.out == ""
	switch {
	case toStdout:
		o.out = ""
	case o.out == "":
		o.out = reportName(in)
	}
	var sets []*rules.RuleSet
	for _, id := range defaultRuleSets {
		rs, err := rules.Get(id)
		if err != nil {
			return err
		}
		sets = append(sets, rs)
	}
	b, err := buildCBOM(ctx, in, o)
	if err != nil {
		return err
	}
	c, err := assess.Read(b.data)
	if err != nil {
		return fmt.Errorf("%s: reading back its CBOM: %w", b.name, err)
	}
	at, err := assessedAt(false)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(b.data)
	r := assess.Run(c, sets, assess.Meta{File: b.name, SHA256: hex.EncodeToString(sum[:]), ToolVersion: o.version, AssessedAt: at})

	b.printWarnings(stderr)
	var notes []string
	for _, w := range b.warnings {
		n := w.Message
		if w.Ev.Line > 0 {
			n = fmt.Sprintf("line %d: %s", w.Ev.Line, n)
		}
		notes = append(notes, n)
	}
	for _, w := range r.Warnings {
		fmt.Fprintf(stderr, "%s: warning: %s [%s]\n", terminalSafe(b.name), terminalSafe(w.Message), terminalSafe(w.Code))
	}
	from := report.Backup{File: b.name, SHA256: hex.EncodeToString(b.backupSum[:]), Notes: notes}
	var out []byte
	next := "Open it in a browser, or add --text to read it here. "
	if asText {
		out, next = report.Text(r, sets, from), ""
	} else if out, err = report.HTML(r, sets, from); err != nil {
		return err
	}
	if err := writeResult(stdout, o.out, out, o.force); err != nil || toStdout {
		return err
	}
	return printHeadline(stdout, b.name, o.out, next, r)
}

// printHeadline writes the result in a few lines, for whoever ran the command,
// and what to do with the report.
func printHeadline(w io.Writer, backup, out, next string, r *assess.Report) error {
	device, result := report.Headline(r)
	if device != "" {
		device = ": " + device
	}
	count := func(n int, one, many string) string {
		switch n {
		case 0:
			return "no " + many
		case 1:
			return "1 " + one
		}
		return fmt.Sprintf("%d %s", n, many)
	}
	_, err := fmt.Fprintf(w, "%s%s\n\n  %s\n  Also found: %s and %s.\n\nReport: %s\n%sIt lists the device's weak spots, so keep it private.\n",
		terminalSafe(backup), terminalSafe(device), terminalSafe(result),
		count(len(r.Findings), "weak setting", "weak settings"), count(len(r.Changes), "suggested change", "suggested changes"), terminalSafe(out), next)
	return err
}
