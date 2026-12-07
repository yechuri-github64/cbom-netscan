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

	"github.com/spf13/cobra"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess"
	"github.com/yechuri-github64/cbom-netscan/pkg/assess/report"
	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

type diffOpts struct {
	format     string
	out        string
	force      bool
	maxSizeMiB int64
	version    string
}

func newDiffCmd(version string) *cobra.Command {
	o := diffOpts{version: version}
	cmd := &cobra.Command{
		Use:   "diff <old.cdx.json> <new.cdx.json>",
		Short: "Compare two CBOMs of the same device",
		Long: `Compares two CycloneDX 1.6 CBOMs of the same device, such as last
quarter's and this quarter's from "cbom-netscan fortios", and writes what
changed: the post-quantum summary before and after, the protocols whose pqc
result changed (verdicts, categories, notes, PPK, the reason for an unknown
verdict), and the components added, removed and changed. Markdown, the
default, is for reading; JSON is for tools.

Components are matched by bom-ref, which cbom-netscan derives from a
component's type and name since version 0.3.0, so a renamed component shows
as removed and added. Configuration line numbers are not compared, since
they move when unrelated lines change.

The exit status is zero when the comparison is written, whatever changed,
and non-zero when a CBOM cannot be read or the output cannot be written. The
comparison is as confidential as the CBOMs: files written with -o get mode
0600.`,
		Example: `  cbom-netscan diff fw01-2026q4.cdx.json fw01-2027q1.cdx.json -o fw01-changes.md
  cbom-netscan diff -f json old.cdx.json new.cdx.json | jq '.verdictChanges'`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("output") && o.out == "" {
				return errors.New("-o/--output needs a file name; leave it out to write the comparison to stdout")
			}
			// -o - means stdout, as for the input.
			if o.out == stdinArg {
				o.out = ""
			}
			return runDiff(cmd.OutOrStdout(), cmd.ErrOrStderr(), args[0], args[1], o)
		},
	}
	cmd.Flags().StringVarP(&o.format, "format", "f", "markdown", "output format: markdown or json")
	cmd.Flags().StringVarP(&o.out, "output", "o", "", "write the comparison to this file instead of stdout (- means stdout)")
	cmd.Flags().BoolVar(&o.force, "force", false, "overwrite the output file if it already exists")
	cmd.Flags().Int64Var(&o.maxSizeMiB, "max-size", 256, "refuse CBOMs larger than this many MiB, each")
	return cmd
}

func runDiff(stdout, stderr io.Writer, oldPath, newPath string, o diffOpts) error {
	if o.maxSizeMiB <= 0 {
		return fmt.Errorf("--max-size must be a positive number of MiB, got %d", o.maxSizeMiB)
	}
	if o.format != "markdown" && o.format != "json" {
		return fmt.Errorf("--format must be markdown or json, got %q", o.format)
	}
	rs, err := rules.Get("pqc")
	if err != nil {
		return err
	}
	var cboms [2]*assess.CBOM
	var metas [2]assess.Meta
	for i, path := range []string{oldPath, newPath} {
		if path == stdinArg {
			return errors.New("diff reads two files, not standard input")
		}
		if o.out != "" {
			if err := checkOutput(path, o.out, o.force); err != nil {
				return err
			}
		}
		data, err := readLimited(path, o.maxSizeMiB)
		if err != nil {
			return err
		}
		c, err := assess.Read(data)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		sum := sha256.Sum256(data)
		cboms[i] = c
		metas[i] = assess.Meta{File: filepath.Base(path), SHA256: hex.EncodeToString(sum[:]), ToolVersion: o.version}
	}

	// Two files of the same name (q4/fw01.cdx.json, q1/fw01.cdx.json) are
	// told apart by their paths as given.
	if metas[0].File == metas[1].File {
		metas[0].File, metas[1].File = oldPath, newPath
	}
	d := assess.Compare(cboms[0], cboms[1], rs, metas[0], metas[1])
	for _, wr := range d.Warnings {
		fmt.Fprintf(stderr, "warning: %s [%s]\n", terminalSafe(wr.Message), terminalSafe(wr.Code))
	}
	var out []byte
	if o.format == "json" {
		if out, err = report.DiffJSON(d); err != nil {
			return err
		}
	} else {
		out = report.DiffMarkdown(d)
	}
	if o.out == "" {
		_, err = stdout.Write(out)
		return err
	}
	return writeOutput(o.out, out, o.force)
}
