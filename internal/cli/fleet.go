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
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/yechuri-github64/cbom-netscan/pkg/assess"
	"github.com/yechuri-github64/cbom-netscan/pkg/assess/report"
	"github.com/yechuri-github64/cbom-netscan/pkg/assess/rules"
)

type fleetOpts struct {
	format       string
	out          string
	force        bool
	reproducible bool
	maxSizeMiB   int64
	version      string
}

func newFleetCmd(version string) *cobra.Command {
	o := fleetOpts{version: version}
	cmd := &cobra.Command{
		Use:   "fleet <cbom.json | directory>...",
		Short: "Summarise the post-quantum verdicts of many CBOMs in one table",
		Long: `Reads several CycloneDX 1.6 CBOMs, usually one per device written by
"cbom-netscan fortios", applies the pqc rule set to each, and writes one
table with a row per protocol: the device, the protocol and its scope (VDOM),
the key exchange and authentication verdicts, notes and configuration lines,
with totals by protocol type and verdict. Markdown, the default, is for
reading; CSV is for spreadsheets.

A directory stands for the files directly in it whose names end in .cdx.json.
The device column shows each CBOM's path as given.

CSV cells that a spreadsheet could run as a formula (starting with =, +, -,
@, a tab or a carriage return) get a leading apostrophe.

The exit status is non-zero if a CBOM cannot be read; the summary is still
written for the others and lists the ones not read. The summary is as
confidential as the CBOMs: files written with -o get mode 0600.`,
		Example: `  cbom-netscan fleet cboms/ -o fleet.md
  cbom-netscan fleet -f csv cboms/ -o fleet.csv
  cbom-netscan fleet fw01.cdx.json fw02.cdx.json`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("output") && o.out == "" {
				return errors.New("-o/--output needs a file name; leave it out to write the summary to stdout")
			}
			return runFleet(cmd.OutOrStdout(), cmd.ErrOrStderr(), args, o)
		},
	}
	cmd.Flags().StringVarP(&o.format, "format", "f", "markdown", "summary format: markdown or csv")
	cmd.Flags().StringVarP(&o.out, "output", "o", "", "write the summary to this file instead of stdout")
	cmd.Flags().BoolVar(&o.force, "force", false, "overwrite the output file if it already exists")
	cmd.Flags().BoolVar(&o.reproducible, "reproducible", false, "take the assessment time from SOURCE_DATE_EPOCH, or omit it")
	cmd.Flags().Int64Var(&o.maxSizeMiB, "max-size", 256, "refuse CBOMs larger than this many MiB, each")
	return cmd
}

// fleetPaths expands the arguments: a directory stands for the files
// directly in it whose names end in .cdx.json, in name order.
func fleetPaths(args []string) ([]string, error) {
	var paths []string
	for _, arg := range args {
		if arg == stdinArg {
			return nil, errors.New("fleet reads files and directories, not standard input")
		}
		info, err := os.Stat(arg)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			paths = append(paths, arg)
			continue
		}
		entries, err := os.ReadDir(arg)
		if err != nil {
			return nil, err
		}
		n := 0
		for _, e := range entries {
			if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".cdx.json") {
				paths = append(paths, filepath.Join(arg, e.Name()))
				n++
			}
		}
		if n == 0 {
			return nil, fmt.Errorf("%s: no files ending in .cdx.json", arg)
		}
	}
	return paths, nil
}

func runFleet(stdout, stderr io.Writer, args []string, o fleetOpts) error {
	if o.maxSizeMiB <= 0 {
		return fmt.Errorf("--max-size must be a positive number of MiB, got %d", o.maxSizeMiB)
	}
	if o.format != "markdown" && o.format != "csv" {
		return fmt.Errorf("--format must be markdown or csv, got %q", o.format)
	}
	rs, err := rules.Get("pqc")
	if err != nil {
		return err
	}
	paths, err := fleetPaths(args)
	if err != nil {
		return err
	}
	if o.out != "" {
		for _, p := range paths {
			if err := checkOutput(p, o.out, o.force); err != nil {
				return err
			}
		}
	}

	var devs []report.FleetDevice
	bad := 0
	for _, path := range paths {
		data, err := readLimited(path, o.maxSizeMiB)
		var c *assess.CBOM
		if err == nil {
			c, err = assess.Read(data)
		}
		if err != nil {
			bad++
			fmt.Fprintf(stderr, "%s: not read: %s\n", terminalSafe(path), terminalSafe(err.Error()))
			devs = append(devs, report.FleetDevice{Name: path, Err: err.Error()})
			continue
		}
		sum := sha256.Sum256(data)
		r := assess.Run(c, []*rules.RuleSet{rs}, assess.Meta{File: filepath.Base(path), SHA256: hex.EncodeToString(sum[:]), ToolVersion: o.version})
		for _, wr := range r.Warnings {
			fmt.Fprintf(stderr, "%s: warning: %s [%s]\n", terminalSafe(path), terminalSafe(wr.Message), terminalSafe(wr.Code))
		}
		devs = append(devs, report.NewFleetDevice(path, c, r))
	}

	at := ""
	switch {
	case o.reproducible:
		t, ok, err := sourceDateEpoch()
		if err != nil {
			return err
		}
		if ok {
			at = t.Format(time.RFC3339)
		}
	default:
		at = assessNow().UTC().Format(time.RFC3339)
	}

	var out []byte
	if o.format == "csv" {
		if out, err = report.FleetCSV(devs); err != nil {
			return err
		}
	} else {
		out = report.FleetMarkdown(devs, rs, report.FleetMeta{ToolVersion: o.version, AssessedAt: at})
	}
	if o.out == "" {
		_, err = stdout.Write(out)
	} else {
		err = writeOutput(o.out, out, o.force)
	}
	if err != nil {
		return err
	}
	if bad > 0 {
		return fmt.Errorf("%d of %d CBOMs could not be read; the summary lists them", bad, len(paths))
	}
	return nil
}
