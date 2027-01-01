// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"errors"
	"time"

	"github.com/spf13/cobra"

	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/extract/certs"
	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/extract/coverage"
	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/extract/global"
	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/extract/ipsec"
	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/extract/sslvpn"
	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/lexer"
	"github.com/yechuri-github64/cbom-netscan/pkg/fortios/tree"
	"github.com/yechuri-github64/cbom-netscan/pkg/model"
)

func newFortiOSCmd(version string) *cobra.Command {
	o := readOpts{version: version}
	cmd := &cobra.Command{
		Use:   "fortios <backup.conf | ->",
		Short: "Build a CBOM from a FortiOS configuration backup",
		Long: `Reads a FortiOS standard configuration backup (the text file that starts with
#config-version=) and writes a CycloneDX 1.6 CBOM. With - as the backup, it
is read from standard input (the same --max-size applies).

Encrypted backups, YAML exports, and other files are rejected. Warnings, for
example about fields reported as unknown, go to stderr; they never contain
secret values. The exit status is non-zero if the backup cannot be parsed or
the output cannot be written.

Evidence in the CBOM records the backup's file name, not its full path, so
the output does not depend on where the command is run. A backup read from
standard input is named "stdin".

By default every run gets a new random serialNumber and the current time, as
CycloneDX expects. With --reproducible the serialNumber is a UUIDv5 derived
from the SHA-256 of the backup and the tool version, and the timestamp comes
from SOURCE_DATE_EPOCH when set and is omitted otherwise, so two runs on the
same backup produce byte-identical output.

With --no-header it also reads FortiOS CLI output that has no
#config-version= header, such as that of show full-configuration with
paging off. Every setting is explicit there, but the model and firmware
version are unknown: no defaults table applies, so a setting missing from
the output is reported as unknown, and a no-header warning says so. The
first non-blank line must open a config block; remove any prompt or
command line before it. A pager line (--More--) or prompt inside the output
stops the parse at its line, so turn paging off first. Save the file as
UTF-8.

Certificates are checked for expiry against the current time, or under
--reproducible against SOURCE_DATE_EPOCH; with --reproducible and no
SOURCE_DATE_EPOCH, expiry is recorded as not evaluated.

The CBOM holds no secret values but is confidential infrastructure data: it
names tunnels and certificates and shows which weak or quantum-vulnerable
algorithms are enabled where. Files written with -o are created with mode
0600; output written to stdout is not protected that way, so a shell
redirection creates the file with your umask's permissions. The CBOM
inventories what the configuration says; it is not a compliance
certification.`,
		Example: `  cbom-netscan fortios fw01.conf -o fw01.cdx.json   # file readable by you only
  cbom-netscan fortios fw01.conf | jq .              # stdout, e.g. into another tool
  gunzip -c fw01.conf.gz | cbom-netscan fortios -    # backup from stdin`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runBuild(cmd, args[0], readFortiOS, o)
		},
	}
	addBuildFlags(cmd, &o)
	addNoHeaderFlag(cmd, &o)
	return cmd
}

func addNoHeaderFlag(cmd *cobra.Command, o *readOpts) {
	cmd.Flags().BoolVar(&o.noHeader, "no-header", false, "also read CLI output without the #config-version= header, such as show full-configuration (firmware version then unknown)")
}

// readFortiOS is the reader for FortiOS backups.
func readFortiOS(data []byte, name string, o readOpts) (*contents, error) {
	tr, err := tree.ParseWithOptions(bytes.NewReader(data), lexer.Options{NoHeader: o.noHeader})
	if err != nil {
		return nil, err
	}
	// A header with no config block would give a CBOM made only of firmware
	// defaults, which reads like a real device's inventory. A real FortiOS
	// backup always has config blocks, so this is a truncated or wrong file.
	if !hasConfig(tr) {
		return nil, errors.New("the backup has a header but no configuration (no config blocks); no CBOM was written. " +
			"A FortiOS backup always has some, so the file is probably truncated or not the backup you meant")
	}
	return &contents{warnings: tr.Warnings, extract: func(inv *model.Inventory, now time.Time) map[string]string {
		global.Extract(tr, name, inv)
		certs.Extract(tr, name, inv, now)
		ipsec.Extract(tr, name, inv)
		sslvpn.Extract(tr, name, inv)
		cov := coverage.Check(tr)
		if w := cov.Warning(name); w != nil {
			inv.AddWarning(*w)
		}
		if w := cov.EmptyWarning(name); w != nil {
			inv.AddWarning(*w)
		}
		return cov.Metadata(tr)
	}}, nil
}

// hasConfig reports whether the backup has at least one config block in any
// scope.
func hasConfig(tr *tree.Tree) bool {
	for _, s := range tr.Scopes() {
		if len(tr.Roots(s)) > 0 {
			return true
		}
	}
	return false
}
