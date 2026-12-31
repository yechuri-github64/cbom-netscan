// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"time"

	"github.com/spf13/cobra"

	"github.com/yechuri-github64/cbom-netscan/pkg/model"
	"github.com/yechuri-github64/cbom-netscan/pkg/panos/extract"
	"github.com/yechuri-github64/cbom-netscan/pkg/panos/tree"
)

func newPANOSCmd(version string) *cobra.Command {
	o := readOpts{version: version}
	cmd := &cobra.Command{
		Use:   "panos <config.xml | ->",
		Short: "Build a CBOM from a PAN-OS configuration file (beta)",
		Long: `Reads the configuration file of a Palo Alto Networks firewall and writes a
CycloneDX 1.6 CBOM. With - as the file, it is read from standard input (the
same --max-size applies).

PAN-OS support is a beta: it follows the documentation and was tested with
published configuration files, but its results have not been compared with a
running firewall yet. Please report what is wrong or missing.

The file is the XML that the firewall exports under Device > Setup >
Operations > Export named configuration snapshot. If Panorama manages the
firewall, that file lacks the settings that Panorama pushes: use the output of
the CLI command show config merged instead, without the prompt and the command
before it. When something manages the firewall and the file has no settings from
there, a warning and the report say so. Set commands, device state bundles, and
the configuration of a Panorama server are rejected.

The CBOM has the IKE gateways and IPsec tunnels with the settings of their
crypto profiles, the TLS of the web interface, of GlobalProtect portals and
gateways and of the Authentication Portal, the SSH server of the CLI, and the
certificates. Gateways and tunnels that are disabled are left out, and so are
profiles that nothing uses. A default is only used where Palo Alto Networks
documents it; otherwise the setting is reported as unknown.

The output, --reproducible, and the checks of certificates for expiry are
those of the fortios command: see cbom-netscan fortios --help. Warnings go to
stderr; they never contain secret values. The exit status is non-zero if the
file cannot be read or the output cannot be written.

The CBOM holds no secret values but is confidential infrastructure data: it
names tunnels and certificates and shows which weak or quantum-vulnerable
algorithms are enabled where. Files written with -o are created with mode
0600; output written to stdout is not protected that way. The CBOM
inventories what the configuration says; it is not a compliance
certification.`,
		Example: `  cbom-netscan panos running-config.xml -o pa01.cdx.json   # file readable by you only
  cbom-netscan panos running-config.xml | jq .              # stdout, e.g. into another tool`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runBuild(cmd, args[0], readPANOS, o)
		},
	}
	addBuildFlags(cmd, &o)
	return cmd
}

// readPANOS is the reader for PAN-OS configurations.
func readPANOS(data []byte, name string, _ readOpts) (*contents, error) {
	cfg, err := tree.Parse(bytes.NewReader(data), name)
	if err != nil {
		return nil, err
	}
	return &contents{warnings: cfg.Warnings, extract: func(inv *model.Inventory, now time.Time) map[string]string {
		return extract.Extract(cfg, name, now, inv)
	}}, nil
}
