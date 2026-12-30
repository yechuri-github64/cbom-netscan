// Copyright 2026 contributors to cbom-netscan
//
// SPDX-License-Identifier: Apache-2.0

// Package cli wires together all cbom-netscan cobra commands.
// main.go calls Execute(); new subcommands are registered in newRootCmd.
package cli

import (
	"fmt"

	"github.com/spf13/cobra"
)

// newRootCmd builds the top-level command. It is a constructor rather than a
// package-level var so tests can build a fresh command tree for every run.
func newRootCmd(version, commit, date string) *cobra.Command {
	root := &cobra.Command{
		Use:   "cbom-netscan",
		Short: "Generate CycloneDX 1.6 CBOMs from firewall configuration backups, and assess them",
		Long: `cbom-netscan checks a firewall's configuration backup and writes a report for
your browser: which VPN tunnels and services a future quantum computer could
break, which settings are weak today, and what to change:

  cbom-netscan check backup.conf

It reads backups of FortiGate firewalls (FortiOS) and, as a beta, the
configuration files of Palo Alto Networks firewalls (PAN-OS).

The same in two steps, for other tools: fortios or panos builds a CycloneDX 1.6
Cryptography Bill of Materials (CBOM) from the backup, and assess checks a CBOM
against built-in rule sets, writing an HTML, Markdown, text or JSON report:

  cbom-netscan fortios backup.conf -o backup.cdx.json
  cbom-netscan assess backup.cdx.json -o backup-assessment.md

fleet puts the verdicts of many CBOMs in one table, and diff compares two
CBOMs of the same device:

  cbom-netscan fleet cboms/ -o fleet.md
  cbom-netscan diff old.cdx.json new.cdx.json

From a FortiOS backup, the CBOM currently reports:
  - admin HTTPS (TLS versions and cipher suites) and admin SSH (key exchange,
    ciphers, MACs, host key algorithms) from config system global and
    config system ssh-config;
  - IPsec VPN tunnels (IKE version, proposals, DH groups, authentication
    method and certificates, PQC additional key exchanges, phase2 proposals
    and PFS groups) from config vpn ipsec phase1/phase2 and their -interface
    variants;
  - certificates (key and signature algorithms, validity, expiry) from
    config vpn certificate local/ca/remote and config certificate;
  - SSL VPN / Agentless VPN TLS (versions, cipher suites, TLS groups
    including post-quantum groups, server certificate) from
    config vpn ssl settings.

From a PAN-OS configuration (beta):
  - IKE gateways and IPsec tunnels, with the settings of the crypto profiles
    they use, including post-quantum key exchanges and preshared keys;
  - TLS of the web interface, of GlobalProtect portals and gateways, and of
    the Authentication Portal;
  - the SSH server of the CLI, and certificates.

It reads only the files you give it: configuration backups, or with
fortios --no-header CLI output such as show full-configuration. There is
no live TLS scanning, and it never connects to anything.
Secret values (passwords, ENC values, private keys) are never written to the
CBOM or printed in warnings.

Treat the CBOM as confidential: it maps the device's tunnels, certificates,
and weak algorithms. -o writes it with mode 0600; stdout is not protected.
The output is an inventory, not a compliance certification.`,
		// Usage is for argument mistakes; runtime errors such as a parse
		// failure print only the error.
		SilenceUsage: true,
		// Errors are printed by execute, escaped for the terminal.
		SilenceErrors: true,
	}
	addVersionFlag(root, version, commit, date)
	root.AddCommand(newVersionCmd(version, commit, date))
	root.AddCommand(newCheckCmd(version))
	root.AddCommand(newFortiOSCmd(version))
	root.AddCommand(newPANOSCmd(version))
	root.AddCommand(newAssessCmd(version))
	root.AddCommand(newDiffCmd(version))
	root.AddCommand(newFleetCmd(version))
	return root
}

// Execute builds the command tree and runs it with the process arguments.
// It returns the error instead of calling os.Exit so main decides the exit code.
func Execute(version, commit, date string) error {
	return execute(newRootCmd(version, commit, date))
}

// execute runs root and prints a returned error to its stderr, escaped with
// terminalSafe: an error can include a path from the command line.
func execute(root *cobra.Command) error {
	err := root.Execute()
	if err != nil {
		fmt.Fprintln(root.ErrOrStderr(), "Error:", terminalSafe(err.Error()))
	}
	return err
}
