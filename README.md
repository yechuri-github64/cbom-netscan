# cbom-netscan

[![Release](https://img.shields.io/github/v/release/yechuri-github64/cbom-netscan)](https://github.com/yechuri-github64/cbom-netscan/releases)
[![CI](https://github.com/yechuri-github64/cbom-netscan/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/yechuri-github64/cbom-netscan/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/yechuri-github64/cbom-netscan/badge)](https://scorecard.dev/viewer/?uri=github.com/yechuri-github64/cbom-netscan)
[![Go Reference](https://pkg.go.dev/badge/github.com/yechuri-github64/cbom-netscan.svg)](https://pkg.go.dev/github.com/yechuri-github64/cbom-netscan)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

**Which of your firewall's VPN tunnels and services could a future quantum
computer break, using traffic recorded today?** cbom-netscan answers that
from a configuration backup, on your own machine. It reads FortiGate backups
and, as a beta, the configuration of Palo Alto Networks firewalls (PAN-OS).

```sh
cbom-netscan check fw01.conf    # writes fw01-report.html
```

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/report-dark.png">
  <img src="docs/images/report-light.png" alt="The report for an example branch firewall: 5 of 12 protocols can use post-quantum key exchange and 2 require it, followed by a table of its VPN tunnels with a verdict for each">
</picture>

For every IPsec tunnel, SSL VPN and admin service, the report says:

1. **What you have:** its key exchange, authentication and config lines, and
   whether the key exchange is post-quantum, hybrid or classical only.
2. **What is weak today:** tunnels without encryption, IKEv1 and its
   aggressive mode, RC4, DES, 3DES, MD5, SHA-1, small Diffie-Hellman groups
   and RSA keys, TLS 1.0 and 1.1. A separate list shows the keys that agencies
   such as the NSA, the BSI and CERT-In advise to lengthen as a precaution, for
   example Diffie-Hellman groups 14 and 19.
3. **What to change:** the setting, the commands for your firewall's version,
   and what the other end must support.

Every verdict quotes its source, such as a NIST standard or an RFC.

> It only reads the file you give it. It never connects to anything, your
> firewall included, and never puts a pre-shared key, password or private
> key in its output.

## Quick start

1. **Get the program.** Download the archive for Linux, macOS or Windows from
   the [releases page](https://github.com/yechuri-github64/cbom-netscan/releases)
   and unpack it. It is one file, with nothing to install.
2. **Get a backup.**
   - **FortiGate:** click your user name, then **Configuration > Backup**.
     Choose the FortiOS format, without encryption. Masked passwords are fine.
   - **Palo Alto Networks (beta):** go to **Device > Setup > Operations** and
     choose **Export named configuration snapshot**. If Panorama manages the
     firewall, [use the CLI instead](docs/usage.md#panos).
3. **Check it.** Run `cbom-netscan check` on the file and open the report in
   your browser. No browser on that machine? Add `--text` to read it in the
   terminal.

No backup at hand? Try the example in the archive,
[docs/example/branch-fw01.conf](docs/example/branch-fw01.conf).

The report lists your firewall's weak spots. Keep it as private as the
backup.

## Why now

An attacker can record VPN traffic today and decrypt it once a large quantum
computer exists. Moving a tunnel takes time, because both ends must change
together. The Post-Quantum Cryptography Alliance's
[migration guide](https://pqca.org/blog/2026/post-quantum-cryptography-migration-explained-and-how-pqca-helps/)
starts with an inventory: "You can’t migrate what you can’t find." This tool
makes that inventory for a firewall, then suggests the next step.

## More commands

| Command | What it does |
|---|---|
| `check` | a backup to a report for your browser or terminal, in one step |
| `fortios` | a FortiGate backup to an inventory (CBOM) in [CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/) |
| `panos` | the same for the configuration of a Palo Alto Networks firewall (beta) |
| `assess` | a CBOM to a report: Markdown, HTML, text or JSON |
| `diff` | what changed between two CBOMs of one device |
| `fleet` | one table for many devices |

The [usage guide](docs/usage.md) has every option.

## Limitations

- FortiOS and, as a beta, PAN-OS. No other vendors yet.
- PAN-OS support follows the documentation. Its results have not been compared
  with a running firewall yet.
- FortiOS default settings are known for most releases from 7.0.14 to 8.0.3;
  others are reported as unknown.
- It shows what the configuration allows, not what a peer negotiates.
- Some sections are not read yet, such as SSL inspection profiles. The report
  names those it finds.
- It is an inventory with advice, not a compliance certification.

The [full list](docs/usage.md#limitations) has the details.

## Install

Releases are signed. [docs/install.md](docs/install.md) shows how to verify
one, has the [steps for Windows](docs/install.md#on-windows), and shows how to
[run it with no network](docs/install.md#run-it-with-no-network). With Go 1.26
or later:

```sh
go install github.com/yechuri-github64/cbom-netscan/cmd/cbom-netscan@latest
```

## Documentation and feedback

- [How each verdict is decided](docs/verdicts.md), on one page
- [Mapping to CERT-In's CBOM elements](MAPPING.md) and CycloneDX
- Research and sources for [FortiOS](docs/fortios-parser-research.md) and
  [PAN-OS](docs/panos-parser-research.md)
- [Changelog](CHANGELOG.md), [contributing](CONTRIBUTING.md),
  [security](SECURITY.md)

Is a verdict wrong, or something missing? Use the
[feedback form](https://github.com/yechuri-github64/cbom-netscan/issues/new?template=feedback.yml).
**Never post a real configuration backup**, even redacted.

## License

Apache-2.0 ([LICENSE](LICENSE)); test fixtures are CC0-1.0. FortiOS,
FortiGate and Fortinet are trademarks of Fortinet, Inc. PAN-OS, Panorama,
GlobalProtect and Palo Alto Networks are trademarks of Palo Alto Networks, Inc.
cbom-netscan is not affiliated with or endorsed by either company.
