# cbom-netscan

[![Release](https://img.shields.io/github/v/release/yechuri-github64/cbom-netscan)](https://github.com/yechuri-github64/cbom-netscan/releases)
[![CI](https://github.com/yechuri-github64/cbom-netscan/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/yechuri-github64/cbom-netscan/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/yechuri-github64/cbom-netscan/badge)](https://scorecard.dev/viewer/?uri=github.com/yechuri-github64/cbom-netscan)
[![Go Reference](https://pkg.go.dev/badge/github.com/yechuri-github64/cbom-netscan.svg)](https://pkg.go.dev/github.com/yechuri-github64/cbom-netscan)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

**Which of your FortiGate's VPN tunnels and services could a future quantum
computer break, using traffic recorded today?** cbom-netscan answers that
from the configuration backup, on your own machine.

It turns a FortiOS configuration backup into a
[CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/) Cryptography Bill of
Materials (CBOM): the protocols, algorithms, certificates, and keys the
device is configured to use, with the config line each one comes from.
Then it assesses the CBOM: for every IPsec tunnel, SSL VPN and admin
service, whether the key exchange is post-quantum (ML-KEM), hybrid or
classical only, and whether authentication is post-quantum, each verdict
with its source (FIPS 203 and 204, the RFCs). It also flags classical
weaknesses such as 3DES, SHA-1 and TLS 1.0, and maps the CBOM to CERT-In's
CBOM minimum elements (Table 9).

> **Status: 0.x, FortiOS only.** It only reads the files you give it: it
> never scans or connects to anything, and keeps no secrets in its output.
> It reports what the configuration allows, not what a peer negotiates.
> See [what it does not do](#limitations).

## Quick start

With Go 1.26 or later (or a [release binary](#install)), on a synthetic
backup that ships with the repository:

```sh
go install github.com/yechuri-github64/cbom-netscan/cmd/cbom-netscan@latest
git clone --depth 1 https://github.com/yechuri-github64/cbom-netscan.git && cd cbom-netscan
cbom-netscan fortios pkg/fortios/extract/sslvpn/testdata/certs-sslvpn-7.6.conf -o demo.cdx.json
cbom-netscan assess demo.cdx.json -o report.md
```

`demo.cdx.json` is the CBOM and `report.md` the assessment; an excerpt
follows below. The three warnings on stderr are expected: the sample has an
expired certificate, a broken one, and a tunnel naming a built-in
certificate on purpose. For your own FortiGate, run the last two commands
on its configuration backup.

## What you get

```sh
cbom-netscan fortios backup.conf -o backup.cdx.json   # the inventory (CBOM)
cbom-netscan assess backup.cdx.json -o report.md      # the assessment
```

An excerpt of the report for one of the synthetic test backups
(`pkg/fortios/extract/sslvpn/testdata/certs-sslvpn-7.6.conf`):

> **3 of 7 protocols can use post-quantum key exchange; 1 requires it.**
>
> | Protocol | Key exchange | Verdict | NIST category | Authentication | Config lines |
> |---|---|---|---|---|---|
> | FortiOS IPsec phase1-interface dc-sig | ECP-384, then ML-KEM-768 | Hybrid (note 1) | 3 | Classical. This device: Classical: RSA-2048, ECDSA-SHA384, ECDSA-P384 (FortiOS certificate local vpn-rsa). Peer: Unknown: the peer's certificate is not in the configuration | 132–137; defaults (7.6) |
> | FortiOS SSL VPN TLS 1.3 | X25519MLKEM768, SecP384r1MLKEM1024, ML-KEM-768, X25519, ECP-384, FFDHE-4096 | Post-quantum optional (note 2) | 3 if chosen | Classical: ECDSA-P256, ECDSA-SHA384, ECDSA-P384 (FortiOS certificate local gw-ecdsa) | 151–157 |
> | FortiOS IPsec phase1-interface partner-sig | ECP-521 | Classical only | — | Unknown. This device: Unknown: the certificate "Fortinet_Factory" it names (line 146) is not in the backup. Peer: Unknown: the peer's certificate is not in the configuration (note 4) | 142–146; defaults (7.6) |

The full report has all 7 protocols, the notes, the result of the
`classical` rules (TLS 1.0 and 1.1, DTLS 1.0, 3DES, finite-field
Diffie-Hellman groups and RSA or DSA keys below 2048 bits, SHA-1; none of
them match in this backup, and a match comes with its config line), the
quoted source of every rule, a "What to change" section, and a coverage
section. "What to change" gives, for what the report finds, the FortiOS
setting to change with the commands for the device's firmware, what else
must support the change, and its sources, classical weaknesses first; what
no sourced change covers is listed with the reason. The coverage section
names the device and
firmware the backup comes from, the configuration sections that were read,
and any that hold cryptography this version does not read yet, which the
report also names near the top. Everything runs on your
machine, [with no network](#run-it-with-no-network). How each verdict is
decided is on one page: [docs/verdicts.md](docs/verdicts.md).

## What it reports

From a FortiOS standard configuration backup (the text file that starts with
`#config-version=`):

- **Admin HTTPS and SSH**: TLS versions and cipher suites, SSH key exchange,
  ciphers, MACs, and host-key algorithms (`config system global`,
  `config system ssh-config`).
- **IPsec VPN**: IKE version, proposals, DH groups, post-quantum additional
  key exchanges (ML-KEM and others), authentication by PSK or certificate,
  phase2 proposals (`config vpn ipsec phase1/phase2` and the `-interface`
  variants).
- **Certificates**: key and signature algorithms (including ML-DSA,
  SLH-DSA and RSA-PSS keys), validity, expiry, and the CA/Browser Forum validity limit
  as information (`config vpn certificate local/ca/remote`,
  `config certificate …`). A certificate Go's `crypto/x509` refuses only
  for its curve (brainpool, secp256k1) or a negative serial number is read
  leniently and keeps its details.
- **SSL VPN / Agentless VPN**: TLS versions, cipher suites, TLS groups
  including post-quantum hybrids such as X25519MLKEM768, and the server
  certificate (`config vpn ssl settings`).

Each algorithm is one component referenced by every protocol that uses it,
with `nistQuantumSecurityLevel` set (0 for RSA, ECDH, ECDSA, …), so
quantum-vulnerable crypto is easy to find. Every value says whether it was
configured, is the documented default for that firmware, or is unknown.
Multi-VDOM backups are supported.

**Secrets never reach the output.** Pre-shared keys, `ENC` values, passwords,
and private keys are reported as present (and in which form), never by
value, and warnings never quote them. Encrypted backups are refused, not
decrypted.

[MAPPING.md](MAPPING.md) maps every field to CERT-In's CBOM minimum elements
(Table 9) and CycloneDX 1.6: 21 of the 30 elements fully and 5 partially from
a backup alone.

**The output is an inventory, not a compliance certification.** It records
what a configuration backup says; it does not certify conformance with
CERT-In's guidelines, the CA/Browser Forum Baseline Requirements, or any
other standard, and it does not show what a device negotiates at run time.

## Install

Requires nothing at run time; one static binary.

**From a release** (Linux, macOS, Windows; amd64 and arm64): download the
archive for your platform and `checksums.txt` from the
[releases page](https://github.com/yechuri-github64/cbom-netscan/releases).
Every release is signed and has an SBOM and build provenance for each
archive; [docs/install.md](docs/install.md) shows how to check them before
you run anything, and has the [steps for Windows](docs/install.md#on-windows).

**With Go 1.26 or later:**

```sh
go install github.com/yechuri-github64/cbom-netscan/cmd/cbom-netscan@latest
```

(`cbom-netscan version`, or `cbom-netscan --version`, then reports the
module version, for example `0.7.0`, as release binaries do.)

**From source:**

```sh
git clone https://github.com/yechuri-github64/cbom-netscan.git
cd cbom-netscan && go build -o cbom-netscan ./cmd/cbom-netscan
```

## Run it with no network

cbom-netscan only reads the files you give it: it opens no network
connection, and sends nothing anywhere. You don't have to take that on
trust. Run the Linux binary in a container that has no network, with the
backup mounted read-only:

```sh
mkdir -p out
docker run --rm --network none --read-only --user "$(id -u):$(id -g)" \
  -v "$PWD:/work:ro" -v "$PWD/out:/out" -w /work \
  debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e \
  ./cbom-netscan fortios backup.conf -o /out/backup.cdx.json
```

The image is Debian 12 slim, pinned by digest; any Linux image works, since
the binary is static. Every CI run also builds the binary as a release is
built, runs every subcommand on all test backups and golden CBOMs under
`strace`, and fails on any network system call
(`.github/scripts/no-network.sh`). The binary does contain Go's `net`
package, because `crypto/x509` imports it; the check shows that nothing
calls it on those inputs. More options are in [docs/install.md](docs/install.md#run-it-with-no-network).

## Try it

The repository has synthetic FortiOS backups (made-up configs and test
certificates, CC0) to try it on. With `cbom-netscan` and
[jq](https://jqlang.org) on your `PATH`:

```sh
git clone --depth 1 https://github.com/yechuri-github64/cbom-netscan.git && cd cbom-netscan
cbom-netscan fortios pkg/fortios/extract/sslvpn/testdata/certs-sslvpn-7.6.conf -o demo.cdx.json
jq -r '.components[] | select(.cryptoProperties.assetType == "protocol") | .name' demo.cdx.json
```

Output (the fixture has an expired certificate, a broken one, and a tunnel
naming a built-in certificate on purpose, so it warns on stderr):

```text
certs-sslvpn-7.6.conf:52: warning: FortiOS certificate local old-expired expired on 2024-12-31 [cert-expired]
certs-sslvpn-7.6.conf:89: warning: FortiOS certificate local broken: X.509 parse failed; reported without certificate details [cert-unparseable]
certs-sslvpn-7.6.conf:146: warning: FortiOS IPsec phase1-interface partner-sig: certificate "Fortinet_Factory" is not among the local certificates it can use (it may be built in) [unknown-certificate]
FortiOS IPsec phase1-interface dc-sig
FortiOS IPsec phase1-interface partner-sig
FortiOS SSL VPN TLS 1.2
FortiOS SSL VPN TLS 1.3
FortiOS admin HTTPS TLS 1.2
FortiOS admin HTTPS TLS 1.3
FortiOS admin SSH
```

`demo.cdx.json` holds 58 components (7 protocols, 34 algorithms,
7 certificates, 10 keys). A closer look at the SSL VPN's TLS 1.3, with its
references resolved to names:

```sh
jq '(.components | map({(.["bom-ref"]): .name}) | add) as $n
  | .components[] | select(.name == "FortiOS SSL VPN TLS 1.3")
  | {name, version: .cryptoProperties.protocolProperties.version,
     cipherSuites: [.cryptoProperties.protocolProperties.cipherSuites[].name],
     references: [.cryptoProperties.protocolProperties.cryptoRefArray[] | $n[.]]}' demo.cdx.json
```

```json
{
  "name": "FortiOS SSL VPN TLS 1.3",
  "version": "1.3",
  "cipherSuites": [
    "TLS-AES-256-GCM-SHA384",
    "TLS-CHACHA20-POLY1305-SHA256"
  ],
  "references": [
    "X25519MLKEM768",
    "ML-KEM-768",
    "X25519",
    "SecP384r1MLKEM1024",
    "ML-KEM-1024",
    "ECP-384",
    "FFDHE-4096",
    "FortiOS certificate local gw-ecdsa"
  ]
}
```

The hybrid groups appear as combiners together with their ML-KEM and
classical parts, and the TLS 1.2 component lists only the classical groups,
since the post-quantum groups are defined for TLS 1.3 only.

## Usage

```text
cbom-netscan fortios <backup.conf | -> [flags]

  -o, --output string   write the CBOM to this file instead of stdout
                        (- means stdout)
      --force           overwrite the output file if it already exists
      --reproducible    derive serialNumber from the input and tool version;
                        timestamp from SOURCE_DATE_EPOCH or omitted
      --max-size int    refuse backups larger than this many MiB (default 256)
      --max-components int   refuse backups that need more CBOM components
                             than this (default 100000)
      --max-evidence int     refuse backups that need more evidence
                             occurrences and warnings than this (default 500000)
      --no-header       also read CLI output without the #config-version=
                        header, such as show full-configuration
```

The last three are memory limits: a backup is untrusted input, and a small
one can describe a huge inventory. The defaults keep peak memory around
2 GB (up to about 2.2 GB in our measurements; it varies between runs),
enough for about 33,000 IPsec tunnels with phase2 and a
pre-shared key, which covers Fortinet's documented maximum of 20,000
policy-based tunnels on FortiGate 1800F-class models (interface-mode
tunnels have no fixed maximum in Fortinet's table). A backup over a limit
is refused with an error naming it, and no CBOM is written; raise the limit
for a genuine larger backup (Fortinet's 3000F-class maximum of 40,000
policy-based tunnels needs about 2.3 GB). The measurements are in
[SECURITY.md](SECURITY.md#resource-limits).

Warnings go to stderr as `file:line: warning: message [code]`; the codes are
listed in [MAPPING.md §5](MAPPING.md#5-warnings). Warnings do not change the
exit status; it is non-zero when the backup cannot be read or parsed, has no
configuration (a header-only file gives no CBOM rather than one made only of
firmware defaults), the CBOM cannot be written, or an option is invalid.

With `--reproducible`, two runs on the same backup give byte-identical output:
the serial number is derived from the backup and the tool version, and the
timestamp and certificate-expiry reference time come from
`SOURCE_DATE_EPOCH` (without it, expiry is recorded as "not evaluated").

**CLI output instead of a backup.** `--no-header` also reads FortiOS CLI
output that lacks the `#config-version=` header, such as that of
`show full-configuration` with paging off, where every setting is
explicit. The model and firmware version are then unknown, so no defaults
table applies: a setting missing from the output is reported as unknown,
and a `no-header` warning says so. The first non-blank line must open a
config block; blank lines and comment lines (`#` or `!`) before it, as
Oxidized and RANCID write them, are skipped, but a prompt or command line, or a PuTTY
log header, is refused with a message saying so: remove it. Comment lines
before a `#config-version=` header are skipped too, with or without
`--no-header`, so the model and firmware version are kept. A pager line
(`--More--`) or a prompt inside the output stops the parse at its line:
turn paging off first (`config system console`, `set output standard`), or
save the output to a file over SSH. Save the file as UTF-8; Windows
PowerShell's `>` writes UTF-16, which is refused (use
`Out-File -Encoding utf8`).

Evidence records the backup's file name only, never its full path. With `-`
as the backup, it is read from standard input (the same `--max-size`
applies) and named `stdin`. `-o -` writes to stdout; `-o ""` is an error.

### Treat the CBOM as confidential

A CBOM holds no secret values, but it is still confidential infrastructure
data: it names the device's VPN tunnels and certificates, gives certificate
subjects and issuers, and shows exactly which weak or quantum-vulnerable
algorithms are enabled where, which is a map for an attacker. Store and
share it like the device's configuration, not like public documentation.
Files written with `-o` are created with mode `0600` (owner only). Output
written to stdout is not protected that way: a shell redirection such as
`> fw.cdx.json` creates the file with your umask's permissions (often
world-readable), so use `-o` when writing a file. With
`--force`, the new CBOM is written to a temporary file in the same directory
and renamed over the old one. On Linux and macOS the replacement is atomic
(and the directory is synced so it survives a crash); on Windows, where a
rename over an existing file is not guaranteed atomic, it is best-effort.
On every platform a failed write leaves the old file intact, and a symlink
at the output path is replaced rather than followed.

### Assess a CBOM

```text
cbom-netscan assess <cbom.json | -> [flags]

  -r, --rule-set strings   rule sets to apply, comma-separated (default pqc,classical)
  -f, --format string      report format: markdown or json (default markdown)
  -o, --output string      write the report to this file instead of stdout
      --force              overwrite the output file if it already exists
      --reproducible       take the assessment time from SOURCE_DATE_EPOCH, or omit it
      --max-size int       refuse CBOMs larger than this many MiB (default 256)
      --list-rule-sets     print the built-in rule sets and exit
```

`assess` reads a CycloneDX 1.6 CBOM and checks it against built-in rule
sets, then writes a Markdown report for auditors or a JSON report for tools:

```sh
cbom-netscan fortios fw01.conf -o fw01.cdx.json
cbom-netscan assess fw01.cdx.json -o fw01-assessment.md
cbom-netscan fortios fw01.conf | cbom-netscan assess -f json -   # in one pipe
```

Two rule sets are built in, and both apply by default:

- `pqc` gives each protocol (IPsec phase 1 and 2, TLS version, SSH) a key
  exchange verdict (post-quantum, hybrid, post-quantum but not
  NIST-standardised, classical with a required post-quantum preshared key,
  post-quantum optional, classical only, or unknown) with its NIST
  category, and an authentication verdict. Key exchange comes first: it
  decides whether traffic recorded today can be decrypted once a quantum
  computer exists. Only ML-KEM, ML-DSA and SLH-DSA (FIPS 203, 204 and
  205) count as NIST post-quantum; pre-hash ML-DSA and the stateful
  hash-based LMS and XMSS (SP 800-208) are not counted yet. Other
  post-quantum KEMs, such as sntrup761 or FrodoKEM, are
  named in a note, and
  give their own verdict when every option has one. A phase 2 takes
  its phase 1's verdict: in IKEv2 its first child SA's keys come from the
  IKE SA alone, and IKEv1 has no post-quantum key exchange. When the CBOM
  does not say which options a peer can choose, or contradicts itself, the
  verdict is unknown, never a guess.
- `classical` flags TLS 1.0 and 1.1, DTLS 1.0, 3DES, finite-field
  Diffie-Hellman groups and RSA or DSA keys below 2048 bits, and SHA-1 in
  signatures (disallowed) or in HMAC, PRFs and key exchange (deprecated).

Every rule, verdict and note cites its source with a verbatim quote and the
date it was checked.

Rule sets are data files with a version and a date; every report names them
and their SHA-256, so an assessment can be repeated. The report describes the
configuration, not what a peer negotiates, and it is not a compliance
verdict. The exit status is zero whenever the report is written, whatever it
finds. The report is as confidential as the CBOM: `-o` writes it with mode
`0600`. Two examples are under
[pkg/assess/testdata/golden/](pkg/assess/testdata/golden/), and the design is
in [docs/proposals/assess.md](docs/proposals/assess.md).

### Compare two CBOMs

Regulators ask for progress, not snapshots. `diff` compares two CBOMs of
the same device, for example from two quarters:

```sh
cbom-netscan diff fw01-2026q4.cdx.json fw01-2027q1.cdx.json -o fw01-changes.md
cbom-netscan diff -f json old.cdx.json new.cdx.json | jq '.verdictChanges'
```

It shows the post-quantum summary before and after, the protocols whose
`pqc` results changed ("Post-quantum optional → Hybrid", but also a new
note, PPK or category with the same verdict), and the components added,
removed and changed, field by field, a certificate's validity included.
Components are matched by bom-ref, which cbom-netscan derives from type and
name since 0.3.0, so a renamed component shows as removed and added;
configuration line numbers are not compared. It warns when the new CBOM is
older than the old one, when the CBOMs come from different tool versions,
or when they share no component. An example is
[pkg/assess/testdata/golden/diff.md](pkg/assess/testdata/golden/diff.md).
### Summarise a fleet

Nobody audits one firewall. `fleet` applies the `pqc` rule set to many
CBOMs, usually one per device, and writes one table with a row per
protocol: device, protocol, scope (VDOM), key exchange and authentication
verdicts, notes, firmware facts and configuration lines, with totals by protocol type and
verdict ("6 IPsec phase 1s: 1 hybrid, 5 classical only").

```sh
for f in backups/*.conf; do
  cbom-netscan fortios "$f" -o "cboms/$(basename "$f" .conf).cdx.json"
done
cbom-netscan fleet cboms/ -o fleet.md            # Markdown, for reading
cbom-netscan fleet -f csv cboms/ -o fleet.csv    # CSV, for spreadsheets
```

A directory stands for the `*.cdx.json` files directly in it, and the
device column shows each CBOM's path, so name the CBOMs after the devices.
Every device appears: one that cannot be read, or has no protocol, gets its
own row and makes the exit status non-zero or a warning; the others are
still summarised. Rows come worst first. In the CSV, every field is quoted,
unprintable characters are escaped, and a field a spreadsheet could run as
a formula gets a leading apostrophe; `nist_category` is filled only where
every option has that category (Post-quantum, Hybrid), and
`nist_category_offered` gives the category of optional post-quantum
options, so a filter on the first does not count optional protection.
`firmware_facts` names the facts a verdict rests on, from the table in
`fact_table`. An example is
[pkg/assess/testdata/golden/fleet.md](pkg/assess/testdata/golden/fleet.md).

## Limitations

- FortiOS configuration backups only; no other vendors yet.
- It reads the configuration and never scans a live device, so it shows
  what a device allows, not what a peer negotiates: a tunnel that offers
  post-quantum options can still end up classical with a peer that lacks
  them (the report says "Post-quantum optional").
- Not a compliance certification: the CBOM describes the configuration, and
  the CERT-In and CA/Browser Forum fields in it are information for a
  reviewer, not a verdict.
- TLS 1.2 cipher suites are not derivable from a backup and are reported as
  unknown; a scan with another tool, such as testssl.sh, is needed for those.
- Firmware defaults are known for FortiOS 7.0.14–7.0.19, 7.2.8–7.2.14,
  7.4.4–7.4.14, 7.6.0–7.6.9, and 8.0.0–8.0.3.
  For other versions, settings left at their default are reported as unknown.
- Some sections are not inventoried yet (for example SSL inspection
  profiles, SSH local keys, manual-key IPsec); the CBOM lists them and warns.
- Only the first certificate of a chain is inventoried.
- Backups that need more than 100,000 components or 500,000 evidence
  occurrences are refused unless the limits are raised (memory, see above).
- CycloneDX 1.6 output only.

The full list, with the reasons and accepted risks, is in
[MAPPING.md §7](MAPPING.md#7-known-limitations-and-accepted-risks); open
design questions are in [§8](MAPPING.md#8-open-decisions).

## Documentation

- [MAPPING.md](MAPPING.md): CERT-In Table 9 → CycloneDX 1.6 mapping, every
  output property and warning, design decisions, limitations.
- [docs/fortios-parser-research.md](docs/fortios-parser-research.md): the
  FortiOS fields, defaults, and versions the parser is built on, with
  sources.
- [docs/verdicts.md](docs/verdicts.md): the whole logic of the `pqc`
  verdicts on one page, for review by people who know IKE, TLS and SSH.
- [docs/samples/assessment-sample.md](docs/samples/assessment-sample.md):
  the hand-written sample used for the practitioner sessions, made before
  `assess` existed; what `assess` reports for the same fixtures is in
  [pkg/assess/testdata/golden/](pkg/assess/testdata/golden/).
  Feedback is welcome through the
  [practitioner feedback form](https://github.com/yechuri-github64/cbom-netscan/issues/new?template=feedback.yml).
- [docs/samples/certin-table9-sample.md](docs/samples/certin-table9-sample.md):
  a hand-made CERT-In Table 9 filled from one test backup's CBOM, for the
  practitioner sessions to tell whether auditors would submit such a
  table; no command writes it yet (#38).
- [CHANGELOG.md](CHANGELOG.md), [CONTRIBUTING.md](CONTRIBUTING.md),
  [SECURITY.md](SECURITY.md).

**Never post a real configuration backup** in an issue, even redacted. Use or
adapt the synthetic fixtures under `pkg/**/testdata/` instead.

## License

Apache-2.0 ([LICENSE](LICENSE)). Test fixtures are CC0-1.0. The repository is
[REUSE](https://reuse.software) compliant.

FortiOS, FortiGate, and Fortinet are trademarks of Fortinet, Inc.
cbom-netscan is not affiliated with or endorsed by Fortinet.
