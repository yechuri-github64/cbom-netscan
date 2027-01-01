# Usage guide

Every command of cbom-netscan, with its options. To start, see the
[quick start](../README.md#quick-start); to install and verify a release, see
[install.md](install.md).

| Command | What it does |
|---|---|
| [`check`](#check) | a firewall's backup to a report for your browser, in one step |
| [`fortios`](#fortios) | a FortiGate backup to an inventory of its cryptography (a CBOM) |
| [`panos`](#panos) | the configuration of a Palo Alto Networks firewall to a CBOM (beta) |
| [`assess`](#assess) | a CBOM to a report: Markdown, HTML or JSON |
| [`diff`](#diff) | what changed between two CBOMs of one device |
| [`fleet`](#fleet) | one table for the CBOMs of many devices |

A CBOM (Cryptography Bill of Materials) is a list of the protocols,
algorithms, certificates and keys a device is configured to use, here in the
[CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/) format, with the config
line each one comes from. No command connects to anything:
[run it with no network](install.md#run-it-with-no-network) to make sure.

## What it reads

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

From the configuration of a Palo Alto Networks firewall (PAN-OS, a beta), the
XML file that it exports:

- **IKE gateways and IPsec tunnels**: IKE version, ciphers, hashes and DH
  groups of the crypto profiles they use, additional key exchanges (ML-KEM,
  Kyber and others) and post-quantum preshared keys, and authentication by
  preshared key or certificate.
- **TLS**: versions, key exchange, post-quantum groups and the certificate of
  the web interface, of GlobalProtect portals and gateways, and of the
  Authentication Portal.
- **SSH** to the firewall, and **certificates**, as above.

Each algorithm is one component referenced by every protocol that uses it,
with `nistQuantumSecurityLevel` set (0 for RSA, ECDH, ECDSA, …), so
quantum-vulnerable crypto is easy to find. Every value says whether it was
configured, is the documented default for that firmware, or is unknown.
Backups with several VDOMs or virtual systems are supported.

**Secrets never reach the output.** Pre-shared keys, `ENC` values, passwords,
and private keys are reported as present (and in which form), never by
value, and warnings never quote them. Encrypted backups are refused, not
decrypted.

[MAPPING.md](../MAPPING.md) maps every field to CERT-In's CBOM minimum elements
(Table 9) and CycloneDX 1.6: 21 of the 30 elements fully and 5 partially from
a backup alone.

**The output is an inventory, not a compliance certification.** It records
what a configuration backup says; it does not certify conformance with
CERT-In's guidelines, the CA/Browser Forum Baseline Requirements, or any
other standard, and it does not show what a device negotiates at run time.

## check

```text
cbom-netscan check <backup | -> [flags]

  -o, --output string   write the report to this file (- means stdout; default:
                        named after the backup, in the current folder)
      --text            print the report as text for a terminal instead of
                        writing a page
      --force           overwrite the output file if it already exists
      --no-header, --max-size, --max-components, --max-evidence
                        as for fortios, below
```

`check` is `fortios` or [`panos`](#panos), and `assess`, in one step; it sees
which maker's firewall the file is from. `check fw01.conf` writes
`fw01-report.html` to the current folder, with mode `0600`, and prints the
result in a few lines. It refuses to overwrite a file unless you add
`--force`. The exit status is zero when the report is written, whatever it
finds; what could not be read is warned about on stderr and listed in the
report.

The page is one file with no script. It loads nothing, and a
Content-Security-Policy in it tells the browser so. It works offline, on a
phone and in dark mode, and prints to paper or PDF; the long lists of sources
print only when they are open. [branch-fw01-report.html](example/branch-fw01-report.html)
is the page for the example backup
[branch-fw01.conf](example/branch-fw01.conf): download it and open it in a
browser.

Without a browser, for example over SSH, add `--text`:

```sh
cbom-netscan check fw01.conf --text | less      # read it here
cbom-netscan check fw01.conf --text -o fw01.txt # or keep it as a file
```

The text has the same verdicts, weak settings, precautions and suggested
changes as the page, and leaves out the sources, each protocol's
authentication and what is not judged. It is 80 characters wide, has no
colors, and no file is written unless `-o` names one.
[branch-fw01-report.txt](example/branch-fw01-report.txt) is the text for the
same backup. Or copy the page to a computer that has a browser: it needs no
other file.

To keep the CBOM too, or to get the report as Markdown or JSON, use the two
steps:

```sh
cbom-netscan fortios fw01.conf -o fw01.cdx.json
cbom-netscan assess fw01.cdx.json -o fw01.md
```

## fortios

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

The three `--max-` options are memory limits: a backup is untrusted input, and a small
one can describe a huge inventory. The defaults keep peak memory around
3 GB (it varies between runs), enough for about 33,000 IPsec tunnels with a
pre-shared key, which covers Fortinet's documented maximum of 20,000
policy-based tunnels on FortiGate 1800F-class models (interface-mode
tunnels have no fixed maximum in Fortinet's table). A backup over a limit
is refused with an error naming it, and no CBOM is written; raise the limit
for a genuine larger backup (Fortinet's 3000F-class maximum of 40,000
policy-based tunnels needs about 2.3 GB). The measurements are in
[SECURITY.md](../SECURITY.md#resource-limits).

Warnings go to stderr as `file:line: warning: message [code]`; the codes are
listed in [MAPPING.md §5](../MAPPING.md#5-warnings). Warnings do not change the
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

### Look inside a CBOM

The repository has synthetic FortiOS backups (CC0) to try it on. With
`cbom-netscan` and [jq](https://jqlang.org) on your `PATH`:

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

## panos

```text
cbom-netscan panos <config.xml | -> [flags]

  -o, --output, --force, --reproducible, --max-size, --max-components,
  --max-evidence
                        as for fortios, above
```

`panos` does for a Palo Alto Networks firewall what `fortios` does for a
FortiGate. **It is a beta:** it follows the documentation and was tested with
published configuration files, but its results have not been compared with a
running firewall yet. If you find something wrong or missing, please use the
[feedback form](https://github.com/yechuri-github64/cbom-netscan/issues/new?template=feedback.yml),
without attaching a configuration.

It reads the configuration as XML:

- In the web interface, go to **Device > Setup > Operations** and choose
  **Export named configuration snapshot**.
- If a Panorama server manages the firewall, that file lacks the settings that
  Panorama pushes. Use the output of the CLI command `show config merged`
  instead, without the prompt and the command line before it.

When Panorama or Strata Cloud Manager manages the firewall and the file has no
settings from there, there is a warning, and the report starts by saying that it
may be incomplete. Tunnels can be missing then, and what the web interface, SSH
and the Authentication Portal offer is unknown unless the file names their
profile.

```sh
cbom-netscan panos running-config.xml -o pa01.cdx.json
cbom-netscan check running-config.xml            # or straight to the report
```

Set commands, a device state bundle and the configuration of a Panorama server
are refused, with a message that says what to use instead.

PAN-OS keeps algorithms in profiles. The CBOM shows them on the gateways,
tunnels and services that use a profile, and leaves out profiles that nothing
uses, and whatever is switched off. When a setting is not in the file, its
default is only used if Palo Alto Networks documents it; otherwise it is
reported as unknown. [MAPPING.md §10](../MAPPING.md#10-pan-os-beta) has the
details, the warnings, and what is not read yet.

## assess

```text
cbom-netscan assess <cbom.json | -> [flags]

  -r, --rule-set strings   rule sets to apply, comma-separated
                           (default pqc,classical,precaution)
  -f, --format string      report format: markdown, html, text or json (default markdown)
  -o, --output string      write the report to this file instead of stdout
      --force              overwrite the output file if it already exists
      --reproducible       take the assessment time from SOURCE_DATE_EPOCH, or omit it
      --max-size int       refuse CBOMs larger than this many MiB (default 256)
      --list-rule-sets     print the built-in rule sets and exit
```

`assess` reads a CycloneDX 1.6 CBOM and checks it against built-in rule
sets, then writes a report: Markdown for auditors, HTML for a browser, text
for a terminal, or JSON for tools:

```sh
cbom-netscan fortios fw01.conf -o fw01.cdx.json
cbom-netscan assess fw01.cdx.json -o fw01-assessment.md
cbom-netscan fortios fw01.conf | cbom-netscan assess -f json -   # in one pipe
```

Three rule sets are built in, and all apply by default:

- `pqc` gives each protocol (IPsec phase 1 and 2, TLS version, SSH) a key
  exchange verdict (post-quantum, hybrid, post-quantum but not
  NIST-standardised, classical with a required post-quantum preshared key,
  post-quantum optional, classical only, encryption optional, not encrypted, or
  unknown) with its NIST category, and an authentication verdict. Key exchange
  comes first: it decides whether traffic recorded today can be decrypted once a
  quantum computer exists. Only ML-KEM, ML-DSA and SLH-DSA (FIPS 203, 204 and
  205) count as NIST post-quantum; pre-hash ML-DSA and the stateful hash-based
  LMS and XMSS (SP 800-208) are not counted yet. Other post-quantum KEMs, such as
  sntrup761 or FrodoKEM, are named in a note, and give their own verdict when
  every option has one. A phase 2 takes its phase 1's verdict: in IKEv2 its first
  child SA's keys come from the IKE SA alone, and IKEv1 has no post-quantum key
  exchange. Only a phase 2 that can send its traffic without encryption has a
  verdict of its own, "Not encrypted" or "Encryption optional": no key exchange
  protects that traffic. When the CBOM does not say which options a peer can
  choose, or contradicts itself, the verdict is unknown, never a guess.
- `classical` flags IPsec tunnels that can run without encryption: with null as
  the encryption, or with AH alone (status `unencrypted`). That is allowed for
  traffic that needs no encryption, so the report says what it found, and you
  decide. It also flags what a source no longer allows (`disallowed`):
  encryption without an integrity check, IKEv1 in aggressive mode, or in
  PAN-OS's mode auto, which accepts aggressive mode too, TLS 1.0 and 1.1, DTLS
  1.0, RC4, DES, 3DES, finite-field Diffie-Hellman groups and RSA or DSA keys
  below 2048 bits, elliptic curves below 224 bits, MD5, and SHA-1 in
  signatures. And it flags what its source says to move away from
  (`deprecated`): IKEv1, Blowfish, CAST-128, and SHA-1 in HMAC, PRFs and key
  exchange. In the HTML and text reports, all tunnels with IKEv1 are one entry,
  and so are all in aggressive mode, and all with AH alone; the Markdown and
  JSON reports have a finding for each tunnel.
- `precaution` lists keys that no practical public attack breaks, but that
  security agencies advise to replace with longer ones until post-quantum
  cryptography takes over: elliptic curves of 224 to 383 bits, such as
  Diffie-Hellman groups 19 and 31, and finite-field Diffie-Hellman groups and
  RSA keys of 2048 to 3071 bits. This is advice, not a weakness, so it has a
  section of its own. A finding names the tunnel, service or certificate that
  uses such a key by itself. The X25519 in the hybrid TLS group
  X25519MLKEM768 is therefore not one; the Diffie-Hellman group of an IPsec
  tunnel is, with or without ML-KEM. Longer keys do not stop a quantum
  computer, so post-quantum key exchange comes first. To leave these findings
  out, use `-r pqc,classical`.

Every rule, verdict and note cites its source with a verbatim quote and the
date it was checked.

Rule sets are data files with a version and a date; every report names them
and their SHA-256, so an assessment can be repeated. The report describes the
configuration, not what a peer negotiates, and it is not a compliance
verdict. The exit status is zero whenever the report is written, whatever it
finds. The report is as confidential as the CBOM: `-o` writes it with mode
`0600`. Two examples are under
[pkg/assess/testdata/golden/](../pkg/assess/testdata/golden/), and the design is
in [proposals/assess.md](proposals/assess.md).

The report's "What to change" section gives, for what it finds, the setting to
change with the commands for the device's firmware, the tunnels, services and
certificates to change with their configuration lines, what else must support
the change, and its sources. The changes come in this order:

1. **Exposed now:** what is weak today and no longer allowed, such as IKEv1
   aggressive mode with a preshared key, RC4, DES, 3DES, Diffie-Hellman groups
   1, 2 and 5, and TLS 1.0, and tunnels without encryption.
2. **Post-quantum key exchange:** what keeps traffic recorded today safe from
   a quantum computer. Moving a tunnel from IKEv1 to IKEv2 is part of it.
3. **Outdated:** what the standards have given up, or soon will, although no
   practical attack on it is known, such as MD5 and SHA-1 in HMAC, and IKEv1
   aggressive mode with certificates, which only shows who the two ends are.
4. **As a precaution:** longer keys, for what the rule set `precaution` lists.

What no sourced change covers is listed with the reason.

For an IPsec tunnel the report suggests ML-KEM-1024, because the Cryptography
Incident Review Group recommends the highest security level each application
can support and CERT-In recommends ML-KEM-1024 for VPNs, and ML-KEM-768,
NIST's default, when the peer does not have it. A tunnel that already
requires ML-KEM-768 is hybrid and needs no change.

A FortiGate [makes certificates of its own](https://docs.fortinet.com/document/fortigate/7.6.9/administration-guide/663527/regenerate-default-certificates)
the first time it starts, some of them with 1024-bit keys, for SSL inspection.
The report counts these keys as weak too, but it suggests a change only for a
certificate that a tunnel or service in the report is set to use. It names the
others under "No change suggested".

The coverage section names the device and firmware the backup comes from, the
configuration sections that were read, and any that hold cryptography this
version does not read yet. When the configuration may lack settings because
something else manages the firewall, the report says so at the beginning. In
JSON that is `coverage.incomplete`.

How each verdict is decided is on one page: [verdicts.md](verdicts.md).

## diff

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
[pkg/assess/testdata/golden/diff.md](../pkg/assess/testdata/golden/diff.md).

## fleet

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
still summarised. One whose configuration may lack settings from Panorama or
Strata Cloud Manager is marked "may be incomplete". Rows come worst first.

In the CSV, every field is quoted, unprintable characters are escaped, and a
field a spreadsheet could run as a formula gets a leading apostrophe;
`nist_category` is filled only where every option has that category
(Post-quantum, Hybrid), and `nist_category_offered` gives the category of
optional post-quantum options, so a filter on the first does not count optional
protection.
`firmware_facts` names the facts a verdict rests on, from the table in
`fact_table`. An example is
[pkg/assess/testdata/golden/fleet.md](../pkg/assess/testdata/golden/fleet.md).

## Limitations

- FortiOS configuration backups and, as a beta, PAN-OS configurations; no other
  vendors yet.
- The results for PAN-OS follow the documentation of Palo Alto Networks and have
  not been compared with a running firewall yet.
  [MAPPING.md §10.6](../MAPPING.md#106-limitations) lists what is not read.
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
  occurrences are refused unless [the limits](#fortios) are raised.
- CycloneDX 1.6 output only.

The full list, with the reasons and accepted risks, is in
[MAPPING.md §7](../MAPPING.md#7-known-limitations-and-accepted-risks); open
design questions are in [§8](../MAPPING.md#8-open-decisions).
