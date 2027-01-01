# Changelog

All notable changes to cbom-netscan are listed here. The format follows
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/); while the version is
0.x, a minor release may change the output.

## [0.9.0] - 2027-01-01

cbom-netscan now also reads the configuration of Palo Alto Networks firewalls,
as a beta. `cbom-netscan check` sees by itself which maker's firewall a file is
from. For both makers, reports now find tunnels without encryption, IKEv1, DES,
MD5, RC4 and other old settings, and say how to change them.

**Check earlier reports for tunnels that may use null encryption.** Releases
0.4.0 to 0.8.0 show them with a verdict such as "Hybrid", and with no finding
(see Security).

**A script that reads the JSON reports may meet new values:** the verdicts
`unencrypted` and `encryption-optional`, the status `unencrypted`, and the group
`outdated`.

### Added

- Palo Alto Networks firewalls (PAN-OS), as a **beta**. `check` sees by itself
  which maker's firewall a file is from, and the new command `panos` writes a
  CBOM from the XML configuration that such a firewall exports. The CBOM has
  the IKE gateways and IPsec tunnels with the settings of their crypto
  profiles, the TLS of the web interface, of GlobalProtect and of the
  Authentication Portal, the SSH server, and the certificates. The reports
  judge it by the same rules as a FortiGate, and suggest changes with the
  commands for PAN-OS. All of it follows Palo Alto Networks' documentation,
  which [docs/panos-parser-research.md](docs/panos-parser-research.md) quotes;
  the results and the commands have not been tried on a running firewall yet.
  The [usage guide](docs/usage.md#panos) says how to export the file, and
  [MAPPING.md §10](MAPPING.md#10-pan-os-beta) what is read and what is not.
- `assess` can judge a tunnel that may use any one of several phase 1s, such as
  IKEv2 with a fallback to IKEv1: `cbom-netscan:ipsec:phase1` = `any` in the
  CBOM. [docs/verdicts.md](docs/verdicts.md) has the rows for it. A FortiOS
  tunnel has one phase 1.
- When a CBOM says why the options of a key exchange are not known
  (`cbom-netscan:kex:unknown-reason`), the reports give that reason.
- Reports say when they may be incomplete: Panorama or Strata Cloud Manager
  manages the firewall, and the configuration has no settings from there. In the
  JSON report that is `coverage.incomplete`, and `fleet` marks the device.
- Reports now also list IKEv1, DES and MD5 as weak, and IKEv1 aggressive mode.
  With a preshared key, that mode lets an attacker try keys offline; with a
  certificate, it shows who the two ends are. The new rules are `ikev1`,
  `ikev1-aggressive-psk`, `ikev1-auto-psk` (for PAN-OS, whose mode auto accepts
  aggressive mode too), `ikev1-aggressive-cert`, `des`, `md5-mac` and
  `md5-signature`.
- Reports now list IPsec tunnels that can run without encryption: with null as
  the encryption, or with AH alone (PAN-OS). These findings have a status of
  their own, `unencrypted`. Also new are findings for encryption without an
  integrity check, for RC4 in TLS and SSH, and for Blowfish and CAST-128 in
  SSH. The rules are `no-encryption`, `ah-alone`, `no-integrity`, `rc4` and
  `blowfish-cast128`. The rule set `classical` is now version 6.
- Suggested changes, with commands, for the weaknesses that had none: tunnels
  without encryption or without an integrity check, IKEv1 aggressive mode,
  RC4, DES, 3DES, Blowfish, CAST-128, Diffie-Hellman groups 1, 2 and 5, MD5 and
  SHA-1, in IPsec tunnels and in admin SSH. For a certificate
  with a short key, or with an MD5 or SHA-1 signature, the report says what to
  replace it with. Each change names the tunnels, services and certificates it
  is for, with their configuration lines.
- The CBOM records whether an IKEv1 tunnel uses main or aggressive mode, as
  `cbom-netscan:fortios:mode:value`. A CBOM made with an earlier version does
  not have it: make a new one from the backup to have the mode checked.
- "What to change" has a new group, "Outdated", for what the standards have
  given up, or soon will, although no practical attack on it is known, such
  as MD5 and SHA-1 in HMAC. It comes after the post-quantum changes. In the
  JSON report, the `group` of a change can now be `outdated`.
- The JSON report names the operating system of the device, as `device.os`.

### Changed

- The rule set `pqc` is now version 7. Its new notes `addke-fallback` and
  `cert-not-in-config` are for PAN-OS, and what it says about a classical
  authentication fits a peer with more than one possible CA. For a FortiGate, only
  a tunnel that can run without encryption gets another verdict (see Security).
- A finding about TLS 1.0, TLS 1.1 or DTLS 1.0 gives the line of the setting for
  the lowest version. It gave every line of the service before.
- A finding about an algorithm that comes from a default of the firmware says
  which setting has that default. It said before that the CBOM has no location
  for it.
- A suggested change lists each of its sources once.
- The Markdown report lists the sources of the notes that it has, not of all
  notes of the rule set.
- When a CBOM does not say that it comes from a firewall that the suggested
  changes are for, the reason under "No change suggested" names both FortiOS
  and PAN-OS.
- "No change suggested" also says when a change depends on the exact release and
  the CBOM has only its branch, when the version is not the name of a release,
  and when a tunnel that requires a post-quantum preshared key offers a
  post-quantum key exchange too.
- A TLS 1.3 service whose key exchange is not recorded, and that is classical
  because its firmware has no post-quantum groups, now reads "classical in this
  firmware". It read "classical before TLS 1.3". A tunnel whose key exchange is
  not recorded shows its post-quantum preshared key.
- `fortios` says so when a file looks like the XML of a PAN-OS configuration.
- The default limits keep peak memory near 3 GB, not 2 GB as
  [SECURITY.md](SECURITY.md#resource-limits) and the message about a limit said.
  That was measured with 0.1.2, and components have more properties now. The
  limits are the same.
- The HTML and text reports list all tunnels with IKEv1 in one entry, which
  counts as one weak setting. The same goes for tunnels in aggressive mode,
  for tunnels with AH alone, and for tunnels that allow signatures with SHA-1.
  The Markdown and JSON reports have a finding for each tunnel.
- A finding on one setting of a tunnel, such as its IKE version, gives the
  line of that setting, or says that the value is the firmware's default. It
  gave all lines of the tunnel before.
- The status `deprecated` now means that the source still allows something but
  says to move away from it. It said "with an announced end", which IKEv1 does
  not have.
- A certificate that FortiOS made itself gets a suggested change only when a
  tunnel or service in the report is set to use it. The others are named under
  "No change suggested".
- The commands for Diffie-Hellman group 20 are for phase 1, for phase 2 or for
  both, whichever the change is for.
- The change table `fortios-changes` is now version 6.

### Security

- **Check your reports if a tunnel may use null encryption.** From 0.4.0 to 0.8.0,
  an IPsec phase 2 with null among its proposals, such as `null-sha256`, had the
  verdict of its phase 1, such as "Hybrid", and no finding. But whoever can see
  traffic that is not encrypted can read it today, whatever the key exchange is.
  Such a tunnel now has the verdict "Not encrypted", or "Encryption optional"
  when a peer can pick encryption too, and a finding with the change to make. A
  CBOM that you already have is enough: run `assess` or `fleet` on it again.
- A small crafted backup could keep cbom-netscan busy for a very long time,
  because it read a certificate again for each tunnel that uses it. With 250
  copies of one certificate and 3,000 tunnels, a backup of 363 KB took 18 s
  (`fortios`), and takes 0.4 s now. Each certificate that a tunnel or service
  uses also counts toward `--max-evidence` now: a backup of 15 MB could have
  3 million of them, which needed 900 MB of memory.
- The same was possible with many copies of one crafted name: 2,000 tunnels
  (132 KB) took 21 s, and take 0.5 s now.
- And with a very long list of SSH algorithms or certificates: 40,000 names of
  algorithms (258 KB) took 7 s, and take 0.7 s now.
- A small crafted backup could also need a lot of memory. The CBOM repeats the
  name of a VDOM, tunnel or certificate for each of its settings, and nothing
  limited the length of such a name: 78 KB with a long VDOM name needed about
  700 MB. A backup is now refused when one of these names, or a config path, is
  longer than 255 characters (FortiOS allows 79 in such a name at most), or
  when more than 500,000 entries are repeated or have no `next`.

## [0.8.0] - 2026-12-29

One command now turns a FortiGate backup into a report.
`cbom-netscan check fw01.conf` writes a page for your browser, and
`check --text` prints the same report in the terminal. Reports also list the
keys that security agencies advise to replace early, and suggest ML-KEM-1024
before ML-KEM-768.

No post-quantum verdict changes for a backup that 0.7.0 could read.

**A script that reads the findings in the JSON of `assess` should now use
`-r pqc,classical`.** The new precautions are findings too, but they are not
weaknesses (see Changed).

### Added

- `check` turns a FortiGate backup into a report for your browser in one
  step: `cbom-netscan check fw01.conf` writes `fw01-report.html`. The page
  shows every tunnel and service with its verdict, DH group numbers and
  config lines, what is weak today, and what to change. It is one file with
  no script that loads nothing, works in dark mode and on a phone, and
  prints. [docs/example](docs/example) has an example backup and its reports.
- `check --text` prints the report in the terminal instead, for a server
  without a browser: 80 characters wide, with the same verdicts, weak
  settings, precautions and suggested changes.
- `assess -f html` and `assess -f text` write the same reports from a CBOM.
- Precautions: reports list the keys that security agencies advise to replace
  with longer ones until post-quantum cryptography takes over. These are
  elliptic curves of 224 to 383 bits, such as Diffie-Hellman groups 19 and
  31, and finite-field groups and RSA keys of 2048 to 3071 bits. No practical
  attack on them is public, so they have a section of their own and are not
  called weak. Only what uses such a key by itself is listed: the
  Diffie-Hellman group of an IPsec tunnel, with or without ML-KEM, but not
  the X25519 in X25519MLKEM768. The sources are the NSA, the BSI, CERT-In,
  ANSSI and CISA, and the rules are the new rule set `precaution`, version 1.
- Suggested changes for them: Diffie-Hellman group 20 for IPsec, and longer
  keys for SSL VPN, for admin SSH and for certificates.
- [docs/install.md](docs/install.md#on-windows) has the steps for Windows.
- `assess`, `fleet` and `diff`: the note `childless-ike`, on a phase 2 whose
  own key exchange is stronger than its phase 1's while the phase 1 has
  `childless-ike` enabled. With a peer that uses it too, the first child SA
  is made with the phase 2's own key exchange, so the phase 2 may be better
  protected than its verdict says. The verdict does not change, because one
  configuration does not show what the peer does. `fortios` records the
  setting as `cbom-netscan:fortios:childless-ike`, so a CBOM made before
  this version does not give the note, and `diff` against such a CBOM lists
  the note as new. The rule set `pqc` is now version 5.

### Changed

- `assess` applies `precaution` by default, next to `pqc` and `classical`. In
  JSON, its entry in `ruleSets` has `"advice": true`, and its `findings` name
  the `algorithms` they are about. A script that takes every finding for a
  weakness should use `-r pqc,classical`.
- The rule set `classical` is now version 2. Its new rule `ec-below-224` flags
  elliptic curves below 224 bits, which NIST SP 800-131A disallows.
- `assess` suggests ML-KEM-1024 for an IPsec tunnel, and ML-KEM-768 when the
  peer does not have it. It suggested ML-KEM-768 only. The Cryptography
  Incident Review Group recommends the highest security level each
  application can support, and CERT-In recommends ML-KEM-1024 for VPNs. No
  verdict changes: a tunnel that requires ML-KEM-768 is still hybrid. The
  change table `fortios-changes` is now version 2.
- The README is shorter and starts with the report. Every option and detail
  it had is in the new [usage guide](docs/usage.md).
- The release archives also have the usage guide, the pages about
  installation and verdicts, and the example backup
  `docs/example/branch-fw01.conf`, to read and try where there is no network.

### Fixed

- `assess` listed a TLS or DTLS version under "No change suggested" although
  a suggested change removes it.
- `assess` explained the placeholder `SECRET` in every report, also when no
  command had it. It now explains the placeholders that the commands have.
- `assess` showed "Not recorded" for the options of TLS 1.2 and older next to
  the verdict "Classical only", without the reason. It now adds that TLS is
  always classical before version 1.3.
- Two texts of the rule set `pqc` were unclear. One named an old version of
  the rule set. The other, the note `addke-responder`, said "the source"
  where it now says RFC 9370. No verdict changes.
- `assess` and `diff` showed a plain NIST category, such as `3`, for a key
  exchange whose post-quantum options a peer may leave out. They now say
  `3 if chosen`, as `fleet` already did. The JSON reports do not change.
- [MAPPING.md](MAPPING.md#45-key-exchange-options) now warns that
  `ikev2TransformTypes.ke` lists an ML-KEM a peer may skip just like one it
  must use, and names the properties that tell them apart.

## [0.7.0] - 2026-12-26

Reports now say what to change. `assess` ends with the FortiOS setting and
the commands for each finding that a documented change covers. It also says
which device and which configuration sections a report covers, and uses
documented firmware facts where a backup shows no setting, such as
post-quantum TLS for admin HTTPS. The defaults tables cover 38 FortiOS
patch releases, now with 7.6.9, 8.0.2 and 8.0.3.

**Check earlier reports for tunnels that use EAP and a post-quantum
preshared key.** On FortiOS before 8.0.0 the firmware does not apply the key
to such a tunnel, but releases 0.4.0 to 0.6.0 count it, so they show a
classical tunnel as protected by it. To correct a report, run `fortios` and
then `assess` again on the backup; an older CBOM is not enough (see Fixed).

### Added

- FortiOS 7.6.9, 8.0.2 and 8.0.3: the defaults tables, the firmware facts
  and the change table cover them. Their CLI references give the same
  defaults as 7.6.8 and 8.0.1 for every setting the tables use, and their
  Administration Guides say the same about post-quantum TLS. Before, a
  setting left at its default was `unknown` on these versions.
- `assess` reports end with "What to change". It draws on a new versioned
  table of sourced FortiOS changes (`pkg/assess/rules/fortios-changes.json`,
  12 changes), named with its hash in every report. Each change gives:
  - what it applies to, with configuration lines;
  - the setting to change, with the CLI commands for the device's firmware
    (for example `set addke1 36` up to 7.6.6, `set addke1 ml-kem-768`
    from 7.6.7);
  - what else must support it;
  - its verbatim sources.

  The changes are grouped by root cause, classical weaknesses that are
  exposed now first, then post-quantum key exchange:
  - minimum TLS and DTLS versions;
  - IKEv1 to IKEv2, together with ML-KEM-768 or a post-quantum preshared
    key, since IKEv2 alone loses the protection a strong preshared key gives
    in IKEv1;
  - an ML-KEM-768 additional key exchange from 7.6.1;
  - an RFC 8784 post-quantum preshared key before 7.6.1, with what it does
    and does not protect; not for a tunnel with EAP, where that firmware does
    not apply it;
  - upgrading to 7.6.5 for SSL VPN and admin HTTPS, with the 7.6.3
    tunnel-mode warning;
  - hybrid-only TLS groups;
  - TLS 1.3 only;
  - the hybrid SSH key exchange on 8.0.

  Unknown verdicts get no change, and neither do protocols that do not come
  from a FortiOS device. Everything no change covers, including
  authentication, is listed under "No change suggested" with the reason.
  The JSON report gives `changes`, `noChange` and `changeTable`, and each
  protocol's `service`.
- `assess` uses the firmware facts for TLS. With the firmware version and
  FIPS-CC mode the CBOM records:
  - SSL VPN and admin HTTPS on FortiOS 7.6.0–7.6.4 are classical only.
  - Admin HTTPS from 7.6.5 is post-quantum optional (X25519MLKEM768,
    category 3); its groups have no setting, so it was unknown before.
  - In FIPS-CC mode both are classical only, even if the configuration
    lists post-quantum groups.
  - Post-quantum groups recorded where the firmware has none are a
    contradiction, so unknown.
  - From 7.6.5, when the CBOM does not record the FIPS-CC mode, or records
    a value the facts do not cover (such as `fips-ciphers`), post-quantum
    groups the configuration lists give unknown, not post-quantum: in
    FIPS-CC mode they would be unavailable.
  - Where no fact covers the firmware, for example 7.4, the verdict stays
    unknown and says so.

  The report names the fact table's version and hash, marks each verdict
  that rests on a fact, and quotes the fact's sources. The `fleet` summary
  names the table and the facts too; its CSV has three new columns at the
  end, `firmware_facts`, `authentication_notes` and `fact_table`. On the
  test backups, admin HTTPS TLS 1.3 changes from unknown to post-quantum
  optional; no other verdict changes.
- `fortios` records FIPS-CC mode in the CBOM metadata
  (`cbom-netscan:fortios:fips-cc:*`), from `config system fips-cc` or the
  documented default, which is now in every defaults table (`disable`,
  checked against the CLI reference of all 38 covered versions). The
  default is used only when the backup has its `#config-version=` header
  and its global scope was read; for one VDOM's export or input read
  without a header, the mode stays unknown.
- `assess` names a certificate the configuration uses but the backup does
  not hold, instead of "no authentication is recorded". For example:
  - `the certificate "Fortinet_Factory" it names (line 146) is not in the
    backup`;
  - `the certificate "Fortinet_GUI_Server", a firmware default, is not in
    the backup`.

  A new note, `cert-not-in-backup` (`pqc` rule set version 3), says that
  FortiGates generate their default certificates on first boot, and where
  the device shows a certificate's key (System > Certificates), with
  Fortinet's documents as sources. The JSON report gives authentication
  notes in `authentication.notes`; the fleet report marks them too.
- `assess` reports say what they cover:
  - **Header:** a Device row (for example "FortiOS 7.6.7 build 3704 on
    FGVMH6, multi-VDOM").
  - **Near the top:** a "Not covered" warning when the configuration has
    sections that hold cryptography this version does not read yet, such
    as SSL inspection profiles.
  - **Coverage section:** the device; the number of protocols and
    certificates in the CBOM; the sections read; those not read; and the
    settings recorded by name only.
  - **JSON report:** optional `device` and `coverage` objects, in the same
    `cbom-netscan/assessment/v1` format.
  - **Older CBOMs:** a CBOM that records none of this, such as one from
    another tool or an older version, is reported as such rather than as
    fully covered.
- `fortios` records the device in the CBOM's metadata, from the backup's
  `#config-version=` header: `cbom-netscan:fortios:model`, `:firmware`,
  `:build` and `:vdom-mode`. A backup read with `--no-header` records none
  of them. For every test backup the components and dependencies are the same
  as 0.6.0's, except that the source notes of firmware defaults now also name
  7.6.9. `diff` does not compare those notes, but against a 0.6.0 CBOM it can
  list a setting without a documented default as changed when only its note
  did.
- `pkg/assess/rules/fortios-facts.json`: a versioned table of documented
  FortiOS capabilities that a configuration backup does not show, each
  with verbatim sources and the date they were checked, and limited to the
  firmware ranges and FIPS-CC mode the sources cover:
  - SSL VPN and admin HTTPS offer no post-quantum TLS key exchange before
    7.6.5.
  - From 7.6.5, admin HTTPS negotiates X25519MLKEM768 with clients that
    support it and still accepts those that do not.
  - In FIPS-CC mode the post-quantum TLS groups are unavailable.

  The loader refuses ranges that cross release branches and facts that
  contradict each other.

### Fixed

- `assess` no longer counts a post-quantum preshared key (RFC 8784) on a
  FortiOS tunnel that uses EAP before 8.0.0. That firmware leaves the key
  out of such a tunnel without a warning, even with `ppk require`, so the
  verdicts "Classical + post-quantum preshared key" and "Post-quantum
  optional" were too strong. The verdict is now what the tunnel has without
  the key, with the new note `ppk-eap`. Releases 0.4.0 to 0.6.0 are
  affected. Their CBOMs do not record the firmware version, so `assess` gives
  unknown for such a tunnel in an older CBOM; run `fortios` on the backup
  again to get the verdict.
- When a protocol named several certificates and only some were in the
  backup, its authentication was judged on the ones found alone, so an IKE
  tunnel could show "Post-quantum" with a classical certificate missing. A
  missing certificate now turns a post-quantum verdict into unknown, and
  leaves a classical or unknown one as it is. The report names the missing
  certificate in each case. No sample backup changes verdict.
- docs/verdicts.md said a child SA's keys come from "SK_d alone". RFC 7296
  §2.17 derives them from SK_d and the public nonces, and with PFS a fresh,
  classical Diffie-Hellman secret. The conclusion is unchanged: against a
  quantum attacker a phase 2 is as strong as its phase 1.
- docs/fortios-parser-research.md §4, checked against the current Fortinet
  documents:
  - the PPK fields exist from 7.0.14, not only 7.4.12;
  - the `addke` token form is numeric up to 7.6.6 and names from 7.6.7, so
    the guide's numeric example is not a protocol conflict;
  - SSL VPN and admin HTTPS post-quantum TLS are new capabilities in 7.6.5,
    are unavailable in FIPS-CC mode, and admin HTTPS still accepts
    classical clients.

## [0.6.0] - 2026-12-16

Easier to start with, and more precise reports. `cbom-netscan --version`
prints the version line, README.md opens with a quick start, and a
hand-made CERT-In Table 9 sample shows how a CBOM fills that table.
`assess` and `fleet` reports now show the firmware defaults behind a
protocol next to its configuration lines, and list each of their limits
once. The CBOM that `fortios` writes is unchanged: for every test backup it
is the same as 0.5.1's. The code behind it was split into smaller
functions, with more tests.

### Added

- `cbom-netscan --version` prints the same line as `cbom-netscan version`.
  It has no `-v` shorthand, since `-v` often means verbose;
  `cbom-netscan version --json` still gives the JSON form.
- [docs/samples/certin-table9-sample.md](docs/samples/certin-table9-sample.md):
  a hand-made sample of CERT-In Table 9 filled from one test backup's
  CBOM, one table per asset type and one column per Table 9 element, with
  questions for the practitioner sessions. No command writes this table
  yet; the sessions decide whether one should (#38).
- README.md opens with badges (release, CI, OpenSSF Scorecard, Go
  reference, licence) and a quick start that runs both commands on a
  synthetic backup from the repository.

### Fixed

- `assess` and `fleet` reports name the firmware defaults a protocol's
  values come from next to its configuration lines, as in "142–146;
  defaults (7.6)", instead of the lines alone. A finding lists them as a
  "firmware defaults" row: an SSL VPN on FortiOS 7.4 that sets only its
  certificate gets DTLS 1.0 from the defaults, and its `dtls-1.0` finding
  pointed only at the `servercert` line, which configures no DTLS. The JSON
  report gives `defaults` for findings too, and for protocols that also
  have lines.
- docs/PLAN.md says at the top that it is a plan: the commands it proposes
  but that were never built, such as `collect`, `validate` and `scrub`, do
  not exist, and README.md documents the ones that do.
- `assess` reports listed "What a peer actually negotiates" twice under
  "What the report does not judge", once for each rule set. Each limit is
  now listed once, where it first appears.

## [0.5.1] - 2026-12-09

A maintenance release: cbom-netscan's results are the same as 0.5.0's.
Release binaries are built with Go 1.26.12, which fixes two standard
library vulnerabilities that cbom-netscan does not call. The report excerpt
in README.md now matches what 0.5.0 writes, and the notes below record two
output changes that the 0.5.0 notes left out.

### Fixed

- The report excerpt in README.md shows the IKE authentication as 0.5.0
  reports it, with this device's side and the peer's ("Classical. This
  device: … Peer: …"). The text under it no longer suggests that the sample
  backup has classical findings: none of the `classical` rules match it.
- SECURITY.md points to docs/install.md for the `cosign verify-blob`
  command; README.md only links there.
- The 0.5.0 notes left out two output changes on firmware that the new
  defaults tables cover. A protocol whose versions now come from the table,
  such as admin HTTPS, is named with each version: "FortiOS admin HTTPS
  TLS" becomes "FortiOS admin HTTPS TLS 1.2" and "… TLS 1.3", so `diff`
  against a 0.4.x CBOM shows it as removed and added, as for any renamed
  component. And an IPsec phase 2 that leaves `pfs` or `dhgrp` at its
  default now gets a key exchange instead of unknown: on 7.2, `set dhgrp 20`
  alone gives ECP-384, and neither setting gives the default MODP-2048.

### Security

- Release binaries are built with Go 1.26.12 instead of 1.26.9. Go 1.26.9
  has GO-2026-6809 (`crypto/x509` trusts some compromised intermediate
  certificates; fixed in 1.26.10) and GO-2026-6859 (an HTTP/1 server crash
  in `net/http`; fixed in 1.26.11). govulncheck finds that cbom-netscan
  calls neither: it verifies no certificate chains and runs no HTTP server.

## [0.5.0] - 2026-12-09

This release is about first runs on real firmware and about judging IKE
authentication fairly. Defaults tables now cover 35 FortiOS patch
releases (7.0.14–7.0.19, 7.2.8–7.2.14, 7.4.4–7.4.14, 7.6.0–7.6.8 and
8.0.0–8.0.1), so settings left at their default are reported with the
documented value instead of as unknown, and SSH settings on 7.0 and 7.2
are read where those versions keep them. The `pqc` rule set, version 2,
judges an IKE tunnel by the weaker of its two directions and counts
SLH-DSA as post-quantum. Results can differ from 0.4.x on the same
backup: more defaults, more DTLS components, and IKE verdicts that
include the peer's side.

### Added

- Defaults tables for FortiOS 7.0.14–7.0.19 and 7.2.8–7.2.14, taken from
  the CLI reference page of every covered patch release. Settings left at
  their default on those versions are now reported with the default the
  reference documents, instead of as unknown; a setting it leaves blank,
  such as the SSH host key algorithms, stays unknown.
- The 7.4, 7.6 and 8.0 defaults tables also cover 7.4.4–7.4.11,
  7.4.13–7.4.14, 7.6.0–7.6.2, 7.6.8 and 8.0.0, whose CLI reference pages
  give the same defaults (7.6.8: DH group 20 and the ML-KEM `tls-groups`,
  as 7.6.5–7.6.7). 7.6.0–7.6.2 also get the DTLS defaults, which 7.6.3 and
  later do not document. 7.4.3 is not covered: its SSH settings are still
  in `system global`, with the host keys under another name.
- SSL VPN DTLS components, before only on 7.4.12, now appear on every
  covered 7.0, 7.2, 7.4 and 7.6.0–7.6.2 release, where DTLS is on by
  default, so their CBOMs and assessments have more protocols.
- `cbom-netscan:auth:remote` and `cbom-netscan:auth:remote-refs` on IKE
  tunnels: how the peer authenticates and what the configuration holds
  about its credential (MAPPING.md §4.6), from FortiOS `authmethod-remote`,
  `eap`, `psksecret-remote`, and `peertype peer` with a `user peer` CA.

### Changed

- IKE authentication is judged in both directions. In IKEv2 each side
  authenticates with its own method (RFC 7296 §2.15), and impersonating
  either is enough, so the verdict is the weaker of this device's side and
  the peer's; reports show both. The peer's own certificate is never in a
  configuration, so a certificate-based tunnel is at best `unknown` overall
  (this device `pq`, the peer `unknown`); a CA with a classical key that
  the peer must chain to makes it `classical`. Before, the verdict
  described this device's side only, so a tunnel whose peer uses another
  method could show `psk` or `pq` wrongly. Part of `pqc` rule set
  version 2.
- `pqc` rule set version 2 (2026-12-08) counts SLH-DSA (FIPS 205), pure
  and pre-hash, as post-quantum authentication, with the category of its
  parameter set (FIPS 205 §11 and Table 2). A chain of ML-DSA and SLH-DSA
  certificates is `pq` with the lowest category; in version 1 SLH-DSA was
  `unknown`. Reports name the new version and SHA-256. The rule set now
  names what it does not count yet: pre-hash ML-DSA, and the stateful
  hash-based LMS and XMSS (NIST SP 800-208).
- `fortios:psksecret` = `absent` and `fortios:psksecret:unused` take the
  peer into account: a key the peer uses (it has no `psksecret-remote`) is
  not unused although this side signs, and is `absent` when missing; and
  `unused` is not claimed when either side's method is unknown.

### Fixed

- On FortiOS 7.0 and 7.2, `ssh-enc-algo`, `ssh-kex-algo` and
  `ssh-mac-algo` are in `config system global`; they were looked for only
  in `config system ssh-config`, where 7.4.4 and later keep them, so a
  configured value was missed. They are read from `system global` now.
  With a defaults table, the section the table lists them under is read,
  and a line in the other section, which that firmware does not read, is
  ignored with a new `ssh-setting-ignored` warning. Without a table, a set
  line in either section is read.
- The two-part version message no longer names only FortiOS 4.x: 5.x
  releases such as 5.4 write two-part versions too (`5.04`).
- A `#config-version=` field in another form, such as
  `FortiGate-VM64 v6.2.3,build1066,…`, is reported as not in the
  `MODEL-X.Y.Z-FW-buildN` form instead of with a bare "bad version".
- `!` comment lines before the header or the first config block are
  skipped like `#` lines.
- MAPPING.md says why SSH group exchange (DH-GEX) key exchanges have no
  key size in the CBOM.

## [0.4.1] - 2026-12-07

This release fixes what testing v0.4.0 on 49 real FortiOS configurations,
published on GitHub, turned up: backups and captures it refused or
misread, `-o -`, and a missing hash in the Markdown report. It also names
SLH-DSA certificates, adds two warnings, and, on firmware with no defaults
table, infers pre-shared-key authentication from a set `psksecret`.

### Added

- `inferred` provenance. On firmware with no defaults table, a tunnel with
  a `psksecret` and no `authmethod` or `authmethod-remote` line gets
  `authmethod` = `psk`, with source `inferred` and the reason in
  `fortios:authmethod:inferred-from`: a backup writes only settings that
  differ from the default, and the documented default is `psk` in every
  defaults table. `assess` then reports pre-shared-key authentication
  instead of `unknown`.
- A `no-inventoried-section` warning when a backup has none of the
  sections the CBOM inventories, so a CBOM made only of firmware defaults
  is not mistaken for a device's inventory.
- SLH-DSA keys and signatures (FIPS 205, pure and pre-hash, by NIST's
  registered OIDs) are named with their parameter set and NIST category,
  such as `SLH-DSA-SHA2-128s`, instead of a bare OID. The `pqc` rule set
  still counts SLH-DSA as `unknown` in version 1.
- An `unknown-algorithm` warning for a certificate key or signature
  algorithm the tool does not recognise.

### Fixed

- A header whose model name contains a hyphen, such as a FortiCarrier
  `FG-5KE`, was refused with "bad version"; it is read now. A two-part
  version, as FortiOS 4.x and older write, is still refused, with a
  message that says so.
- Blank lines and comment lines before the `#config-version=` header, as
  Oxidized and RANCID write them, are skipped, with or without
  `--no-header`; line numbers still count them.
- Pasted captures get a message that says what they look like: a prompt
  or command line, or a PuTTY session log. `--no-header` skips comment
  lines before the first config block.
- A multi-VDOM backup with top-level blocks outside `config global` and
  `config vdom`, as in a per-VDOM export, gets one `unexpected-content`
  warning with their count, not one per block.
- `-o -` writes to standard output in `fortios`, `assess`, `fleet` and
  `diff`, instead of a file named `-`.
- The Markdown assessment report names each rule set's SHA-256, as the
  README and `--help` said it did.
- `TestFleet_Markdown` no longer fails when `SOURCE_DATE_EPOCH` is set,
  and `TestReadRefuses` accepts Go 1.27's JSON error paths.

## [0.4.0] - 2026-12-06

This release adds `assess`: for every IPsec tunnel, SSL VPN and admin
service in a CBOM, whether its key exchange and authentication are
post-quantum, hybrid or classical, each verdict with its source. `fleet`
puts many devices in one table, `diff` compares two dates, and
`--no-header` reads `show full-configuration` output. CI now shows that
the binary makes no network calls.

### Added

- `cbom-netscan assess <cbom.json | ->`: checks a CycloneDX 1.6 CBOM against
  built-in rule sets and writes a Markdown report for auditors or, with
  `-f json`, a JSON report for tools (format `cbom-netscan/assessment/v1`).
  Rule sets are JSON files embedded in the binary; every rule cites its
  source with a verbatim quote and the date it was checked, and every
  report names the rule sets' versions, dates and SHA-256.
  `--list-rule-sets` prints them. Text from the CBOM is escaped in both
  formats, so a crafted name cannot add Markdown or act on a terminal. The
  exit status is zero whenever the report is written (#32;
  docs/proposals/assess.md).
- The `classical` rule set, version 1: TLS 1.0 and 1.1, DTLS 1.0, 3DES,
  finite-field Diffie-Hellman groups and RSA or DSA keys below 2048 bits,
  and SHA-1 (disallowed in signatures, deprecated in HMAC, PRFs and key
  exchange). These are PR #10's rules, moved out of the CBOM (#34).
- The `pqc` rule set, version 1, applied by `assess` by default together
  with `classical`. For each protocol it gives a key exchange verdict
  (`pq`, `hybrid`, `other-pq`, `ppk`, `pq-optional`, `classical` or
  `unknown`) with its NIST category and notes, and an authentication
  verdict (`pq`, `classical`, `psk` or `unknown`), in the Markdown report's
  protocol table and in the JSON report's `protocols`.
  - It reads the `cbom-netscan:kex:` properties, so a hybrid's parts are
    not counted as options and an optional RFC 9370 round allows a
    classical fallback.
  - A phase 2 takes its phase 1's verdict: in IKEv2 the first child SA is
    created in IKE_AUTH with keys from SK_d alone (RFC 7296 §2.17), and
    IKEv1 has no post-quantum key exchange (a KEM, round or PPK recorded
    on IKEv1 gives `unknown`). An IKEv1 pre-shared key is noted, not
    counted: it is an input to the key derivation (RFC 8784 §1), but its
    strength is not shown.
  - TLS 1.2 and below are always classical, and a TLS protocol whose
    version is not recorded gets nothing better than classical.
  - Authentication follows the certificate chain: a post-quantum verdict
    needs every key and signature up to a self-signed certificate in the
    CBOM to be post-quantum.
  - Only ML-KEM (FIPS 203) and ML-DSA (FIPS 204) count as NIST
    post-quantum. When every option has a post-quantum KEM but some only
    one that is not a NIST standard (sntrup761, FrodoKEM, Kyber), the
    verdict is `other-pq`, "Post-quantum, not NIST-standardised"; such
    KEMs are always named in a note.
  - Where the CBOM does not settle a verdict, it is `unknown`, with the
    reason. Every verdict and note has a fixture case with its expected
    result (#33, #35).
- [docs/verdicts.md](docs/verdicts.md): the decision table of the `pqc`
  rule set on one page: what counts, every key exchange and
  authentication rule in order, the notes and the labels. A test fails if
  it misses a verdict, label or note of the rule set, or names another
  version. Property tests over 1,200 generated protocols check that adding
  a classical option or an optional round never improves a verdict, that
  an unrecognised option gives `unknown`, that the order of options does
  not matter, and that a phase 2 has its phase 1's verdict; each verdict
  is also compared with an oracle written from the page, not from the
  code (#52).
- `cbom-netscan fleet <cbom | directory>...`: the `pqc` verdicts of many
  CBOMs in one table, a row per protocol (device, protocol, scope, key
  exchange and authentication verdicts, notes, configuration lines), with
  totals by protocol type and verdict and a list of every device, worst
  rows first; Markdown or CSV (`-f csv`, RFC 4180 with every field quoted
  and CRLF line ends). In the CSV, unprintable characters are escaped and
  a field a spreadsheet could run as a formula gets a leading apostrophe;
  `nist_category` counts only categories every option has, and
  `nist_category_offered` those of optional post-quantum options. A CBOM
  that cannot be read gets a `not-read` row and makes the exit status
  non-zero; one with no protocol gets a `no-protocols` row and a warning.
  Symbolic links count, and a file named twice counts once (#53).
- `cbom-netscan diff <old> <new>`: what changed between two CBOMs of the
  same device: the post-quantum summary before and after, the protocols
  whose `pqc` result changed (verdicts, categories, notes, PPK, the reason
  for an unknown verdict, the phase 1 a phase 2 follows), and the
  components added, removed and changed, field by field, certificate
  validity, algorithm mode and key size included. References are compared
  by name; configuration line numbers and the sources of defaults are not
  compared. Markdown or JSON (`cbom-netscan/diff/v1`). It warns when the
  CBOMs share no component, one was not made by cbom-netscan, they come
  from different tool versions, the new one is older, or a bom-ref is
  duplicated or missing, and passes on the assessment's own warnings
  (#39).
- `cbom-netscan fortios --no-header` also reads FortiOS CLI output without
  the `#config-version=` header, such as that of `show full-configuration`,
  where every setting is explicit. The model and firmware version are then
  unknown: no defaults table applies, settings missing from the output are
  `unknown`, and a `no-header` warning says so. The first non-blank line
  must open a config block; a pager line or prompt later in the output
  stops the parse at its line. Without the flag, such input is refused
  with a message that names the flag. UTF-16 input (as Windows
  PowerShell's `>` writes it) is refused with a message saying so, with
  or without the flag (#54).
- A no-network check in CI: the binary, built as a release is, runs every
  subcommand on the test backups and golden CBOMs under `strace`, after a
  control run, and any network system call fails the build
  (`.github/scripts/no-network.sh`). Runs that do not start, fail or write
  nothing fail it too, and so does a subcommand it does not run. The
  README now starts with an excerpt of an assessment report and shows how
  to run the tool in a container with no network; release verification
  moves to [docs/install.md](docs/install.md) (#51).
- Protocol properties that list the key exchange options a peer can choose
  from, without FortiOS terms (MAPPING.md §4.5):
  `cbom-netscan:kex:options` (TLS groups, SSH methods, IKE DH groups,
  phase 2 PFS groups, or `none` for a phase 2 without PFS),
  `cbom-netscan:kex:additional-<N>` (each RFC 9370 round, with `none`
  when it is optional) and `cbom-netscan:kex:ppk` (RFC 8784 PPK
  `required` or `optional`). The references could not say this: a
  protocol references a hybrid group and its parts, and IKEv2 `ke` mixes
  DH alternatives with additional rounds (#33).
- A `cert-reference-ambiguous` warning when an IPsec tunnel, the SSL VPN,
  or admin HTTPS names a local certificate whose `edit` blocks carry
  different certificates. The protocol is linked to the first copy, but
  FortiOS applies a later `edit` on top, so the device may use another.
  Before, the link to the first copy was silent; the parser's
  `duplicate-edit-name` warning named the duplicate but not the protocols
  it affects.
- ARIA-128/192/256-CBC and SM4-CBC carry `cbom-netscan:fortios:mode:source`
  = `inferred`: FortiOS proposals name only the cipher (`aria128`, `sm4`),
  so the CBC mode is inferred, not read from the backup. SEED-CBC is not
  marked, since RFC 4196 defines SEED in CBC mode for IPsec.

### Fixed

- A second `edit` of a local certificate with the same name and a different
  key kept its own certificate component (`… (line N)`), but its public and
  private key were merged into the first copy's, with a `merge-conflict`
  warning, so that certificate was described with the first copy's key.
  The keys are now separate components too, named `… (line N)`.

## [0.3.0] - 2026-12-02

### Added

- `fortios -` reads the backup from standard input, with the same
  `--max-size` limit; evidence, warnings, and errors name it `stdin`.
  Before, `-` was taken as a file name (`/dev/stdin` worked).

### Changed

- bom-refs no longer include the backup's file name, so the same component
  gets the same bom-ref in every backup of a device: CBOMs of nightly backups
  (`fw-2026-12-01.conf`, `fw-2026-12-02.conf`) can be compared ref by ref.
  The file name stays in each evidence occurrence. Every bom-ref changes
  once; nothing else in the CBOM does.
- A backup with a header but no configuration (no `config` block) is
  refused with an error and no CBOM. It used to exit 0 with a CBOM made
  only of firmware defaults, which read like a real device's inventory.
  A FortiOS backup always has config blocks, so such a file is truncated
  or the wrong one. (An empty file was already refused.)

### Fixed

- `-o ""` (or `--output=`) wrote the CBOM to stdout, as if `-o` had not
  been given. It is now an error.
- The SBOMs of the Windows archives listed a `cbom-netscan` component with
  version `UNKNOWN`, added by syft's PE cataloger, which looks for a
  Windows version resource that a Go binary does not have. That cataloger
  is left out. The binary is still listed as the Go module
  `github.com/yechuri-github64/cbom-netscan` with its version.

## [0.2.0] - 2026-12-02

### Added

- IPsec RFC 8784 post-quantum preshared keys (`ppk` / `ppk-secret`): the
  tunnel records `ppk` (disable, allow, require; default disable) and a
  presence-only `secret-key` when `ppk-secret` is set. The value is never
  stored. PPK is not an IKE authentication transform.
- Local certificates record `enroll-protocol` when it is set (`none`,
  `scep`, `cmpv2`, `acme2`, `est`).
- A configured `admin-server-cert` is linked to that local certificate,
  the same way SSL VPN links `servercert`. The default
  `Fortinet_GUI_Server` is not linked (it is usually absent from backups).
- Algorithm components now fill `classicalSecurityLevel` (NIST SP 800-57
  Part 1 Rev. 5: Table 2 for public-key sizes, curves, and 3DES; Table 3
  for HMAC, so HMAC-SHA1 is 128 and HMAC with SHA-256 or longer is 256;
  the key size for AES, ChaCha20, and the other block ciphers; 0 for NULL),
  `cryptoFunctions` (by primitive), and a dotted OID when one is assigned.
  Combiners and non-NIST KEMs have no single Table 2 number. RC4 and the
  MACs Table 3 does not rate (MD5, RIPEMD-160, SM3, UMAC) have no level.
  MODP groups, AES in CTR mode, and Fortinet-private KEMs have no OID.
- Two `edit` blocks with the same name in one table produce a
  `duplicate-edit-name` warning. Protocols and certificates that share a
  name but not details are kept as separate components (`… (line N)`),
  so a weaker duplicate tunnel is not dropped.
- Certificate keys that Go's `crypto/x509` leaves unparsed are classified
  by OID instead of showing up as `OID …` with primitive `unknown`:
  ML-DSA-44/65/87 (FIPS 204) are post-quantum signatures with NIST
  category 2, 3, or 5 (one component for the key and the signature, like
  Ed448), and an RSA key restricted to PSS is `RSASSA-PSS-<bits>`, a
  signature key with quantum level 0.
- Certificates that `crypto/x509` refuses only because of a key on a curve
  Go does not implement (brainpool, secp256k1, P-192) or a negative serial
  number are read leniently and keep their subject, issuer, validity,
  serial, and algorithms, instead of being listed without details. They
  carry `cbom-netscan:cert:parse=lenient` and `cert:lenient-reason`. A
  certificate is read leniently only if `crypto/x509` accepts it with that
  one field replaced, so one damaged in any other way still gives
  `cert-unparseable`.

### Changed

- The IPsec ARIA, SEED, and SM4 ciphers record mode `cbc` and are named
  `ARIA-128-CBC`, `ARIA-192-CBC`, `ARIA-256-CBC`, `SEED-CBC`, and
  `SM4-CBC`, like `AES-128-CBC`. They were the only block ciphers without
  a mode.

- Inventory merge unions `DependsOn` (first-seen order). The emitter
  sorts those refs so the CBOM does not depend on extractor order.
- `merge-conflict` warnings include the file and line of the second copy
  when it has evidence.

### Fixed

- Two algorithms with the same name but different OIDs became two
  components with one bom-ref. The second now gets its own bom-ref.
- A duplicate tunnel or certificate was named after the line of its first
  `set` (`… (line 9)`), not its `edit` line, so the name disagreed with
  the `duplicate-edit-name` warning. It is now named after the `edit` line.
- A backslash before a newline inside a double-quoted value did not count
  that line, so every later line number (evidence, warnings) was one too
  low.
- IPsec phase1 proposal tokens with a `null` half (`aes256-null`,
  `null-sha256`) are not valid IKE proposals. They were warned about as
  unknown options but still added `NULL-MAC`, `NULL-PRF`, and their other
  half; they now add no algorithm.
- README and MAPPING.md said 4 partial and 5 not-yet Table 9 elements;
  MAPPING.md's own tables have 5 partial and 4 not yet (2 planned).

### Security

- IPsec phase2 proposals that use NULL encryption (`null-sha256` and the
  other `null-*` options) or NULL integrity (`aes256-null` and the other
  `*-null` options) were recorded only as the other half of the pair, so
  a tunnel that can run ESP-NULL did not show a NULL algorithm. The CBOM
  now includes `NULL` (encryption) and `NULL-MAC` (integrity), each with
  classical security level 0.

## [0.1.2] - 2026-10-15

### Security

- A backup with very many tunnels could make cbom-netscan run for hours:
  every tunnel merges a duplicate of its algorithms into one shared
  component, and each merge scanned all of that component's evidence so
  far, which is quadratic. Merging is now O(1) per occurrence. Measured with
  the `fortios` command on a synthetic backup of 25,000 IPsec tunnels
  (phase1, phase2, pre-shared key; 75,000 components), the median of
  several runs is about 6 s, against about 34 s with 0.1.1; for 10,000
  tunnels, about 2 s against about 6 s.
- Names from the backup (tunnels, certificates) and file names were printed
  to stderr as they were, so a crafted name containing an ANSI escape
  sequence could rewrite or clear the terminal, and a bidirectional override
  could hide text in a warning. Everything printed to stderr, warnings and
  errors, now has control characters, other non-printable characters, and
  invalid UTF-8 escaped (for example `\x1b`, `\u202e`).
- New memory limits: a backup that needs more than 100,000 CBOM components
  (`--max-components`) or 500,000 evidence occurrences and warnings
  (`--max-evidence`) is refused with an error and no CBOM, so a small crafted
  backup cannot exhaust memory. The defaults keep peak memory around 2 GB
  (up to about 2.2 GB measured; see SECURITY.md) and cover about 33,000
  IPsec tunnels.

### Added

- `cbom-netscan version` reports the module version for a binary installed
  with `go install`, and the commit and its time for a build in a Git
  checkout, instead of `dev`.
- GitHub issue forms that require confirming no real configuration is
  attached; blank issues are disabled.
- Dependabot also proposes Go module updates.

### Changed

- The help and the README say that the CBOM is confidential infrastructure
  data, that only `-o` files are created with mode 0600 (stdout is not
  protected), and that the output is an inventory, not a compliance
  certification.
- Release notes join the changelog's wrapped lines (GitHub shows each
  newline in a release body as a line break), leave links inside code and
  `<...>` alone, and the release workflow compares the whole published body
  with them.
- The README's verification commands use a `VERSION` placeholder instead of
  a fixed release.

## [0.1.1] - 2026-10-15

Release packaging fixes; the `cbom-netscan` program and its output are
unchanged.

### Fixed

- The GitHub release body is now the version's section of this changelog.
  v0.1.0 was published with an empty body (GitHub showed only "v0.1.0"):
  GoReleaser's `changelog.disable` setting also skipped reading the
  `--release-notes` file. Relative links in the notes are rewritten to
  absolute `blob/<tag>/` URLs, and the release workflow fails if the body
  would be empty or only the tag name, and checks the published body.
- Release SBOMs are CycloneDX 1.6, the version cbom-netscan itself emits
  (they were 1.7). Their subject is named `cbom-netscan` at the release
  version, and the binary is listed by its name in the archive, with its
  hashes, instead of syft's temporary unpacking path
  (`/tmp/syft-archive-contents-…`).
- Each release archive includes `REUSE.toml` and `LICENSES/Apache-2.0.txt`,
  and `REUSE.toml` covers the binary, so an extracted archive passes
  `reuse lint` on its own.

### Documentation

- README: `gh attestation verify` needs `gh auth login` (or `GH_TOKEN`)
  first.

## [0.1.0] - 2026-10-15

First release. cbom-netscan reads a FortiOS configuration backup offline and
writes a CycloneDX 1.6 CBOM. **FortiOS backups only; no live TLS scanning
yet.**

### Added

- `cbom-netscan fortios <backup.conf>` command, writing to stdout or
  `-o FILE` (`--force` to overwrite), with `--reproducible` (serial number
  derived from the backup and tool version, timestamp and expiry reference
  time from `SOURCE_DATE_EPOCH`) and `--max-size` (default 256 MiB).
  `cbom-netscan version [--json]`.
- FortiOS backup parser: streaming lexer for the standard text backup
  (header, quoting, escapes, multi-line values, byte order mark), and a
  scoped configuration tree for single- and multi-VDOM backups. Encrypted
  backups (`#FGBK`), YAML exports, PEM/key files, and other files are
  refused with a description of what they look like, never by quoting them.
- Extractors:
  - admin HTTPS (TLS versions, TLS 1.3 cipher suites) and admin SSH (key
    exchange including the hybrid `mlkem768x25519-sha256`, ciphers, MACs,
    host keys) from `system global` and `system ssh-config`;
  - IPsec phase1 and phase2, including the `-interface` tables: IKE version,
    proposals, DH groups, RFC 9370 additional key exchanges (ML-KEM, and
    Fortinet's Kyber, FrodoKEM, BIKE, and HQC IDs, marked private-use),
    PSK presence and form, and signature authentication linked to the
    certificate and its key algorithm;
  - certificates from `vpn certificate local/ca/remote` and
    `certificate local/ca/remote`: subject, issuer, validity, key and
    signature algorithms with OIDs, public-key fingerprint, private-key
    presence and form, expiry, and the CA/Browser Forum validity limit as
    information; VDOM entries that refer to global certificates are linked,
    not duplicated;
  - SSL VPN / Agentless VPN (`vpn ssl settings`): TLS versions, cipher
    suites, TLS groups including the ML-KEM and hybrid groups (TLS 1.3
    only), the server certificate, and DTLS on 7.4.12.
- Per-version FortiOS default tables (7.4.12, 7.6.3–7.6.7, 8.0.1) with the
  source of each default; every value is recorded as configured, default,
  or unknown.
- Shared algorithm components with evidence for every configured location,
  `nistQuantumSecurityLevel` on public-key algorithms and ML-KEM, and
  coverage metadata listing sections that were and were not inventoried.
- Warnings on stderr with file and line (plaintext PSKs and private keys,
  expired or unparseable certificates, unknown options, sections not yet
  covered, and more; see MAPPING.md §5).
- Documentation: README, MAPPING.md (CERT-In Table 9 → CycloneDX 1.6
  mapping: 19 of 30 elements covered and 5 partially; every property and
  warning; design decisions; limitations), FortiOS research notes,
  SECURITY.md, CONTRIBUTING.md.
- CI: `go mod verify`, gofmt, vet, staticcheck, govulncheck, race-enabled
  tests, fuzz smoke runs, REUSE lint, and CycloneDX schema validation of
  every golden file. Releases for Linux, macOS, and Windows on amd64 and
  arm64, with checksums, an SBOM per archive, Sigstore keyless signing, and
  build provenance attestations.

### Security

- Secret values (pre-shared keys, `ENC` values, passwords, private keys) are
  never written to the CBOM or printed; only their presence and form are
  reported. Private keys are classified by their PEM header lines and never
  decoded; only CERTIFICATE blocks are decoded.
- Evidence records the backup's file name only, not its path.
- CBOM files written with `-o` have mode 0600, since a CBOM is confidential
  infrastructure data. `--force` replaces the file through a temporary file
  and a rename (atomic on Linux and macOS, best-effort on Windows), without
  following a symlink at the output path.

### Known limitations

TLS 1.2 cipher suites are reported as unknown; defaults exist only for the
firmware versions above; some crypto sections are not inventoried yet; only
the first certificate of a chain is read. See
[MAPPING.md §7](MAPPING.md#7-known-limitations-and-accepted-risks).

### Note on the commit history

Commit `a6e40e8` is labelled `test(emit): cover the certificate, key,
cipher-suite, and IKEv2 builders`, but it also changes behaviour: the
certificate SHA-256 fingerprint and serial number, documented as the
`cbom-netscan:cert:sha256` and `cbom-netscan:cert:serial` properties, were
never emitted until that commit. It should have been labelled `fix(emit)`.
Tools that build release notes from commit types will file it under tests;
this changelog is the reference. Published history is not rewritten.

[0.9.0]: https://github.com/yechuri-github64/cbom-netscan/releases/tag/v0.9.0
[0.8.0]: https://github.com/yechuri-github64/cbom-netscan/releases/tag/v0.8.0
[0.7.0]: https://github.com/yechuri-github64/cbom-netscan/releases/tag/v0.7.0
[0.6.0]: https://github.com/yechuri-github64/cbom-netscan/releases/tag/v0.6.0
[0.5.1]: https://github.com/yechuri-github64/cbom-netscan/releases/tag/v0.5.1
[0.5.0]: https://github.com/yechuri-github64/cbom-netscan/releases/tag/v0.5.0
[0.4.1]: https://github.com/yechuri-github64/cbom-netscan/releases/tag/v0.4.1
[0.4.0]: https://github.com/yechuri-github64/cbom-netscan/releases/tag/v0.4.0
[0.3.0]: https://github.com/yechuri-github64/cbom-netscan/releases/tag/v0.3.0
[0.2.0]: https://github.com/yechuri-github64/cbom-netscan/releases/tag/v0.2.0
[0.1.2]: https://github.com/yechuri-github64/cbom-netscan/releases/tag/v0.1.2
[0.1.1]: https://github.com/yechuri-github64/cbom-netscan/releases/tag/v0.1.1
[0.1.0]: https://github.com/yechuri-github64/cbom-netscan/releases/tag/v0.1.0
