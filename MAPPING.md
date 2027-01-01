# cbom-netscan mapping: CERT-In Table 9 → CycloneDX 1.6 → FortiOS and PAN-OS

This document says what cbom-netscan puts in a CBOM, where each value comes
from, and what it does not (yet) produce. It describes the code as of
2026-12-30: the FortiOS extractors (system global and SSH, IPsec, certificates,
SSL VPN) and the PAN-OS extractor, which is a beta. Sections 2 to 9 are written
around FortiOS; [section 10](#10-pan-os-beta) says what is different for
PAN-OS. Where this document and the code disagree, the code is right and this
document has a bug.

Contents:

1. [How to read this](#1-how-to-read-this)
2. [CERT-In Table 9 → CycloneDX 1.6](#2-cert-in-table-9--cyclonedx-16)
3. [What each FortiOS section produces](#3-what-each-fortios-section-produces)
4. [Output properties](#4-output-properties)
5. [Warnings](#5-warnings)
6. [Design decisions](#6-design-decisions)
7. [Known limitations and accepted risks](#7-known-limitations-and-accepted-risks)
8. [Open decisions](#8-open-decisions)
9. [Sources](#9-sources)
10. [PAN-OS (beta)](#10-pan-os-beta)

---

## 1. How to read this

- Paths are relative to a `components[]` entry of type `cryptographic-asset`;
  `cp.` stands for `cryptoProperties.`. Field names are from the CycloneDX 1.6
  schema (`bom-1.6.schema.json`, identical in 1.6.1 and 1.6.2).
- Element names are verbatim from CERT-In's *Technical Guidelines on SBOM,
  QBOM & CBOM, AIBOM and HBOM*, version 2.0 dated 09.07.2025, Table 9
  "Minimum Elements pertaining to Cryptographic Asset" (printed pp. 45–48).
  Table 9 has **30** elements: 8 for algorithms, 7 for keys, 5 for protocols,
  10 for certificates. (docs/PLAN.md says 29 in several places; the PDF has
  30.)
- Coverage status, per element:
  - **covered**: filled for every component of that kind whenever the backup
    holds the information;
  - **partial**: filled for some components of that kind; the note says which
    and why not the others;
  - **not yet**: never filled. The note says whether it is planned, not
    derivable from a configuration backup, or has no defined value.
- "Fixtures" counts are measured on the seven FortiOS golden files in
  `pkg/testdata/golden/fortios-*.cdx.json` (synthetic backups): 171 algorithm,
  40 key, 40 protocol, and 20 certificate components. They show what the code
  fills on realistic input, not a guarantee for every backup. The counts for
  PAN-OS are in §10.2.

Every component also has `evidence.occurrences[]` (file name, line, config
path as `symbol`, and the scope, such as `vdom root`, as
`additionalContext`) for each place the value was configured. Only the
backup's file name is recorded, never its path. A value that comes from a
default has no occurrence, since no line sets it.

## 2. CERT-In Table 9 → CycloneDX 1.6

Summary: of the 30 elements, **21 covered, 5 partial, 4 not yet** (2 of those
planned, 1 not derivable from a backup, 1 with no defined value).

### 2.1 Algorithms

| Element | CycloneDX 1.6 field | Status | Source in cbom-netscan | Notes |
|---|---|---|---|---|
| Name | `name` | covered | Algorithm names chosen by cbom-netscan: `AES-256-GCM`, `HMAC-SHA256`, `MODP-2048`, `ECP-384`, `X25519`, `FFDHE-4096`, `ML-KEM-768`, `RSA-2048`, `ECDSA-P256`, `DSA-2048`, `Ed25519`, `Ed448`, `SHA256-RSA` | Named by algorithm, not by protocol token (§6.2). The configured tokens are kept on the protocol as `<field>:value`. Fixtures: 171/171 |
| Asset Type | `cp.assetType` = `algorithm` | covered | — | Fixtures: 171/171 |
| Primitive | `cp.algorithmProperties.primitive` | covered | Token tables in `extract/*/tokens.go`, algorithms defined in `pkg/internal/algo`; certificate keys from the parsed key type | `key-agree` (hyphen, as in the schema), `kem`, `combiner`, `ae`, `block-cipher`, `mac`, `kdf`, `signature`, `pke` (RSA certificate keys, which can encrypt as well as sign). Fixtures: 171/171 |
| Mode | `cp.algorithmProperties.mode` | covered | Token tables (`aes256-ctr` → `ctr`, `aes256gcm` → `gcm`, `3des` → `cbc`) | Set on every block-cipher and AE algorithm that has a mode; omitted where none applies (ChaCha20-Poly1305, MACs, key agreement). Fixtures: 18/171, which is every component a mode applies to |
| Crypto Functions | `cp.algorithmProperties.cryptoFunctions[]` | covered | By primitive, in `pkg/internal/algo`: block-cipher/ae/stream-cipher → encrypt+decrypt; mac → tag; kdf → keyderive; hash → digest; signature → sign+verify; pke → encrypt+decrypt+sign+verify; key-agree → keyderive; kem → encapsulate+decapsulate | Combiners, `other`, and `unknown` have none: a combiner's parts carry the functions (§8.5). Fixtures: 163/171 |
| Classical security level | `cp.algorithmProperties.classicalSecurityLevel` | covered | NIST SP 800-57 Part 1 Rev. 5: Table 2 for RSA/DSA/MODP/FFDHE/ECC and 3DES; Table 3 (HMAC column) for HMAC and the HMAC PRFs, so HMAC-SHA1 is 128 and HMAC with SHA-256 or longer is 256; the key size for AES, ChaCha20, and the other block ciphers; NULL is 0 | Combiners and the NIST post-quantum standards (ML-KEM, ML-DSA) are left unset: a combiner has no single Table 2 number (§8.5), and Table 2 has no row for the PQC schemes. So are RC4 (broken whatever its key size) and the MACs Table 3 does not rate (MD5, RIPEMD-160, SM3, UMAC). Signature algorithms named by hash and key type have none either (`SHA256-RSA`, `ECDSA-SHA384`, `DSA-SHA256`, and the SSH host-key algorithms `rsa-sha2-256` and `rsa-sha2-512`): their strength is the key's, and the key's component (`RSA-2048`, `ECDSA-P384`) carries the level; those named by a curve (`Ed25519`, `Ed448`, `ecdsa-sha2-nistp256`, `ssh-ed25519`) have the curve's. Sizes between Table 2 rows use the weaker row (4096-bit RSA is 128). Fixtures: 134/171 |
| OID | `cp.oid` | partial | Certificate algorithms from the certificate's ASN.1; IPsec, SSH, and TLS-group algorithms from a well-known catalog (NIST CSOR, PKCS #1, RFC 8410) | MODP/FFDHE groups, AES in CTR mode (NIST's `aes` arcs 9, 29, and 49 are AES-GMAC, RFC 9044), and Fortinet-private KEMs (Kyber, FrodoKEM, BIKE, HQC) have no OID to give. Fixtures: 76/171 |
| List | no 1.6 field; the CBOM's set of algorithm components | covered (interpretation) | — | The PDF's layout puts "List" under Algorithms, but its description speaks of the algorithms "employed by the quantum device or system". Read here as the list of algorithm components, which every CBOM with crypto has. See §8.2 |

Not a Table 9 element but always set where it applies:
`cp.algorithmProperties.nistQuantumSecurityLevel` (§6.6). Fixtures: 118/171.

### 2.2 Keys

CERT-In says the asset type for keys "is typically 'key'". CycloneDX 1.6 has
no `key` asset type; keys are `related-crypto-material` with a
`relatedCryptoMaterialProperties.type`.

| Element | CycloneDX 1.6 field | Status | Source in cbom-netscan | Notes |
|---|---|---|---|---|
| Name | `name` | covered | `<certificate component name> public key` / `private key`; `<tunnel name> pre-shared key` | Never contains a value. Fixtures: 40/40 |
| Asset Type | `cp.assetType` = `related-crypto-material`, `cp.relatedCryptoMaterialProperties.type` | covered | `public-key` (from the certificate), `private-key` (presence only), `secret-key` (IPsec PSK and RFC 8784 PPK, presence only) | Fixtures: 40/40 (19 public, 15 private, 6 secret) |
| id | `cp.relatedCryptoMaterialProperties.id` | partial | Public keys: `spki-sha256:<hex>`, the SHA-256 of the SubjectPublicKeyInfo | Private and secret keys get no id on purpose: any id derived from a secret could leak it, and a hashed PSK could be brute-forced. Fixtures: 19/40 |
| state | `cp.relatedCryptoMaterialProperties.state` | not yet | — | Planned, see §8.3. CERT-In's examples (active, revoked, expired) do not all exist in the 1.6 enum. Fixtures: 0/40 |
| size | `cp.relatedCryptoMaterialProperties.size` | partial | From the parsed certificate's public key (RSA and RSASSA-PSS modulus bits, DSA prime bits, EC curve bits, 256 for Ed25519, 448 for Ed448), also set on that certificate's private key | Never for a PSK (its length could only come from reading it), nor for a private key whose certificate does not parse, nor for an ML-DSA key (FIPS 204 names keys by parameter set, which the algorithm records). Fixtures: 34/40 |
| Creation Date | `cp.relatedCryptoMaterialProperties.creationDate` | not yet (not derivable) | — | A backup does not say when a key was created, and a certificate's notBefore is not the key's creation date (keys are often reused). Fixtures: 0/40 |
| Activation Date | `cp.relatedCryptoMaterialProperties.activationDate` | not yet | — | Planned as a documented convention (notBefore of the certificate that binds the key), see §8.4. Fixtures: 0/40 |

### 2.3 Protocols

| Element | CycloneDX 1.6 field | Status | Source in cbom-netscan | Notes |
|---|---|---|---|---|
| Name | `name` | covered | `FortiOS admin HTTPS TLS 1.3`, `FortiOS admin SSH`, `FortiOS IPsec phase1-interface <name>`, `FortiOS IPsec phase2-interface <name>`, `FortiOS SSL VPN TLS 1.3`, `FortiOS SSL VPN DTLS 1.2`, each with ` (vdom <name>)` or ` (global)` in multi-VDOM backups | Fixtures: 40/40 |
| Asset Type | `cp.assetType` = `protocol`, `cp.protocolProperties.type` | covered | `tls`, `ssh`, `ike` (phase1), `ipsec` (phase2) | Fixtures: 40/40 |
| Version | `cp.protocolProperties.version` | partial | TLS: one component per enabled version (`1.2`, `1.3`); IKE: `ike-version` (`1`, `2`) | SSH has no version setting in FortiOS and ESP (phase2) has no version, so those have none; an SSL VPN whose versions cannot be resolved gets one component without a version. Fixtures: 30/40 |
| Cipher Suites | `cp.protocolProperties.cipherSuites[]`; IKEv2: `ikev2TransformTypes.{encr,prf,integ,ke,auth}`; IKEv1, SSH, TLS groups: `cryptoRefArray` | partial | TLS 1.3: `ciphersuite` / `admin-https-ssl-ciphersuites`; IKE/IPsec: `proposal`, `dhgrp`, `addke1`…`addke7`; SSH: `ssh-enc-algo`, `ssh-mac-algo`, `ssh-kex-algo`, `ssh-hsk-algo`; TLS groups: `tls-groups` | TLS 1.2 and below: the suite list is set only by `algorithm high/medium/low` and depends on the firmware build, so it is recorded as `cipher-suites: unknown` (§7.2). Fixtures: 34/40 list cipher suites or algorithm references, 30 of them algorithm references (admin HTTPS TLS 1.3 lists suite names only); the 6 with neither are admin HTTPS TLS 1.1 and 1.2 |
| OID | `cp.oid` | not yet (no defined value) | — | No registry of OIDs that identify TLS, IPsec, or SSH as protocols was found (⚠U6 in docs/PLAN.md). Fixtures: 0/40 |

### 2.4 Certificates

All ten are filled from the certificate PEM parsed with Go's `crypto/x509`,
whenever the PEM parses. `crypto/x509` refuses two kinds of otherwise sound
certificate: a key on a curve Go does not implement (brainpool, secp256k1,
P-192) and a negative serial number. Such a certificate is read leniently
and keeps all ten, with `cbom-netscan:cert:parse=lenient` and the reason
(§4.3), but only if `crypto/x509` accepts it once that one field is replaced
(the key by a stand-in P-256 key, the serial by its absolute value), so a
certificate damaged in any other way is still unparseable. Fixtures: 19/20
(the twentieth is a deliberately broken PEM, which gets
`cbom-netscan:cert:parse=failed` and a warning).

| Element | CycloneDX 1.6 field | Status | Notes |
|---|---|---|---|
| Name | `name` | covered | `FortiOS certificate <local\|ca\|remote> <entry name>`, plus the scope in multi-VDOM backups. The entry name, not the subject, because the entry name is what IPsec and SSL VPN settings refer to; the subject is in Subject Name |
| Asset Type | `cp.assetType` = `certificate` | covered | |
| Subject Name | `cp.certificateProperties.subjectName` | covered | RFC 4514 string from Go, e.g. `CN=vpn.example.com,O=Example Lab` |
| Issuer Name | `cp.certificateProperties.issuerName` | covered | |
| Not Valid Before | `cp.certificateProperties.notValidBefore` | covered | UTC, RFC 3339 |
| Not Valid After | `cp.certificateProperties.notValidAfter` | covered | UTC, RFC 3339 |
| Signature Algorithm Reference | `cp.certificateProperties.signatureAlgorithmRef` | covered | bom-ref of the signature algorithm component, e.g. `ECDSA-SHA384` with OID `1.2.840.10045.4.3.3` |
| Subject Public Key Reference | `cp.certificateProperties.subjectPublicKeyRef` | covered | bom-ref of the public-key component, which references the key algorithm |
| Certificate Format | `cp.certificateProperties.certificateFormat` = `X.509` | covered | |
| Certificate Extension | `cp.certificateProperties.certificateExtension` = `pem` | covered | The 1.6 schema means the file extension; the certificate is stored as PEM in the backup. X.509v3 extensions (SAN, EKU) are not recorded |

Also recorded as properties, since 1.6 has no field for them:
`cbom-netscan:cert:serial` (hex) and `cbom-netscan:cert:sha256` (fingerprint).

## 3. What each FortiOS section produces

| Section (every scope) | Components | Research notes |
|---|---|---|
| `system global` | Admin HTTPS: one `tls` protocol per version in `admin-https-ssl-versions`; TLS 1.3 suites from `admin-https-ssl-ciphersuites`; `strong-crypto`, `admin-server-cert` (by name) recorded as properties; a configured `admin-server-cert` is linked to that local certificate | §3.1 |
| `system ssh-config` (`system global` in 7.0, 7.2 and 7.4.3) | Admin SSH: one `ssh` protocol referencing cipher, MAC, key-exchange, and host-key algorithms. With a defaults table, the section it lists the settings under is read, and a set line in the other is ignored with an `ssh-setting-ignored` warning; without a table, a set line in either section is read | §3.2 |
| `vpn ipsec phase1-interface`, `vpn ipsec phase1` | One `ike` protocol per tunnel; IKEv2 in `ikev2TransformTypes`, IKEv1 and unknown versions in `cryptoRefArray`; a PSK as a `secret-key` (presence only); RFC 8784 `ppk` / `ppk-secret` as a presence-only `secret-key` (not an IKE auth transform); a signature tunnel depends on its certificates | §3.3 |
| `vpn ipsec phase2-interface`, `vpn ipsec phase2` | One `ipsec` protocol per phase2, depending on its phase1 | §3.4 |
| `vpn certificate local/ca/remote`, `certificate local/ca/remote` | One `certificate` per entry, its public key, key algorithm, and signature algorithm; a `private-key` (presence only) for local certificates; `enroll-protocol` when set | §3.8 |
| `vpn ssl settings` | One `tls` protocol per enabled version (DTLS separately, where the firmware has DTLS tunnel settings: §7.5), referencing TLS groups and the server certificate | §3.7 |

Sections that hold crypto but are not read yet are listed in the CBOM's
metadata property `cbom-netscan:fortios:sections-not-inventoried` and give a
`section-not-inventoried` warning (§7.4). Crypto-related settings sections
(for example `system admin`, `system ha`) are listed in
`cbom-netscan:fortios:settings-not-inventoried`, without a warning. Sections
that were read are listed in `cbom-netscan:fortios:sections-inventoried`.

The device the backup comes from is recorded from its `#config-version=`
header, each value only when the header gives it:

| Metadata property | Example | From the header |
|---|---|---|
| `cbom-netscan:fortios:model` | `FGVMH6` | the model identifier before the version |
| `cbom-netscan:fortios:firmware` | `7.6.7` | the firmware version |
| `cbom-netscan:fortios:build` | `3704` | the build number |
| `cbom-netscan:fortios:vdom-mode` | `single`, `multi` | `vdom=0` or `vdom=1`; left out otherwise |

A backup read with `--no-header` records none of them.

FIPS-CC mode is recorded too, because the post-quantum TLS groups are
unavailable in it (`pkg/assess/rules/fortios-facts.json`): from
`config system fips-cc` / `status` in the global scope, or the documented
default (`disable`) for the firmware when the backup does not set it:

| Metadata property | Example |
|---|---|
| `cbom-netscan:fortios:fips-cc:value` | `disable`, `enable`, `fips-ciphers` (as the backup or the default gives it) |
| `cbom-netscan:fortios:fips-cc:source` | `configured` or `default` |
| `cbom-netscan:fortios:fips-cc:line` | the `set status` line, when configured |
| `cbom-netscan:fortios:fips-cc:default-source` | the defaults table's source, when a default |

Without a set line and a defaults table for the firmware, none is recorded. The defaults table a
component's values come from (`cbom-netscan:fortios:defaults-table`) names
only the release branch, such as `7.6`; firmware facts that changed within
a branch, such as post-quantum TLS from 7.6.5, need the exact version.
`assess` shows these properties in its report's header and coverage
section; nothing else in the CBOM changes with them.

## 4. Output properties

All property names start with `cbom-netscan:`. `fortios:` properties (and
`panos:` properties, §10.3) describe the configuration; `cert:` properties
describe a parsed certificate; `kex:`, `ipsec:`, and `auth:` properties say
what a peer can choose and how it authenticates, without a vendor's terms
(§4.5, §4.6).

### 4.1 Provenance: configured, default, unknown

Every configuration field an extractor uses is resolved to one of three
sources and recorded on the component that uses it:

| Property | Meaning |
|---|---|
| `fortios:<field>:source` | `configured` (a `set` line in the backup), `default` (no `set` line, or `unset`; the value is the documented default for this firmware), `inferred` (no `set` line and no defaults table for this firmware, but the value follows from another setting; only `authmethod` = `psk` when a `psksecret` is set and `authmethod-remote` is not, since the documented default is `psk` in every table), or `unknown` (no `set` line and no documented default) |
| `fortios:<field>:inferred-from` | what an `inferred` value follows from |
| `fortios:<field>:line` | the line of the `set`, when configured (plus an evidence occurrence) |
| `fortios:<field>:value` | the tokens used, for configured and default values. Tokens are filtered: an unknown token that looks like an option is kept and warned about (`unknown-token`); anything else is dropped without being shown, so stray secret text never reaches the output |
| `fortios:defaults-table` | the defaults table used (`7.0`, `7.2`, `7.4`, `7.6`, `8.0`), when any value on the component is a default |
| `fortios:<field>:default-source` | the document the default comes from (CLI reference page, verification date) |
| `fortios:<field>:default-note` | a caveat on that default, when the sources disagree (for example the IKE DH group default) |
| `fortios:<field>:unknown-reason` | why a value is unknown: the field is not documented for this firmware (for example `tls-groups` before 7.6.5) |

The seven `addke1`…`addke7` rounds are an exception: rounds that are set are
recorded as `fortios:addke<N>:source`/`:line`/`:value`, and when none is set
one `fortios:addke:source` (`default` or `unknown`) stands for all seven.

Rules: a default is used only when a defaults table covers the backup's
firmware and documents the field (§7.3). Nothing is guessed: with no table,
fields not set in the backup are `unknown`, and the CLI warns once
(`no-default-table`). Backups omit settings left at their default, so many
values are legitimately `default`.

Other configuration properties:

| Property | On | Meaning |
|---|---|---|
| `fortios:view` = `configured` | every protocol | The component shows the configured settings, not what is negotiated. Global options such as `strong-crypto` can narrow the effective set at run time (research notes §8.12); the CBOM records what is configured and marks what may be restricted, rather than computing the effective set |
| `fortios:strong-crypto-may-restrict`, `fortios:strong-crypto-may-restrict:reason`, `fortios:strong-crypto-may-restrict:cipher-suites`; `fortios:ssh-enc-algo:strong-crypto-may-restrict`, `fortios:ssh-mac-algo:strong-crypto-may-restrict` | admin HTTPS and SSH protocols | The configured option that `strong-crypto enable` may disable. `strong-crypto` does not apply to SSL VPN (§8.13), so SSL VPN components have no marker |
| `fortios:scope` | protocols in multi-VDOM backups | `vdom <name>` or `global` |
| `fortios:cipher-suites` = `unknown` | TLS 1.2 and below, DTLS | The suite list is not derivable from the backup (§7.2) |
| `fortios:tls-version` = `unknown` | SSL VPN | The versions could not be resolved, so one component stands for the section |
| `fortios:tls-groups:tls13-only` | SSL VPN TLS 1.2 and below, and the unknown-version component | The configured ML-KEM and hybrid groups, which are not referenced by this component because they are defined for TLS 1.3 only (§6.3) |
| `fortios:transport` = `dtls` | SSL VPN DTLS (§7.5) | Distinguishes DTLS from TLS, since 1.6 has no DTLS protocol type |
| `fortios:ike-transform-id` | DH group and KEM algorithms used by IPsec | The IKEv2 Transform Type 4 ID (the DH group number, or the KEM ID such as 36 for ML-KEM-768), because the component is named by algorithm |
| `fortios:ike-transform-id:private-use` = `true` | Kyber, FrodoKEM, BIKE, HQC | IDs 1080–1094 are in RFC 7296's private-use range (1024 and above): Fortinet's numbers, not IANA assignments |
| `fortios:mode:source` = `inferred` | ARIA-128/192/256-CBC and SM4-CBC | FortiOS names only the cipher (`aria128`, `sm4`), not the mode; CBC is inferred, as in every FortiOS proposal that pairs a cipher with a separate hash. SEED-CBC is not marked: RFC 4196 defines SEED in CBC mode for IPsec |
| `fortios:addke:applies`, `fortios:addke:applies-reason` | IKE tunnels with `addke` that is not counted | `no` on IKEv1 (RFC 9370 is IKEv2-only), `unknown` when the IKE version is unknown |
| `fortios:hybrid` | SSH hybrid key-exchange algorithm (the combiner) | Names its parts, e.g. `ML-KEM-768 + X25519` |
| `fortios:phase1name` | IPsec phase2 | The phase1 it belongs to |
| `fortios:psksecret` = `present`/`absent`, `fortios:psksecret:unused`; `fortios:psksecret:form`, `fortios:psksecret:line` | IPsec phase1; its pre-shared key component | Whether a PSK is set, and its form (`ENC`, `masked`, `plaintext`) and line, never its value; `psksecret:unused` names the authmethod when neither side uses the PSK (the peer may use its own `psksecret-remote`) |
| `fortios:psksecret-remote` = `present`; `fortios:psksecret-remote:form`, `fortios:psksecret-remote:line` | IPsec phase1; its remote pre-shared key component | The same for the remote key; `psksecret-remote:unused` when the peer does not use it (§4.6) |
| `fortios:eap`, `fortios:peer-ca` | IPsec phase1 | `enable` when the peer authenticates with EAP; the name of the CA the peer's certificate must chain to (§4.6) |
| `fortios:childless-ike` = `enable` | IPsec phase1, except IKEv1 | `childless-ike` is enabled (RFC 6023), so the first child SA may use its phase 2's own key exchange. `assess` notes it and keeps the phase 1's verdict ([docs/verdicts.md](docs/verdicts.md) §2). Absent otherwise; the documented default is `disable` |
| `fortios:mode:value` (with `:source`, `:line`) | IPsec phase1, except IKEv2 | `main` or `aggressive`: how IKEv1 sets up its phase 1. IKEv2 has no such mode, so nothing is recorded there. The documented default is `main`. On an algorithm, `fortios:mode` is the cipher mode (above) |
| `fortios:ppk:value` | IPsec phase1 | RFC 8784 PPK mode: `disable`, `allow`, or `require` |
| `fortios:ppk-secret` = `present`/`absent`, `fortios:ppk-secret:unused`; `fortios:ppk-secret:form`, `fortios:ppk-secret:line` | IPsec phase1; its post-quantum preshared key component | Whether a PPK is set, and its form, never its value; `ppk-secret:unused` when `ppk` is not `allow` or `require` |
| `fortios:certificate-kind` | certificates | `local`, `ca`, or `remote` |
| `fortios:source:value`, `fortios:range:value` (with `:line`) | certificates | The entry's `source` (`factory`, `user`, `bundle`) and `range` (`global`, `vdom`), when set to a known value |
| `fortios:enroll-protocol:value` (with `:line`) | local certificates | `none`, `scep`, `cmpv2`, `acme2`, or `est`, when set |
| `fortios:referenced-from` | global certificates | The VDOMs whose tables list this certificate by name (§6.4), e.g. `vdom branch, vdom root` |

### 4.2 Private keys

A certificate's private key, an IPsec PSK, and an IPsec RFC 8784 PPK
become a component that records presence only. The value is never parsed,
decoded, stored, or printed; `model.Material` has no value field at all.

| Property | Meaning |
|---|---|
| `fortios:private-key` = `present` | The local certificate has a private-key value |
| `fortios:private-key:form` | How the key is stored in the backup, decided from the first token or the PEM BEGIN line (and, for traditional keys, the Proc-Type header) only: |

| Form | Value looks like | Warning |
|---|---|---|
| `ENC` | `ENC <blob>`: encrypted by FortiOS | none |
| `masked` | `FortinetPasswordMask` | none |
| `encrypted-pem` | `-----BEGIN ENCRYPTED PRIVATE KEY-----` (PKCS #8, encrypted), or `-----BEGIN RSA/EC/DSA PRIVATE KEY-----` directly followed by `Proc-Type: 4,ENCRYPTED` (RFC 1421) | none |
| `plaintext-pem` | `-----BEGIN PRIVATE KEY-----` (PKCS #8, unencrypted), or a traditional RSA/EC/DSA key without that header | `plaintext-private-key`: the key is unencrypted in the backup |
| `pem-encryption-unknown` | `-----BEGIN OPENSSH PRIVATE KEY-----` or another `… PRIVATE KEY` label | `plaintext-private-key`: the key *may* be unencrypted (§8.1) |
| `other` | anything else | none |

Leading whitespace and UTF-8 byte order marks are skipped before the BEGIN
line, and text after the BEGIN line's closing dashes is ignored, so neither
hides a key.

### 4.3 Certificates

| Property | Meaning |
|---|---|
| `cert:is-ca` | Basic constraints CA flag |
| `cert:validity-days` | The validity period in days, counted as the CA/Browser Forum Baseline Requirements define it: from notBefore **through** notAfter inclusive (BR §1.6.1, "Validity Period"), with any part of a day counting as a whole day (BR §6.3.2). So a certificate whose notAfter is exactly 365 days after its notBefore shows **366**: notAfter's own second is part of the period and starts a 366th day. A certificate valid for at most 365 days ends one second earlier |
| `cert:cabf-max-days` | The Baseline Requirements maximum for a Subscriber Certificate, with the rule used, e.g. `200 (notBefore on or after 2026-03-15; Baseline Requirements §6.3.2)`. The rules are keyed to the issue date, which a certificate does not carry, so its start date (notBefore) stands in for it: 398 days before 2026-03-15, 200 from 2026-03-15, 100 from 2027-03-15, 47 from 2029-03-15. A backdated notBefore selects an earlier, longer limit. `not applicable: CA certificate` for CA certificates |
| `cert:exceeds-cabf-max` | `true` when validity-days is above that maximum. **Informational only** (§6.7) |
| `cert:cabf-applicability` | Says so on every component that has exceeds-cabf-max: the limit binds only publicly trusted TLS server certificates, and internal VPN certificates are not bound by it |
| `cert:expired` | `true`/`false` at the reference time, or `not evaluated` when there is none; `true` also gives a `cert-expired` warning |
| `cert:expiry-checked-at` | The reference time: the current time, or under `--reproducible` the `SOURCE_DATE_EPOCH` time. With `--reproducible` and no `SOURCE_DATE_EPOCH`, expiry is not evaluated, so reproducible output does not change from day to day |
| `cert:serial`, `cert:sha256` | Serial number (hex) and SHA-256 fingerprint of the DER certificate |
| `cert:parse` = `failed` | The PEM did not parse; the component has no certificate details |
| `cert:parse` = `lenient` | `crypto/x509` refused the certificate for one of the two reasons below and nothing else (it accepts the certificate with that field replaced), so it has all its details, as `crypto/x509` reads them. Nothing is verified either way |
| `cert:lenient-reason` | Why `crypto/x509` refused it: `negative serial number` (RFC 5280 §4.1.2.2 requires a positive one) or `elliptic curve not implemented by crypto/x509`, or both, separated by `; `. Fixed strings, not Go's error text, so the output does not change with the Go version |
| `cert:additional-certificate-blocks` | Further CERTIFICATE blocks in the field (a chain); not inventoried (§7.1) |
| `cert:key-blocks-in-certificate-field` | Private key blocks found in the certificate field, from their BEGIN lines; never decoded |
| `cert:other-pem-blocks` | Other PEM blocks in the certificate field, for example a CSR |

### 4.4 Merging and merge conflicts

Each algorithm is one component per backup, shared by every protocol that
uses it, with an evidence occurrence for every place it is configured. Its
bom-ref is `crypto/` plus the first 16 hex digits of SHA-256 over asset type
and name, so every extractor computes the same bom-ref for the same algorithm
without coordinating. The backup's file name is not part of it (it is in the
evidence), so the same component gets the same bom-ref in every backup of a
device, and CBOMs of nightly backups can be compared ref by ref. The OID is not part of
that hash, but it is part of the merge key below, so two algorithms with one
name and different OIDs are two components; the second gets a bom-ref that
also covers its OID, so bom-refs stay unique.

When a second copy of a component (same type, name, and OID) is added, it is
merged into the first:

- evidence occurrences are added unless an identical one is already there;
- properties are combined; if both copies set a property to different
  values, the smaller value is kept, so the result does not depend on
  extractor order, and a `merge-conflict` warning names both values;
- `DependsOn` is the union of both copies, first-seen order (the emitter
  sorts the refs);
- the algorithm, protocol, certificate, or material details of the first
  copy are kept; if the second copy's details differ, that is a
  `merge-conflict` warning too, except for protocols, certificates, and a
  certificate's keys, which are kept as separate components named
  `… (line N)` so a second `edit` with the same name cannot hide weaker
  crypto. N is the line of
  that second `edit`, the line the parser's `duplicate-edit-name` warning
  for that case also gives. A copy whose name has a line already, such as a
  third one on the same line of a PAN-OS file, is named
  `… (duplicate DIGEST)`, after a digest of its details. `merge-conflict`
  warnings include the file and line of the second copy when it has evidence.

A merge conflict means two extractors disagree about the same component,
which is a bug. Tests check that extractors define shared algorithms
identically (`extract/shared_test.go`), that the CBOM is byte-identical
whichever order the extractors run in, and that the fixtures produce no
merge conflict.

### 4.5 Key exchange options

The references alone do not say which key exchange options a peer can
choose. A protocol references a hybrid group and also its parts (§6.3), so
X25519 offered on its own and X25519 inside `X25519MLKEM768` look the same;
and IKEv2 `ke` holds the DH groups, which are alternatives, together with
the RFC 9370 additional key exchanges, which are extra rounds. `ke` also
lists a KEM that a peer may skip, because its round is optional, just like
one that every peer must use, so a program that reads only `ke` can take
optional ML-KEM for mandatory. These properties say it, by component name,
in configured order, without a vendor's tokens:

| Property | On | Value |
|---|---|---|
| `kex:options` | TLS, SSH, IKE, and IPsec phase 2 | The options a peer can choose from: the TLS groups, SSH key exchange methods, IKE DH groups, or phase 2 PFS groups. A hybrid is listed by its own name; its parts are not options. TLS 1.2 and below list the classical groups only (§6.3); a key transport suite, if the unknown suite list (§7.2) allows one, is not listed, and is classical too. `none` for a phase 2 without PFS, whose keys come from its phase 1 alone (RFC 7296 §2.17) |
| `kex:additional-<N>` | IKEv2 tunnels and their phase 2s with `addke<N>` set | Round N's options, e.g. `ML-KEM-768`. `none` among them means the round is optional (RFC 9370 §2.2.1), so a peer without those KEMs skips it. IKEv1 rounds do not apply and get nothing |
| `kex:ppk` | IKEv2 tunnels | `required` or `optional`: an RFC 8784 post-quantum preshared key is mixed into the keys, when `ppk` is `require` or `allow` and a `ppk-secret` is present. It says what is configured: before 8.0.0 FortiOS does not apply the key on a tunnel with `eap enable` (`fortios:eap`), and `assess` then does not count it |
| `kex:unknown-reason` | any protocol | Why `kex:options` is absent, or why `unknown` is among the options there or in a round. From PAN-OS only, so far; `assess` shows it as the reason of an `unknown` verdict |
| `ipsec:phase1` = `any` | IPsec phase 2s that depend on several phase 1s | Any one of them can create the tunnel's keys, so an attacker needs only the weakest. From PAN-OS only (§10.4); a FortiOS phase 2 has one phase 1 |
| `ipsec:phase1` = `unknown` | IPsec phase 2s that name an IKE gateway that is not in the file | A phase 1 that can create the tunnel's keys is not in the CBOM, so nothing is known about the tunnel, whatever the phase 1s are that it depends on. From PAN-OS only |

`unknown` in a list stands for an option the tool does not recognise (a
kept unknown token, or one dropped as not a valid option), so the list is
never mistaken for a complete one. `kex:additional-<N>` and `kex:ppk` are
`unknown` when the IKE version is unknown, since both apply to IKEv2 only.
The properties are absent when the options are not known: admin HTTPS (its
groups are not in the backup), an SSL VPN component whose version is
unknown, a field that is unknown (§4.1), a phase 2 whose `pfs` is unknown,
and TLS 1.2 with only TLS 1.3 groups configured.

### 4.6 The peer's authentication

An IKE tunnel's CycloneDX auth references (`ikev2TransformTypes.auth`, or
the `cryptoRefArray` for IKEv1) and the certificates it depends on describe
this device's own credential. In IKEv2 each side authenticates with its own
method and keys (RFC 7296 §2.15), so two vendor-neutral properties record
the peer's:

| Property | Value |
|---|---|
| `cbom-netscan:auth:remote` | `psk`, `signature`, `eap`, or `unknown` |
| `cbom-netscan:auth:remote-refs` | the bom-ref of what the configuration holds about the peer's credential: the pre-shared key it uses, or the CA certificate its certificate must chain to. Several bom-refs, separated by spaces, are CA certificates of which any one is enough (PAN-OS, §10.4). Absent when there is none |

From FortiOS:

- `authmethod-remote` sets the peer's method. Without it the peer is taken to
  use `authmethod`, recorded as `fortios:authmethod-remote:source` =
  `inferred`, since FortiOS documents `authmethod-remote` without a default.
- `eap enable` makes it `eap` (`fortios:eap`), taking FortiOS as the EAP
  server, as in FortiClient dial-up; nothing is inferred then.
- A peer using `psk` uses `psksecret-remote` when set (a presence-only
  component named "… remote pre-shared key"), otherwise the tunnel's
  `psksecret`: one key both ways. A `psksecret-remote` is recorded whenever
  it is set, and marked `fortios:psksecret-remote:unused` when the peer does
  not use it.
- IKEv1 negotiates one method for both peers: the peer uses `authmethod` and
  `psksecret`, and `authmethod-remote`, `eap` and `psksecret-remote` are
  ignored.
- A peer using `signature` is bound by a CA only with `peertype peer`, a
  `config user peer` entry (in the tunnel's VDOM) whose `ca` is in the backup and whose
  `mandatory-ca-verify` is not `disable`, and `cert-trust-store` not `ems`
  (`fortios:peer-ca` names it). `peertype any`, `one` and `dialup` accept
  any installed CA, including factory ones that are not in the backup. The
  peer's own certificate is never in a configuration. Only the CA's own key
  counts: a CA with a classical key makes the peer's side classical. This
  takes the CA named in `user peer` as the trust anchor, against whose key
  FortiOS checks the peer's certificate; Fortinet does not document whether
  it also builds the chain on to a root, in which case that root's key
  would count too. Either way the result is never better than it should
  be: an ML-DSA CA under an RSA root gives `unknown`, not `pq`.

## 5. Warnings

Warnings go to stderr as `file:line: warning: message [code]`. They never
contain a secret value or the content of a key or certificate. Every
warning, from the parser or an extractor, counts toward the
`--max-evidence` limit ([SECURITY.md](SECURITY.md#resource-limits)). These are
the codes for FortiOS; §10.5 has those for PAN-OS.

| Code | Meaning |
|---|---|
| `no-default-table` | No defaults table for this firmware; unset fields are `unknown` |
| `ssh-setting-ignored` | An SSH algorithm setting is set in the section this firmware does not read it from (`system global` or `system ssh-config`, per its defaults table); the line is ignored |
| `unknown-token` | A configured token is not a known option (kept if it looks like one, dropped and not shown otherwise) |
| `implied-next` | An `end` closed an `edit` without `next`; read as `next` then `end` |
| `no-header` | The input has no `#config-version=` header (read with `--no-header`, as for `show full-configuration` output): the model and firmware version are unknown, so no defaults table applies |
| `vdom-mode-unknown` | The header has no `vdom=` field, or a value other than 0 or 1; the VDOM mode is taken from the configuration instead |
| `vdom-mode-conflict` | The header declares single-VDOM (`vdom=0`), but the file has a top-level `config global` or `config vdom` block; it is kept as an ordinary block |
| `unexpected-content` | In a multi-VDOM backup, lines outside the expected structure: `set` or `edit` lines directly in `config global`, lines outside an `edit` in `config vdom`, or top-level blocks outside both. They are ignored, or the blocks are placed in the global scope. Top-level blocks outside both, as in a per-VDOM export, get one warning with their count |
| `opaque-secrets` | The backup has a `#private-encryption-key=` line, so its secret fields are encrypted with that key; they are reported as present only |
| `section-not-inventoried` | The backup has crypto sections the CBOM does not cover yet |
| `no-inventoried-section` | The backup has none of the sections the CBOM inventories, so every value in the CBOM is a firmware default or unknown |
| `plaintext-psk` | An IPsec PSK is stored in plaintext in the backup |
| `plaintext-ppk` | An IPsec RFC 8784 post-quantum preshared key is stored in plaintext in the backup |
| `plaintext-private-key` | A private key is, or may be, stored unencrypted (§4.2) |
| `private-key-in-certificate-field` | A certificate field also holds a private key block |
| `cert-unparseable` | A certificate entry has no PEM that parses (and is not a VDOM reference) |
| `cert-expired` | A certificate expired before the reference time |
| `cert-reference-missing` | A VDOM entry refers to a global certificate that is not in the backup; reported once, not again by the protocols that use the name |
| `unknown-algorithm` | A certificate's key or signature algorithm is not one the tool recognises; it is a bare `OID …` component of primitive `unknown` |
| `unknown-certificate` | A tunnel or SSL VPN names a certificate that is not among the local certificates it can use (for example a built-in one) |
| `cert-reference-ambiguous` | A tunnel, the SSL VPN or admin HTTPS names a local certificate whose `edit` blocks carry different certificates; it is linked to the first copy, but FortiOS applies a later `edit` on top, so the device may use another |
| `unknown-phase1` | A phase2 names a phase1 that is not defined in the same scope |
| `addke-not-ikev2`, `addke-applies-unknown` | `addke` on an IKEv1 tunnel, or on one whose IKE version is unknown; not counted |
| `ssl-version-range-empty` | SSL VPN minimum version is above the maximum |
| `merge-conflict` | Two extractors disagree about one component (§4.4) |
| `duplicate-edit-name` | A table has two `edit` blocks with the same name; both are kept |

## 6. Design decisions

### 6.1 One component per algorithm, many references

A CBOM of a firewall lists each algorithm once, with every place it is
configured as evidence, and protocols reference it. A policy asking "where is
3DES used?" gets one component with all its locations. CycloneDX 1.6 has the
references for this: `cryptoRefArray`, `ikev2TransformTypes`, and
`dependencies`.

### 6.2 Names by algorithm, not by protocol token

DH groups are named `MODP-2048`, `ECP-384`, `X25519` rather than "group 14":
IKE group 31, the X25519 part of an SSH hybrid, and the TLS group `X25519` are
the same algorithm and become one component. The IKE number is kept as
`ike-transform-id`. TLS FFDHE groups (RFC 7919) are named `FFDHE-2048` and
kept apart from IKE's MODP groups (RFC 3526): they are different groups of
the same size.

### 6.3 Hybrid key exchange and post-quantum TLS groups

- A hybrid key exchange is a `combiner` algorithm that depends on its parts,
  which are their own components; the protocol references the combiner and
  the parts. A policy looking for ML-KEM finds it, and one rejecting
  classical-only key exchange sees the exchange is not classical-only.
  - SSH `mlkem768x25519-sha256` → combiner, parts `ML-KEM-768` and `X25519`.
  - TLS groups use their IANA names (RFC 10024): `X25519-MLKEM768` →
    `X25519MLKEM768` (ML-KEM-768 + X25519), `P-256-MLKEM768` →
    `SecP256r1MLKEM768` (ML-KEM-768 + ECP-256), `P-384-MLKEM1024` →
    `SecP384r1MLKEM1024` (ML-KEM-1024 + ECP-384).
- IKEv2 additional key exchanges (`addke1`…`addke7`, RFC 9370) are not a
  combiner: each round is a separate key exchange. Each KEM is added to the
  tunnel's `ke` transforms next to the DH group, with the rounds kept as
  `addke<N>:value` properties, since 1.6 has no per-round slot.
- CycloneDX 1.6 has no TLS-groups field, so groups go into `cryptoRefArray`
  as algorithm components (1.7 adds `cipherSuite.tlsGroups`).
- ML-KEM and hybrid groups are defined for TLS 1.3 only
  (draft-ietf-tls-mlkem registers them "for use in TLS 1.3"; RFC 10024
  defines the hybrids "for TLS 1.3"), and TLS 1.2 has no KEM key exchange.
  So only the TLS 1.3 component references them. TLS 1.2 and below, and an
  SSL VPN component whose version is unknown (it may stand for TLS 1.2),
  reference only the classical groups and list the others in
  `tls-groups:tls13-only`.
- Because a protocol references a hybrid and its parts, `kex:options`
  (§4.5) lists the groups and methods that are actually offered.

### 6.4 VDOM references to global certificates

In a multi-VDOM backup each VDOM's certificate tables also list the global
(factory) certificates by name, with `range global` and no PEM. Such an
entry is a reference to the global certificate of the same name, not a
certificate:

- it adds no component (no duplicate) and no `cert-unparseable` warning;
- the global certificate gets an evidence occurrence for each VDOM entry and
  `referenced-from`;
- an IPsec tunnel or SSL VPN in the VDOM that names it links to the global
  component;
- if the global certificate is missing, one `cert-reference-missing` warning
  reports it, and the protocols that use the name do not warn again.

Name lookup goes from the protocol's scope to global, never to another VDOM;
a name found nowhere gives `unknown-certificate`. Entries that are neither
references nor contain a PEM keep `cert-unparseable`.

### 6.5 IPsec authentication (review item M2)

A tunnel with `authmethod signature` depends on each local certificate its
`certificate` field names, and its auth transform (IKEv2) or
`cryptoRefArray` (IKEv1) references the certificate key's algorithm, for
example `RSA-2048`. A PSK tunnel's auth references its `secret-key`
component; its `certificate` field is not linked.

### 6.6 Quantum security level

`nistQuantumSecurityLevel` is `0` on classical public-key algorithms
(`key-agree`, `signature`, `pke`), which Shor's algorithm breaks; CycloneDX
1.6 defines 0 as "none of the categories are met". ML-KEM-512/768/1024 are
1/3/5 (FIPS 203). It is left unset on symmetric algorithms, combiners (judge
them by their parts), and the non-NIST KEMs (Kyber, FrodoKEM, BIKE, HQC),
which have no NIST category.

### 6.7 The CA/Browser Forum check is informational

The Baseline Requirements limit the validity of publicly trusted TLS server
certificates. A firewall's IPsec and SSL VPN certificates are usually issued
by a private CA and are not bound by them, so `exceeds-cabf-max=true` is not
a finding by itself; it never gives a warning, and `cabf-applicability` says
why on each component. It is useful for the certificates that are publicly
trusted (for example an SSL VPN portal certificate from a public CA) and as
a lifetime indicator ahead of the shorter limits. Expiry, by contrast, is a
warning.

### 6.8 Certificate keys and signatures: one Ed25519, separate from ssh-ed25519

- Key algorithms are named by key: `RSA-<bits>` (`pke`), `ECDSA-P256/P384/
  P521` (`signature` with the curve), `DSA-<bits>` (`signature`; the size of
  the prime p, read from the key's parameters, as RSA's is from its modulus),
  `Ed25519`, and `Ed448`. Signature algorithms use Go's names (`SHA256-RSA`,
  `ECDSA-SHA384`, `DSA-SHA256`), with OIDs read from the certificate's ASN.1
  so algorithms Go does not know still get one. Go does not know Ed448
  either; it is recognised by its OID (`1.3.101.113`).
- Keys Go 1.26 does not turn into a key are recognised by OID too:
  - `RSASSA-PSS-<bits>` (`1.2.840.113549.1.1.10`, RFC 4055): an RSA key
    that may only make PSS signatures, so `signature`, not `pke`, and
    quantum level 0 like every RSA key. It has its own name because its OID
    differs from `RSA-<bits>`'s. Its signatures are Go's `SHA256-RSAPSS`
    and so on.
  - `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` (FIPS 204; NIST OIDs
    `2.16.840.1.101.3.4.3.17` to `.19`): `signature` with parameter set
    `44`/`65`/`87` and NIST quantum category 2, 3, or 5. Like Ed448, pure
    ML-DSA uses one OID for the key and the signature, so it is one
    component. It has no classical level (Table 2 has no row for it) and no
    key size (FIPS 204 names keys by parameter set).
  - `SLH-DSA-<set>` and `HashSLH-DSA-<set>-with-<hash>` (FIPS 205; NIST
    OIDs `2.16.840.1.101.3.4.3.20` to `.31` and `.35` to `.46`), for example
    `SLH-DSA-SHA2-128s`: `signature` with the parameter set (`SHA2-128s`)
    and NIST category 1, 3 or 5 (FIPS 205 Table 2), one component for the
    key and the signature, like ML-DSA. The `pqc` rule set counts SLH-DSA
    as post-quantum from version 2 on.
  - In a certificate read leniently (§2.4), an EC key on a curve Go does
    not implement is named by the curve's OID: `ECDSA-brainpoolP256r1` and
    the other brainpool r1 curves (RFC 5639), `ECDSA-secp256k1`, and
    `ECDSA-P192` (curve `secp192r1`), with the curve's size as key size.
- Pure Ed25519 uses one OID (`1.3.101.112`, RFC 8410) for the key and the
  signature, and Go names both `Ed25519`. They are the same algorithm, so they
  are one component with one definition (`signature`, curve `ed25519`).
  Ed448 is the same case: one OID for both, one component `Ed448`
  (`signature`, curve `ed448`, key size 448).
  Defining it twice under one bom-ref caused a merge conflict, now guarded by
  a test that no signature algorithm can share a key algorithm's name unless
  the definitions match.
- The SSH host-key algorithm `ssh-ed25519` is a separate component (own name,
  own bom-ref), described identically (`signature`, curve `ed25519`, quantum
  level 0). The primitive is the same, but the identifiers and contexts
  differ: `ssh-ed25519` is SSH's name for the host-key signature scheme,
  negotiated in the SSH handshake (RFC 8709), while `Ed25519` is the X.509
  key and signature algorithm identified by OID. Keeping SSH's name lets a
  reader match the component to the `ssh-hsk-algo` setting and the SSH
  algorithm lists, and a policy can still find all Ed25519 use by primitive
  and curve.

### 6.9 Secrets

- Never output a secret: PSKs, `ENC` values, passwords, private keys. Report
  presence and form only.
- PEM values are told apart by their BEGIN and END lines before anything is
  decoded, and only CERTIFICATE blocks are ever decoded. A CERTIFICATE block
  with another BEGIN line inside (a pasted key) is not decoded either, since
  `pem.Decode` would skip the bad base64 and decode the inner block.
- Unknown tokens that do not look like options are dropped without being
  echoed, and warnings never quote values.
- Evidence records the backup's file name only, never its path (paths leak
  user names).
- Encrypted backups (`#FGBK`) are refused, not decrypted.

### 6.10 Reproducible output

Components are sorted (protocols, algorithms, certificates, material, then by
name), dependencies by ref, evidence occurrences by location. With
`--reproducible`, the serial number is a UUIDv5 derived from the backup's
SHA-256 and the tool version, and the timestamp and the expiry reference time
come from `SOURCE_DATE_EPOCH` (omitted, and expiry not evaluated, when it is
unset), so two runs give byte-identical output.

## 7. Known limitations and accepted risks

### 7.1 Only the first certificate of a chain

A certificate field may hold a chain. Only the first CERTIFICATE block is
parsed and inventoried; the others are counted in
`cert:additional-certificate-blocks`. Intermediate certificates in a local
certificate's field are therefore not in the CBOM.

### 7.2 TLS 1.2 cipher suites are unknown

For TLS 1.2 and below, FortiOS sets the suites with `algorithm
high/medium/low` and `banned-cipher` (SSL VPN), or the static-key and
banned-cipher options (admin HTTPS). The resulting list depends on the
firmware build and is not documented as a list, so the CBOM records the
settings and `cipher-suites: unknown` instead of guessing. A live scan
(testssl.sh) is the way to fill it.

### 7.3 Defaults only for specific firmware versions

Defaults tables cover FortiOS **7.0.14–7.0.19**, **7.2.8–7.2.14**,
**7.4.4–7.4.14**, **7.6.0–7.6.9**, and **8.0.0–8.0.3**, for `system global`,
`system ssh-config`, the IPsec phase1/phase2 tables, and `vpn ssl settings`.
In 7.0 and 7.2 the SSH algorithm settings are in `system global` (their CLI
references have no `system ssh-config` page), and they are read from there;
those versions document no host key algorithm setting, so `ssh-hsk-algo` is
`unknown`. 7.4.3, which has no table, still keeps them in `system global`,
with the host key algorithms as `ssh-hostkey-algo`: its set lines for the other
three are read, but a configured `ssh-hostkey-algo` is not, so `ssh-hsk-algo` is
`unknown` there even when configured. Older firmware may use other SSH
settings, which are not read. The 7.0 and 7.2 tables were taken from the CLI reference pages
of every covered patch release (the earlier patches have no CLI reference
online), and the only default that changes is `ssh-kex-algo` in 7.2.8. Other versions get no defaults: fields not set in the
backup are `unknown`, with one `no-default-table` warning. Some defaults
also differ within a table by build (`byVersion`, for example `tls-groups`
from 7.6.5).

### 7.4 Sections not inventoried yet

These hold crypto but are not read; when present they are listed in
`sections-not-inventoried` and warned about: `vpn ipsec manualkey`,
`vpn ipsec manualkey-interface`, `vpn qkd`, `vpn certificate crl`,
`vpn certificate ocsp-server`, `vpn certificate hsm-local`,
`vpn certificate setting`, `certificate crl`, `firewall ssh local-key`,
`firewall ssh local-ca`, `firewall ssl-ssh-profile`, `firewall vip` (only
with SSL offload), `firewall access-proxy`,
`firewall access-proxy-virtual-host`, `ztna web-proxy`,
`ztna service-connector`, `system snmp user`, `wireless-controller vap`.

### 7.5 Other limitations

- Table 9 elements not filled yet: key state, Activation Date (§2; §8.3–8.4),
  and algorithm OIDs for MODP groups, AES in CTR mode, and Fortinet-private
  KEMs.
- `admin-server-cert` is linked to a certificate component only when it is
  configured; the default `Fortinet_GUI_Server` is recorded by name only.
- The effective cipher set under `strong-crypto` is not computed; options it
  may disable are marked (§4.1).
- SSH `diffie-hellman-group-exchange-sha1` and `-sha256` (DH-GEX, RFC 4419)
  choose the MODP group size during the handshake, within limits the client
  and server set; the configuration does not say which, so these components
  have no parameter set (key size). They are classical whatever the size.
- `ike-transform-id` is added by the IPsec extractor, so an X25519 or
  ML-KEM-768 component that only SSH uses has none. That is expected: the ID
  is an IKE number.
- Certificate validity is judged against today's Baseline Requirements text;
  the limits before 2020 are not modelled.
- DTLS tunnel settings exist in 7.0, 7.2, 7.4 and 7.6.0–7.6.2 (they are not
  in the 7.6.3 and later CLI references), so DTLS components appear only for
  those versions. With no defaults table (an uncovered patch, or
  `--no-header`), DTLS is reported only when the backup sets
  `dtls-tunnel enable`: a backup that leaves it at its default, which is on
  in those versions, gets no DTLS component.
- `merge-conflict` warnings name the component and, when the second copy
  has evidence, its file and line.
- CycloneDX 1.6 only; a 1.7 emitter (with `tlsGroups` and certificate
  extensions) is planned.
- Fixture syntax comes from Fortinet's CLI reference; checks on a FortiGate-VM
  (⚠U1–U3 in docs/PLAN.md) are still open.

### 7.6 Accepted risk: a forged Proc-Type header hides a plaintext key (R2)

A traditional RSA/EC/DSA key is classified `encrypted-pem` when
`Proc-Type: 4,ENCRYPTED` directly follows its BEGIN line. The body is never
read, so someone who hand-edits a plaintext key to add that header would
suppress the `plaintext-private-key` warning. This is accepted and not
fixed: the header is written only by tools that really encrypted the key,
so it cannot appear by accident, and anyone able to edit the backup can
also remove the key or the warning's cause in other ways. Checking further
would mean decoding the key body, which cbom-netscan does not do.

## 8. Open decisions

### 8.1 Detecting whether an OpenSSH-format key is encrypted

An `-----BEGIN OPENSSH PRIVATE KEY-----` value records its encryption inside
the base64 body. The key format (OpenSSH `PROTOCOL.key`) is: the magic
`openssh-key-v1`, `ciphername`, `kdfname`, `kdfoptions`, the number of keys
N, N public keys, and the encrypted, padded list of private keys. For an
unencrypted key `ciphername` and `kdfname` are `none` and `kdfoptions` is
empty. Today such a key is `pem-encryption-unknown` with a warning that it
*may* be unencrypted. Options:

1. Keep it as is: never decode any of a key's body. Simple and consistent
   with §6.9, at the cost of a vague warning.
2. Decode only the start of the body, the first few dozen bytes, which hold
   the magic and the length-prefixed cipher name, and read nothing past it. The cipher name is metadata, not
   key material, but this is the only place cbom-netscan would decode part
   of a key.
3. Decide when `firewall ssh local-key` and `firewall ssh local-ca` are
   inventoried: those are where FortiOS stores OpenSSH-format keys (research
   notes §3.8). In a certificate's `private-key` field this format is unusual.

### 8.2 Table 9 "List"

Read as the list of algorithm components (§2.1). If CERT-In means a
per-system list of algorithms, as its "quantum device or system" wording
suggests (a QBOM idea), the CBOM's algorithm components already are that
list for a firewall; no extra field would be added either way.

### 8.3 Key state

CycloneDX 1.6's `state` enum is `pre-activation`, `active`, `suspended`,
`deactivated`, `compromised`, `destroyed`; CERT-In's examples include
`revoked` and `expired`, which it lacks. A backup does not show whether a key
is in use. One option: `active` for keys of certificates that a protocol
uses, nothing otherwise, and a property for expiry.

### 8.4 Activation Date

The certificate's notBefore is the earliest the key could have been used
through that certificate, not necessarily when the key became operational.
Using it would fill the element but needs to be documented as a convention.

### 8.5 Crypto Functions and Classical security level

Filled from `pkg/internal/algo.Complete`: functions by the algorithm's
primitive (not by which protocol slot used it, so AES-256-GCM in SSH and
IPsec is one component), and classical bits from NIST SP 800-57 Part 1
Rev. 5: Table 2, Table 3's HMAC column for HMAC (a keyed MAC needs
pre-image resistance, not collision resistance, so HMAC-SHA1 is 128, not
80), or the key size of a symmetric cipher. Algorithms those tables do not
rate, and RC4, are left unset instead of being given a number. A
combiner's classical level is left unset: it is not a single Table 2
number (neither the stronger nor the weaker of its parts is recorded as
the combiner's own level). NIST KEMs (ML-KEM) have a NIST quantum level
instead of a Table 2 classical number.

## 9. Sources

- CERT-In, *Technical Guidelines on SBOM, QBOM & CBOM, AIBOM and HBOM*,
  version 2.0, dated 09.07.2025, Table 9, printed pp. 45–48:
  <https://cert-in.org.in/PDF/TechnicalGuidelines-on-SBOM,QBOM&CBOM,AIBOM_and_HBOM_ver2.0.pdf>
  (read 2026-10-14; SHA-256 of the file read:
  `28aa48f329114d665f8e4f8c4d2f33baf4981e29168a318e6e719c11a5ff5151`).
- CycloneDX 1.6 JSON schema: <https://cyclonedx.org/schema/bom-1.6.schema.json>
- FortiOS field names, defaults, and versions: `docs/fortios-parser-research.md`
  (§3.1–3.12 field tables, §7 CBOM mapping, §8 edge cases), which cites the
  FortiOS CLI references and administration guides it was taken from.
- PAN-OS element names, options, and defaults: `docs/panos-parser-research.md`,
  which quotes the pages of Palo Alto Networks it was taken from.
- CA/Browser Forum Baseline Requirements, §1.6.1 ("Validity Period") and
  §6.3.2: <https://github.com/cabforum/servercert/blob/main/docs/BR.md>
- RFC 10024 (ECDHE-MLKEM hybrid groups for TLS 1.3; draft-ietf-tls-ecdhe-mlkem-05)
  and draft-ietf-tls-mlkem-11 (ML-KEM groups for TLS 1.3).
- RFC 9370 (multiple key exchanges in IKEv2), RFC 7296 §3.3.2 (private-use
  transform IDs), IANA IKEv2 Transform Type 4 registry.
- RFC 7919 (FFDHE groups), RFC 3526 (MODP groups), FIPS 203 (ML-KEM).
- RFC 8410 (Ed25519 and Ed448 in X.509), RFC 8032 §5.2 (Ed448), RFC 3279
  §2.3.2 (DSA keys in X.509), RFC 8709 (Ed25519 in SSH), RFC 1421 (PEM
  Proc-Type header), RFC 7468 (PEM labels).
- OpenSSH `PROTOCOL.key`:
  <https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.key>

## 10. PAN-OS (beta)

The `panos` command reads the XML configuration of a Palo Alto Networks
firewall (`pkg/panos`). Beta means: it follows the documentation, and it was
tested with hand-written and with published configuration files, but its results
have not been compared with a running firewall yet. The research notes
([docs/panos-parser-research.md](docs/panos-parser-research.md)) quote the
source of every option, rule, and default, and list what a firewall still has to
confirm (their §6).

What §2 to §6 say about CycloneDX fields, names, keys, certificates, secrets,
merging, and reproducible output holds here too. An algorithm has the same
component, with the same name and bom-ref, in the CBOM of either maker's
firewall. This section says what is different.

### 10.1 What each part of the configuration produces

| Part | Components | Research notes |
|---|---|---|
| `certificate`, shared and of each virtual system | One `certificate` per entry, used or not, its public key, key algorithm, and signature algorithm; a `private-key` (presence only) when the entry has one | §2.8 |
| `certificate-profile` | None of its own. Its CA certificates are those that an IKE peer's certificate may chain to (§10.4) | §2.1 |
| `network ike gateway`, with the entry of `ike-crypto-profiles` that it names | One `ike` protocol per gateway, or two for `ikev2-preferred`: IKEv2, and `… (IKEv1 fallback)`. Its pre-shared key and each of its post-quantum preshared keys as a `secret-key` (presence only) | §2.1–2.4 |
| `network tunnel ipsec` with an `auto-key`, with the entry of `ipsec-crypto-profiles` that it names | One `ipsec` protocol per tunnel, depending on the `ike` protocols of its gateways | §2.4, §2.5 |
| `ssl-tls-service-profile`, and what names one: `deviceconfig system` for the web interface (in 11.0 and 11.1 also `tls-mode`), GlobalProtect portals and gateways, and `captive-portal`, the Authentication Portal | One `tls` protocol for each of these services and each TLS version that it offers, referencing its certificate | §2.6 |
| `deviceconfig system ssh` | One `ssh` protocol for the command line, referencing its ciphers, MACs, key exchange methods, and host key | §2.7 |

The components are named `PAN-OS IKE gateway <name>`, `PAN-OS IPsec tunnel
<name>`, `PAN-OS admin HTTPS TLS 1.2`, `PAN-OS GlobalProtect portal <name> TLS
1.3` (or `gateway`), `PAN-OS Authentication Portal TLS 1.2`, `PAN-OS admin SSH`,
and `PAN-OS certificate <name>`. When the file has several virtual systems, a
TLS service or certificate that belongs to one has ` (vsys <name>)` at the end.

- PAN-OS keeps algorithms in profiles. A component records the settings of the
  profile that it uses like its own, and the `additionalContext` of such a line
  names the profile. A profile that nothing uses gives no component: every
  firewall has built-in ones with weak algorithms.
- A gateway, a tunnel, or a service that is switched off is left out and listed
  in `panos:disabled`, with a warning. So is a tunnel whose gateways are all
  switched off.
- The web interface and SSH are on by default, so every CBOM has them, unless
  `disable-https` or `disable-ssh` is `yes` and no interface management profile
  turns the service on.

| Metadata property | Meaning |
|---|---|
| `panos:firmware` | The release that wrote the file, as exactly as the file says it: `12.1.8` from `detail-version`, which newer releases write, or otherwise from `version`, where `11.2.0` can be any 11.2 release and is recorded as `11.2` |
| `panos:sections-inventoried`, `panos:sections-not-inventoried`, `panos:settings-not-inventoried` | As for FortiOS (§3); the parts are listed in §10.6 |
| `panos:disabled` | What is switched off and left out, for example `IKE gateway old-site` |
| `panos:managed-by` | What manages the firewall, when the file says so: `Panorama` or `Strata Cloud Manager` |
| `panos:template-settings` | `yes` when the file marks settings as coming from a template, and `no` when something manages the firewall and the file marks none, so that it may lack settings (§10.6) |

### 10.2 CERT-In's elements

Every element has the status that §2 gives it. Measured on the three PAN-OS
golden files in `pkg/testdata/golden/panos-*.cdx.json` (synthetic
configurations): 70 algorithm, 19 key, 35 protocol, and 6 certificate
components.

| Elements | Fixtures | Notes |
|---|---|---|
| Algorithms: Name, Asset Type, Primitive | 70/70 | |
| Mode | 15/70 | Every component a mode applies to |
| Crypto Functions | 68/70 | The other two are combiners |
| Classical security level | 49/70 | Unset for the reasons in §2.1, and for `ECDHE` and `DHE` (§10.4), whose group PAN-OS does not name |
| OID | 31/70 | Unset for the reasons in §2.1. `ECDHE` and `DHE` have none either |
| Keys: Name, Asset Type | 19/19 | 9 secret, 6 public, 4 private |
| id, size | 6/19, 10/19 | As in §2.2 |
| state, Creation Date, Activation Date | 0/19 | As in §2.2 |
| Protocols: Name, Asset Type | 35/35 | 15 `tls`, 9 `ike`, 8 `ipsec`, 3 `ssh` |
| Version | 23/35 | Every `tls` and `ike` component of these files but one; `ssh` and `ipsec` have none. A gateway or a service whose version is not known gets one component without it |
| Cipher Suites | 30/35 | Algorithm references, never suite names (§10.6). The five without belong to services that name no profile |
| OID of a protocol | 0/35 | As in §2.3 |
| Certificates: all ten | 6/6 | |

### 10.3 Properties

Each setting has the properties of §4.1, with `panos:` in place of `fortios:`:
`panos:<field>:source`, `:value`, `:line`, `:default-source`, and
`:unknown-reason`. The source is `configured`, `default`, or `unknown`; nothing
is `inferred`. A default is used only where Palo Alto Networks documents it
(research notes §3). `panos:defaults-table` is the release family of the file, when a
component has any default.

| On | Fields |
|---|---|
| IKE gateways | `version`, `exchange-mode` (not on IKEv2), `ike-crypto-profile`, and from that profile `encryption`, `hash`, `dh-group`, `ake-1` to `ake-7`, `ake-enabled`; `pq-kem-enable`, `pq-kem-negotiation-mode`, `pq-ppk-enabled`, `pq-ppk-negotiation-mode`; `authentication` (`pre-shared-key` or `certificate`), `certificate`, `certificate-profile` |
| IPsec tunnels | `ike-gateway`, `ipsec-crypto-profile`, and from that profile `ipsec-protocol` (`esp` or `ah`), `encryption`, `authentication`, `dh-group`, `ake-1` to `ake-7` |
| TLS services | `ssl-tls-service-profile`, `tls-mode`, `enable-captive-portal`, and from the profile `min-version`, `max-version`, `certificate`, `keyxchg-algo-rsa`, `keyxchg-algo-dhe`, `keyxchg-algo-ecdhe`; `enc-algo-…`, `auth-algo-…`, and the post-quantum groups when they are set |
| SSH | `server-profile`, and from that profile `kex`, `ciphers`, `mac`, `default-hostkey` |

`ssl-tls-service-profile` is `none`, as the default, when the web interface or an
Authentication Portal names no profile.

| Property | On | Meaning |
|---|---|---|
| `panos:view` = `configured` | every protocol | As in §4.1: what is configured, not what is negotiated |
| `panos:service` | TLS | `admin-https-tls`, `globalprotect-tls`, or `auth-portal-tls`. `assess` looks up firmware facts with it |
| `panos:cipher-suites` = `unknown` | TLS | The list of suites is not known (§10.6) |
| `panos:encryption:left-out`, `panos:dh-group:left-out`, `panos:pq-ppk:left-out` | IKE, IPsec | Options that the component cannot use and that it therefore does not reference, with the reason, for example `AES-GCM, because it needs IKEv2` |
| `panos:post-quantum-cryptography:left-out` | TLS 1.3 | The same for the post-quantum groups of a profile that this service does not have in this release (§10.4) |
| `panos:prf:source` = `unknown`, `panos:prf:unknown-reason` | IKE | With AES-GCM, the hash of the pseudorandom function follows from the DH group, and for group 21 and the post-quantum methods it is not documented |
| `panos:ake:used`, `panos:ake:used-reason` | IKE and IPsec whose profile has additional key exchanges | `yes`, `no`, or `unknown`, and why when it is not `yes` |
| `panos:ake:optional-reason` | the same | Why a peer may leave them out (§10.4) |
| `panos:pre-shared-key`, `panos:pq-ppk-key` = `present`/`absent` | IKE | Whether the gateway has the key that its settings ask for |
| `panos:pre-shared-key:form`, `panos:pq-ppk-key:form` (with `:line`) | their components | How the key is stored: `encrypted`, `masked`, or `plaintext`, never the value |
| `panos:private-key` = `present`, `panos:private-key:form` | private keys | The same forms, or one of the PEM forms of §4.2 |
| `panos:ike-transform-id` | DH groups and ML-KEM used by IKE or IPsec | As in §4.1. The other post-quantum methods have no number: IANA has none for them, and PAN-OS does not document its own |

### 10.4 Key exchange and authentication

IKE and IPsec:

- **IKEv1 leaves options out.** AES-GCM, the DH groups 15, 16, and 21, and
  every post-quantum method need IKEv2 (research notes §2.2, §2.4). On an IKEv1
  component they are not referenced but named in `…:left-out`.
- **Two phase 1s.** A tunnel depends on every phase 1 that can create its keys:
  both components of an `ikev2-preferred` gateway, and those of each gateway
  that it names. When there is more than one, it has `ipsec:phase1` = `any`.
  When one of the gateways is not in the file, it is `unknown` instead, and so
  is whether the tunnel can use additional key exchanges.
- **Additional key exchanges** (`ake-1` to `ake-7`, RFC 9370) are in the crypto
  profile, and count only when the gateway has `pq-kem enable yes` and uses
  IKEv2. Then each is in `kex:additional-<N>`. For IKE the list has `none`,
  which means that a peer may skip the round: Palo Alto Networks documents that
  the firewall falls back when a peer does not support these RFCs. The one
  setting that forbids it, `pq-kem negotiation-mode mandatory`, exists only in
  11.2 (research notes §2.4). For IPsec the list has `none` when a phase 1 of the
  tunnel cannot use the rounds, or when the profile lists it.
- **A post-quantum method as `dh-group`**, which IPsec profiles can have from
  11.2 and IKE profiles from 12.1, is an option like a DH group. While `pq-kem`
  is off it is `unknown`, because it is not documented whether it is used then.
- **Post-quantum preshared keys** (`pq-ppk`, RFC 8784) give `kex:ppk`:
  `required` for the negotiation mode `mandatory`, `optional` for `preferred`,
  which is the default. A key that is not activated does not count.
- **`no-pfs`** gives `kex:options` = `none`, like a FortiOS phase 2 without PFS.

TLS:

- A service profile switches ECDHE and DHE on or off and does not name their
  groups, so the options are `ECDHE` and `DHE`: components of the primitive
  `key-agree` without a size. TLS 1.3 also has the post-quantum groups that the
  profile switches on: on the web interface from PAN-OS 12.1.2, for
  GlobalProtect from 12.1.8, and on the Authentication Portal from 12.2. Before
  that they are left out. When the file names only the family 12.1, or no
  release, the options of GlobalProtect are `unknown`.
- `keyxchg-algo-rsa` is recorded but is no key exchange option (§4.5).
- The versions run from `min-version` to `max-version`. A profile can allow TLS
  1.3 from 11.1 on, and for the Authentication Portal from 12.2; before that,
  `max` stands for TLS 1.2, and `tls1-3` is not counted. Without `max-version`
  the default is `max` up to 11.1 and not documented after that: the versions
  then end with TLS 1.2, unless the lowest one is TLS 1.3.
- `tls-mode`, which 11.0 and 11.1 have for the web interface, takes the place of
  the profile, except for `exclude-tlsv1.3`, which only turns TLS 1.3 off.
- A service without a profile gets the versions that are documented for it: TLS
  1.0 to 1.2 for the web interface up to 11.0, and TLS 1.2, from 12.2 also 1.3,
  for the Authentication Portal. For the web interface from 11.1 on, and for
  GlobalProtect, they are not documented, so one component without a version
  stands for the service. So it is for the web interface and the Authentication
  Portal when the file may lack their profile (§10.6).

SSH: without a service profile, the server offers every algorithm that the
release supports (research notes §2.7). When the file may lack the profile, or
the release has no such list, the algorithms are unknown.

The peer's authentication: PAN-OS has one setting for both sides, so
`auth:remote` is the gateway's own method, `psk` or `signature`. For
`signature`, `auth:remote-refs` lists every CA certificate of the gateway's
certificate profile that is in the file, since the peer's certificate may chain
to any of them. The profile's lines are among the evidence of the gateway.

### 10.5 Warnings

| Code | Meaning |
|---|---|
| `unknown-token` | As in §5 |
| `unknown-profile` | A gateway, a tunnel, or a service names a profile that is not in the file, so its settings are unknown |
| `unknown-gateway` | A tunnel names an IKE gateway that is not in the file, so nothing is known about its keys, even when it also names others (`ipsec:phase1` = `unknown`) |
| `unknown-certificate` | A gateway or a profile names a certificate that is not in the file |
| `ambiguous-name` | A gateway or the web interface names a certificate or a profile that is not shared, and several virtual systems have one with this name, so which one applies is not known |
| `ake-not-enabled`, `ake-not-ikev2`, `ake-applies-unknown` | A crypto profile has additional key exchanges that are not counted: `pq-kem` is off, the gateway uses IKEv1 only, or one of the two is not known |
| `ppk-not-ikev2`, `ppk-without-key` | `pq-ppk` is on and not counted: the gateway uses IKEv1 only, or it has no activated key |
| `qkd-not-assessed` | A gateway uses quantum key distribution, which the CBOM does not cover |
| `plaintext-psk`, `plaintext-ppk`, `plaintext-private-key` | A secret is not encrypted in the file |
| `tls-max-version-unknown` | A profile allows the newest TLS version, and the file does not say its release; or it has no `max-version`, and the default for this release is not documented. TLS 1.3 is not listed |
| `tls13-not-available` | A profile allows TLS 1.3 for a service that does not get it in this release, or that `tls-mode` turns it off for |
| `pq-groups-not-available` | A profile turns on post-quantum groups for a service that does not have them in this release, or for which the file does not name the release exactly enough |
| `tls-version-range-empty` | `min-version` is above `max-version` |
| `disabled-not-inventoried` | What is switched off and left out |
| `template-settings-missing` | Panorama or Strata Cloud Manager manages the firewall, and the file marks no setting as coming from there, so it may lack settings (§10.6) |
| `section-not-inventoried`, `no-inventoried-section` | As in §5 |
| `duplicate-entry` | A table has two entries with the same name; every copy is kept, and a setting that names it means the last one |
| `duplicate-setting` | A setting is in the file twice; the last one is used |
| `unexpected-content` | Text after the end of the configuration, which is ignored |
| `cert-unparseable`, `cert-expired`, `private-key-in-certificate-field`, `unknown-algorithm`, `merge-conflict` | As in §5 |

### 10.6 Limitations

- Nothing has been compared with a running firewall yet. The questions that only
  a firewall can answer are in the research notes, §6.
- These parts hold certificates, keys, or protocols and are not read yet; a file
  that has one gets a `section-not-inventoried` warning: `network tunnel ipsec`
  with a `manual-key` or a `global-protect-satellite`, `network tunnel
  global-protect-gateway` (the IPsec tunnels of GlobalProtect), `network tunnel
  global-protect-site-to-site`, `network macsec`, the IPsec keys of OSPFv3
  (`ospfv3 auth-profile` of a virtual router or a routing profile), MACsec on
  the links of a cluster, `deviceconfig system management-tunnel`, `deviceconfig
  system ssh ha`, the SSH settings before PAN-OS 10.0, `deviceconfig setting
  quantum qkd`, `deviceconfig setting conn-pool-settings`, `deviceconfig
  high-availability interface ha1 encryption` and `peer encryption`, `profiles
  decryption`, `scep`, `certificate-management-protocol`, and `clientless-vpn` of
  a GlobalProtect portal.
- These settings use cryptography or hold a key, but set up no VPN and no TLS or
  SSH server of the firewall. They are listed in
  `panos:settings-not-inventoried`, without a warning: below `deviceconfig
  setting`, the certificate of the API keys, `secure-conn-client`,
  `secure-conn-server`, `ssl-decrypt`, and the connection to a private WildFire
  cloud; below `deviceconfig system`, `certificate-profile`, `encrypted-dns`,
  `hsm-settings`, the symmetric keys of `ntp-servers`, SNMPv3, and
  `syslog-certificate`; the cookies of GlobalProtect's
  `authentication-override`; `log-settings`; the public keys of administrators;
  `dns-proxy encrypted-dns`; the authentication of BGP, OSPF, RIP, and MSDP;
  `ocsp-responder`, `server-profile`, `ssl-decrypt`, `url-admin-override`, and
  `user-id-ssl-auth`.
- On a firewall that Panorama manages, an exported configuration lacks the
  settings that Panorama pushes; the output of `show config merged` has them. It
  also lacks what Strata Cloud Manager sets, and whether that command shows it is
  not documented. A tunnel that is only set there is missing from the CBOM. When
  the file marks no setting as coming from there, `panos:template-settings` is
  `no`, what a service offers that names no profile is unknown, and the `assess`
  report says that it may be incomplete.
- The configuration of a Panorama server itself is refused.
- A service profile names ciphers and hashes, not suites. The documents list the
  suites that a release supports, and not which of them a profile leaves, so the
  CBOM has `panos:cipher-suites` = `unknown`. A live scan (testssl.sh) can fill
  it.
- What SSH offers without a service profile is documented from 10.1 on, up to
  12.2. For other releases it is `unknown`. The settings that SSH had before 10.0
  are not read.
- The file does not say whether the firewall is in FIPS-CC mode, which limits
  the algorithms.
- Only the first certificate of a chain is read (§7.1).
