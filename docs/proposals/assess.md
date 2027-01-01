# Proposal: the `assess` command

Status: **approved** on 2026-12-04, with every decision in §11 as
recommended, and **implemented in 0.4.0**. Independent reviews changed some
of it (a phase 2 takes its phase 1's verdict, an IKEv1 pre-shared key is
noted but not counted, the verdicts `other-pq` and `pq-optional`). Where
this proposal and the code differ, the code and
[docs/verdicts.md](../verdicts.md) are the reference.
It covers [#32](https://github.com/yechuri-github64/cbom-netscan/issues/32)
(the command, the rule-set format and the reports), and the parts of #33
(`pqc`), #34 (`classical`) and #35 (verdict fixtures) that shape them. The
target output is the hand-written [sample report](../samples/assessment-sample.md).
Once the decisions in §11 are made, the work goes into the PRs of §12, and
this file is replaced by user documentation.

## 1. Principles

- **The CBOM stays evidence.** `assess` reads a CBOM and writes a separate
  report. It never changes the CBOM, and `fortios` never writes verdicts
  (MAPPING.md §6.7).
- **Unknown, never a guess.** When the CBOM does not record something a
  verdict needs, the verdict is `unknown`, with the reason. A wrong
  post-quantum verdict, in either direction, is a security bug (PLAN.md §7
  S13).
- **Every verdict names its rule.** A report names the tool version and
  each rule set's version and date, and every finding cites its source. The
  same tool version on the same CBOM gives the same report.
- **Rules are data, logic is code.** Names, OIDs, thresholds, statuses,
  labels, texts and sources live in versioned data files. The code holds a
  small, fixed set of matchers and the verdict logic of §4. A reviewer can
  check a rule set without reading Go.
- **Offline and confidential.** No network access. The report is as
  sensitive as the CBOM, since it lists the weak spots, so `-o` writes it
  with mode 0600, as `fortios` does.

## 2. The command

```
cbom-netscan assess <cbom.json | -> [flags]

  -r, --rule-set strings   rule sets to apply (default pqc,classical)
  -f, --format string      markdown or json (default markdown)
  -o, --output string      write the report to this file (mode 0600)
      --force              overwrite the output file if it exists
      --reproducible       assessment time from SOURCE_DATE_EPOCH, or omitted
      --max-size int       refuse CBOMs larger than this many MiB (default 256)
      --list-rule-sets     print the built-in rule sets with versions and dates
```

```
cbom-netscan assess fw01.cdx.json -o fw01-assessment.md
cbom-netscan assess -f json fw01.cdx.json | jq '.protocols[] | select(.keyExchange.verdict == "classical")'
cbom-netscan fortios fw01.conf | cbom-netscan assess -     # backup to report in one pipe
```

- **Input:** a CycloneDX JSON BOM with `specVersion` 1.6; anything else is
  refused with an error. CBOMs from other generators are read best effort
  (v0.5, #40): verdicts are correct where they use the CycloneDX fields, and
  `unknown` where a verdict needs a `cbom-netscan:` property they lack (§3.2).
- **Exit status:** 0 when the report is written, whatever it finds;
  non-zero when the CBOM cannot be read or the report cannot be written.
  There is no `--fail-on` until someone asks for it (revised plan, step 4).
- **Warnings** go to stderr as for `fortios`, for example a reference to a
  bom-ref that is not in the CBOM. The report repeats them under "Could not
  assess", so an auditor reading only the report sees them.

## 3. What `assess` reads from a CBOM

### 3.1 Key exchange and authentication, per protocol

| Protocol | Key exchange | Authentication |
|---|---|---|
| IKEv2 (`ike`, version `2`) | `ikev2TransformTypes.ke` | `ikev2TransformTypes.auth`: a certificate key's algorithm or a pre-shared key |
| IKEv1, or IKE of unknown version | `cryptoRefArray` entries with primitive `key-agree`, `kem` or `combiner` | The other public-key algorithms in `cryptoRefArray`, or a `secret-key` |
| IPsec phase 2 (`ipsec`) | Its PFS groups, as for IKE, and its phase 1 (§4.4) | Its phase 1's |
| TLS (`tls`) | `cryptoRefArray` entries with primitive `key-agree`, `kem` or `combiner` (the TLS groups) | The certificate it depends on, through `subjectPublicKeyRef` to the key's `algorithmRef` |
| SSH (`ssh`) | `cryptoRefArray` entries with primitive `key-agree`, `kem` or `combiner` (the key exchange methods) | The host-key algorithms (primitive `signature`) |

Algorithms are recognised by OID where they have one, and otherwise by name
and primitive, so the rules also work on other generators' CBOMs that use
the standard OIDs.

### 3.2 A gap: which options a peer can actually choose

The CBOM lists every algorithm a protocol uses, but not always as the
options a peer chooses between. In two cases a correct verdict cannot be
derived from the CycloneDX fields alone:

1. **Hybrid TLS groups and SSH methods.** A protocol references a hybrid
   (a `combiner`) and also its parts (MAPPING.md §6.3). With
   `tls-groups X25519-MLKEM768 X25519`, X25519 is offered on its own; with
   `tls-groups X25519-MLKEM768` it is only part of the hybrid. Both CBOMs
   reference `X25519MLKEM768`, `ML-KEM-768` and `X25519`, but the first
   allows a classical-only handshake and the second does not.
2. **IKEv2 additional key exchanges.** `ke` holds the DH groups, which are
   alternatives (the peer picks one), and the RFC 9370 KEMs, which are
   additional rounds, in one list. A round is mandatory unless it also lists
   NONE (`0`): RFC 9370 §2.2.1 says NONE "MAY be added to those transform
   types that contain key exchange methods which the initiator believes are
   optional", and otherwise "the responder MUST select one of the algorithms
   proposed". So `ke = [ECP-384, ML-KEM-768]` is hybrid with `addke1 36`,
   but with `addke1 0 36` a peer without ML-KEM gets ECP-384 alone. The per-round tokens are
   only in the FortiOS-specific `fortios:addke<N>:value`.

Proposal: the extractors record the options explicitly, in three new
vendor-neutral protocol properties. This adds to the CBOM and changes no
existing field; the CHANGELOG lists it under Added.

| Property | On | Value |
|---|---|---|
| `cbom-netscan:kex:options` | TLS, SSH, IKE, and IPsec phase 2 | The key exchange options a peer can choose from, by component name, in configured order, e.g. `X25519MLKEM768 SecP384r1MLKEM1024 ML-KEM-768 X25519 ECP-384 FFDHE-4096`. `none` for a phase 2 without PFS (its keys come from phase 1 alone). Absent when the backup does not say (admin HTTPS TLS groups, a TLS component whose version is unknown) |
| `cbom-netscan:kex:additional-<N>` | IKEv2 tunnels and their phase 2s with `addke<N>` | Round N's options, e.g. `ML-KEM-768`, with `none` listed when the round is optional; `unknown` when the IKE version is unknown, so whether the round applies is too |
| `cbom-netscan:kex:ppk` | IKEv2 tunnels | `required` or `optional`: RFC 8784 post-quantum preshared key, set only when `ppk` is `require` or `allow` and a `ppk-secret` is present; `unknown` when the IKE version is unknown |

In an options list, `unknown` stands for a configured option the tool does
not recognise, so `assess` reports the protocol as `unknown` rather than
judging it on the options it knows.

Without these properties (a CBOM from another generator, or from
cbom-netscan 0.3), a protocol whose references are unambiguous (no
combiner; for IKEv2, no KEM in `ke`) is still assessed. An ambiguous one is
`unknown`, with the reason "the CBOM does not say which options are
offered".

## 4. The `pqc` rule set (#33)

### 4.1 Key exchange

Every option a peer can negotiate is classified. For IKEv2, an option is
the initial group plus one choice per additional round, so `ECP-384` with a
mandatory `ML-KEM-768` round is one option, and with an optional round it
is two (`ECP-384` alone, and `ECP-384` + `ML-KEM-768`).

- *post-quantum*: a KEM the rule set lists as standardised. In v1 these are
  ML-KEM-512, ML-KEM-768 and ML-KEM-1024 (FIPS 203), NIST categories 1, 3
  and 5.
- *hybrid*: a combiner, or an IKEv2 option, that has such a KEM and a
  classical exchange.
- *classical*: a `key-agree` algorithm (finite-field DH, ECDH, X25519, and
  so on).
- *other KEM*: a KEM the rule set does not list as standardised (decision
  6).
- *unrecognised*: anything else, which makes the protocol `unknown`.

The protocol's verdict comes from the set of options:

| ID | Label (from the sample; data, so feedback can change it) | Condition |
|---|---|---|
| `pq` | Post-quantum | Every option has a standardised post-quantum KEM, and at least one has no classical part |
| `hybrid` | Hybrid | Every option combines a classical exchange with a standardised post-quantum KEM |
| `other-pq` | Post-quantum, not NIST-standardised | Every option has a post-quantum KEM, but in at least one it is not a NIST standard, such as sntrup761 or FrodoKEM (added on 6 Dec after review: calling these classical understates their protection against harvest-now attacks) |
| `ppk` | Classical + post-quantum preshared key | IKEv2 with `kex:ppk` = `required`, and options that are not all hybrid or post-quantum (decision 7). An IKEv1 pre-shared key, though an input to the key derivation (RFC 8784 §1), is only noted (`ikev1-psk`): its strength is not shown, and such keys are often passwords |
| `pq-optional` | Post-quantum optional | Some options have a standardised post-quantum KEM and some have no post-quantum KEM; or `kex:ppk` = `optional` (renamed from `pq-offered`, "Hybrid offered, classical allowed", on 6 Dec) |
| `classical` | Classical only | No option has a standardised post-quantum KEM, and at least one has no post-quantum KEM at all |
| `unknown` | Unknown | The options are not recorded, or one is unrecognised |
| `encryption-optional` | Encryption optional | An IPsec phase 2 with NULL encryption and a cipher among its options (added on 1 Jan 2027, §4.4) |
| `unencrypted` | Not encrypted | An IPsec phase 2 with NULL encryption and no cipher, or with AH alone (added on 1 Jan 2027, §4.4) |

If the options are not recorded or one is unrecognised, the verdict is
`unknown`, unless `kex:ppk` is `required` (then `ppk`, since the PPK
protects whatever is negotiated). Otherwise the rows are checked from the
top, and the first that holds applies.

The **NIST category** column shows the lowest category among the options
that have a post-quantum KEM, since the peer may pick that one. For
`other-pq` it is empty, since some option has no NIST category.

Notes, attached to the row:

- `mlkem-alone`: an option uses ML-KEM without a classical part. The
  Cryptography Incident Review Group's advice of 30 Nov 2026: prefer
  hybrids, choose the highest level each client supports, design for
  agility. The note says it is not a weakness of ML-KEM.
- `lowest-category`: the lowest category is 1 (ML-KEM-512); the same advice.
- `other-kem`: an option uses a post-quantum KEM that is not a NIST
  standard, such as sntrup761 or FrodoKEM; it is named, and counts only
  towards `other-pq`.
- `ppk-entropy`: a `ppk` verdict holds only if the PPK is strong. RFC 8784
  §6: "The strongest practice is to ensure that any post-quantum preshared
  key contains at least 256 bits of entropy; this will provide 128 bits of
  post-quantum security, while providing security against conventional
  dictionary attacks." The CBOM cannot show this. (Implemented as the note
  `ppk`, which also says, from the same section, that the PPK does not
  protect the initial IKE exchange's own keys.)
- `addke-responder`: on IKEv2 `pq`, `hybrid` and `other-pq` verdicts that
  rest on a mandatory additional key exchange. RFC 9370 governs what the
  device proposes; whether FortiOS as a responder refuses a peer that offers
  no additional key exchange is ⚠ unverified. This replaces footnote 1 of
  the sample.

### 4.2 Authentication

| ID | Label | Condition |
|---|---|---|
| `pq` | Post-quantum | Every authentication key, and every certificate signature up to a self-signed certificate recorded in the CBOM, is a standardised post-quantum signature: ML-DSA (FIPS 204) in version 1. SLH-DSA and composite signatures are not counted yet, so they give `unknown` |
| `classical` | Classical | At least one is a classical public-key algorithm (RSA, ECDSA, EdDSA, DSA) |
| `psk` | Pre-shared key | IKE with a pre-shared key: symmetric, so not broken by Shor's algorithm; its strength depends on the key, which the CBOM does not show (decision 7) |
| `unknown` | Unknown | The certificate is not in the CBOM (for example a factory default), or an algorithm is unrecognised |

Authentication matters only once a quantum computer exists (traffic
recorded today cannot be attacked through it), so the report ranks it
second, as in the sample.

### 4.3 What counts as protected

In the report's summary line, `pq`, `hybrid` and `ppk` count as requiring
post-quantum key exchange, and they and `pq-optional` as able to use it.
`other-pq` is counted on its own, since its post-quantum part is not a
NIST standard, and so are `unencrypted` and `encryption-optional`. Verdicts are
not combined: a phase 2 takes its phase 1's (§4.4).

### 4.4 IPsec phase 2

**Corrected on 6 Dec 2026 after an independent review.** The first version
of this section said every phase 2 takes the better of its phase 1's
verdict and its own. That is wrong for IKEv2: "A single Child SA is created
by the IKE_AUTH exchange", with `KEYMAT = prf+(SK_d, Ni | Nr)` (RFC 7296
§2.17). Only later child SAs, created in CREATE_CHILD_SA exchanges, mix in
a PFS exchange, `KEYMAT = prf+(SK_d, g^ir (new) | Ni | Nr)`, and the RFC
9370 additional key exchanges (§2.2.4). So the first child SA's traffic is
exactly as protected as the IKE SA.

So **every phase 2 takes its phase 1's verdict**, shown as, for example,
"Hybrid, from phase 1 `dc-sig`"; its own PFS groups are shown but do not
change the verdict.

- **IKEv2**: as above, the first child SA's keys come from SK_d alone.
- **IKEv1**: Quick Mode mixes its PFS exchange into each SA's keys (RFC 2409
  §5.5), but that exchange is classical, since additional key exchanges
  exist for IKEv2 only (RFC 9370), so it cannot raise the verdict. A KEM or
  an additional round recorded on an IKEv1 phase 1 or phase 2 is a
  contradiction and gives `unknown`; so does an RFC 8784 PPK on IKEv1.
- With a required PPK (mixed into SK_d, RFC 8784 §3) the phase 1 verdict
  `ppk` carries into the phase 2.
- Several phase 1 parents must agree on IKE version, key exchange and
  authentication verdicts, or the phase 2 is `unknown`.

**Corrected on 1 Jan 2027: tunnels without encryption.** A phase 2 with NULL
encryption among its options took its phase 1's verdict too, such as "Hybrid".
That is wrong: no key exchange protects traffic that is not encrypted. Such a
phase 2, or one with AH alone, now has the verdict `encryption-optional` or
`unencrypted`, whatever its phase 1 is, and keeps only the authentication of its
phase 1. [verdicts.md](../verdicts.md#2-key-exchange) has the conditions.

Getting this wrong either way is a security bug: reporting every phase 2
under a hybrid tunnel as classical, or, as the first version did, a phase 2
with hybrid PFS under a classical tunnel as hybrid.

## 5. The `classical` rule set (#34)

PR #10's design, moved from CBOM properties into `assess`: the same rules,
statuses and sources, reported as findings instead of properties on
components. PR #10's decisions 2 to 5 are taken with its recommendations
unless you decide otherwise (decision 8); its decisions 1, 6 and 7 (property
shape, warnings, location) no longer apply.

| Rule | Status | Matches |
|---|---|---|
| `ikev1` | deprecated | IKE protocol components of version 1 (since version 3) |
| `ikev1-aggressive-psk` | disallowed | IKE protocol components of version 1 whose `cbom-netscan:fortios:mode:value` is `aggressive` and whose `cbom-netscan:fortios:authmethod:value` is `psk` (since version 4), or whose `cbom-netscan:panos:exchange-mode:value` is `aggressive` and whose `cbom-netscan:panos:authentication:value` is `pre-shared-key` (since version 5) |
| `ikev1-auto-psk` | disallowed | The same with the PAN-OS exchange mode `auto`, which accepts aggressive mode too (since version 5) |
| `ikev1-aggressive-cert` | disallowed | The same with a certificate: `cbom-netscan:fortios:authmethod:value` is `signature`, or `cbom-netscan:panos:authentication:value` is `certificate`; on PAN-OS also in exchange mode `auto` (since version 6) |
| `no-encryption` | unencrypted | `NULL`, which stands for null encryption in ESP (since version 6) |
| `ah-alone` | unencrypted | IPsec protocol components whose `cbom-netscan:panos:ipsec-protocol:value` is `ah` (since version 6) |
| `no-integrity` | disallowed | `NULL-MAC`, which stands for encryption without an integrity algorithm in ESP (since version 6) |
| `rc4` | disallowed | `RC4` and `RC4-*` (OID 1.2.840.113549.3.4) (since version 6) |
| `blowfish-cast128` | deprecated | `Blowfish-CBC` (OID 1.3.6.1.4.1.3029.1.2) and `CAST-128-CBC` (OID 1.2.840.113533.7.66.10) (since version 6) |
| `des` | disallowed | `DES-CBC` (OID 1.3.14.3.2.7) (since version 3) |
| `tdea` | disallowed | `3DES-CBC` (OID 1.2.840.113549.3.7) |
| `md5-signature` | disallowed | Signature algorithms with MD5 (`MD5-RSA`, by OID) (since version 3) |
| `md5-mac` | disallowed | `HMAC-MD5`, also with 96 bits, and `PRF-HMAC-MD5` (since version 3) |
| `sha1-signature` | disallowed | Signature algorithms with SHA-1 (`SHA1-RSA`, `ECDSA-SHA1`, `DSA-SHA1`, by OID), SSH `ssh-rsa`; IKE tunnels whose `cbom-netscan:fortios:signature-hash-alg:value` includes `sha1` |
| `sha1-mac` | deprecated | `HMAC-SHA1`, `PRF-HMAC-SHA1`, SSH `diffie-hellman-group14-sha1`, `diffie-hellman-group-exchange-sha1`, `diffie-hellman-group1-sha1` |
| `ffc-below-2048` | disallowed | `key-agree` algorithms `MODP-*` and `FFDHE-*` with a `parameterSetIdentifier` below 2048; SSH `diffie-hellman-group1-sha1` |
| `rsa-below-2048`, `dsa-below-2048` | disallowed | RSA and RSASSA-PSS keys, and DSA keys, with a `parameterSetIdentifier` below 2048 |
| `ec-below-224` | disallowed | Elliptic curves below 224 bits, such as `secp192r1`, by the name of the curve (since version 2) |
| `tls-1.0`, `tls-1.1`, `dtls-1.0` | disallowed | TLS protocol components of those versions; DTLS by `cbom-netscan:fortios:transport` = `dtls`, since CycloneDX 1.6 has no DTLS type |

Some rules read a FortiOS or PAN-OS property; the rule file names it, so a
reader sees which rules depend on cbom-netscan's own output.

The status `unencrypted` is neither of the other two: NIST allows ESP with null
encryption for traffic that needs no encryption (SP 800-77 Rev. 1), so such a
tunnel can be right, but a report must not pass over it.

**Added on 2026-12-28: the rule set `precaution`.** In December 2026 the NSA,
the BSI, CERT-In and ANSSI advised to move from 256-bit elliptic curves to
longer ones. The NSA also asks for at least 3072 bits in finite-field groups
and RSA keys, and the BSI for longer keys in every classical public-key
method. No practical attack on the shorter keys is public. So this is neither
a weakness of today nor a post-quantum verdict, but a rule set of its own,
marked as `advice` (§6.1). Reports show its findings after the weaknesses, in
their own section, and its suggested changes last. Its rules match by use,
because a CBOM also lists the X25519 that is only one half of X25519MLKEM768.

## 6. Rule sets as data (#32)

### 6.1 Format

One JSON file per rule set, embedded in the binary with `go:embed`:
`pkg/assess/rules/pqc.json` and `classical.json`. JSON because the standard
library reads it; YAML or TOML would add the project's first parser
dependency for two small files. REUSE covers them with an annotation, as it
does the defaults tables.

```json
{
  "id": "classical",
  "version": 1,
  "date": "2026-12-18",
  "title": "Classical weaknesses",
  "statuses": {
    "disallowed": "The source says it is no longer to be used to apply protection",
    "deprecated": "Still allowed by the source, with an announced end"
  },
  "rules": [
    {
      "id": "rsa-below-2048",
      "status": "disallowed",
      "summary": "RSA key below 2048 bits",
      "match": [
        { "algorithm": { "oids": ["1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10"], "sizeBelow": 2048 } }
      ],
      "sources": [
        {
          "cite": "NIST SP 800-131A Rev. 2, §3, Table 2",
          "url": "https://doi.org/10.6028/NIST.SP.800-131Ar2",
          "quote": "RSA: The length of the modulus n shall be 2048 bits or more to meet the minimum security-strength requirement of 112 bits for Federal Government use.",
          "checked": "2026-10-16"
        }
      ]
    }
  ]
}
```

The matchers are the only rule logic in Go, each with its own tests:

- `algorithm`: `oids`, `names`, `namePrefixes`, `curves`, `primitives`, and
  `sizeFrom` and `sizeBelow` (compared with `parameterSetIdentifier`). The
  OID, the name or the curve must be listed, and every other condition given
  must hold.
- `uses`: the same conditions, on an algorithm that a protocol or certificate
  uses by itself: a certificate's key, a key exchange option that is one
  classical algorithm, or an SSH host-key algorithm. The Diffie-Hellman group
  of an IPsec tunnel counts with or without ML-KEM rounds. The finding is on
  the protocol or certificate, and names the algorithms.
- `protocol`: `type`, `versions` and `properties`, and `settings`: the
  FortiOS settings that decide the match. A finding gives the lines of these
  settings, not all lines of the tunnel.
- `property`: a component property `name` whose value contains a `token`.

A rule matches a component if any of its matchers does. A rule set with
`"advice": true` holds advice, and reports do not call its findings weak. The
`pqc` file holds data only: the KEM and signature tables (name, OID, NIST
category, the standard), the verdict IDs with labels and meanings, and the
note texts with sources. Its verdict logic (§4) is code.

The loader refuses unknown fields, a rule without a source or a `checked`
date, duplicate IDs and unknown statuses. Tests run it on the embedded
files.

### 6.2 Versions

- Each rule set has an integer `version` and a `date`. Any change that can
  change a report bumps the version: a rule, a threshold, a label, a note,
  or the verdict logic in code.
- A test records each embedded file's SHA-256 for its version, so editing a
  file without bumping `version` fails CI. Logic changes are caught by the
  verdict fixtures (§8).
- Reports name each rule set's ID, version, date and SHA-256, and the tool
  version.
- Built-in rule sets only in v0.4. Loading your own files can follow if
  someone asks; the format is already data.

## 7. Reports (#32)

### 7.1 Markdown, for auditors

The layout is the sample report's:

1. A header: the CBOM's file name and SHA-256, its serialNumber, timestamp
   and generator; each rule set's ID, version and date; the tool version;
   the assessment time.
2. How to read it: fixed text from the rule sets.
3. `pqc`: one summary sentence ("2 of 7 protocols can use post-quantum key
   exchange; none requires it."), then one row per protocol: protocol, key
   exchange options, verdict, NIST category, authentication and its verdict,
   config lines. Notes are numbered below the table.
4. `classical`: one row per finding: rule, status, what was found, where
   (config path and scope), line, source.
5. What the report does not judge: fixed text from the rule sets.
6. Could not assess: the warnings.

Config lines come from the evidence occurrences of the protocol and of its
algorithms in the same config path. A value the CBOM marks as a firmware
default (`fortios:<field>:source` = `default`) shows as "defaults
(<table>)", as in the sample.

All text taken from the CBOM (names, paths, properties) is escaped: Markdown
syntax (`|`, `` ` ``, `*`, `_`, `<`, `[`) and terminal control characters,
because a CBOM from another tool is untrusted input.

The Week 9 sessions may change columns, order and wording before v0.4.0.
Labels and texts are data, and the layout is one template, so those changes
are small.

### 7.2 JSON, for tools

```json
{
  "reportFormat": "cbom-netscan/assessment/v1",
  "tool": { "name": "cbom-netscan", "version": "0.4.0" },
  "assessedAt": "2026-12-21T10:00:00Z",
  "cbom": { "file": "fw01.cdx.json", "sha256": "…", "serialNumber": "urn:uuid:…", "timestamp": "…", "generator": "cbom-netscan 0.4.0" },
  "ruleSets": [ { "id": "pqc", "version": 1, "date": "2026-12-18", "sha256": "…" } ],
  "protocols": [
    {
      "bomRef": "crypto/…",
      "name": "FortiOS IPsec phase1-interface dc-sig",
      "type": "ike",
      "version": "2",
      "keyExchange": {
        "verdict": "hybrid",
        "label": "Hybrid",
        "nistCategory": 3,
        "options": [ { "algorithms": ["ECP-384", "ML-KEM-768"], "class": "hybrid" } ],
        "notes": ["addke-responder"]
      },
      "authentication": { "verdict": "classical", "label": "Classical", "algorithms": ["RSA-2048"] },
      "lines": { "first": 132, "last": 137 }
    }
  ],
  "findings": [
    {
      "ruleSet": "classical",
      "rule": "tdea",
      "status": "disallowed",
      "component": { "bomRef": "crypto/77db69a5a54580a4", "name": "3DES-CBC" },
      "occurrences": [ { "location": "fgvm-multivdom-7.6.conf", "line": 136, "symbol": "vpn ipsec phase1-interface/test-vpn2/proposal", "context": "vdom testvdom" } ],
      "sources": ["NIST SP 800-131A Rev. 2, §2, Table 1"]
    }
  ],
  "warnings": []
}
```

- Verdict, note and rule IDs are the stable interface. Labels are for
  display and may change with the rule-set version.
- `reportFormat` changes only for breaking changes; fields may be added.
- Output is sorted (protocols by name, findings by rule and then component),
  and with `--reproducible` two runs are byte-identical.

## 8. Fixtures and tests (#35)

- `pkg/assess/testdata/verdicts/<case>.cdx.json` with `<case>.want.json`:
  small hand-made CBOMs, one per verdict, and one per tricky case:
  - a hybrid-only TLS group (`hybrid`, not `pq-optional`), and a hybrid plus
    its classical part offered alone (`pq-optional`);
  - ML-KEM alone (`pq`, with `mlkem-alone`), and ML-KEM-512 (`lowest-category`);
  - an IKEv2 round that is mandatory (`hybrid`) or optional (`pq-optional`);
  - a KEM in `ke` without `kex:` properties (`unknown`);
  - a phase 2 without PFS under a hybrid phase 1, and one with classical PFS
    (both `hybrid`, from phase 1);
  - PPK required and optional; a FrodoKEM round that is mandatory
    (`other-pq`) or optional (`classical`), both with `other-kem`; SSH
    sntrup761x25519 alone (`other-pq`) and with a classical option
    (`classical`);
  - admin HTTPS without TLS groups (`unknown`); a dangling bom-ref
    (`unknown` and a warning).
- A coverage test fails if any verdict, note or rule ID in the embedded rule
  sets has no fixture where it appears, and every rule also needs a fixture
  where it must not match.
- Golden reports, Markdown and JSON, for the seven FortiOS fixtures. The
  sample report becomes a generated file checked in CI, replacing the
  hand-written one.
- The CBOM reader is fuzzed: dangling references, reference cycles, huge
  arrays. The classifier follows combiner parts one level only, so a cycle
  cannot loop.

## 9. Code layout

```
internal/cli/assess.go   the command; output file handling shared with fortios
pkg/assess/              CBOM index (components by bom-ref, protocol to refs,
                         certificate to key to algorithm), runs the rule sets,
                         builds the report
pkg/assess/rules/        embedded rule-set files, loader, validation, matchers
pkg/assess/pqc/          the verdict logic of §4
pkg/assess/report/       markdown.go, json.go
```

`pkg/assess` imports cyclonedx-go and the standard library only, nothing
from `pkg/fortios`.

## 10. Not in v0.4

- `certin-t9`, testssl.sh import, `merge` and `diff` (v0.5).
- NIST IR 8547 timelines and CNSA 2.0 (later, if asked, and only after
  reading the NSA documents).
- SARIF and `--fail-on` (if asked).
- Symmetric algorithms and hashes for quantum risk.
- What clients actually negotiate, which needs a live observation.
- Several CBOMs in one run, or a fleet summary.

## 11. Decisions requested

1. **Command:** as in §2. One CBOM per run, Markdown by default, exit status
   0 whatever it finds.
2. **The three `kex:` properties** of §3.2, as an additive CBOM change in
   v0.4.0. Without them, ambiguous protocols are `unknown`, never guessed.
   (Alternative, not recommended: protocols reference only the options and
   not the parts of hybrids. That reverses MAPPING.md §6.3 and changes every
   golden file.)
3. **Rule sets:** embedded JSON, built-in only, an integer version and a
   date, guarded by the hash test (§6).
4. **Key exchange verdicts:** the IDs and labels of §4.1, with labels from
   the sample. Practitioners may change the wording, which is data only.
5. **Phase 2** takes its phase 1's verdict (§4.4; changed from "the better
   of the two" after the reviews of 6 Dec).
6. **Only NIST-standardised KEMs count** as post-quantum in v1, which today
   means ML-KEM. Kyber, FrodoKEM, BIKE and HQC under Fortinet's private-use
   IDs get an `other-kem` note, not a NIST post-quantum verdict; when every
   option has such a KEM the verdict is `other-pq` (added on 6 Dec). NIST
   selected HQC in March 2025, but there is no FIPS for it yet (NIST's page
   says "FIPS coming soon"); it is added once there is. (Recommended.)
7. **PPK and PSK:** `kex:ppk` = `required` gives its own verdict `ppk`,
   counted as protected, with the `ppk-entropy` note; `optional` gives
   `pq-optional` (named `pq-offered` until 6 Dec). IKE pre-shared-key
   authentication is `psk`, not `classical`. (Recommended.)
8. **`classical`:** PR #10's rules with its recommended answers to its
   decisions 2 to 5. PR #10 is closed when this is approved.
9. **JSON report** `cbom-netscan/assessment/v1` as in §7.2: IDs are stable,
   labels are for display.

## 12. Work plan

| PR | Issues | Content | When |
|---|---|---|---|
| 1 | #33 (groundwork) | The `kex:` properties in the extractors, MAPPING.md, goldens | Week 9 (7–13 Dec) |
| 2 | #32, #34 | The `assess` command, CBOM index, rule-set loader and matchers, Markdown and JSON reports, `classical` with its fixtures | Week 10 (14–20 Dec) |
| 3 | #33, #35 | `pqc` with its verdict fixtures, the coverage test, the generated sample report | Week 10–11 |
| 4 | — | Labels and columns from the practitioner feedback, docs, CHANGELOG | Before the v0.4.0 tag (~21 Dec) |

## Sources

Read on 2026-12-04, except PR #10's, which were read on 2026-10-16.

- [RFC 9370](https://www.rfc-editor.org/rfc/rfc9370), Multiple Key
  Exchanges in IKEv2: §2.2.1 (NONE makes a round optional; otherwise the
  responder must select one of the proposed methods), §2.2.4 (child SAs:
  `KEYMAT = prf+ (SK_d, SK(0) | Ni | Nr | SK(1) | ... SK(n))`).
- [RFC 8784](https://www.rfc-editor.org/rfc/rfc8784), Mixing Preshared Keys
  in IKEv2 for Post-quantum Security: §2 (a flag "that determines whether
  this PPK is mandatory"), §3 (SK_d, SK_pi and SK_pr run through prf+ with
  the PPK), §6 (at least 256 bits of entropy).
- [RFC 7296](https://www.rfc-editor.org/rfc/rfc7296#section-2.17) §2.17,
  generating keying material for child SAs.
- [RFC 2409](https://www.rfc-editor.org/rfc/rfc2409) §5.5, IKEv1 Quick Mode
  (historic; obsoleted by RFC 4306).
- [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) (ML-KEM),
  [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) (ML-DSA),
  [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) (SLH-DSA).
- NIST, [HQC announced as a 4th round selection](https://csrc.nist.gov/news/2025/hqc-announced-as-a-4th-round-selection)
  (2025-03-11), and the [selected algorithms](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization/selected-algorithms)
  page (updated 2026-12-02: "HQC (2025) FIPS coming soon").
- PR #10's sources for the `classical` rules: NIST SP 800-131A Rev. 2,
  SP 800-56A Rev. 3, SP 800-57 Part 1 Rev. 5, SP 800-52 Rev. 2, SP 800-77
  Rev. 1, RFC 8996, RFC 8247, RFC 8221, RFC 9142 and RFC 4253.
- The Cryptography Incident Review Group's advice of 30 Nov 2026, as
  summarised in the revised plan's sources (docs/PLAN.md).
