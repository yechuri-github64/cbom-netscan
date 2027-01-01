# `pqc` verdicts: the decision table

This page holds the whole logic of the `pqc` rule set, `pqc` version 7
(2027-01-01), on one page, so that people who know IKE, TLS and SSH can
check it without reading Go. The code is `pkg/assess/pqc.go`. The labels,
notes and their sources are data in `pkg/assess/rules/pqc.json`; a test
fails if this page misses a verdict, label or note of the rule set.

One principle decides every doubtful case: a wrong post-quantum verdict
is the worst error, so whatever the CBOM does not settle is `unknown`,
never a guess.

Corrections are welcome as an issue, a pull request, or a message to the
maintainer.

## 1. What counts

| Recorded in the CBOM | Counts as |
|---|---|
| ML-KEM-512, ML-KEM-768 or ML-KEM-1024 (FIPS 203), matched by OID (by name when there is no OID) and recorded with primitive `kem` | a NIST post-quantum KEM, categories 1, 3 and 5 |
| any other primitive `kem` (sntrup761, FrodoKEM, Kyber, BIKE, HQC) | a post-quantum KEM that is not a NIST standard |
| primitive `key-agree` | a classical key exchange |
| primitive `combiner` with its parts recorded | its parts together (one level deep) |
| a NIST KEM recorded with another primitive, or anything else | unrecognised |

An **option** is one choice a peer can make: a TLS group, an SSH key
exchange method, or an IKEv2 key exchange transform, together with one
choice from each RFC 9370 additional round (`none` skips a round). The
options come from the `cbom-netscan:kex:` properties (`options`,
`additional-1` to `additional-7`, `ppk`). Within one option, the strongest
NIST KEM gives its category, since an attacker has to break every KEM in
it.

## 2. Key exchange

The order of the verdicts, best first, is
`pq > hybrid > other-pq > ppk > pq-optional > classical > encryption-optional > unencrypted`;
`unknown` is outside it. The rows are checked from the top, and the first that
holds applies. The last two verdicts are for an IPsec phase 2 only (below).

| # | Condition | Verdict |
|---|---|---|
| 1 | The protocol references a bom-ref that more than one component uses | `unknown` |
| 2 | TLS or DTLS 1.2 or below, or SSL: they have no KEM key exchange | `classical` |
| 3 | A contradiction: an RFC 8784 PPK on a protocol that is neither IKE nor IPsec (a phase 2's own PPK is ignored: the PPK belongs to its IKE SA), or on IKEv1, or with a value other than `required`, `optional` or `unknown`; RFC 9370 rounds on a protocol that is neither IKE nor IPsec, or on IKEv1 | `unknown` |
| 4 | The options are not known: no `kex:options` on a CBOM from cbom-netscan; or, on another tool's CBOM, a KEM, a combiner or an algorithm of unclear role among the references (with only `key-agree` references, those are the options), or no `key-agree` reference either; more than 256 option names or 4096 combinations; an option that is unrecognised; or only `none` (no key exchange of its own: a phase 2 then takes its phase 1's verdict). Except for `none`, on IKEv2 with `kex:ppk` = `required` the verdict is `ppk` instead | `unknown` |
| 5 | A KEM on IKEv1, which has no post-quantum key exchange | `unknown` |
| 6 | Every option has a NIST KEM, and at least one has no classical part | `pq` |
| 7 | Every option has a NIST KEM | `hybrid` |
| 8 | Every option has a post-quantum KEM, but in at least one it is not a NIST standard | `other-pq` |
| 9 | IKEv2 with `kex:ppk` = `required` (RFC 8784) | `ppk` |
| 10 | IKE with `kex:ppk` = `unknown`, or with any PPK when the IKE version is unknown (RFC 8784 applies only to IKEv2) | `unknown` |
| 11 | Some option has a NIST KEM, or `kex:ppk` = `optional` | `pq-optional` |
| 12 | Otherwise | `classical` |

For an `unknown` verdict in row 4, the report gives the reason that the CBOM
has (`cbom-netscan:kex:unknown-reason`), such as a crypto profile that is not in
the file.

**A PPK with EAP (FortiOS).** Before version 8.0.0, FortiOS silently leaves
the PPK out of an IKEv2 tunnel that uses EAP, even with `ppk require` (the
source is note `ppk-eap`'s). For a tunnel with `cbom-netscan:fortios:eap` =
`enable`, the rows above therefore read its PPK like this:

| Firmware (`cbom-netscan:fortios:firmware`) | The PPK |
|---|---|
| before 8.0.0 | does not count, as if none were set; the report shows it as not applied, with note `ppk-eap` |
| 8.0.0 or later | counts as recorded |
| not recorded | is `unknown` (row 10) |

**Firmware facts (FortiOS TLS).** What a FortiGate can offer at all is not
in its backup: admin HTTPS has no setting for its groups, and before
FortiOS 7.6.5 neither has the SSL VPN. `pkg/assess/rules/fortios-facts.json`
holds what Fortinet documents about it, each fact quoted with its source and
limited to a service, firmware ranges within one release branch, and a
FIPS-CC condition. After the rows below give a TLS protocol's verdict, a
fact applies when the CBOM records the exact firmware
(`cbom-netscan:fortios:firmware`), the service can be told (admin HTTPS from
its `admin-server-cert` or `admin-https-*` settings, the SSL VPN from
`servercert`, `tls-groups` or `ssl-*-proto-ver`), and, for a fact limited
to one FIPS-CC mode, the mode is known (`cbom-netscan:fortios:fips-cc`:
`enable` is on, `disable` is off, anything else is unknown):

| Fact holds | TLS 1.2 or below | Other TLS |
|---|---|---|
| `classical` (no post-quantum group exists) | unchanged (row 2) | `classical`; but `unknown` if the CBOM records post-quantum options, a contradiction, except under the FIPS-CC fact, whose source says the groups are unavailable whatever the configuration lists |
| `pq-optional` (offered automatically, classical clients still accepted) | unchanged | TLS 1.3 whose options the CBOM does not record: `pq-optional`, with the category of the groups the fact names |
| none | unchanged | unchanged; but when the facts for the firmware depend on a FIPS-CC mode the CBOM does not record (or records as a value they do not cover), a post-quantum verdict is `unknown` if, in FIPS-CC mode, a fact says the service offers no post-quantum group. An `unknown` verdict without recorded options says that no fact covers the firmware, or that the facts depend on a FIPS-CC mode the CBOM does not record |

A contradiction (rows 1 and 3) and more options than are read stay
`unknown`, whatever a fact says: such a CBOM cannot be trusted either way.
Post-quantum options count as recorded even when another option, which is not
recognised, makes the verdict `unknown`.

The report names the fact table's version and hash, each verdict that rests
on a fact, and the fact's sources. Facts that hold together never disagree:
the table's loader refuses two that could hold for the same service,
firmware and FIPS-CC mode but say different things.

**Firmware facts (PAN-OS TLS).** `pkg/assess/rules/panos-facts.json` has the
facts for Palo Alto Networks firewalls, all of them `classical`: the web
interface has no post-quantum group before PAN-OS 12.1.2, GlobalProtect before
12.1.8, and the Authentication Portal before 12.2. The service comes from
`cbom-netscan:panos:service`, and the release from
`cbom-netscan:panos:firmware`. A file can name only the release branch, such as
`11.2`; a fact then applies when it holds for every release of that branch. In
later releases the service's SSL/TLS profile lists the groups that are switched
on, and the rows above decide. When the file does not have the profile, for
example because Panorama sets it, no options are recorded, and rows 2 and 4 apply.

**TLS of unknown version:** when a TLS version is neither 1.3 nor 1.2 or
below (not recorded, or not readable), a verdict from rows 6 to 11 becomes
`unknown`, since it may be TLS 1.2, where no KEM applies; `classical`
stays. DTLS 1.3 counts as TLS 1.3 (RFC 9147).

**NIST category:** the lowest among the options that have a NIST KEM,
since the peer may pick that one. It is empty for `other-pq`, since some
option has no NIST category. Only `pq` and `hybrid` promise theirs: with any
other verdict a peer may also pick an option without a NIST KEM, so reports
write "3 if chosen".

**IPsec without encryption.** A key exchange keeps nothing secret that is then
sent without encryption (RFC 2410 §4, NIST SP 800-77 Rev. 1 §4.4), so a phase 2
that can do that has a verdict of its own, and not its phase 1's:

| The phase 2 | Verdict |
|---|---|
| uses AH alone (`cbom-netscan:panos:ipsec-protocol:value` = `ah`) | `unencrypted` |
| has NULL encryption (an algorithm named `NULL`) and no cipher | `unencrypted` |
| has NULL encryption, and also a cipher or an algorithm that is not recognised | `encryption-optional` |

It then has no NIST category, no notes and no reason, and it holds whatever its
phase 1 is, even when that is not in the CBOM. Only row 1 comes before it, because
which algorithm a repeated bom-ref means is not known. The authentication is still
that of the phase 1, and the phase 1 keeps its own verdict, since IKE always
encrypts its own messages. A phase 2 whose ciphers the CBOM does not record has
its phase 1's verdict, which is about the key exchange only.

**An IPsec phase 2 that encrypts** takes its phase 1's verdict (RFC 7296 §2.17:
a child SA's keys are derived from SK_d and the nonces, which are public, plus
with PFS a fresh Diffie-Hellman secret, which is classical, so against a
quantum attacker they are as strong as SK_d; in IKEv1 the Quick Mode PFS
exchange is classical). Its own PFS groups are shown but do not change
the verdict. It is `unknown` when its phase 1 is not in the CBOM, when one of
several is not, which `cbom-netscan:ipsec:phase1` = `unknown` says, when it
references a duplicated bom-ref, when several phase 1s differ in IKE
version, key exchange verdict or authentication verdict, or when an IKEv1
phase 2 records an RFC 9370 round or a KEM. With several phase 1s that
agree, its category is the lowest of theirs and its notes are the first
one's. Its authentication is its phase 1's.

**A choice of phase 1s.** When a phase 2 records
`cbom-netscan:ipsec:phase1` = `any`, any one of its phase 1s can create its
keys, so they need not agree: IKEv2 with a fallback to IKEv1, or a tunnel
with more than one gateway. Which one it is depends on the peer, or on an
attacker who blocks the others. The rows above then apply to the options of
all its phase 1s together, each option with the PPK of its own phase 1:

| Its phase 1s | Verdict |
|---|---|
| One of them is `unknown` | `unknown` |
| Every option has a NIST KEM | `pq` if at least one has no classical part, otherwise `hybrid` |
| Every option has a post-quantum KEM | `other-pq` |
| Every option has a post-quantum KEM or a required PPK | `ppk` |
| Some option has a NIST KEM or a PPK | `pq-optional` |
| Otherwise | `classical` |

Its PPK shows as `required` only when every phase 1 requires one, and its
notes are those of all. Its authentication is that of the weakest phase 1, in
the order of §3. An RFC 9370 round or a KEM on it is a contradiction only when
all its phase 1s are IKEv1.

`childless-ike enable` on an IKEv2 phase 1 does not change that verdict. It
lets the first child SA be made in an exchange of its own (RFC 6023), with
the phase 2's own PFS groups and rounds, but only with a peer that does the
same, which one configuration does not show. When the phase 2's own options
would give a better verdict, note `childless-ike` says so: the phase 2 may
be better protected than shown, never worse.

**Notes**, attached to a verdict:

| Note | When |
|---|---|
| `mlkem-alone` | An option uses ML-KEM without a classical part |
| `lowest-category` | The lowest NIST category is 1 (ML-KEM-512) |
| `other-kem` | An option uses a post-quantum KEM that is not a NIST standard |
| `ppk` | An RFC 8784 PPK is required or optional: it holds only if the PPK is strong, and it does not protect the initial IKE SA's own keys |
| `ppk-eap` | A PPK is set on a tunnel that uses EAP, before FortiOS 8.0.0: the firmware does not apply it, so it is not counted |
| `ikev1-psk` | An IKEv1 tunnel with a pre-shared key is `classical`: a strong key would protect it (RFC 8784 §1), but the CBOM cannot show its strength |
| `addke-responder` | A `pq`, `hybrid` or `other-pq` verdict rests on a mandatory additional round; whether the device as responder refuses a peer without it is not verified |
| `addke-fallback` | The additional rounds of a PAN-OS gateway are optional although the configuration does not say so, because the firewall falls back for a peer without them (`cbom-netscan:panos:ake:optional-reason`), and the verdict is `pq-optional` |
| `childless-ike` | A phase 2's own options have a post-quantum KEM and would give a better verdict than its phase 1's, and the phase 1 is IKEv2 with `cbom-netscan:fortios:childless-ike` = `enable` |
| `cert-not-in-backup` | An authentication note: the configuration names a certificate the backup does not hold (§3), for example a default certificate the device generated on first boot. The note says where the device shows its key |
| `cert-not-in-config` | The same for PAN-OS, where Panorama may have the certificate. The note names the command that gives both configurations |

## 3. Authentication

| Protocol | Judged from |
|---|---|
| IKE | Both directions, each judged on its own; the verdict is the weaker (below). This device: the certificates the tunnel depends on, with its authentication algorithms; without a certificate, its algorithms, but a post-quantum result is `unknown`, since the chain cannot be checked; only a pre-shared key, `psk`; a pre-shared key next to a post-quantum chain, `psk`. The peer: see below |
| TLS | The certificate chain only |
| Other protocol types | Nothing: `unknown` |
| SSH | The host-key algorithms: signature algorithms, or an RSA key alone where the configuration names no more. A post-quantum result is `unknown` if an unrecognised algorithm is also referenced, since it may be a host-key algorithm |

A certificate chain is followed from subject to issuer up to a
self-signed certificate (subject equal to issuer) in the CBOM. Every key on
the way counts, and every signature except the self-signed certificate's
own: a trust anchor is trusted because it is installed, not because of its
signature. Then:

| # | Condition | Verdict |
|---|---|---|
| 1 | Nothing is recorded, for example a factory certificate that is not in the backup. When the configuration names a certificate the backup does not hold (a FortiOS CBOM's `certificate`, `servercert` or `admin-server-cert` property, or a PAN-OS CBOM's `certificate`), the reason names it and where it is set, with note `cert-not-in-backup`, or `cert-not-in-config` for PAN-OS. A PAN-OS service without a profile uses a certificate that the file does not have, and the reason says so. When a PAN-OS CBOM says why the certificate or the SSH host key is not known, that is the reason | `unknown` |
| 2 | Any key or signature is classical (RSA, ECDSA, EdDSA, DSA, matched by OID, or by name when there is no OID) | `classical` |
| 3 | Any algorithm is not recognised, including composite signatures, or ML-DSA or SLH-DSA recorded with a primitive other than `signature` | `unknown` |
| 4 | The chain is incomplete: a certificate's key or signature algorithm is not recorded, an issuer is missing, there is a cycle, two certificates share the issuer's subject, or the chain is longer than 8 | `unknown` |
| 5 | Every key and signature is ML-DSA (FIPS 204) or SLH-DSA (FIPS 205, pure or pre-hash) | `pq`, with the lowest category |

**Some named certificates missing.** When a protocol names several
certificates and only some are in the backup, the verdict comes from those
found, and the reason names the missing ones, with the same note. A
missing certificate could have any key, so a `pq` verdict becomes `unknown`;
`classical` or `unknown` stays, since a missing certificate cannot make it
better. A certificate component is matched to a configured name by its
component name ("FortiOS certificate local NAME" or "PAN-OS certificate NAME",
and a suffix for its VDOM or virtual system); a name that cannot be matched
counts as missing, which errs towards `unknown`.

A pre-shared key alone is `psk`: symmetric, so not broken by Shor's
algorithm, but its strength depends on the key, which the CBOM does not
show.

**IKE in both directions.** In IKEv2 each side authenticates with its own
method and keys (RFC 7296 §2.15), and impersonating either side is enough,
so an IKE tunnel's verdict is the weaker of two: how this device
authenticates, and how its peer does, in the order `classical`, `unknown`,
`psk`, `pq`. The report shows both. The peer's side comes from
`cbom-netscan:auth:remote` and `cbom-netscan:auth:remote-refs`
(MAPPING.md §4.6):

| Peer | Verdict of the peer's side |
|---|---|
| Pre-shared key, recorded | `psk` |
| Signature, and the CA its certificate must chain to, or one of several it can chain to, has a classical key (only the CA's key counts, taking that CA as the trust anchor: MAPPING.md §4.6) | `classical` |
| Signature otherwise: the peer's own certificate is never in a configuration | `unknown` |
| EAP, a pre-shared key that is not recorded, a method this version does not know, or not recorded at all (other tools, or cbom-netscan before 0.5.0) | `unknown` |

So an IKE tunnel is never `pq` from one device's configuration, which never
holds the peer's certificate; the best it can be is `psk`, when the peer uses
a recorded pre-shared key and this device a pre-shared key or a post-quantum
chain. IKEv1 has one method for both peers.

## 4. Properties the tests check

The tests generate 1,200 protocols: TLS 1.3, TLS 1.2, TLS of unknown or
unreadable version, SSH, and IKEv1, IKEv2 and IKE of unknown version, with
KEMs as initial options, RFC 9370 rounds and every RFC 8784 PPK setting.
Each verdict, category and note is compared with an oracle that applies
§1 and §2 of this page to every option a peer can choose, written apart
from the code. In the order of §2 they also check that:

- adding a classical-only option, or `none` to an additional round, never
  improves a verdict, and an `unknown` one becomes at best `classical`;
- an unrecognised option gives `unknown`, except on TLS 1.2 (always
  `classical`) or with a required PPK (`ppk`);
- weakening a PPK from `required` to `optional` to none never improves a
  verdict, and an optional PPK only turns `classical` into `pq-optional`;
- the order in which options are listed does not change the result;
- a phase 2 that always encrypts has its phase 1's verdict, and one with a choice
  of phase 1s has the verdict that the oracle gives for all their options
  together;
- a phase 2 with NULL encryption among its algorithms, or with AH alone, has
  `encryption-optional` or `unencrypted`, whatever its phase 1s are and wherever
  the CBOM lists its algorithms.

## 5. Labels

| ID | Label |
|---|---|
| `pq` | Post-quantum |
| `hybrid` | Hybrid |
| `other-pq` | Post-quantum, not NIST-standardised |
| `ppk` | Classical + post-quantum preshared key |
| `pq-optional` | Post-quantum optional |
| `classical` | Classical only |
| `unknown` | Unknown |
| `encryption-optional` | Encryption optional |
| `unencrypted` | Not encrypted |

Authentication: `pq` Post-quantum, `classical` Classical, `psk`
Pre-shared key, `unknown` Unknown. The meaning of each label, and the
quoted sources (FIPS 203 and 204, RFC 2410, 7296, 8784 and 9370, NIST SP
800-77, the NIST selected-algorithms page, the Cryptography Incident Review
Group), are printed in every report and kept in `pkg/assess/rules/pqc.json`.
