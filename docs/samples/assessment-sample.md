# Sample assessment report (draft for feedback)

> **This is a hand-written sample**, kept as it was for the practitioner
> sessions. `cbom-netscan assess` now writes the real reports for the same
> fixtures, in `pkg/assess/testdata/golden/`; one difference: tunnel
> `dc-sig`'s mandatory ML-KEM round now makes it a required hybrid, so
> Example A reads "1 requires it". It shows what the
> `cbom-netscan assess` command (v0.4.0, [issue #32](https://github.com/yechuri-github64/cbom-netscan/issues/32))
> was meant to report. It describes the
> CBOMs of two test fixtures, which are synthetic or sanitised:
> `pkg/testdata/golden/fortios-certs-sslvpn-7.6.cdx.json` (Example A) and
> `pkg/testdata/golden/fortios-fgvm-multivdom-7.6.cdx.json` (Example B).
> The verdicts follow the draft rule sets `pqc` and `classical`, v0, dated
> 2026-12-04. They will change after the practitioner sessions; the
> questions at the end are for those sessions.

## How to read it

- **Key exchange comes first.** It decides whether traffic recorded today
  can be decrypted once a quantum computer exists ("harvest now, decrypt
  later"). Authentication matters only from that day on, so it is
  reported but ranked second.
- **The report describes the configuration**, not what a given client
  negotiates. It names the config line behind each finding.
- **It is not a compliance verdict.** It applies the cited rules, nothing
  more, and says "unknown" where the CBOM does not record something.

Key-exchange verdicts (`pqc` rule set):

| Verdict | Meaning |
|---|---|
| Post-quantum | Every key exchange option is a NIST post-quantum KEM (ML-KEM); no classical-only option |
| Hybrid | Every option combines a classical exchange with ML-KEM |
| Post-quantum, not NIST-standardised | Every option has a post-quantum KEM, but some only one NIST has not standardised, such as sntrup761 or FrodoKEM |
| Post-quantum optional | Some options are hybrid or post-quantum, others classical only; a client without post-quantum support ends up classical |
| Classical only | No post-quantum option is configured |
| Unknown | The CBOM does not record the key exchange |

## Example A: a FortiGate with post-quantum settings

**2 of 7 protocols can use post-quantum key exchange; none requires it.**
Every authentication is classical (RSA, ECDSA) or unknown.

| Protocol | Key exchange | Verdict | Authentication | Config lines |
|---|---|---|---|---|
| IPsec IKEv2 tunnel `dc-sig` | ECP-384, plus ML-KEM-768 as an RFC 9370 additional key exchange | Hybrid ¹ | RSA-2048 certificate `vpn-rsa`: classical | 132–137 |
| SSL VPN, TLS 1.3 | Hybrid X25519MLKEM768 and SecP384r1MLKEM1024; ML-KEM-768 alone; classical X25519, P-384, FFDHE-4096 | Post-quantum optional ² | ECDSA P-256 certificate `gw-ecdsa`: classical | 152–157 |
| IPsec IKEv2 tunnel `partner-sig` | ECP-521 | Classical only | Built-in certificate `Fortinet_Factory`, not in the backup: unknown | 142–146 |
| SSL VPN, TLS 1.2 | X25519, P-384, FFDHE-4096 (TLS 1.2 has no KEM key exchange) | Classical only | ECDSA P-256 certificate `gw-ecdsa`: classical | 152–157 |
| Admin SSH | Firmware defaults: curve25519-sha256, ECDH P-256/384/521, DH groups 14/16/18, group exchange | Classical only | Host keys ECDSA, RSA, Ed25519: classical | defaults (7.6.7) |
| Admin HTTPS, TLS 1.3 | Not recorded in the CBOM | Unknown | Default certificate `Fortinet_GUI_Server`: unknown | defaults (7.6.7) |
| Admin HTTPS, TLS 1.2 | Not recorded in the CBOM | Unknown | Default certificate `Fortinet_GUI_Server`: unknown | defaults (7.6.7) |

1. Whether `dc-sig` falls back to ECP-384 alone with a peer that does not
   support RFC 9370 is not recorded in the backup.
2. Note: ML-KEM-768 is also offered on its own. Per the Cryptography
   Incident Review Group's advice of 30 Nov 2026, prefer hybrid groups and
   the highest level each client supports. This is a note, not a weakness
   of ML-KEM.

**Suggested order of work (to discuss):**

1. SSL VPN: once clients support it, remove the classical-only groups and
   set `ssl-min-proto-ver tls1-3`. This carries user traffic.
2. Tunnel `partner-sig`: add an ML-KEM additional key exchange
   (`addke1`), which needs the peer's support.
3. Admin SSH and HTTPS: check whether the firmware offers hybrid key
   exchange. Until then, keep management access restricted.

## Example B: an older configuration

**None of the 6 protocols can use post-quantum key exchange, and 5
classical rules match, 4 of them `disallowed`.**

| Rule | Status | Found | Where | Line | Source |
|---|---|---|---|---|---|
| `tls-1.1` | disallowed | Admin HTTPS allows TLS 1.1 | `admin-https-ssl-versions` | 13 | RFC 8996 §5 |
| `tdea` | disallowed | 3DES-CBC | IKEv1 tunnel `test-vpn2` (vdom testvdom) | 136 | NIST SP 800-131A Rev. 2 §2, Table 1 |
| `ffc-below-2048` | disallowed | MODP-1024 (IKE group 2) | IKEv1 tunnel `test-vpn2` (vdom testvdom) | 137 | NIST SP 800-131A Rev. 2 §5, Table 4 |
| `rsa-below-2048` | disallowed | An RSA-1024 key, in a certificate **named** `Fortinet_SSL_RSA2048` | Global certificate, referenced from vdoms root and testvdom | 63 | NIST SP 800-131A Rev. 2 §3, Table 2 |
| `sha1-mac` ³ | deprecated | HMAC-SHA1, PRF-HMAC-SHA1 | IKEv1 tunnel `test-vpn2` (vdom testvdom) | 136 | NIST's SHA-1 transition by 2030; RFC 8247 |

3. `sha1-mac` and its `deprecated` status are still an open decision in
   the draft rules ([PR #10](https://github.com/yechuri-github64/cbom-netscan/pull/10)).

Key exchange (`pqc`): tunnel `test-vpn1` (MODP-2048, ECP-256), its phase 2
(MODP-2048), tunnel `test-vpn2` (MODP-1024) and admin SSH (firmware
defaults) are **classical only**; admin HTTPS TLS 1.1 and 1.2 are
**unknown**.

## What the report does not judge

- Symmetric ciphers and hashes for quantum risk: they are outside the
  `pqc` rule set in v0.4.
- What clients actually negotiate: that needs a live observation, such as
  a testssl.sh result (not planned yet; ask if you need it).
- Compliance with a framework: CERT-In Table 9 completeness is a separate
  rule set (not planned yet; ask if you need it).

## Questions for practitioners

Please answer them in a
[practitioner feedback issue](https://github.com/yechuri-github64/cbom-netscan/issues/new?template=feedback.yml),
without attaching any real configuration.

1. Which columns would you copy into an audit report? What is missing?
2. Is "Post-quantum optional" the right way to describe the SSL VPN
   case? Would you call it a finding?
3. Is putting key exchange before authentication the order you need?
4. One row per protocol, as here, or a summary per device first?
5. Which format do you need: Markdown, PDF, CSV or JSON?
6. Which other devices or vendors would you need the tool to read?
