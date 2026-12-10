# Sample CERT-In Table 9 (draft for feedback)

> **A hand-made sample for the practitioner sessions**
> ([issue #38](https://github.com/yechuri-github64/cbom-netscan/issues/38)).
> No cbom-netscan command writes this table. It lays out the CBOM of one
> synthetic test backup in the terms of CERT-In's Table 9: one table per
> asset type, one row per asset, one column per Table 9 element. The
> question for the sessions is whether this is the table an auditor would
> submit. If it is, a later version can write it; if auditors need another
> layout, this sample changes first.

## Where it comes from

- **The backup:** `pkg/testdata/fortios/fgvm-multivdom-7.6.conf`, a
  synthetic FortiGate VM backup (FortiOS 7.6.7, two VDOMs: `root` and
  `testvdom`). Its CBOM is the golden file
  `pkg/testdata/golden/fortios-fgvm-multivdom-7.6.cdx.json`, which a test
  compares with cbom-netscan's output on every change. The tables were
  generated from that CBOM, as of version 0.5.1, by a one-off script that
  is not part of cbom-netscan, and checked against
  [MAPPING.md §2](../../MAPPING.md#2-cert-in-table-9--cyclonedx-16).
- **The columns:** Table 9's element names, verbatim, from CERT-In's
  *Technical Guidelines on SBOM, QBOM & CBOM, AIBOM and HBOM*, version 2.0
  dated 09.07.2025 (Table 9, printed pp. 45–48): 8 elements for
  algorithms, 7 for keys, 5 for protocols and 10 for certificates.
  MAPPING.md §2 gives the CycloneDX field behind each one.
  - **List**, the eighth algorithm element, has no column: the Algorithms
    table is the list
    ([MAPPING.md §8.2](../../MAPPING.md#82-table-9-list)).
  - **Config line** is not a Table 9 element. It is the line of the backup
    that sets the value. `default (no line)` means that no line sets it and
    the value is FortiOS 7.6's default, which the CBOM records with its
    source.
- **Cells without a value:**
  - `—`: the element has no value for this asset, for example no mode for
    a MAC, no size for a pre-shared key (cbom-netscan never reads it), or
    no id for a private or secret key (any id derived from a secret could
    leak it). MAPPING.md §2 gives the reason for each element.
  - `not recorded`: cbom-netscan does not fill it yet (a key's state and
    activation date).
  - `not in a backup`: a configuration backup cannot tell (when a key was
    created).
  - `none defined`: no OID identifies TLS, IKE, IPsec or SSH as a
    protocol.
  - `unknown` cipher suites: FortiOS sets the TLS 1.2 and older suites with
    `algorithm high`, and the list depends on the firmware build
    ([MAPPING.md §7.2](../../MAPPING.md#72-tls-12-cipher-suites-are-unknown)).
- Key ids are shortened here; the CBOM has the whole SHA-256.

## What the backup configures

- admin HTTPS with TLS 1.1 and 1.2;
- admin SSH with the firmware's default algorithms;
- two IPsec tunnels, both with pre-shared keys: `test-vpn1` (VDOM `root`,
  IKEv2, AES with HMAC-SHA256, DH groups 14 and 19) and `test-vpn2` (VDOM
  `testvdom`, IKEv1, 3DES with HMAC-SHA1, DH group 2);
- two factory certificates, one of them with a 1024-bit RSA key, whatever
  its name says.

## Table 9

### Algorithms

| Name | Asset Type | Primitive | Mode | Crypto Functions | Classical security level | OID | Config line |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 3DES-CBC | algorithm | block-cipher | cbc | encrypt, decrypt | 112 | 1.2.840.113549.3.7 | 136 |
| AES-128-CBC | algorithm | block-cipher | cbc | encrypt, decrypt | 128 | 2.16.840.1.101.3.4.1.2 | 103, 112 |
| AES-256-CBC | algorithm | block-cipher | cbc | encrypt, decrypt | 256 | 2.16.840.1.101.3.4.1.42 | 103, 112 |
| AES-256-CTR | algorithm | block-cipher | ctr | encrypt, decrypt | 256 | — | default (no line) |
| AES-256-GCM | algorithm | ae | gcm | encrypt, decrypt | 256 | 2.16.840.1.101.3.4.1.46 | default (no line) |
| curve25519-sha256@libssh.org | algorithm | key-agree | — | keyderive | 128 | — | default (no line) |
| diffie-hellman-group-exchange-sha256 | algorithm | key-agree | — | keyderive | — | — | default (no line) |
| diffie-hellman-group14-sha256 | algorithm | key-agree | — | keyderive | 112 | — | default (no line) |
| diffie-hellman-group16-sha512 | algorithm | key-agree | — | keyderive | 128 | — | default (no line) |
| diffie-hellman-group18-sha512 | algorithm | key-agree | — | keyderive | 192 | — | default (no line) |
| ecdh-sha2-nistp256 | algorithm | key-agree | — | keyderive | 128 | — | default (no line) |
| ecdh-sha2-nistp384 | algorithm | key-agree | — | keyderive | 192 | — | default (no line) |
| ecdh-sha2-nistp521 | algorithm | key-agree | — | keyderive | 256 | — | default (no line) |
| ecdsa-sha2-nistp256 | algorithm | signature | — | sign, verify | 128 | — | default (no line) |
| ecdsa-sha2-nistp384 | algorithm | signature | — | sign, verify | 192 | — | default (no line) |
| ecdsa-sha2-nistp521 | algorithm | signature | — | sign, verify | 256 | — | default (no line) |
| ECP-256 | algorithm | key-agree | — | keyderive | 128 | 1.2.840.10045.3.1.7 | 104 |
| HMAC-SHA1 | algorithm | mac | — | tag | 128 | 1.2.840.113549.2.7 | 136 |
| HMAC-SHA256 | algorithm | mac | — | tag | 256 | 1.2.840.113549.2.9 | 103, 112 |
| HMAC-SHA512 | algorithm | mac | — | tag | 256 | 1.2.840.113549.2.11 | default (no line) |
| MODP-1024 | algorithm | key-agree | — | keyderive | 80 | — | 137 |
| MODP-2048 | algorithm | key-agree | — | keyderive | 112 | — | 104, 113 |
| PRF-HMAC-SHA1 | algorithm | kdf | — | keyderive | 128 | — | 136 |
| PRF-HMAC-SHA256 | algorithm | kdf | — | keyderive | 256 | — | 103 |
| RSA-1024 | algorithm | pke | — | encrypt, decrypt, sign, verify | 80 | 1.2.840.113549.1.1.1 | 63 |
| RSA-2048 | algorithm | pke | — | encrypt, decrypt, sign, verify | 112 | 1.2.840.113549.1.1.1 | 35 |
| rsa-sha2-256 | algorithm | signature | — | sign, verify | — | — | default (no line) |
| rsa-sha2-512 | algorithm | signature | — | sign, verify | — | — | default (no line) |
| SHA256-RSA | algorithm | signature | — | sign, verify | — | 1.2.840.113549.1.1.11 | 35, 63 |
| ssh-ed25519 | algorithm | signature | — | sign, verify | 128 | — | default (no line) |

### Keys

| Name | Asset Type | id | state | size | Creation Date | Activation Date | Config line |
| --- | --- | --- | --- | --- | --- | --- | --- |
| FortiOS certificate local Fortinet_Factory (global) private key | private-key | — | not recorded | 2048 bits | not in a backup | not recorded | 34 |
| FortiOS certificate local Fortinet_Factory (global) public key | public-key | spki-sha256:26f100a9…567a | not recorded | 2048 bits | not in a backup | not recorded | 35 |
| FortiOS certificate local Fortinet_SSL_RSA2048 (global) private key | private-key | — | not recorded | 1024 bits | not in a backup | not recorded | 62 |
| FortiOS certificate local Fortinet_SSL_RSA2048 (global) public key | public-key | spki-sha256:87b77349…c372 | not recorded | 1024 bits | not in a backup | not recorded | 63 |
| FortiOS IPsec phase1-interface test-vpn1 (vdom root) pre-shared key | secret-key | — | not recorded | — | not in a backup | not recorded | 106 |
| FortiOS IPsec phase1-interface test-vpn2 (vdom testvdom) pre-shared key | secret-key | — | not recorded | — | not in a backup | not recorded | 139 |

### Protocols

| Name | Asset Type | Version | Cipher Suites | OID | Config line |
| --- | --- | --- | --- | --- | --- |
| FortiOS admin HTTPS TLS 1.1 | tls | 1.1 | unknown: set by the firmware build (`algorithm high`) | none defined | 13 |
| FortiOS admin HTTPS TLS 1.2 | tls | 1.2 | unknown: set by the firmware build (`algorithm high`) | none defined | 13 |
| FortiOS admin SSH | ssh | — | diffie-hellman-group14-sha256, diffie-hellman-group16-sha512, diffie-hellman-group18-sha512, diffie-hellman-group-exchange-sha256, curve25519-sha256@libssh.org, ecdh-sha2-nistp256, ecdh-sha2-nistp384, ecdh-sha2-nistp521, AES-256-CTR, AES-256-GCM, HMAC-SHA256, HMAC-SHA512, ecdsa-sha2-nistp521, ecdsa-sha2-nistp384, ecdsa-sha2-nistp256, rsa-sha2-256, rsa-sha2-512, ssh-ed25519 | none defined | default (no line) |
| FortiOS IPsec phase1-interface test-vpn1 (vdom root) | ike | 2 | encr: AES-128-CBC, AES-256-CBC; prf: PRF-HMAC-SHA256; integ: HMAC-SHA256; ke: MODP-2048, ECP-256; auth: FortiOS IPsec phase1-interface test-vpn1 (vdom root) pre-shared key | none defined | 100, 103, 104 |
| FortiOS IPsec phase1-interface test-vpn2 (vdom testvdom) | ike | 1 | 3DES-CBC, HMAC-SHA1, PRF-HMAC-SHA1, MODP-1024, FortiOS IPsec phase1-interface test-vpn2 (vdom testvdom) pre-shared key | none defined | 136, 137 |
| FortiOS IPsec phase2-interface test-vpn1-p2 (vdom root) | ipsec | — | encr: AES-128-CBC, AES-256-CBC; integ: HMAC-SHA256; ke: MODP-2048 | none defined | 112, 113 |

### Certificates

| Name | Asset Type | Subject Name | Issuer Name | Not Valid Before | Not Valid After | Signature Algorithm Reference | Subject Public Key Reference | Certificate Format | Certificate Extension | Config line |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| FortiOS certificate local Fortinet_Factory (global) | certificate | CN=FGVMEV0000000000,O=Example Lab | CN=FGVMEV0000000000,O=Example Lab | 2026-01-01T00:00:00Z | 2036-01-01T00:00:00Z | SHA256-RSA (1.2.840.113549.1.1.11) | public key, RSA-2048 | X.509 | pem | 35, 87, 121 |
| FortiOS certificate local Fortinet_SSL_RSA2048 (global) | certificate | CN=FGVMEV0000000000,O=Example Lab | CN=FGVMEV0000000000,O=Example Lab | 2026-01-01T00:00:00Z | 2036-01-01T00:00:00Z | SHA256-RSA (1.2.840.113549.1.1.11) | public key, RSA-1024 | X.509 | pem | 63, 92, 126 |

## Questions for the sessions

1. Would you put this table in an audit report, or submit it? If you fill
   a template (your own, your client's or a regulator's), what are its
   columns?
2. One table per device, or one for the whole organisation, with a device
   column?
3. The cells a backup cannot fill (a key's state, creation date and
   activation date): leave them out, mark them as here, or fill them from
   somewhere else? From where?
4. Is the Config line column useful? Should values that come from firmware
   defaults be shown apart from configured ones?
5. Should the algorithms that only firmware defaults bring in (here, all of
   SSH's) be listed with the configured ones?
6. Which format would you work with: a spreadsheet (CSV or Excel),
   Markdown, or PDF?

Answers are welcome through the
[practitioner feedback form](https://github.com/yechuri-github64/cbom-netscan/issues/new?template=feedback.yml).
Please do not paste any configuration.
