# Cryptographic assessment: fortios-fgvm-multivdom-7.6.cdx.json

| | |
|---|---|
| CBOM | fortios-fgvm-multivdom-7.6.cdx.json |
| CBOM SHA-256 | `66ff82584357735cea783a7728314c4b0037ddcb851e894625c3d0c1fe696f90` |
| CBOM serial number | urn:uuid:d1f9b0fd-a3b6-500e-8b99-bbf4c99afce5 |
| CBOM made | 2026-10-11T00:00:00Z by cbom-netscan test |
| Rule sets | `classical` version 1 (2026-12-06) |
| Tool | cbom-netscan test |

## How to read it

- **The report describes the configuration** recorded in the CBOM, not what a
  peer negotiates. Each finding gives the configuration lines behind it.
- **It is not a compliance verdict.** It applies the rules listed below, each
  citing its source, and nothing more. A component that no rule matches is
  not thereby strong.
- **Treat it as confidential**, like the CBOM: it lists weak spots.

## Classical weaknesses (`classical` version 1)

Algorithms and protocol versions that a cited standard disallows or deprecates for classical, not quantum, reasons: TLS 1.0 and 1.1, DTLS 1.0, 3DES, finite-field Diffie-Hellman groups and RSA or DSA keys below 2048 bits, and SHA-1. Each finding names the rule and its source. A component that no rule matches is not thereby strong.

**5 of the 9 rules match (4 `disallowed`, 1 `deprecated`), in 6 findings.**

| Rule | Status | Found | Where | Line | Source |
|---|---|---|---|---|---|
| `tls-1.1` | disallowed | FortiOS admin HTTPS TLS 1.1 | system global/admin-https-ssl-versions | 13 | RFC 8996, §5 |
| `tdea` | disallowed | 3DES-CBC | vpn ipsec phase1-interface/test-vpn2/proposal (vdom testvdom) | 136 | NIST SP 800-131A Rev. 2, §2, Table 1 |
| `ffc-below-2048` | disallowed | MODP-1024 | vpn ipsec phase1-interface/test-vpn2/dhgrp (vdom testvdom) | 137 | NIST SP 800-131A Rev. 2, §5, Table 4 |
| `rsa-below-2048` | disallowed | RSA-1024 | vpn certificate local/Fortinet_SSL_RSA2048/certificate (global) | 63 | NIST SP 800-131A Rev. 2, §3, Table 2 |
| `sha1-mac` | deprecated | HMAC-SHA1 | vpn ipsec phase1-interface/test-vpn2/proposal (vdom testvdom) | 136 | NIST, "NIST Transitioning Away from SHA-1 for All Applications" (2022-12-15) |
| `sha1-mac` | deprecated | PRF-HMAC-SHA1 | vpn ipsec phase1-interface/test-vpn2/proposal (vdom testvdom) | 136 | NIST, "NIST Transitioning Away from SHA-1 for All Applications" (2022-12-15) |

Statuses: **disallowed**: The source says it is no longer to be used to apply protection. **deprecated**: The source still allows it, with an announced end.

### Rules and sources (`classical` version 1, 2026-12-06)

- `tls-1.0` (disallowed): TLS 1.0. RFC 8996, §4: "TLS 1.0 MUST NOT be used." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc8996#section-4>.
- `tls-1.1` (disallowed): TLS 1.1. RFC 8996, §5: "TLS 1.1 MUST NOT be used." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc8996#section-5>.
- `dtls-1.0` (disallowed): DTLS 1.0. RFC 8996, §6: "Implementations MUST NOT negotiate DTLS version 1.0 [RFC4347] [RFC6347]." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc8996#section-6>.
- `tdea` (disallowed): 3DES (TDEA). NIST SP 800-131A Rev. 2, §2, Table 1: "After December 31, 2023, three-key TDEA is disallowed for encryption unless specifically allowed by other NIST guidance." Checked 2026-12-06, <https://doi.org/10.6028/NIST.SP.800-131Ar2>.
- `ffc-below-2048` (disallowed): Finite-field Diffie-Hellman group below 2048 bits. NIST SP 800-131A Rev. 2, §5, Table 4: "The use of schemes that support a security strength less than 112 bits is disallowed, i.e., when using FIPS 186-type domain parameters where len(p) < 2048 or len(q) < 224." Checked 2026-12-06, <https://doi.org/10.6028/NIST.SP.800-131Ar2>. RFC 8247, §2.4: "Group 2 or the 1024-bit MODP Group has been downgraded from MUST- in RFC 4307 to SHOULD NOT. It is known to be weak against sufficiently funded attackers using commercially available mass-computing resources, so its security margin is considered too narrow. It is expected in the near future to be downgraded to MUST NOT." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc8247#section-2.4>.
- `rsa-below-2048` (disallowed): RSA key below 2048 bits. NIST SP 800-131A Rev. 2, §3, Table 2: "RSA: The length of the modulus n shall be 2048 bits or more to meet the minimum security-strength requirement of 112 bits for Federal Government use." Checked 2026-12-06, <https://doi.org/10.6028/NIST.SP.800-131Ar2>.
- `dsa-below-2048` (disallowed): DSA key below 2048 bits. NIST SP 800-131A Rev. 2, §3, Table 2: "DSA: The DSA domain parameter lengths shall be (2048, 224) or (2048, 256), which provide a security strength of 112 bits; or (3072, 256), which provides a security strength of 128 bits." Checked 2026-12-06, <https://doi.org/10.6028/NIST.SP.800-131Ar2>.
- `sha1-signature` (disallowed): SHA-1 in signatures. NIST SP 800-131A Rev. 2, §9, Table 8 (SHA-1, digital signature generation): "Disallowed, except where specifically allowed by NIST protocol-specific guidance." Checked 2026-12-06, <https://doi.org/10.6028/NIST.SP.800-131Ar2>. RFC 4253, §6.6 (ssh-rsa): "Signing and verifying using this key format is performed according to the RSASSA-PKCS1-v1_5 scheme in [RFC3447] using the SHA-1 hash." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc4253#section-6.6>. RFC 8247, §3.2 (hash functions for IKEv2 digital signatures): "\| 1      \| SHA1        \| MUST NOT \|         \|" Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc8247#section-3.2>.
- `sha1-mac` (deprecated): SHA-1 in HMAC, PRF or key exchange. NIST, "NIST Transitioning Away from SHA-1 for All Applications" (2022-12-15): "NIST will transition away from the use of SHA-1 for applying cryptographic protection to all applications by December 31, 2030." Checked 2026-12-06, <https://csrc.nist.gov/news/2022/nist-transitioning-away-from-sha-1-for-all-apps>. NIST SP 800-131A Rev. 3, initial public draft (October 2024; not final), §13: "HMAC generation using SHA-1 or the 224-bit hash functions (i.e., SHA-224, SHA-512/224, or SHA3-224) and keys providing ≥ 112 bits of security strength is deprecated through December 31, 2030, and disallowed thereafter." Checked 2026-12-06, <https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd>. RFC 8247, §2.3: "AUTH_HMAC_SHA1_96 has been downgraded from MUST in RFC 4307 to MUST- as cryptographic attacks against SHA1 are increasing, resulting in an industry-wide trend to deprecate its usage." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc8247#section-2.3>. RFC 9142, §3.4: "The diffie-hellman-group1-sha1 and diffie-hellman-group-exchange-sha1 SHOULD NOT be implemented." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc9142#section-3.4>.

## What the report does not judge

- Quantum risk: that is the pqc rule set.
- Keys and groups whose size the CBOM does not record: without a size, the size rules cannot apply.
- Cipher suites the CBOM does not list, such as TLS 1.2 suites a FortiOS backup does not record.
- What a peer actually negotiates: the CBOM records the configuration.
- IKEv1, DES and MD5, which are weak too but not in this version of the rules.

## Could not assess

Nothing: every component was read.
