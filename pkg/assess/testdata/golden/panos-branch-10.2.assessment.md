# Cryptographic assessment: panos-branch-10.2.cdx.json

| | |
|---|---|
| CBOM | panos-branch-10.2.cdx.json |
| CBOM SHA-256 | `07f887fc7833bf11b604a046240d4b753456d24d2271fe10ef99e99bb150fdee` |
| CBOM serial number | urn:uuid:96ec2c1f-2100-5a10-abd1-bab463accb02 |
| CBOM made | 2026-10-11T00:00:00Z by cbom-netscan test |
| Device | PAN-OS 10.2.9 |
| Rule set `pqc` | version 7 (2027-01-01), SHA-256 `a2331892c785334ad285bb4f8eb57106ff938646ad9fbbfdb64ef0d62bda13f9` |
| Rule set `classical` | version 6 (2027-01-01), SHA-256 `3729204904249909902fd36e9d2e1b9b7b8593b8b57a33f6155e0c55b1556cf3` |
| Rule set `precaution` | version 1 (2026-12-28), SHA-256 `d686db049597cef4132e704fec5aeba6c7c359699c9fd73a05291c3cd2501cf2` |
| Change table `panos-changes` | version 2 (2027-01-01), SHA-256 `c983958835f3f7f733d05a0f7fce8353f4d5605d7f6823228724f1d3d1559c93` |
| Fact table `panos-facts` | version 1 (2026-12-30), SHA-256 `480eb124657e195fc2a4735c6b8186c2b0239014101662dbe9963825e42d83dc` |
| Tool | cbom-netscan test |

## How to read it

- **The report describes the configuration** recorded in the CBOM, not what a
  peer negotiates. Each finding gives the configuration lines behind it.
- **It is not a compliance verdict.** It applies the rules listed below, each
  citing its source, and nothing more. A component that no rule matches is
  not thereby strong.
- **Treat it as confidential**, like the CBOM: it lists weak spots.
- **Not covered:** the configuration also has `network tunnel global-protect-gateway`, which holds cryptography
  this version does not read yet. Nothing in it is assessed here; see
  Coverage.

## Post-quantum key exchange and authentication (`pqc` version 7)

For each protocol, whether a future quantum computer could break its key exchange, which decides whether traffic recorded today stays confidential, and its authentication, which matters only from that day on. Only ML-KEM, ML-DSA and SLH-DSA, the post-quantum algorithms of FIPS 203, 204 and 205, count. An IPsec tunnel that can send its traffic without encryption is named as such, because no key exchange protects that traffic.

**0 of 14 protocols can use post-quantum key exchange; none requires it. 1 is not encrypted.**

| Protocol | Key exchange | Verdict | NIST category | Authentication | Config lines |
|---|---|---|---|---|---|
| PAN-OS GlobalProtect gateway remote-users TLS 1.0 | ECDHE, DHE | Classical only | — | Classical: RSA-2048, ECDSA-SHA384, ECDSA-P384 (PAN-OS certificate vpn.example.com) | 420; SSL/TLS service profile remote-access: lines 67–70; defaults (10.2) |
| PAN-OS GlobalProtect gateway remote-users TLS 1.1 | ECDHE, DHE | Classical only | — | Classical: RSA-2048, ECDSA-SHA384, ECDSA-P384 (PAN-OS certificate vpn.example.com) | 420; SSL/TLS service profile remote-access: lines 67–70; defaults (10.2) |
| PAN-OS GlobalProtect gateway remote-users TLS 1.2 | ECDHE, DHE | Classical only | — | Classical: RSA-2048, ECDSA-SHA384, ECDSA-P384 (PAN-OS certificate vpn.example.com) | 420; SSL/TLS service profile remote-access: lines 67–70; defaults (10.2) |
| PAN-OS GlobalProtect portal remote-users TLS 1.0 | ECDHE, DHE | Classical only | — | Classical: RSA-2048, ECDSA-SHA384, ECDSA-P384 (PAN-OS certificate vpn.example.com) | 411; SSL/TLS service profile remote-access: lines 67–70; defaults (10.2) |
| PAN-OS GlobalProtect portal remote-users TLS 1.1 | ECDHE, DHE | Classical only | — | Classical: RSA-2048, ECDSA-SHA384, ECDSA-P384 (PAN-OS certificate vpn.example.com) | 411; SSL/TLS service profile remote-access: lines 67–70; defaults (10.2) |
| PAN-OS GlobalProtect portal remote-users TLS 1.2 | ECDHE, DHE | Classical only | — | Classical: RSA-2048, ECDSA-SHA384, ECDSA-P384 (PAN-OS certificate vpn.example.com) | 411; SSL/TLS service profile remote-access: lines 67–70; defaults (10.2) |
| PAN-OS IKE gateway head-office | MODP-1024 | Classical only (note 1) | — | Pre-shared key. This device: Pre-shared key. Peer: Pre-shared key | 234; IKE crypto profile default: lines 119–126; defaults (10.2) |
| PAN-OS IKE gateway partner | MODP-2048, MODP-1536 | Classical only (note 1) | — | Pre-shared key. This device: Pre-shared key. Peer: Pre-shared key | 267–275; IKE crypto profile partner-ike: lines 162–171 |
| PAN-OS IPsec tunnel to-head-office | MODP-1024 | Classical only, from phase 1 PAN-OS IKE gateway head-office (note 1) | — | Pre-shared key, from phase 1. This device: Pre-shared key. Peer: Pre-shared key | 307–309; IPsec crypto profile default: lines 180–189 |
| PAN-OS admin HTTPS TLS 1.0 | Not recorded; classical before TLS 1.3 | Classical only | — | Unknown: without an SSL/TLS service profile, PAN-OS uses a predefined certificate, which the file does not have | defaults (10.2) |
| PAN-OS admin HTTPS TLS 1.1 | Not recorded; classical before TLS 1.3 | Classical only | — | Unknown: without an SSL/TLS service profile, PAN-OS uses a predefined certificate, which the file does not have | defaults (10.2) |
| PAN-OS admin HTTPS TLS 1.2 | Not recorded; classical before TLS 1.3 | Classical only | — | Unknown: without an SSL/TLS service profile, PAN-OS uses a predefined certificate, which the file does not have | defaults (10.2) |
| PAN-OS admin SSH | curve25519-sha256, diffie-hellman-group14-sha1, diffie-hellman-group14-sha256, diffie-hellman-group16-sha512, diffie-hellman-group-exchange-sha256, ecdh-sha2-nistp256, ecdh-sha2-nistp384, ecdh-sha2-nistp521 | Classical only | — | Classical: RSA-2048 | defaults (10.2) |
| PAN-OS IPsec tunnel to-partner | No key exchange of its own (no PFS) | Not encrypted, phase 2 of PAN-OS IKE gateway partner | — | Pre-shared key, from phase 1. This device: Pre-shared key. Peer: Pre-shared key | 319–321; IPsec crypto profile partner-ah: lines 209–214 |

Notes:

1. In IKEv1 the pre-shared key is one of the inputs to the key derivation, so a strong key would keep the keys from a quantum computer. The CBOM cannot show the key's strength, and pre-shared keys are often passwords, so this is noted, not counted.

Key exchange verdicts:

- **Post-quantum**: Every option a peer can choose includes a NIST-standardised post-quantum KEM, and at least one uses it without a classical exchange.
- **Hybrid**: Every option combines a classical exchange with a NIST-standardised post-quantum KEM.
- **Post-quantum, not NIST-standardised**: Every option includes a post-quantum KEM, but in at least one it is not a NIST standard, such as sntrup761 or FrodoKEM. Recorded traffic is protected only as far as that KEM holds, and a policy that requires NIST-standardised algorithms is not met.
- **Classical + post-quantum preshared key**: An IKEv2 tunnel requires an RFC 8784 post-quantum preshared key, which protects the IPsec traffic keys if it is strong, although its key exchange options are not all post-quantum.
- **Post-quantum optional**: Some options include a NIST-standardised post-quantum KEM and some do not, so a handshake can end up classical: with a peer that has no post-quantum support, or by the peers' choice among the options. Also when an RFC 8784 post-quantum preshared key is optional.
- **Classical only**: No option includes a NIST-standardised post-quantum KEM, and at least one has no post-quantum KEM at all. A post-quantum KEM that is not a NIST standard is named in a note.
- **Unknown**: The CBOM does not record which options a peer can choose, or an option is not recognised.
- **Encryption optional**: An IPsec tunnel with NULL encryption, which encrypts nothing, as one of its options. If the two ends settle on it, whoever can see the traffic can read it today, whatever the key exchange is.
- **Not encrypted**: An IPsec tunnel for which the CBOM lists no cipher but NULL encryption, which encrypts nothing, or that uses AH alone, which has no encryption. Whoever can see the traffic can read it today, whatever the key exchange is.

Authentication verdicts:

- **Post-quantum**: Every authentication key, and every certificate signature up to a self-signed certificate recorded in the CBOM, is a NIST-standardised post-quantum signature. For IKE this must hold in both directions, and a peer's own certificate is never in a configuration, so an IKE tunnel is not pq from one device's configuration.
- **Classical**: At least one authentication key or certificate signature is a classical public-key algorithm, such as RSA, ECDSA or EdDSA. For IKE, in either direction, including the key of a CA the peer's certificate can chain to.
- **Pre-shared key**: A pre-shared key: symmetric, so not broken by Shor's algorithm. Its strength depends on the key, which the CBOM does not show. For IKE, the peer uses a pre-shared key that the configuration records, and this device a pre-shared key or a post-quantum certificate chain (the peer's side is never post-quantum from one configuration).
- **Unknown**: No authentication is recorded, for example a certificate that is not in the backup; an algorithm is not recognised; a post-quantum certificate's chain is not recorded; or, for IKE, the peer's side is not known, as for a peer certificate, which is never in a configuration, or EAP.

### Basis and sources (`pqc` version 7, 2027-01-01)

- ML-KEM-512 (category 1), ML-KEM-768 (category 3), ML-KEM-1024 (category 5), FIPS 203. NIST FIPS 203, §8: "Concretely, ML-KEM-512 is claimed to be in security category 1, ML-KEM-768 is claimed to be in security category 3, and ML-KEM-1024 is claimed to be in security category 5." Checked 2026-12-06, <https://doi.org/10.6028/NIST.FIPS.203>.
- ML-DSA-44 (category 2), ML-DSA-65 (category 3), ML-DSA-87 (category 5), FIPS 204. NIST FIPS 204, §4: "Concretely, the parameter set ML-DSA-44 is claimed to be in security strength category 2, ML-DSA-65 is claimed to be in category 3, and ML-DSA-87 is claimed to be in category 5 [6]." Checked 2026-12-06, <https://doi.org/10.6028/NIST.FIPS.204>.
- SLH-DSA-SHA2-128s (category 1), SLH-DSA-SHA2-128f (category 1), SLH-DSA-SHA2-192s (category 3), SLH-DSA-SHA2-192f (category 3), SLH-DSA-SHA2-256s (category 5), SLH-DSA-SHA2-256f (category 5), SLH-DSA-SHAKE-128s (category 1), SLH-DSA-SHAKE-128f (category 1), SLH-DSA-SHAKE-192s (category 3), SLH-DSA-SHAKE-192f (category 3), SLH-DSA-SHAKE-256s (category 5), SLH-DSA-SHAKE-256f (category 5), HashSLH-DSA-SHA2-128s-with-SHA256 (category 1), HashSLH-DSA-SHA2-128f-with-SHA256 (category 1), HashSLH-DSA-SHA2-192s-with-SHA512 (category 3), HashSLH-DSA-SHA2-192f-with-SHA512 (category 3), HashSLH-DSA-SHA2-256s-with-SHA512 (category 5), HashSLH-DSA-SHA2-256f-with-SHA512 (category 5), HashSLH-DSA-SHAKE-128s-with-SHAKE128 (category 1), HashSLH-DSA-SHAKE-128f-with-SHAKE128 (category 1), HashSLH-DSA-SHAKE-192s-with-SHAKE256 (category 3), HashSLH-DSA-SHAKE-192f-with-SHAKE256 (category 3), HashSLH-DSA-SHAKE-256s-with-SHAKE256 (category 5), HashSLH-DSA-SHAKE-256f-with-SHAKE256 (category 5), FIPS 205. NIST FIPS 205, §11 and Table 2 (n for each parameter set): "Concretely, the parameter sets with n = 16 are claimed to be in security category 1, the parameter sets with n = 24 are claimed to be in security category 3, and the parameter sets with n = 32 are claimed to be in security category 5 [10]." Checked 2026-12-07, <https://doi.org/10.6028/NIST.FIPS.205>.
- In IKEv2, each additional key exchange round is required unless it lists NONE, so an option is the initial group plus one choice per round. RFC 9370, §2.2.1: "A Transform ID NONE MAY be added to those transform types that contain key exchange methods which the initiator believes are optional according to its local policy." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc9370#section-2.2.1>. RFC 9370, §2.2.1: "On the other hand, if the initiator includes any ADDKE Transform Type in the proposal, the responder MUST select one of the algorithms proposed using this type." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc9370#section-2.2.1>.
- An IPsec phase 2 that always encrypts takes its phase 1's verdict. In IKEv2 its first child SA is created in IKE_AUTH, with keys from SK_d alone, so its own PFS and additional key exchanges protect only later child SAs. In IKEv1 Quick Mode mixes its PFS exchange into each SA's keys, but that exchange is classical, since additional key exchanges exist for IKEv2 only, so it cannot raise the verdict. A required PPK is mixed into SK_d, so it carries into every child SA. RFC 7296, §2.17: "A single Child SA is created by the IKE_AUTH exchange, and additional Child SAs can optionally be created in CREATE_CHILD_SA exchanges." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc7296#section-2.17>. RFC 7296, §2.17: "KEYMAT = prf+(SK_d, Ni \| Nr)" Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc7296#section-2.17>. RFC 7296, §2.17: "KEYMAT = prf+(SK_d, g^ir (new) \| Ni \| Nr)" Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc7296#section-2.17>. RFC 9370, §2.2.4: "KEYMAT = prf+ (SK_d, SK(0) \| Ni \| Nr \| SK(1) \| ... SK(n))" Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc9370#section-2.2.4>. RFC 2409, §5.5: "If PFS is desired and KE payloads were exchanged, the new keying material is defined as KEYMAT = prf(SKEYID_d, g(qm)^xy \| protocol \| SPI \| Ni_b \| Nr_b)" Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc2409#section-5.5>. RFC 8784, §3: "That is, we use the standard IKEv2 key derivation process, except that the three resulting subkeys SK_d, SK_pi, and SK_pr (marked with primes in the formula above) are then run through the prf+ again, this time using the PPK as the key." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc8784#section-3>.
- A key exchange keeps nothing secret that is then sent without encryption, so an IPsec phase 2 with NULL encryption among its options, or with AH alone, has a verdict of its own. Where its phase 1 is post-quantum, that protects only the IKE messages. RFC 2410, §4: "The NULL encryption algorithm offers no confidentiality nor does it offer any other security service." Checked 2027-01-01, <https://www.rfc-editor.org/rfc/rfc2410#section-4>. NIST SP 800-77 Rev. 1, §4.4: "It offers only integrity algorithms and provides no confidentiality." Checked 2027-01-01, <https://doi.org/10.6028/NIST.SP.800-77r1>.
- In IKEv2 each side authenticates with its own method and keys, and impersonating either side is enough, so an IKE tunnel's authentication is the weaker of its two directions: how this device authenticates, and how its peer does. RFC 7296, §2.15: "There is no requirement that the initiator and responder sign with the same cryptographic algorithms. The choice of cryptographic algorithms depends on the type of key each has. In particular, the initiator may be using a shared key while the responder may have a public signature key and certificate." Checked 2026-12-07, <https://www.rfc-editor.org/rfc/rfc7296#section-2.15>. RFC 7296, §2.16: "Typically, these methods are asymmetric (designed for a user authenticating to a server), and they may not be mutual." Checked 2026-12-07, <https://www.rfc-editor.org/rfc/rfc7296#section-2.16>.
- Note `ikev1-psk`: RFC 8784, §1: "IKEv1 [RFC2409], when used with strong preshared keys, is not vulnerable to quantum attacks because those keys are one of the inputs to the key derivation function." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc8784#section-1>. RFC 8784, §6: "The strongest practice is to ensure that any post-quantum preshared key contains at least 256 bits of entropy; this will provide 128 bits of post-quantum security, while providing security against conventional dictionary attacks." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc8784#section-6>.

## Classical weaknesses (`classical` version 6)

IPsec traffic without encryption, and algorithms and protocol versions that a cited source disallows or deprecates for classical, not quantum, reasons: encryption without an integrity check, TLS 1.0 and 1.1, DTLS 1.0, IKEv1 and its aggressive mode, RC4, DES, 3DES, Blowfish, CAST-128, finite-field Diffie-Hellman groups and RSA or DSA keys below 2048 bits, elliptic curves below 224 bits, MD5 and SHA-1. Each finding names the rule and its source. A component that no rule matches is not thereby strong.

**11 of the 22 rules match (1 `unencrypted`, 8 `disallowed`, 2 `deprecated`), in 20 findings.**

| Rule | Status | Found | Where | Line | Source |
|---|---|---|---|---|---|
| `ah-alone` | unencrypted | PAN-OS IPsec tunnel to-partner | network ike crypto-profiles ipsec-crypto-profiles/partner-ah/ah (IPsec crypto profile partner-ah) | 209 | NIST SP 800-77 Rev. 1, §4.4 |
| `ikev1-aggressive-psk` | disallowed | PAN-OS IKE gateway partner | network ike gateway/partner/protocol ikev1 exchange-mode | 274 | NCSC (UK), Using IPsec to protect data, Legacy Profile (IKEv1) |
| `ikev1-auto-psk` | disallowed | PAN-OS IKE gateway head-office | firmware defaults (10.2) | — | NCSC (UK), Using IPsec to protect data, Legacy Profile (IKEv1) |
| `tls-1.0` | disallowed | PAN-OS GlobalProtect gateway remote-users TLS 1.0 | shared ssl-tls-service-profile/remote-access/protocol-settings min-version (SSL/TLS service profile remote-access) | 67 | RFC 8996, §4 |
| `tls-1.0` | disallowed | PAN-OS GlobalProtect portal remote-users TLS 1.0 | shared ssl-tls-service-profile/remote-access/protocol-settings min-version (SSL/TLS service profile remote-access) | 67 | RFC 8996, §4 |
| `tls-1.0` | disallowed | PAN-OS admin HTTPS TLS 1.0 | firmware defaults (10.2) | — | RFC 8996, §4 |
| `tls-1.1` | disallowed | PAN-OS GlobalProtect gateway remote-users TLS 1.1 | shared ssl-tls-service-profile/remote-access/protocol-settings min-version (SSL/TLS service profile remote-access) | 67 | RFC 8996, §5 |
| `tls-1.1` | disallowed | PAN-OS GlobalProtect portal remote-users TLS 1.1 | shared ssl-tls-service-profile/remote-access/protocol-settings min-version (SSL/TLS service profile remote-access) | 67 | RFC 8996, §5 |
| `tls-1.1` | disallowed | PAN-OS admin HTTPS TLS 1.1 | firmware defaults (10.2) | — | RFC 8996, §5 |
| `des` | disallowed | DES-CBC | network ike crypto-profiles ike-crypto-profiles/partner-ike/encryption (IKE crypto profile partner-ike) | 171 | RFC 8247, §2.1 (IKEv2) |
| `tdea` | disallowed | 3DES-CBC | network ike crypto-profiles ike-crypto-profiles/default/encryption (IKE crypto profile default) | 120 | NIST SP 800-131A Rev. 2, §2, Table 1 |
| `tdea` | disallowed | 3DES-CBC | network ike crypto-profiles ipsec-crypto-profiles/default/esp encryption (IPsec crypto profile default) | 183 | NIST SP 800-131A Rev. 2, §2, Table 1 |
| `ffc-below-2048` | disallowed | MODP-1024 | network ike crypto-profiles ike-crypto-profiles/default/dh-group (IKE crypto profile default) | 126 | NIST SP 800-131A Rev. 2, §5, Table 4 |
| `ffc-below-2048` | disallowed | MODP-1024 | network ike crypto-profiles ipsec-crypto-profiles/default/dh-group (IPsec crypto profile default) | 189 | NIST SP 800-131A Rev. 2, §5, Table 4 |
| `ffc-below-2048` | disallowed | MODP-1536 | network ike crypto-profiles ike-crypto-profiles/partner-ike/dh-group (IKE crypto profile partner-ike) | 167 | NIST SP 800-131A Rev. 2, §5, Table 4 |
| `md5-mac` | disallowed | HMAC-MD5 | network ike crypto-profiles ike-crypto-profiles/partner-ike/hash (IKE crypto profile partner-ike) | 162 | NIST SP 800-77 Rev. 1, §7.2.3 |
| `md5-mac` | disallowed | PRF-HMAC-MD5 | network ike crypto-profiles ike-crypto-profiles/partner-ike/hash (IKE crypto profile partner-ike) | 162 | NIST SP 800-77 Rev. 1, §7.2.3 |
| `sha1-mac` | deprecated | HMAC-SHA1 | network ike crypto-profiles ike-crypto-profiles/default/hash (IKE crypto profile default) | 123 | NIST, "NIST Transitioning Away from SHA-1 for All Applications" (2022-12-15) |
| `sha1-mac` | deprecated | HMAC-SHA1 | network ike crypto-profiles ipsec-crypto-profiles/default/esp authentication (IPsec crypto profile default) | 186 | NIST, "NIST Transitioning Away from SHA-1 for All Applications" (2022-12-15) |
| `sha1-mac` | deprecated | HMAC-SHA1 | firmware defaults (10.2) | — | NIST, "NIST Transitioning Away from SHA-1 for All Applications" (2022-12-15) |
| `sha1-mac` | deprecated | PRF-HMAC-SHA1 | network ike crypto-profiles ike-crypto-profiles/default/hash (IKE crypto profile default) | 123 | NIST, "NIST Transitioning Away from SHA-1 for All Applications" (2022-12-15) |
| `sha1-mac` | deprecated | diffie-hellman-group14-sha1 | firmware defaults (10.2) | — | NIST, "NIST Transitioning Away from SHA-1 for All Applications" (2022-12-15) |
| `ikev1` | deprecated | PAN-OS IKE gateway head-office | firmware defaults (10.2) | — | RFC 9395, §3 |
| `ikev1` | deprecated | PAN-OS IKE gateway partner | network ike gateway/partner/protocol version | 272 | RFC 9395, §3 |

Statuses: **unencrypted**: Traffic with this setting is not encrypted, so whoever can see it can read it. The sources leave that only for traffic that needs no encryption. **disallowed**: The source says it is no longer to be used to apply protection. **deprecated**: The source still allows it, but says to move away from it.

### Rules and sources (`classical` version 6, 2027-01-01)

- `no-encryption` (unencrypted): No encryption (NULL). RFC 2410, §4 (ESP): "The NULL encryption algorithm offers no confidentiality nor does it offer any other security service." Checked 2027-01-01, <https://www.rfc-editor.org/rfc/rfc2410#section-4>. NIST SP 800-77 Rev. 1, Executive Summary (when it is allowed): "If only integrity protection is needed without encryption, the ESP protocol can use NULL encryption." Checked 2027-01-01, <https://doi.org/10.6028/NIST.SP.800-77r1>.
- `ah-alone` (unencrypted): AH alone, which has no encryption. NIST SP 800-77 Rev. 1, §4.4: "It offers only integrity algorithms and provides no confidentiality." Checked 2027-01-01, <https://doi.org/10.6028/NIST.SP.800-77r1>. NIST SP 800-77 Rev. 1, §4.5: "AH has been obsoleted and should not be implemented or deployed." Checked 2027-01-01, <https://doi.org/10.6028/NIST.SP.800-77r1>.
- `no-integrity` (disallowed): Encryption without an integrity check. RFC 8221, §4 (ESP): "Encryption without authentication is not effective and MUST NOT be used." Checked 2027-01-01, <https://www.rfc-editor.org/rfc/rfc8221#section-4>. RFC 8221, §6 (ESP), on AUTH_NONE: "The only case where AUTH_NONE is acceptable is when authenticated encryption algorithms are selected from Section 5. In all other cases, AUTH_NONE MUST NOT be selected." Checked 2027-01-01, <https://www.rfc-editor.org/rfc/rfc8221#section-6>.
- `ikev1-aggressive-psk` (disallowed): IKEv1 aggressive mode with a preshared key. NCSC (UK), Using IPsec to protect data, Legacy Profile (IKEv1): "The use of Main Mode is mandatory. No other mode is acceptable." Checked 2026-12-29, <https://www.ncsc.gov.uk/guidance/using-ipsec-protect-data>. CERT/CC, Vulnerability Note 857035: "It is well known, that the aggressive mode of IKEv1 PSK is vulnerable to offline dictionary or brute force attacks." Checked 2026-12-29, <https://www.kb.cert.org/vuls/id/857035>. NIST SP 800-77 Rev. 1, §7.2.6: "If using IKEv1, the aggressive mode (see RFC 2409 [67] for details) should be avoided because it provides much weaker security compared to the main mode." Checked 2026-12-29, <https://doi.org/10.6028/NIST.SP.800-77r1>.
- `ikev1-auto-psk` (disallowed): IKEv1 with a preshared key in exchange mode auto, which also accepts aggressive mode. NCSC (UK), Using IPsec to protect data, Legacy Profile (IKEv1): "The use of Main Mode is mandatory. No other mode is acceptable." Checked 2026-12-29, <https://www.ncsc.gov.uk/guidance/using-ipsec-protect-data>. Palo Alto Networks, IPSec VPN Administration, Set Up an IKE Gateway: "When you set a firewall to use auto exchange mode, it can accept both main mode and aggressive mode negotiation requests; however, when possible, it will initiate exchanges in main mode." Checked 2026-12-30, <https://docs.paloaltonetworks.com/network-security/ipsec-vpn/administration/set-up-site-to-site-vpn/set-up-an-ike-gateway>. CERT/CC, Vulnerability Note 857035: "It is well known, that the aggressive mode of IKEv1 PSK is vulnerable to offline dictionary or brute force attacks." Checked 2026-12-29, <https://www.kb.cert.org/vuls/id/857035>. NIST SP 800-77 Rev. 1, §7.2.6: "If using IKEv1, the aggressive mode (see RFC 2409 [67] for details) should be avoided because it provides much weaker security compared to the main mode." Checked 2026-12-29, <https://doi.org/10.6028/NIST.SP.800-77r1>.
- `ikev1-aggressive-cert` (disallowed): IKEv1 with certificates that uses or accepts aggressive mode. NCSC (UK), Using IPsec to protect data, Legacy Profile (IKEv1 with certificates): "The use of Main Mode is mandatory. No other mode is acceptable." Checked 2027-01-01, <https://www.ncsc.gov.uk/guidance/using-ipsec-protect-data>. RFC 2408, §4.7 (aggressive exchange): "Identity protection is not provided because identities are exchanged before a common shared secret has been established and, therefore, encryption of the identities is not possible." Checked 2027-01-01, <https://www.rfc-editor.org/rfc/rfc2408#section-4.7>. NIST SP 800-77 Rev. 1, §7.2.6: "If using IKEv1, the aggressive mode (see RFC 2409 [67] for details) should be avoided because it provides much weaker security compared to the main mode." Checked 2027-01-01, <https://doi.org/10.6028/NIST.SP.800-77r1>. Palo Alto Networks, IPSec VPN Administration, Set Up an IKE Gateway (exchange mode auto, the default): "When you set a firewall to use auto exchange mode, it can accept both main mode and aggressive mode negotiation requests; however, when possible, it will initiate exchanges in main mode." Checked 2026-12-30, <https://docs.paloaltonetworks.com/network-security/ipsec-vpn/administration/set-up-site-to-site-vpn/set-up-an-ike-gateway>.
- `tls-1.0` (disallowed): TLS 1.0. RFC 8996, §4: "TLS 1.0 MUST NOT be used." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc8996#section-4>.
- `tls-1.1` (disallowed): TLS 1.1. RFC 8996, §5: "TLS 1.1 MUST NOT be used." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc8996#section-5>.
- `dtls-1.0` (disallowed): DTLS 1.0. RFC 8996, §6: "Implementations MUST NOT negotiate DTLS version 1.0 [RFC4347] [RFC6347]." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc8996#section-6>.
- `rc4` (disallowed): RC4. RFC 7465, §2 (TLS): "TLS servers MUST NOT select an RC4 cipher suite when a TLS client sends such a cipher suite in the ClientHello message." Checked 2027-01-01, <https://www.rfc-editor.org/rfc/rfc7465#section-2>. RFC 8758, §2 (SSH): "Arcfour (and RC4) has known weaknesses [RFC7465] [RFC8429] and MUST NOT be used." Checked 2027-01-01, <https://www.rfc-editor.org/rfc/rfc8758#section-2>.
- `des` (disallowed): DES. RFC 8247, §2.1 (IKEv2): "ENCR_DES can be brute-forced using off-the-shelf hardware. It provides no meaningful security whatsoever and, therefore, MUST NOT be implemented." Checked 2026-12-29, <https://www.rfc-editor.org/rfc/rfc8247#section-2.1>. RFC 8221, §5 (ESP): "\| ENCR_DES                \| MUST NOT   \| No      \| [RFC2405]      \|" Checked 2026-12-29, <https://www.rfc-editor.org/rfc/rfc8221#section-5>. NIST, FIPS 46-3, Data Encryption Standard (DES), publication page: "Withdrawn on May 19, 2005." Checked 2026-12-29, <https://csrc.nist.gov/pubs/fips/46-3/final>.
- `tdea` (disallowed): 3DES (TDEA). NIST SP 800-131A Rev. 2, §2, Table 1: "After December 31, 2023, three-key TDEA is disallowed for encryption unless specifically allowed by other NIST guidance." Checked 2026-12-06, <https://doi.org/10.6028/NIST.SP.800-131Ar2>.
- `blowfish-cast128` (deprecated): Blowfish or CAST-128, with blocks of 64 bits. BSI TR-02102-1 (2026-01), §3.1: "For new cryptographic applications, only block ciphers whose block size is at least 128 bits should be used." Checked 2027-01-01, <https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf?__blob=publicationFile>. OpenSSH 7.6 release notes (2017): "ssh(1)/sshd(8): remove support for the arcfour, blowfish and CAST ciphers." Checked 2027-01-01, <https://www.openssh.com/txt/release-7.6>. Bhargavan and Leurent, Sweet32: Birthday attacks on 64-bit block ciphers in TLS and OpenVPN: "It is well-known in the cryptographic community that a short block size makes a block cipher vulnerable to birthday attacks, even if there are no cryptographic attacks against the block cipher itself." Checked 2027-01-01, <https://sweet32.info/>.
- `ffc-below-2048` (disallowed): Finite-field Diffie-Hellman group below 2048 bits. NIST SP 800-131A Rev. 2, §5, Table 4: "The use of schemes that support a security strength less than 112 bits is disallowed, i.e., when using FIPS 186-type domain parameters where len(p) < 2048 or len(q) < 224." Checked 2026-12-06, <https://doi.org/10.6028/NIST.SP.800-131Ar2>. RFC 8247, §2.4: "Group 2 or the 1024-bit MODP Group has been downgraded from MUST- in RFC 4307 to SHOULD NOT. It is known to be weak against sufficiently funded attackers using commercially available mass-computing resources, so its security margin is considered too narrow. It is expected in the near future to be downgraded to MUST NOT." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc8247#section-2.4>.
- `ec-below-224` (disallowed): Elliptic curve below 224 bits. NIST SP 800-131A Rev. 2, §5 (key agreement; n is the order of the curve's base point): "The use of elliptic curve schemes that support a security strength less than 112 bits is disallowed, i.e., when len(n) < 224." Checked 2026-12-28, <https://doi.org/10.6028/NIST.SP.800-131Ar2>. NIST SP 800-131A Rev. 2, §3 (ECDSA and EdDSA, digital signature generation): "Therefore, the length of n shall be at least 224 bits to meet the minimum security-strength requirement of 112 bits for Federal Government use." Checked 2026-12-28, <https://doi.org/10.6028/NIST.SP.800-131Ar2>.
- `rsa-below-2048` (disallowed): RSA key below 2048 bits. NIST SP 800-131A Rev. 2, §3, Table 2: "RSA: The length of the modulus n shall be 2048 bits or more to meet the minimum security-strength requirement of 112 bits for Federal Government use." Checked 2026-12-06, <https://doi.org/10.6028/NIST.SP.800-131Ar2>.
- `dsa-below-2048` (disallowed): DSA key below 2048 bits. NIST SP 800-131A Rev. 2, §3, Table 2: "DSA: The DSA domain parameter lengths shall be (2048, 224) or (2048, 256), which provide a security strength of 112 bits; or (3072, 256), which provides a security strength of 128 bits." Checked 2026-12-06, <https://doi.org/10.6028/NIST.SP.800-131Ar2>.
- `md5-signature` (disallowed): MD5 in signatures. RFC 6151, §2: "MD5 is no longer acceptable where collision resistance is required such as digital signatures." Checked 2026-12-29, <https://www.rfc-editor.org/rfc/rfc6151#section-2>.
- `sha1-signature` (disallowed): SHA-1 in signatures. NIST SP 800-131A Rev. 2, §9, Table 8 (SHA-1, digital signature generation): "Disallowed, except where specifically allowed by NIST protocol-specific guidance." Checked 2026-12-06, <https://doi.org/10.6028/NIST.SP.800-131Ar2>. RFC 4253, §6.6 (ssh-rsa): "Signing and verifying using this key format is performed according to the RSASSA-PKCS1-v1_5 scheme in [RFC3447] using the SHA-1 hash." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc4253#section-6.6>. RFC 8247, §3.2 (hash functions for IKEv2 digital signatures): "\| 1      \| SHA1        \| MUST NOT \|         \|" Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc8247#section-3.2>.
- `md5-mac` (disallowed): MD5 in HMAC or PRF. NIST SP 800-77 Rev. 1, §7.2.3: "HMAC-MD5 has never been a NIST-approved algorithm and shall not be used." Checked 2026-12-29, <https://doi.org/10.6028/NIST.SP.800-77r1>. RFC 8221, §6 (ESP and AH), on AUTH_HMAC_MD5_96: "As MD5 is known to be vulnerable to collisions, these algorithms MUST NOT be used." Checked 2026-12-29, <https://www.rfc-editor.org/rfc/rfc8221#section-6>. RFC 8247, §2.2 (IKEv2): "PRF_HMAC_MD5 has been downgraded from MAY in RFC 4307 to MUST NOT." Checked 2026-12-29, <https://www.rfc-editor.org/rfc/rfc8247#section-2.2>. RFC 6151, §2.3 (no practical attack on HMAC-MD5 is known): "The attacks on HMAC-MD5 do not seem to indicate a practical vulnerability when used as a message authentication code." Checked 2026-12-29, <https://www.rfc-editor.org/rfc/rfc6151#section-2.3>.
- `sha1-mac` (deprecated): SHA-1 in HMAC, PRF or key exchange. NIST, "NIST Transitioning Away from SHA-1 for All Applications" (2022-12-15): "NIST will transition away from the use of SHA-1 for applying cryptographic protection to all applications by December 31, 2030." Checked 2026-12-06, <https://csrc.nist.gov/news/2022/nist-transitioning-away-from-sha-1-for-all-apps>. NIST SP 800-131A Rev. 3, initial public draft (October 2024; not final), §13: "HMAC generation using SHA-1 or the 224-bit hash functions (i.e., SHA-224, SHA-512/224, or SHA3-224) and keys providing ≥ 112 bits of security strength is deprecated through December 31, 2030, and disallowed thereafter." Checked 2026-12-06, <https://csrc.nist.gov/pubs/sp/800/131/a/r3/ipd>. RFC 8247, §2.3: "AUTH_HMAC_SHA1_96 has been downgraded from MUST in RFC 4307 to MUST- as cryptographic attacks against SHA1 are increasing, resulting in an industry-wide trend to deprecate its usage." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc8247#section-2.3>. RFC 9142, §3.4: "The diffie-hellman-group1-sha1 and diffie-hellman-group-exchange-sha1 SHOULD NOT be implemented." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc9142#section-3.4>.
- `ikev1` (deprecated): IKEv1. RFC 9395, §3: "As IKEv1 is deprecated, systems running IKEv1 should be upgraded and reconfigured to run IKEv2." Checked 2026-12-29, <https://www.rfc-editor.org/rfc/rfc9395#section-3>. NIST SP 800-77 Rev. 1, §7.2.6: "IKEv2 should be used instead of IKEv1 where possible." Checked 2026-12-29, <https://doi.org/10.6028/NIST.SP.800-77r1>. NCSC (UK), Using IPsec to protect data, Legacy Profile (IKEv1): "IKEv1 has been formally deprecated by the IETF (RFC 9395) and moved to Historic status, so the NCSC strongly advises that IKEv1, and this legacy profile, should no longer be used." Checked 2026-12-29, <https://www.ncsc.gov.uk/guidance/using-ipsec-protect-data>.

## Precautions (`precaution` version 1)

Keys that no practical public attack breaks, but that security agencies advise to replace with longer ones as a precaution, until post-quantum cryptography takes over: elliptic curves of 224 to 383 bits, such as Diffie-Hellman groups 19 and 31, and finite-field Diffie-Hellman groups and RSA keys of 2048 to 3071 bits. A finding names the tunnel, service or certificate that uses such a key by itself, so the X25519 in the hybrid TLS group X25519MLKEM768 is not one; the Diffie-Hellman group of an IPsec tunnel is, with or without an ML-KEM round. Longer keys do not stop a quantum computer: where post-quantum cryptography is available, it comes first.

**3 of the 3 rules match (3 `precaution`), in 5 findings.**

| Rule | Status | Found | Where | Line | Source |
|---|---|---|---|---|---|
| `ec-below-384` | precaution | PAN-OS admin SSH: curve25519-sha256, ecdh-sha2-nistp256 | firmware defaults (10.2) | — | NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), §1 |
| `ffc-below-3072` | precaution | PAN-OS IKE gateway partner: DH group 14 (MODP-2048) | network ike crypto-profiles ike-crypto-profiles/partner-ike/dh-group (IKE crypto profile partner-ike) | 166 | NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), Table II, Diffie-Hellman key exchange (RFC 3526) |
| `ffc-below-3072` | precaution | PAN-OS admin SSH: diffie-hellman-group14-sha1, diffie-hellman-group14-sha256 | firmware defaults (10.2) | — | NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), Table II, Diffie-Hellman key exchange (RFC 3526) |
| `rsa-below-3072` | precaution | PAN-OS admin SSH: RSA-2048 | firmware defaults (10.2) | — | NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), Table II, RSA for digital signatures |
| `rsa-below-3072` | precaution | PAN-OS certificate vpn.example.com: RSA-2048 | shared certificate/vpn.example.com/public-key | 42 | NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), Table II, RSA for digital signatures |

Statuses: **precaution**: No practical attack on these keys is public. Security agencies advise longer ones as a precaution, until post-quantum cryptography takes over.

### Rules and sources (`precaution` version 1, 2026-12-28)

- `ec-below-384` (precaution): Elliptic curve below 384 bits. NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), §1: "Record which algorithms each system uses for key establishment, signatures, and certificates, particularly checking for algorithms not approved in CNSA 2.0 or CNSA 1.0 (e.g., DSA, elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA, deprecated Diffie-Hellman groups, pairing-based cryptography)." Checked 2026-12-28, <https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF>. CERT-In Advisory CIAD-2026-0063, Additional Measures for Website Operators, Hosting Providers and Certification Authorities (2026-12-04): "Migrate ECDSA P-256 website and server keys to ECDSA P-384 or higher." Checked 2026-12-28, <https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES02&VLCODE=CIAD-2026-0063>. CERT-In Advisory CIAD-2026-0063, the same section: "Enable P-384 for TLS key exchange as an interim measure, where hybrid post-quantum key exchange cannot yet be deployed." Checked 2026-12-28, <https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES02&VLCODE=CIAD-2026-0063>. BSI, Auswirkungen fortschrittlicher KI-Modelle auf Kryptografie, update of 2026-12-18 (in German: replace 256-bit curves with curves of at least 384 bits soon, as a precaution): "Insbesondere sollten elliptische Kurven mit einer Schlüssellänge von 256 Bit vorsorglich durch Kurven mit einer Schlüssellänge von mindestens 384 Bit zeitnah abgelöst werden." Checked 2026-12-28, <https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/KI-Modelle_Kryptografie_261215.html>. BSI, the same update (in German: the attacks described are probably not practical in their present form, even for attackers with very large resources): "Die beschriebenen Angriffe sind in ihrer jetzigen Form auch für sehr ressourcenstarke Angreifer voraussichtlich nicht praktisch durchführbar." Checked 2026-12-28, <https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/KI-Modelle_Kryptografie_261215.html>. ANSSI, annex on communication protocols to its notice of 2026-12-18, IPsec key exchange (in French: ML-KEM together with one of the curves above 256 bits): "échange de clés multiple (RFC 9370) avec ML-KEM 768 ou ML-KEM 1024 et une des courbes de tailles > 256." Checked 2026-12-28, <https://cyber.gouv.fr/documents/872/ECC256_annexe.pdf>. CISA, NSA and the Office of the National Cyber Director, Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities (2026-12-02; it writes SI for Super Intelligence): "Our current assessment, in consultation with these technology companies, is that recent SI advances do not present an immediate and widespread threat to that cryptography." Checked 2026-12-28, <https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities>.
- `ffc-below-3072` (precaution): Finite-field Diffie-Hellman group below 3072 bits. NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), Table II, Diffie-Hellman key exchange (RFC 3526): "Minimum 3072-bit modulus for all classification levels" Checked 2026-12-28, <https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF>. BSI, Auswirkungen fortschrittlicher KI-Modelle auf Kryptografie, update of 2026-12-18 (in German: where a direct move to post-quantum cryptography is not possible soon, use longer keys with classical public-key methods): "Wenn ein direkter Umstieg auf quantensichere Kryptographie nicht zeitnah möglich ist, rät das BSI, die Schlüssellängen klassischer asymmetrischer kryptographischer Verfahren zu erhöhen." Checked 2026-12-28, <https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/KI-Modelle_Kryptografie_261215.html>.
- `rsa-below-3072` (precaution): RSA key below 3072 bits. NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), Table II, RSA for digital signatures: "Minimum 3072-bit modulus for all classification levels." Checked 2026-12-28, <https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF>. BSI, Auswirkungen fortschrittlicher KI-Modelle auf Kryptografie, update of 2026-12-18 (in German: where a direct move to post-quantum cryptography is not possible soon, use longer keys with classical public-key methods): "Wenn ein direkter Umstieg auf quantensichere Kryptographie nicht zeitnah möglich ist, rät das BSI, die Schlüssellängen klassischer asymmetrischer kryptographischer Verfahren zu erhöhen." Checked 2026-12-28, <https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/KI-Modelle_Kryptografie_261215.html>.

## What to change

Changes that remove what this report finds, from the change table `panos-changes` version 2.
Each is a suggestion to review, not a script to paste: a change that a peer
or client does not support cuts the connection it protects. Make changes in a
maintenance window, with console or out-of-band access.
In the commands, replace GATEWAY with the IKE gateway's name, PROFILE with the profile's name, CERTIFICATE with the certificate's name, GROUP with each group to delete, HASH with each hash to delete and SECRET with a secret you choose.

Enter the commands in configuration mode, check them with validate full, and commit after the last one: before that, nothing changes. They come from Palo Alto Networks' own documents and have not been tried on a firewall yet. In a list, set adds an entry and delete removes one. A change to a profile reaches every gateway, tunnel and service that uses the profile. If Panorama manages this firewall, change its template there instead.

### Exposed now

#### 1. Stop using IKEv1 aggressive mode with a preshared key (`ipsec-aggressive-mode`)

In aggressive mode the answering gateway sends a hash made from the preshared key, unencrypted and before the other end has proved who it is. Whoever has that hash can try keys offline until one fits. Exchange mode auto, which is PAN-OS's default, answers in aggressive mode too when it is asked to. Only a long random key withstands this, and the file does not show whether yours is one. IKEv2 has no aggressive mode, so the better fix is to move the tunnel to IKEv2: that change is further down. If the tunnel has to stay on IKEv1 for now, set main mode. Either way, set a new random key, because a hash of the old one may already have been recorded.

- **Applies to:** PAN-OS IKE gateway head-office (defaults 10.2); PAN-OS IKE gateway partner (line 274)
- **Needs:** The peer gets main mode and the new key too; the tunnel is down while the two ends differ. With a preshared key, main mode can tell peers apart only by their IP address, so it may not work for a peer whose address changes. Move such a tunnel to IKEv2 instead. If the same tunnel also gets another change from this report, make them in one maintenance window.

```
set network ike gateway GATEWAY protocol ikev1 exchange-mode main
set network ike gateway GATEWAY authentication pre-shared-key key SECRET
# SECRET: a new random key with at least 128 bits of entropy, the same on both peers
```

- **Sources:** CERT/CC, Vulnerability Note 857035; Palo Alto Networks, IPSec VPN Administration, Set Up an IKE Gateway; Palo Alto Networks, PAN-OS 11.2 Web Interface Help, IKE Gateway Advanced Options Tab, Exchange Mode (the same in 11.1, 12.1 and 12.2); RFC 2409, The Internet Key Exchange (IKE), section 5 (aggressive mode; the responder is the first to prove itself); NIST SP 800-77 Rev. 1, Guide to IPsec VPNs, section 3.9 (main and aggressive mode); NCSC (UK), Using IPsec to protect data, Legacy Profile (IKEv1); NIST SP 800-77 Rev. 1, section 3.3.4; RFC 7296, Internet Key Exchange Protocol Version 2 (IKEv2), section 2.15 (the same holds for a preshared key in IKEv2); RFC 2409, section 5.4 (preshared keys); Palo Alto Networks, PAN-OS 11.2 Configure CLI Command Hierarchy, network ike gateway (exchange-mode auto, main or aggressive; the same in 11.1, 12.1 and 12.2).

#### 2. Allow only TLS 1.2 or later for admin HTTPS (`admin-https-tls-min-1.2`)

Raise the lowest TLS version in the SSL/TLS service profile of the web interface to 1.2. Up to PAN-OS 11.0, a web interface without such a profile accepts TLS 1.0 and 1.1 as well, so give it one.

- **Applies to:** PAN-OS admin HTTPS TLS 1.0 (defaults 10.2); PAN-OS admin HTTPS TLS 1.1 (defaults 10.2)
- **Needs:** The browsers and tools used for administration support TLS 1.2 or later. Keep another way in, such as the console, while you change it.

```
# if max-version is tls1-0 or tls1-1, raise it first:
# set shared ssl-tls-service-profile PROFILE protocol-settings max-version tls1-2
set shared ssl-tls-service-profile PROFILE protocol-settings min-version tls1-2
# only if the web interface has no profile yet, so that PROFILE is a new one:
set shared ssl-tls-service-profile PROFILE certificate CERTIFICATE
set deviceconfig system ssl-tls-service-profile PROFILE
# CERTIFICATE: a server certificate on the firewall, not a CA certificate
```

- **Sources:** Palo Alto Networks, NGFW Administration, Configure an SSL/TLS Service Profile; Palo Alto Networks, PAN-OS 11.2 Configure CLI Command Hierarchy, shared ssl-tls-service-profile, protocol-settings (min-version tls1-0 to tls1-3; the same in 11.1 up to tls1-2); Palo Alto Networks, PAN-OS 11.0 New Features, TLSv1.3 Support for Management Access.

#### 3. Allow only TLS 1.2 or later for GlobalProtect (`globalprotect-tls-min-1.2`)

Raise the lowest TLS version in the SSL/TLS service profiles of the GlobalProtect portals and gateways to 1.2.

- **Applies to:** PAN-OS GlobalProtect gateway remote-users TLS 1.0 (SSL/TLS service profile remote-access: line 67); PAN-OS GlobalProtect gateway remote-users TLS 1.1 (SSL/TLS service profile remote-access: line 67); PAN-OS GlobalProtect portal remote-users TLS 1.0 (SSL/TLS service profile remote-access: line 67); PAN-OS GlobalProtect portal remote-users TLS 1.1 (SSL/TLS service profile remote-access: line 67)
- **Needs:** Every GlobalProtect app, and every browser that opens the portal, supports TLS 1.2 or later.

```
# if max-version is tls1-0 or tls1-1, raise it first:
# set shared ssl-tls-service-profile PROFILE protocol-settings max-version tls1-2
set shared ssl-tls-service-profile PROFILE protocol-settings min-version tls1-2
# for a profile of one virtual system, such as vsys1, write vsys vsys1 in place of shared
```

- **Sources:** Palo Alto Networks, NGFW Administration, Configure an SSL/TLS Service Profile; Palo Alto Networks, PAN-OS 11.2 Configure CLI Command Hierarchy, shared ssl-tls-service-profile, protocol-settings (min-version tls1-0 to tls1-3; the same in 11.1 up to tls1-2).

#### 4. Use ESP instead of AH (`ipsec-replace-ah`)

AH does not encrypt: it only shows that the traffic comes from the peer and that nobody has changed it, and whoever can see it can read it. NIST calls AH obsolete, and Palo Alto Networks advises to use ESP. Give the profile ESP with AES-256 and SHA-256 instead; it has either AH or ESP. If you left encryption out on purpose, for traffic that needs none, NIST advises ESP with null instead of AH.

- **Applies to:** PAN-OS IPsec tunnel to-partner (IPsec crypto profile partner-ah: line 209)
- **Needs:** The peer changes to ESP with AES-256 and SHA-256 at the same time; the tunnel is down while the two ends differ. Every firewall between them lets ESP through, which is IP protocol 50; AH is 51. If the same tunnel also gets another change from this report, make them in one maintenance window.

```
delete network ike crypto-profiles ipsec-crypto-profiles PROFILE ah
set network ike crypto-profiles ipsec-crypto-profiles PROFILE esp encryption aes-256-cbc
set network ike crypto-profiles ipsec-crypto-profiles PROFILE esp authentication sha256
```

- **Sources:** NIST SP 800-77 Rev. 1, Guide to IPsec VPNs, section 4.4, on AH; NIST SP 800-77 Rev. 1, section 4.5; Palo Alto Networks, IPSec VPN Administration, Define IPSec Crypto Profiles; RFC 4303, IP Encapsulating Security Payload (ESP), section 2; RFC 4302, IP Authentication Header, section 2; Palo Alto Networks, PAN-OS 11.2 Configure CLI Command Hierarchy, network ike crypto-profiles, ipsec-crypto-profiles (esp encryption, a list; the same in 11.1, 12.1 and 12.2); Palo Alto Networks, PAN-OS 11.2 Configure CLI Command Hierarchy, network ike crypto-profiles, ipsec-crypto-profiles (esp authentication and ah authentication, each a list; the same in 11.1, 12.1 and 12.2).

#### 5. Replace DES in the IKE and IPSec crypto profiles (`ipsec-replace-des`)

DES can be broken by trying every key, with off-the-shelf hardware, so it protects nothing. Add AES-256 to the profile, then delete des: an entry left in the list is one a peer can still pick. If the list has an AES entry that the peer has too, the delete is enough.

- **Applies to:** PAN-OS IKE gateway partner (IKE crypto profile partner-ike: line 171)
- **Needs:** The peer has AES-256. Add the new entry on both ends before you delete anything, so that they always have one in common. If the same tunnel also gets another change from this report, make them in one maintenance window.

```
set network ike crypto-profiles ike-crypto-profiles PROFILE encryption aes-256-cbc
delete network ike crypto-profiles ike-crypto-profiles PROFILE encryption des
```

- **Sources:** RFC 8247, section 2.1, on DES in IKEv2; RFC 8221, section 5, table row, on DES in ESP; Palo Alto Networks, IPSec VPN Administration, Define IKE Crypto Profiles; Palo Alto Networks, PAN-OS 11.2 Configure CLI Command Hierarchy, network ike crypto-profiles, ipsec-crypto-profiles (esp encryption, a list; the same in 11.1, 12.1 and 12.2); Palo Alto Networks, Knowledge Base, How to Add/Delete Users from Ignore User List (what set and delete do to a list).

#### 6. Replace 3DES in the IKE and IPSec crypto profiles (`ipsec-replace-3des`)

NIST has not allowed 3DES for encryption since the end of 2023. Add AES-256 to the profile, then delete 3des: an entry left in the list is one a peer can still pick. If the list has an AES entry that the peer has too, the delete is enough.

- **Applies to:** PAN-OS IKE gateway head-office (IKE crypto profile default: line 120); PAN-OS IPsec tunnel to-head-office (IPsec crypto profile default: line 183)
- **Needs:** The peer has AES-256. Add the new entry on both ends before you delete anything, so that they always have one in common. If the same tunnel also gets another change from this report, make them in one maintenance window.

```
set network ike crypto-profiles ike-crypto-profiles PROFILE encryption aes-256-cbc
delete network ike crypto-profiles ike-crypto-profiles PROFILE encryption 3des
```


```
set network ike crypto-profiles ipsec-crypto-profiles PROFILE esp encryption aes-256-cbc
delete network ike crypto-profiles ipsec-crypto-profiles PROFILE esp encryption 3des
```

- **Sources:** NIST SP 800-131A Rev. 2, section 2, Table 1; Palo Alto Networks, IPSec VPN Administration, Define IKE Crypto Profiles; Palo Alto Networks, IPSec VPN Administration, Define IPSec Crypto Profiles; Palo Alto Networks, PAN-OS 11.2 Configure CLI Command Hierarchy, network ike crypto-profiles, ipsec-crypto-profiles (esp encryption, a list; the same in 11.1, 12.1 and 12.2); Palo Alto Networks, Knowledge Base, How to Add/Delete Users from Ignore User List (what set and delete do to a list).

#### 7. Use Diffie-Hellman group 20 instead of groups 1, 2 and 5 (`ipsec-replace-small-groups`)

Groups 1, 2 and 5 have fewer than 2048 bits, which NIST no longer allows. Use group 20 (NIST P-384). In an IKE crypto profile, add it and then delete the weaker groups: one left in the list is one a peer can still pick. If the peer does not have group 20, use the longest group that both ends have, and at least group 14 (2048 bits).

- **Applies to:** PAN-OS IKE gateway head-office (IKE crypto profile default: line 126); PAN-OS IKE gateway partner (IKE crypto profile partner-ike: line 167); PAN-OS IPsec tunnel to-head-office (IPsec crypto profile default: line 189)
- **Needs:** The peer has group 20. In the IKE crypto profile, add it on both ends before you delete anything. The IPSec crypto profile holds one group only, so change both ends together: with different groups the tunnel fails, with IKEv2 only at a later rekey. In an IKE crypto profile, aes-128-gcm goes with group 19 only: if the list has it, replace it with aes-256-gcm, which goes with group 20. If the same tunnel also gets another change from this report, make them in one maintenance window.

```
set network ike crypto-profiles ike-crypto-profiles PROFILE dh-group group20
delete network ike crypto-profiles ike-crypto-profiles PROFILE dh-group GROUP
# GROUP: each of group1, group2, group5, group14 and group19 that the list has
```


```
set network ike crypto-profiles ipsec-crypto-profiles PROFILE dh-group group20
```

- **Sources:** NIST SP 800-131A Rev. 2, section 5, Table 4; RFC 8247, section 2.4, on group 2; Palo Alto Networks, Quantum Security Administration, Configure Post-Quantum IKEv2 VPNs with RFC 9242 and RFC 9370 Hybrid Keys; Palo Alto Networks, IPSec VPN Administration, Define IKE Crypto Profiles; Palo Alto Networks, IPSec VPN Administration, Define IPSec Crypto Profiles; Palo Alto Networks, PAN-OS 11.2 Configure CLI Command Hierarchy, network ike crypto-profiles, ike-crypto-profiles (dh-group, a list; the same in 11.1, 12.1 and 12.2); Palo Alto Networks, Knowledge Base, How to Add/Delete Users from Ignore User List (what set and delete do to a list).

### Post-quantum key exchange

#### 8. Move the tunnel to IKEv2 (`ipsec-ikev2`)

The IETF has deprecated IKEv1. Move the tunnel to IKEv2 only and, in the same change, add ML-KEM (PAN-OS 12.1 and later) or a post-quantum preshared key (PAN-OS 11.1 and later). PAN-OS has both for IKEv2 only, and before 11.1 it has neither: upgrade first. Do not stop at IKEv2 alone: in IKEv1 a strong preshared key protects the keys from a quantum computer, and in IKEv2 it no longer does. IKEv2 preferred mode still falls back to IKEv1, so set IKEv2 only there too. On PAN-OS 11.1, set the post-quantum preshared key in the web interface: Network, Network Profiles, IKE Gateways, Advanced Options, IKEv2, PQ PPK.

- **Applies to:** PAN-OS IKE gateway head-office (line 234; IKE crypto profile default: lines 119–126; defaults 10.2); PAN-OS IKE gateway partner (lines 267–275; IKE crypto profile partner-ike: lines 162–171)
- **Needs:** The peer supports IKEv2 and what you add to it, and both ends change together; the tunnel is down while they differ. With ML-KEM, IKEv2 fragmentation has to be on at both ends, because its messages are larger than one packet. Gateways for peers with changing addresses that share a local address must all have the same IKE crypto profile and the same settings here. Palo Alto Networks lists ML-KEM for PAN-OS 12.1, but its own lab guide for such a tunnel asks for 12.2.3 or later.
- **Sources:** RFC 9395, Deprecation of the Internet Key Exchange Version 1 (IKEv1) Protocol and Obsoleted Algorithms, section 3; Palo Alto Networks, Quantum Security Administration, Best Practices for Resisting Post-Quantum Attacks; Palo Alto Networks, Quantum Security Administration, Configure Post-Quantum IKEv2 VPNs with RFC 9242 and RFC 9370 Hybrid Keys; RFC 8784, Mixing Preshared Keys in IKEv2 for Post-quantum Security, section 1; RFC 8784, section 2; Palo Alto Networks, Quantum Security Administration, Configure Post-Quantum IKEv2 VPNs with RFC 8784 PPKs; Cryptography Incident Review Group, Initial Assessment of Anthropic's Findings on Lattice Cryptography (2026-11-30); CERT-In Advisory CIAD-2026-0063, Suggested Algorithms for Migration, key establishment - ML-KEM-1024 (2026-12-04); Palo Alto Networks, google-cloud-nsi-pqc, a lab for PAN-OS 12.1.2 and later (IPsec: 12.2.3 and later), module 5 (its commands for an IPsec tunnel with ML-KEM and a post-quantum preshared key); Palo Alto Networks, New Set Commands in PAN-OS 12.1, ike-crypto-profiles and ipsec-crypto-profiles (the first release with ml-kem-512, ml-kem-768 and ml-kem-1024); Palo Alto Networks, New Set Commands in PAN-OS 11.2, network ike gateway; Palo Alto Networks, PAN-OS 11.2 Configure CLI Command Hierarchy, network ike gateway (version ikev1, ikev2 or ikev2-preferred; the same in 11.1, 12.1 and 12.2).

#### 9. Upgrade to PAN-OS 12.1.2 or later for post-quantum admin HTTPS (`admin-https-upgrade-12.1.2`)

From PAN-OS 12.1.2, an SSL/TLS service profile can have post-quantum groups, for TLS 1.3 only. After the upgrade, the next report gives the commands.

- **Applies to:** PAN-OS admin HTTPS TLS 1.2 (defaults 10.2)
- **Needs:** An upgrade path for the model. Browsers without post-quantum groups still connect, with a classical exchange.
- **Sources:** Palo Alto Networks, NGFW Administration, Configure an SSL/TLS Service Profile; Palo Alto Networks, PAN-OS 12.1 Release Notes, Certificate Management Features, Quantum-Resistant TLSv1.3 for the Management Plane (introduced in PAN-OS 12.1.2).

#### 10. Upgrade to PAN-OS 12.1.8 or later for post-quantum GlobalProtect (`globalprotect-upgrade-12.1.8`)

From PAN-OS 12.1.8, GlobalProtect portals and gateways can have a post-quantum group, for TLS 1.3 only. After the upgrade, the next report gives the commands.

- **Applies to:** PAN-OS GlobalProtect gateway remote-users TLS 1.2 (line 420; SSL/TLS service profile remote-access: lines 67–70; defaults 10.2); PAN-OS GlobalProtect portal remote-users TLS 1.2 (line 411; SSL/TLS service profile remote-access: lines 67–70; defaults 10.2)
- **Needs:** An upgrade path for the model, and the GlobalProtect 6.4.1 Innovation app on the devices of the users; Palo Alto Networks gives access to that release on request.
- **Sources:** Palo Alto Networks, GlobalProtect Administration, Deploy Server Certificates to the GlobalProtect Components.

### Outdated

#### 11. Replace MD5 or SHA-1 in the IKE and IPSec crypto profiles (`ipsec-replace-md5-sha1`)

In HMAC, no practical attack on MD5 or SHA-1 is known. But the IPsec standards have ruled out MD5, NIST moves away from SHA-1 by the end of 2030, and Palo Alto Networks recommends neither. Add SHA-256 to the profile, then delete md5 and sha1. If the list has a longer hash that the peer has too, the delete is enough.

- **Applies to:** PAN-OS IKE gateway head-office (IKE crypto profile default: line 123); PAN-OS IKE gateway partner (IKE crypto profile partner-ike: line 162); PAN-OS IPsec tunnel to-head-office (IPsec crypto profile default: line 186)
- **Needs:** The peer has SHA-256. Add the new entry on both ends before you delete anything, so that they always have one in common. If the same tunnel also gets another change from this report, make them in one maintenance window.

```
set network ike crypto-profiles ike-crypto-profiles PROFILE hash sha256
delete network ike crypto-profiles ike-crypto-profiles PROFILE hash HASH
# HASH: each of md5 and sha1 that the list has
```


```
set network ike crypto-profiles ipsec-crypto-profiles PROFILE esp authentication sha256
delete network ike crypto-profiles ipsec-crypto-profiles PROFILE esp authentication HASH
# HASH: each of md5 and sha1 that the list has
# in a profile with AH, write ah in place of esp
```

- **Sources:** RFC 6151, section 2.3, on MD5 in HMAC; RFC 8221, section 6, on MD5 in ESP and AH; RFC 8247, section 2.3, on MD5 in IKEv2; NIST, NIST Transitioning Away from SHA-1 for All Applications (2022-12-15); RFC 6194, Security Considerations for the SHA-0 and SHA-1 Message-Digest Algorithms, section 3.3; Palo Alto Networks, IPSec VPN Administration, Define IKE Crypto Profiles; Palo Alto Networks, IPSec VPN Administration, Define IPSec Crypto Profiles; Palo Alto Networks, PAN-OS 11.2 Configure CLI Command Hierarchy, network ike crypto-profiles, ipsec-crypto-profiles (esp authentication and ah authentication, each a list; the same in 11.1, 12.1 and 12.2); Palo Alto Networks, Knowledge Base, How to Add/Delete Users from Ignore User List (what set and delete do to a list).

#### 12. Give admin SSH a profile without SHA-1 (`admin-ssh-replace-sha1`)

In HMAC, no practical attack on SHA-1 is known, but NIST moves away from it by the end of 2030, in the SSH key exchange too. Without an SSH service profile, PAN-OS offers every algorithm it has. Give SSH a profile with strong algorithms and a longer host key.

- **Applies to:** PAN-OS admin SSH (defaults 10.2)
- **Needs:** The SSH clients and the tools that log in, such as backup scripts, support these algorithms. The firewall gets a new host key, so each of them asks about it, or refuses to connect, until it is accepted. Keep another way in, such as the console, while you change it.

```
set deviceconfig system ssh profiles mgmt-profiles server-profiles PROFILE ciphers [ aes256-gcm aes256-ctr ]
set deviceconfig system ssh profiles mgmt-profiles server-profiles PROFILE kex [ ecdh-sha2-nistp384 ecdh-sha2-nistp521 ]
set deviceconfig system ssh profiles mgmt-profiles server-profiles PROFILE mac [ hmac-sha2-256 hmac-sha2-512 ]
set deviceconfig system ssh profiles mgmt-profiles server-profiles PROFILE default-hostkey key-type ECDSA 384
set deviceconfig system ssh mgmt server-profile PROFILE
# PROFILE: a name for a new profile; in one that you have, delete every other entry of these lists as well, such as:
# delete deviceconfig system ssh profiles mgmt-profiles server-profiles PROFILE mac hmac-sha1
# after the commit, leave configuration mode and restart SSH: set ssh service-restart mgmt
```

- **Sources:** NIST, NIST Transitioning Away from SHA-1 for All Applications (2022-12-15); RFC 6194, Security Considerations for the SHA-0 and SHA-1 Message-Digest Algorithms, section 3.3; Palo Alto Networks, PAN-OS CLI Quick Start, Refresh SSH Keys and Configure Key Options for Management Interface Connection; NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), Table II, ECDH key exchange.

### As a precaution

#### 13. Give certificates a longer key when you renew them (`certificate-longer-key`)

Create the key of the next certificate as ECDSA P-384, or as RSA with 3072 bits or more. The key of a CA certificate can only be changed by whoever runs the CA.

- **Applies to:** PAN-OS certificate vpn.example.com (line 42)
- **Needs:** Whoever checks the certificate supports the new key: current browsers accept both kinds, while an older VPN peer may accept only RSA.
- **Sources:** CERT-In Advisory CIAD-2026-0063, Additional Measures for Website Operators, Hosting Providers and Certification Authorities (2026-12-04); NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), Table II, RSA for digital signatures.

### No change suggested

- **PAN-OS admin SSH**: no sourced post-quantum change for this protocol on PAN-OS 10.2.9 in this version.
- **Authentication**: no change in this version; post-quantum authentication, with ML-DSA or SLH-DSA certificates, is the step after key exchange.

## Coverage

- **Device:** PAN-OS 10.2.9.
- **In the CBOM:** 14 protocols and 2 certificates.
- **Read:** `certificate`, `ssl-tls-service-profile`, `global-protect global-protect-gateway`, `global-protect global-protect-portal`, `network ike crypto-profiles`, `network ike gateway` and `network tunnel ipsec`.
- **Not read:** `network tunnel global-protect-gateway`. It holds cryptography that this version does not read yet,
  so the CBOM and this report leave it out.
- **Settings not assessed:** `server-profile`. It has cryptographic settings, such as
  TLS options or credentials, that the CBOM records by section name only.

## What the report does not judge

- Symmetric ciphers and hashes, for quantum risk.
- What a peer actually negotiates: the CBOM records the configuration.
- Post-quantum algorithms other than ML-KEM, ML-DSA and SLH-DSA, such as pre-hash ML-DSA (HashML-DSA, FIPS 204), the stateful hash-based signatures LMS and XMSS (NIST SP 800-208), and composite signatures: this rule set does not count them, so they give a note or an unknown verdict.
- Whether a pre-shared key or a post-quantum preshared key is strong: the CBOM does not show keys.
- Compliance with a framework such as CNSA 2.0 or NIST IR 8547.
- Quantum risk: that is the pqc rule set.
- Keys and groups whose size the CBOM does not record: without a size, the size rules cannot apply.
- IKEv1 tunnels whose mode or authentication the CBOM does not record, as in one made by an earlier version of cbom-netscan: they are listed for IKEv1 only.
- Cipher suites the CBOM does not list, such as TLS 1.2 suites that a firewall's configuration does not record.
- Shorter keys: those are in the classical rule set.
- Keys whose length the CBOM does not record, such as RSA host keys of SSH, the group an SSH server picks in diffie-hellman-group-exchange, and TLS groups that the firmware chooses by itself.
- The key that signed a certificate, unless the certificate of that key is in the CBOM too.
- DSA keys of 2048 bits or more, symmetric ciphers and hash functions.

## Could not assess

Nothing: every component was read.
