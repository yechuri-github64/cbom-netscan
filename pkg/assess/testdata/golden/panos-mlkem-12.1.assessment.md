# Cryptographic assessment: panos-mlkem-12.1.cdx.json

| | |
|---|---|
| CBOM | panos-mlkem-12.1.cdx.json |
| CBOM SHA-256 | `622665f4e225c0e02e6ec98e8ac935595ef2d44381347b7aad3748d5843a2a3b` |
| CBOM serial number | urn:uuid:9d5ecedf-1c62-5bab-9db7-dad5cd361221 |
| CBOM made | 2026-10-11T00:00:00Z by cbom-netscan test |
| Device | PAN-OS 12.1.8 |
| Rule set `pqc` | version 5 (2026-12-29), SHA-256 `e4b8b697f6289d2122c3a50393e591cc51f33bd80fba15384abf285540328f14` |
| Rule set `classical` | version 5 (2026-12-30), SHA-256 `61ba0dce67b860cee625ddc63697e09d3cdb15a2812668230d185daac88afa83` |
| Rule set `precaution` | version 1 (2026-12-28), SHA-256 `d686db049597cef4132e704fec5aeba6c7c359699c9fd73a05291c3cd2501cf2` |
| Change table `panos-changes` | version 1 (2026-12-30), SHA-256 `7957e6644fbd0e509f0f18ac1d9f3c86627d7e49b2c0d27ed847b35481ca7650` |
| Fact table `panos-facts` | version 1 (2026-12-30), SHA-256 `480eb124657e195fc2a4735c6b8186c2b0239014101662dbe9963825e42d83dc` |
| Tool | cbom-netscan test |

## How to read it

- **The report describes the configuration** recorded in the CBOM, not what a
  peer negotiates. Each finding gives the configuration lines behind it.
- **It is not a compliance verdict.** It applies the rules listed below, each
  citing its source, and nothing more. A component that no rule matches is
  not thereby strong.
- **Treat it as confidential**, like the CBOM: it lists weak spots.

## Post-quantum key exchange and authentication (`pqc` version 5)

For each protocol, whether a future quantum computer could break its key exchange, which decides whether traffic recorded today stays confidential, and its authentication, which matters only from that day on. Only ML-KEM, ML-DSA and SLH-DSA, the post-quantum algorithms of FIPS 203, 204 and 205, count.

**8 of 10 protocols can use post-quantum key exchange; 2 require it.**

| Protocol | Key exchange | Verdict | NIST category | Authentication | Config lines |
|---|---|---|---|---|---|
| PAN-OS IKE gateway shared-key | ECP-384, then ML-KEM-1024 or ML-KEM-768 (optional); a post-quantum preshared key is required | Classical + post-quantum preshared key (note 1) | 3 if chosen | Pre-shared key. This device: Pre-shared key. Peer: Pre-shared key | 160–177; IKE crypto profile quantum: lines 88–99 |
| PAN-OS IPsec tunnel shared-key | ECP-384, then ML-KEM-1024; a post-quantum preshared key is required | Classical + post-quantum preshared key, from phase 1 PAN-OS IKE gateway shared-key (note 1) | 3 if chosen | Pre-shared key, from phase 1. This device: Pre-shared key. Peer: Pre-shared key | 241–243; IPsec crypto profile quantum: lines 120–131 |
| PAN-OS GlobalProtect gateway remote-users TLS 1.3 | X25519MLKEM768, SecP384r1MLKEM1024, ECDHE, DHE | Post-quantum optional | 3 if chosen | Classical: ECDSA-P256, ECDSA-SHA384, ECDSA-P384 (PAN-OS certificate gw.example.net) | 326; SSL/TLS service profile quantum: lines 56–64; defaults (12.1) |
| PAN-OS GlobalProtect portal remote-users TLS 1.3 | X25519MLKEM768, SecP384r1MLKEM1024, ECDHE, DHE | Post-quantum optional | 3 if chosen | Classical: ECDSA-P256, ECDSA-SHA384, ECDSA-P384 (PAN-OS certificate gw.example.net) | 320; SSL/TLS service profile quantum: lines 56–64; defaults (12.1) |
| PAN-OS IKE gateway certificates | ECP-384, then ML-KEM-1024 or ML-KEM-768 (optional) | Post-quantum optional | 3 if chosen | Classical. This device: Classical: ECDSA-P256, ECDSA-SHA384, ECDSA-P384 (PAN-OS certificate gw.example.net). Peer: Classical: ECDSA-P384 (PAN-OS certificate lab-root-ca) | 197–210; IKE crypto profile quantum: lines 88–99; defaults (12.1) |
| PAN-OS IPsec tunnel certificates | No key exchange of its own (no PFS) | Post-quantum optional, from phase 1 PAN-OS IKE gateway certificates | 3 if chosen | Classical, from phase 1. This device: Classical: ECDSA-P256, ECDSA-SHA384, ECDSA-P384 (PAN-OS certificate gw.example.net). Peer: Classical: ECDSA-P384 (PAN-OS certificate lab-root-ca) | 250–252; IPsec crypto profile no-pfs: lines 145–153 |
| PAN-OS IPsec tunnel two-lines | ECP-384; a post-quantum preshared key is optional | Post-quantum optional, from phase 1 PAN-OS IKE gateway backup-line or PAN-OS IKE gateway shared-key (note 1) | 3 if chosen | Pre-shared key, from phase 1. This device: Pre-shared key. Peer: Pre-shared key | 259–262; IPsec crypto profile classical: lines 134–142 |
| PAN-OS admin HTTPS TLS 1.3 | X25519MLKEM768, SecP384r1MLKEM1024, ECDHE, DHE | Post-quantum optional | 3 if chosen | Classical: ECDSA-P256, ECDSA-SHA384, ECDSA-P384 (PAN-OS certificate gw.example.net) | 272; SSL/TLS service profile quantum: lines 56–64; defaults (12.1) |
| PAN-OS IKE gateway backup-line | ECP-384 | Classical only | — | Pre-shared key. This device: Pre-shared key. Peer: Pre-shared key | 220–227; IKE crypto profile classical: lines 108–114; defaults (12.1) |
| PAN-OS admin SSH | ecdh-sha2-nistp384 | Classical only | — | Classical: ecdsa-sha2-nistp384 | 275; SSH service profile strict: lines 282–293 |

A NIST category with "if chosen" is that of the post-quantum options a peer may or may not pick; only Post-quantum and Hybrid promise their category.

Notes:

1. An RFC 8784 post-quantum preshared key protects the IPsec traffic keys and strengthens authentication, if the key is strong, which the CBOM cannot show. It does not protect the messages of the initial IKE SA until that SA is rekeyed; they carry the peers' identities.

Key exchange verdicts:

- **Post-quantum**: Every option a peer can choose includes a NIST-standardised post-quantum KEM, and at least one uses it without a classical exchange.
- **Hybrid**: Every option combines a classical exchange with a NIST-standardised post-quantum KEM.
- **Post-quantum, not NIST-standardised**: Every option includes a post-quantum KEM, but in at least one it is not a NIST standard, such as sntrup761 or FrodoKEM. Recorded traffic is protected only as far as that KEM holds, and a policy that requires NIST-standardised algorithms is not met.
- **Classical + post-quantum preshared key**: An IKEv2 tunnel requires an RFC 8784 post-quantum preshared key, which protects the IPsec traffic keys if it is strong, although its key exchange options are not all post-quantum.
- **Post-quantum optional**: Some options include a NIST-standardised post-quantum KEM and some do not, so a handshake can end up classical: with a peer that has no post-quantum support, or by the peers' choice among the options. Also when an RFC 8784 post-quantum preshared key is optional.
- **Classical only**: No option includes a NIST-standardised post-quantum KEM, and at least one has no post-quantum KEM at all. A post-quantum KEM that is not a NIST standard is named in a note.
- **Unknown**: The CBOM does not record which options a peer can choose, or an option is not recognised.

Authentication verdicts:

- **Post-quantum**: Every authentication key, and every certificate signature up to a self-signed certificate recorded in the CBOM, is a NIST-standardised post-quantum signature. For IKE this must hold in both directions, and a peer's own certificate is never in a configuration, so an IKE tunnel is not pq from one device's configuration.
- **Classical**: At least one authentication key or certificate signature is a classical public-key algorithm, such as RSA, ECDSA or EdDSA. For IKE, in either direction, including the key of a CA the peer's certificate must chain to.
- **Pre-shared key**: A pre-shared key: symmetric, so not broken by Shor's algorithm. Its strength depends on the key, which the CBOM does not show. For IKE, the peer uses a pre-shared key that the configuration records, and this device a pre-shared key or a post-quantum certificate chain (the peer's side is never post-quantum from one configuration).
- **Unknown**: No authentication is recorded, for example a certificate that is not in the backup; an algorithm is not recognised; a post-quantum certificate's chain is not recorded; or, for IKE, the peer's side is not known, as for a peer certificate, which is never in a configuration, or EAP.

### Basis and sources (`pqc` version 5, 2026-12-29)

- ML-KEM-512 (category 1), ML-KEM-768 (category 3), ML-KEM-1024 (category 5), FIPS 203. NIST FIPS 203, §8: "Concretely, ML-KEM-512 is claimed to be in security category 1, ML-KEM-768 is claimed to be in security category 3, and ML-KEM-1024 is claimed to be in security category 5." Checked 2026-12-06, <https://doi.org/10.6028/NIST.FIPS.203>.
- ML-DSA-44 (category 2), ML-DSA-65 (category 3), ML-DSA-87 (category 5), FIPS 204. NIST FIPS 204, §4: "Concretely, the parameter set ML-DSA-44 is claimed to be in security strength category 2, ML-DSA-65 is claimed to be in category 3, and ML-DSA-87 is claimed to be in category 5 [6]." Checked 2026-12-06, <https://doi.org/10.6028/NIST.FIPS.204>.
- SLH-DSA-SHA2-128s (category 1), SLH-DSA-SHA2-128f (category 1), SLH-DSA-SHA2-192s (category 3), SLH-DSA-SHA2-192f (category 3), SLH-DSA-SHA2-256s (category 5), SLH-DSA-SHA2-256f (category 5), SLH-DSA-SHAKE-128s (category 1), SLH-DSA-SHAKE-128f (category 1), SLH-DSA-SHAKE-192s (category 3), SLH-DSA-SHAKE-192f (category 3), SLH-DSA-SHAKE-256s (category 5), SLH-DSA-SHAKE-256f (category 5), HashSLH-DSA-SHA2-128s-with-SHA256 (category 1), HashSLH-DSA-SHA2-128f-with-SHA256 (category 1), HashSLH-DSA-SHA2-192s-with-SHA512 (category 3), HashSLH-DSA-SHA2-192f-with-SHA512 (category 3), HashSLH-DSA-SHA2-256s-with-SHA512 (category 5), HashSLH-DSA-SHA2-256f-with-SHA512 (category 5), HashSLH-DSA-SHAKE-128s-with-SHAKE128 (category 1), HashSLH-DSA-SHAKE-128f-with-SHAKE128 (category 1), HashSLH-DSA-SHAKE-192s-with-SHAKE256 (category 3), HashSLH-DSA-SHAKE-192f-with-SHAKE256 (category 3), HashSLH-DSA-SHAKE-256s-with-SHAKE256 (category 5), HashSLH-DSA-SHAKE-256f-with-SHAKE256 (category 5), FIPS 205. NIST FIPS 205, §11 and Table 2 (n for each parameter set): "Concretely, the parameter sets with n = 16 are claimed to be in security category 1, the parameter sets with n = 24 are claimed to be in security category 3, and the parameter sets with n = 32 are claimed to be in security category 5 [10]." Checked 2026-12-07, <https://doi.org/10.6028/NIST.FIPS.205>.
- In IKEv2, each additional key exchange round is required unless it lists NONE, so an option is the initial group plus one choice per round. RFC 9370, §2.2.1: "A Transform ID NONE MAY be added to those transform types that contain key exchange methods which the initiator believes are optional according to its local policy." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc9370#section-2.2.1>. RFC 9370, §2.2.1: "On the other hand, if the initiator includes any ADDKE Transform Type in the proposal, the responder MUST select one of the algorithms proposed using this type." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc9370#section-2.2.1>.
- An IPsec phase 2 takes its phase 1's verdict. In IKEv2 its first child SA is created in IKE_AUTH, with keys from SK_d alone, so its own PFS and additional key exchanges protect only later child SAs. In IKEv1 Quick Mode mixes its PFS exchange into each SA's keys, but that exchange is classical, since additional key exchanges exist for IKEv2 only, so it cannot raise the verdict. A required PPK is mixed into SK_d, so it carries into every child SA. RFC 7296, §2.17: "A single Child SA is created by the IKE_AUTH exchange, and additional Child SAs can optionally be created in CREATE_CHILD_SA exchanges." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc7296#section-2.17>. RFC 7296, §2.17: "KEYMAT = prf+(SK_d, Ni \| Nr)" Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc7296#section-2.17>. RFC 7296, §2.17: "KEYMAT = prf+(SK_d, g^ir (new) \| Ni \| Nr)" Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc7296#section-2.17>. RFC 9370, §2.2.4: "KEYMAT = prf+ (SK_d, SK(0) \| Ni \| Nr \| SK(1) \| ... SK(n))" Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc9370#section-2.2.4>. RFC 2409, §5.5: "If PFS is desired and KE payloads were exchanged, the new keying material is defined as KEYMAT = prf(SKEYID_d, g(qm)^xy \| protocol \| SPI \| Ni_b \| Nr_b)" Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc2409#section-5.5>. RFC 8784, §3: "That is, we use the standard IKEv2 key derivation process, except that the three resulting subkeys SK_d, SK_pi, and SK_pr (marked with primes in the formula above) are then run through the prf+ again, this time using the PPK as the key." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc8784#section-3>.
- In IKEv2 each side authenticates with its own method and keys, and impersonating either side is enough, so an IKE tunnel's authentication is the weaker of its two directions: how this device authenticates, and how its peer does. RFC 7296, §2.15: "There is no requirement that the initiator and responder sign with the same cryptographic algorithms. The choice of cryptographic algorithms depends on the type of key each has. In particular, the initiator may be using a shared key while the responder may have a public signature key and certificate." Checked 2026-12-07, <https://www.rfc-editor.org/rfc/rfc7296#section-2.15>. RFC 7296, §2.16: "Typically, these methods are asymmetric (designed for a user authenticating to a server), and they may not be mutual." Checked 2026-12-07, <https://www.rfc-editor.org/rfc/rfc7296#section-2.16>.
- Note `mlkem-alone`: Cryptography Incident Review Group, Initial Assessment of Anthropic's Findings on Lattice Cryptography (2026-11-30): "At present, the reported attack falls far short of compromising the current NIST standards, and delaying the transition would prolong reliance on existing systems that can be broken with far fewer quantum resources than this new attack requires." Checked 2026-12-06, <https://cirg.org/statements/1/>. Cryptography Incident Review Group, Initial Assessment of Anthropic's Findings on Lattice Cryptography (2026-11-30): "We also encourage hybrids that combine schemes based on different mathematical foundations, and we recommend designing agile systems so that individual schemes can be replaced quickly if the need arises." Checked 2026-12-06, <https://cirg.org/statements/1/>.
- Note `lowest-category`: Cryptography Incident Review Group, Initial Assessment of Anthropic's Findings on Lattice Cryptography (2026-11-30): "We recommend that those adopting the current NIST standards choose the highest security level each application can support." Checked 2026-12-06, <https://cirg.org/statements/1/>.
- Note `other-kem`: NIST, Post-Quantum Cryptography: Selected Algorithms (page updated 2026-12-04): "HQC (2025) FIPS coming soon." Checked 2026-12-06, <https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization/selected-algorithms>.
- Note `ppk`: RFC 8784, §6: "So, even if the (EC)DH can be trivially solved, the attacker still can't recover any key material (except for the SK_ei, SK_er, SK_ai, and SK_ar values for the initial IKE exchange) unless they can find the PPK, which is too difficult if the PPK has enough entropy (for example, 256 bits)." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc8784#section-6>. RFC 8784, §6: "The strongest practice is to ensure that any post-quantum preshared key contains at least 256 bits of entropy; this will provide 128 bits of post-quantum security, while providing security against conventional dictionary attacks." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc8784#section-6>. RFC 8784, §1: "This document does not replace the authentication checks that the protocol does; instead, they are strengthened by using an additional secret key." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc8784#section-1>.
- Note `ppk-eap`: Fortinet, FortiOS 8.0.1 Administration Guide, Post-Quantum Preshared Key support: "On FortiOS versions before 8.0.0, PPK is silently not applied when IKEv2 EAP authentication is enabled — the tunnel establishes but without PPK protection, even when ppk require is configured." Checked 2026-12-26, <https://docs.fortinet.com/document/fortigate/8.0.1/administration-guide/527690/post-quantum-preshared-key-support>.
- Note `ikev1-psk`: RFC 8784, §1: "IKEv1 [RFC2409], when used with strong preshared keys, is not vulnerable to quantum attacks because those keys are one of the inputs to the key derivation function." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc8784#section-1>. RFC 8784, §6: "The strongest practice is to ensure that any post-quantum preshared key contains at least 256 bits of entropy; this will provide 128 bits of post-quantum security, while providing security against conventional dictionary attacks." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc8784#section-6>.
- Note `addke-responder`: RFC 9370, §2.2.1: "On the other hand, if the initiator includes any ADDKE Transform Type in the proposal, the responder MUST select one of the algorithms proposed using this type." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc9370#section-2.2.1>.
- Note `childless-ike`: RFC 6023, §3: "A supporting initiator MAY send the modified IKE_AUTH request, described in Section 5, if the notification was included in the IKE_SA_INIT response. The initiator MUST NOT send the modified IKE_AUTH request if the notification was not present." Checked 2026-12-28, <https://www.rfc-editor.org/rfc/rfc6023#section-3>. RFC 9370, §2.2.4: "If the initiator includes any ADDKE Transform Types in the SA payload (along with Transform Type 4), and if the responder agrees to perform additional key exchanges, then the additional key exchanges are performed in a series of new IKE_FOLLOWUP_KE exchanges that follow the CREATE_CHILD_SA exchange." Checked 2026-12-28, <https://www.rfc-editor.org/rfc/rfc9370#section-2.2.4>. Fortinet, FortiOS 7.6.7 CLI Reference, config vpn ipsec phase1-interface, childless-ike (options enable and disable, default disable): "Enable/disable childless IKEv2 initiation (RFC 6023)." Checked 2026-12-28, <https://docs.fortinet.com/document/fortigate/7.6.7/cli-reference/305883427/config-vpn-ipsec-phase1-interface>.
- Note `cert-not-in-backup`: Fortinet, FortiOS 7.6.3 Administration Guide, Regenerate default certificates: "The FortiGate includes default certificates that are generated the first time that the FortiGate is booted up." Checked 2026-12-17, <https://docs.fortinet.com/document/fortigate/7.6.3/administration-guide/663527/regenerate-default-certificates>. Fortinet, FortiOS 7.6.3 Administration Guide, Using the default certificate for HTTPS administrative access: "In FortiOS, go to System > Certificates and double-click Fortinet_GUI_Server to view the Certificate Details." Checked 2026-12-17, <https://docs.fortinet.com/document/fortigate/7.6.3/administration-guide/499047/using-the-default-certificate-for-https-administrative-access>. Fortinet, FortiOS 7.6.3 Administration Guide, Certificates: "The certificates feature is hidden by default in FortiOS. In the GUI, go to System > Feature Visibility and enable Certificates." Checked 2026-12-17, <https://docs.fortinet.com/document/fortigate/7.6.3/administration-guide/430005/certificates>.

## Classical weaknesses (`classical` version 5)

Algorithms and protocol versions that a cited standard disallows or deprecates for classical, not quantum, reasons: TLS 1.0 and 1.1, DTLS 1.0, IKEv1 and its aggressive mode with a preshared key, DES, 3DES, finite-field Diffie-Hellman groups and RSA or DSA keys below 2048 bits, elliptic curves below 224 bits, MD5 and SHA-1. Each finding names the rule and its source. A component that no rule matches is not thereby strong.

**None of the 16 rules match.**

Statuses: **disallowed**: The source says it is no longer to be used to apply protection. **deprecated**: The source still allows it, but says to move away from it.

### Rules and sources (`classical` version 5, 2026-12-30)

- `ikev1-aggressive-psk` (disallowed): IKEv1 aggressive mode with a preshared key. NCSC (UK), Using IPsec to protect data, Legacy Profile (IKEv1): "The use of Main Mode is mandatory. No other mode is acceptable." Checked 2026-12-29, <https://www.ncsc.gov.uk/guidance/using-ipsec-protect-data>. CERT/CC, Vulnerability Note 857035: "It is well known, that the aggressive mode of IKEv1 PSK is vulnerable to offline dictionary or brute force attacks." Checked 2026-12-29, <https://www.kb.cert.org/vuls/id/857035>. NIST SP 800-77 Rev. 1, §7.2.6: "If using IKEv1, the aggressive mode (see RFC 2409 [67] for details) should be avoided because it provides much weaker security compared to the main mode." Checked 2026-12-29, <https://doi.org/10.6028/NIST.SP.800-77r1>.
- `ikev1-auto-psk` (disallowed): IKEv1 with a preshared key in exchange mode auto, which also accepts aggressive mode. NCSC (UK), Using IPsec to protect data, Legacy Profile (IKEv1): "The use of Main Mode is mandatory. No other mode is acceptable." Checked 2026-12-29, <https://www.ncsc.gov.uk/guidance/using-ipsec-protect-data>. Palo Alto Networks, IPSec VPN Administration, Set Up an IKE Gateway: "When you set a firewall to use auto exchange mode, it can accept both main mode and aggressive mode negotiation requests; however, when possible, it will initiate exchanges in main mode." Checked 2026-12-30, <https://docs.paloaltonetworks.com/network-security/ipsec-vpn/administration/set-up-site-to-site-vpn/set-up-an-ike-gateway>. CERT/CC, Vulnerability Note 857035: "It is well known, that the aggressive mode of IKEv1 PSK is vulnerable to offline dictionary or brute force attacks." Checked 2026-12-29, <https://www.kb.cert.org/vuls/id/857035>. NIST SP 800-77 Rev. 1, §7.2.6: "If using IKEv1, the aggressive mode (see RFC 2409 [67] for details) should be avoided because it provides much weaker security compared to the main mode." Checked 2026-12-29, <https://doi.org/10.6028/NIST.SP.800-77r1>.
- `tls-1.0` (disallowed): TLS 1.0. RFC 8996, §4: "TLS 1.0 MUST NOT be used." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc8996#section-4>.
- `tls-1.1` (disallowed): TLS 1.1. RFC 8996, §5: "TLS 1.1 MUST NOT be used." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc8996#section-5>.
- `dtls-1.0` (disallowed): DTLS 1.0. RFC 8996, §6: "Implementations MUST NOT negotiate DTLS version 1.0 [RFC4347] [RFC6347]." Checked 2026-12-06, <https://www.rfc-editor.org/rfc/rfc8996#section-6>.
- `des` (disallowed): DES. RFC 8247, §2.1 (IKEv2): "ENCR_DES can be brute-forced using off-the-shelf hardware. It provides no meaningful security whatsoever and, therefore, MUST NOT be implemented." Checked 2026-12-29, <https://www.rfc-editor.org/rfc/rfc8247#section-2.1>. RFC 8221, §5 (ESP): "\| ENCR_DES                \| MUST NOT   \| No      \| [RFC2405]      \|" Checked 2026-12-29, <https://www.rfc-editor.org/rfc/rfc8221#section-5>. NIST, FIPS 46-3, Data Encryption Standard (DES), publication page: "Withdrawn on May 19, 2005." Checked 2026-12-29, <https://csrc.nist.gov/pubs/fips/46-3/final>.
- `tdea` (disallowed): 3DES (TDEA). NIST SP 800-131A Rev. 2, §2, Table 1: "After December 31, 2023, three-key TDEA is disallowed for encryption unless specifically allowed by other NIST guidance." Checked 2026-12-06, <https://doi.org/10.6028/NIST.SP.800-131Ar2>.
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

**1 of the 3 rules match (1 `precaution`), in 1 finding.**

| Rule | Status | Found | Where | Line | Source |
|---|---|---|---|---|---|
| `ec-below-384` | precaution | PAN-OS certificate gw.example.net: ECDSA-P256 | shared certificate/gw.example.net/public-key | 27 | NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), §1 |

Statuses: **precaution**: No practical attack on these keys is public. Security agencies advise longer ones as a precaution, until post-quantum cryptography takes over.

### Rules and sources (`precaution` version 1, 2026-12-28)

- `ec-below-384` (precaution): Elliptic curve below 384 bits. NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), §1: "Record which algorithms each system uses for key establishment, signatures, and certificates, particularly checking for algorithms not approved in CNSA 2.0 or CNSA 1.0 (e.g., DSA, elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA, deprecated Diffie-Hellman groups, pairing-based cryptography)." Checked 2026-12-28, <https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF>. CERT-In Advisory CIAD-2026-0063, Additional Measures for Website Operators, Hosting Providers and Certification Authorities (2026-12-04): "Migrate ECDSA P-256 website and server keys to ECDSA P-384 or higher." Checked 2026-12-28, <https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES02&VLCODE=CIAD-2026-0063>. CERT-In Advisory CIAD-2026-0063, the same section: "Enable P-384 for TLS key exchange as an interim measure, where hybrid post-quantum key exchange cannot yet be deployed." Checked 2026-12-28, <https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES02&VLCODE=CIAD-2026-0063>. BSI, Auswirkungen fortschrittlicher KI-Modelle auf Kryptografie, update of 2026-12-18 (in German: replace 256-bit curves with curves of at least 384 bits soon, as a precaution): "Insbesondere sollten elliptische Kurven mit einer Schlüssellänge von 256 Bit vorsorglich durch Kurven mit einer Schlüssellänge von mindestens 384 Bit zeitnah abgelöst werden." Checked 2026-12-28, <https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/KI-Modelle_Kryptografie_261215.html>. BSI, the same update (in German: the attacks described are probably not practical in their present form, even for attackers with very large resources): "Die beschriebenen Angriffe sind in ihrer jetzigen Form auch für sehr ressourcenstarke Angreifer voraussichtlich nicht praktisch durchführbar." Checked 2026-12-28, <https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/KI-Modelle_Kryptografie_261215.html>. ANSSI, annex on communication protocols to its notice of 2026-12-18, IPsec key exchange (in French: ML-KEM together with one of the curves above 256 bits): "échange de clés multiple (RFC 9370) avec ML-KEM 768 ou ML-KEM 1024 et une des courbes de tailles > 256." Checked 2026-12-28, <https://cyber.gouv.fr/documents/872/ECC256_annexe.pdf>. CISA, NSA and the Office of the National Cyber Director, Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities (2026-12-02; it writes SI for Super Intelligence): "Our current assessment, in consultation with these technology companies, is that recent SI advances do not present an immediate and widespread threat to that cryptography." Checked 2026-12-28, <https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities>.
- `ffc-below-3072` (precaution): Finite-field Diffie-Hellman group below 3072 bits. NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), Table II, Diffie-Hellman key exchange (RFC 3526): "Minimum 3072-bit modulus for all classification levels" Checked 2026-12-28, <https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF>. BSI, Auswirkungen fortschrittlicher KI-Modelle auf Kryptografie, update of 2026-12-18 (in German: where a direct move to post-quantum cryptography is not possible soon, use longer keys with classical public-key methods): "Wenn ein direkter Umstieg auf quantensichere Kryptographie nicht zeitnah möglich ist, rät das BSI, die Schlüssellängen klassischer asymmetrischer kryptographischer Verfahren zu erhöhen." Checked 2026-12-28, <https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/KI-Modelle_Kryptografie_261215.html>.
- `rsa-below-3072` (precaution): RSA key below 3072 bits. NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), Table II, RSA for digital signatures: "Minimum 3072-bit modulus for all classification levels." Checked 2026-12-28, <https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF>. BSI, Auswirkungen fortschrittlicher KI-Modelle auf Kryptografie, update of 2026-12-18 (in German: where a direct move to post-quantum cryptography is not possible soon, use longer keys with classical public-key methods): "Wenn ein direkter Umstieg auf quantensichere Kryptographie nicht zeitnah möglich ist, rät das BSI, die Schlüssellängen klassischer asymmetrischer kryptographischer Verfahren zu erhöhen." Checked 2026-12-28, <https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/KI-Modelle_Kryptografie_261215.html>.

## What to change

Changes that remove what this report finds, from the change table `panos-changes` version 1.
Each is a suggestion to review, not a script to paste: a change that a peer
or client does not support cuts the connection it protects. Make changes in a
maintenance window, with console or out-of-band access.
In the commands, replace GATEWAY with the IKE gateway's name, PROFILE with the profile's name, KEYID with a name you choose for the key and SECRET with a secret you choose.

Enter the commands in configuration mode, check them with validate full, and commit after the last one: before that, nothing changes. They come from Palo Alto Networks' own documents and have not been tried on a firewall yet. In a list, set adds an entry and delete removes one. A change to a profile reaches every gateway, tunnel and service that uses the profile. If Panorama manages this firewall, change its template there instead.

### Post-quantum key exchange

#### 1. Add an ML-KEM key exchange to the tunnel (`ipsec-mlkem`)

Add ML-KEM-1024 as an additional key exchange (RFC 9370) after the classical one. ML-KEM-1024 is the highest of the three ML-KEM levels; ML-KEM-768, NIST's default, comes second for a peer that does not have it. The gateway uses the round only when it is enabled there too. PAN-OS falls back to a classical exchange with a peer that supports none of this, so the next report says Post-quantum optional, and a mandatory post-quantum preshared key closes that gap. The command show vpn ike-sa, outside configuration mode, shows what a tunnel really uses.

- **Applies to:** PAN-OS IKE gateway backup-line (lines 220–227; IKE crypto profile classical: lines 108–114; defaults 12.1)
- **Needs:** The peer supports IKEv2 additional key exchanges with ML-KEM-1024 (IANA transform 37) or ML-KEM-768 (36); a Palo Alto Networks peer needs PAN-OS 12.1 or later. An ML-KEM-1024 key is 1568 bytes, more than one packet holds on most networks, so IKEv2 fragmentation has to be on at both ends. The IPSec crypto profile can have such a round too, with one algorithm: both ends need the same one, or the rekey fails.

```
set network ike crypto-profiles ike-crypto-profiles PROFILE ake ake-1 [ ml-kem-1024 ml-kem-768 ]
set network ike gateway GATEWAY protocol ikev2 pq-kem enable yes
set network ike gateway GATEWAY protocol ikev2 ikev2-fragment enable yes
# if ake-1 has an older algorithm, such as kyber-768, delete it once both ends have ML-KEM:
# delete network ike crypto-profiles ike-crypto-profiles PROFILE ake ake-1 kyber-768
# if the profile has ake enabled no: set network ike crypto-profiles ike-crypto-profiles PROFILE ake enabled yes
```

- **Sources:** Palo Alto Networks, google-cloud-nsi-pqc, a lab for PAN-OS 12.1.2 and later, module 5 (its commands for an IPsec tunnel with ML-KEM and a post-quantum preshared key); Palo Alto Networks, Quantum Security Administration, Configure Post-Quantum IKEv2 VPNs with RFC 9242 and RFC 9370 Hybrid Keys; Palo Alto Networks, Quantum Security Administration, How RFC 9242 and RFC 9370 Resist Quantum Computing Threats; Palo Alto Networks, New Set Commands in PAN-OS 12.1, ike-crypto-profiles and ipsec-crypto-profiles (the first release with ml-kem-512, ml-kem-768 and ml-kem-1024); Cryptography Incident Review Group, Initial Assessment of Anthropic's Findings on Lattice Cryptography (2026-11-30); CERT-In Advisory CIAD-2026-0063, Suggested Algorithms for Migration, key establishment - ML-KEM-1024 (2026-12-04); NIST FIPS 203, section 8; NIST FIPS 203, table 3 (ML-KEM-1024: encapsulation key and ciphertext of 1568 bytes each).

#### 2. Require a post-quantum preshared key (`ipsec-ppk`)

Require an RFC 8784 post-quantum preshared key with at least 256 bits of entropy, besides the tunnel's own key or certificate. In mandatory mode the firewall refuses a peer without it, so nothing falls back to a classical exchange. It protects the keys of the IPsec traffic; it does not protect the initial IKE SA, which carries the peers' identities, and it does not make the authentication post-quantum. On PAN-OS 11.1, set it in the web interface: Network, Network Profiles, IKE Gateways, Advanced Options, IKEv2, PQ PPK.

- **Applies to:** PAN-OS IKE gateway backup-line (lines 220–227; IKE crypto profile classical: lines 108–114; defaults 12.1); PAN-OS IKE gateway certificates (lines 197–210; IKE crypto profile quantum: lines 88–99; defaults 12.1)
- **Needs:** The peer supports RFC 8784 and has the same KeyID and secret, both active. Negotiation mode preferred lets you try this first, but it falls back to a classical exchange, so change it to mandatory once both ends have the key. PAN-OS does not show the secret again later, so store it safely. Gateways for peers with changing addresses that share a local address must all have the same settings here.

```
set network ike gateway GATEWAY protocol ikev2 pq-ppk enabled yes
set network ike gateway GATEWAY protocol ikev2 pq-ppk negotiation-mode mandatory
set network ike gateway GATEWAY protocol ikev2 pq-ppk keys KEYID key SECRET
set network ike gateway GATEWAY protocol ikev2 pq-ppk keys KEYID enabled yes
# SECRET: at least 64 random hexadecimal characters (256 bits), the same on both peers
# KEYID: up to 31 characters, the same on both peers
```

- **Sources:** Palo Alto Networks, Quantum Security Administration, Best Practices for Resisting Post-Quantum Attacks; Palo Alto Networks, Quantum Security Administration, Configure Post-Quantum IKEv2 VPNs with RFC 8784 PPKs; Palo Alto Networks, New Set Commands in PAN-OS 11.2, network ike gateway; RFC 8784, Mixing Preshared Keys in IKEv2 for Post-quantum Security, section 6; RFC 8784, section 6.

### As a precaution

#### 3. Give certificates a longer key when you renew them (`certificate-longer-key`)

Create the key of the next certificate as ECDSA P-384, or as RSA with 3072 bits or more. The key of a CA certificate can only be changed by whoever runs the CA.

- **Applies to:** PAN-OS certificate gw.example.net (line 27)
- **Needs:** Whoever checks the certificate supports the new key: current browsers accept both kinds, while an older VPN peer may accept only RSA.
- **Sources:** CERT-In Advisory CIAD-2026-0063, Additional Measures for Website Operators, Hosting Providers and Certification Authorities (2026-12-04); NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), Table II, RSA for digital signatures.

### No change suggested

- **PAN-OS GlobalProtect gateway remote-users TLS 1.3**: a post-quantum key exchange is offered already, and PAN-OS has no documented setting that makes it the only one.
- **PAN-OS GlobalProtect portal remote-users TLS 1.3**: a post-quantum key exchange is offered already, and PAN-OS has no documented setting that makes it the only one.
- **PAN-OS IKE gateway shared-key**: a post-quantum key exchange is offered already, and PAN-OS has no documented setting that makes it the only one.
- **PAN-OS admin HTTPS TLS 1.3**: a post-quantum key exchange is offered already, and PAN-OS has no documented setting that makes it the only one.
- **PAN-OS admin SSH**: no sourced post-quantum change for this protocol on PAN-OS 12.1.8 in this version.
- **Authentication**: no change in this version; post-quantum authentication, with ML-DSA or SLH-DSA certificates, is the step after key exchange.

## Coverage

- **Device:** PAN-OS 12.1.8.
- **In the CBOM:** 10 protocols and 2 certificates.
- **Read:** `certificate`, `certificate-profile`, `ssl-tls-service-profile`, `deviceconfig system ssh`, `deviceconfig system ssl-tls-service-profile`, `global-protect global-protect-gateway`, `global-protect global-protect-portal`, `network ike crypto-profiles`, `network ike gateway` and `network tunnel ipsec`.
- **Not read:** no section this version knows to hold cryptography was
  skipped.

## What the report does not judge

- Symmetric ciphers and hashes, for quantum risk.
- What a peer actually negotiates: the CBOM records the configuration.
- Post-quantum algorithms other than ML-KEM, ML-DSA and SLH-DSA, such as pre-hash ML-DSA (HashML-DSA, FIPS 204), the stateful hash-based signatures LMS and XMSS (NIST SP 800-208), and composite signatures: this rule set does not count them, so they give a note or an unknown verdict.
- Whether a pre-shared key or a post-quantum preshared key is strong: the CBOM does not show keys.
- Compliance with a framework such as CNSA 2.0 or NIST IR 8547.
- Quantum risk: that is the pqc rule set.
- Keys and groups whose size the CBOM does not record: without a size, the size rules cannot apply.
- IKEv1 tunnels whose mode the CBOM does not record, as in one made by an earlier version of cbom-netscan: they are listed for IKEv1 only.
- Cipher suites the CBOM does not list, such as TLS 1.2 suites that a firewall's configuration does not record.
- IKEv1 aggressive mode with certificates, IPsec without encryption (null, or AH alone) or without integrity, RC4 in TLS and SSH, and Blowfish and CAST-128 in SSH, which are weak too but not in this version of the rules.
- Shorter keys: those are in the classical rule set.
- Keys whose length the CBOM does not record, such as RSA host keys of SSH, the group an SSH server picks in diffie-hellman-group-exchange, and TLS groups that the firmware chooses by itself.
- The key that signed a certificate, unless the certificate of that key is in the CBOM too.
- DSA keys of 2048 bits or more, symmetric ciphers and hash functions.

## Could not assess

Nothing: every component was read.
