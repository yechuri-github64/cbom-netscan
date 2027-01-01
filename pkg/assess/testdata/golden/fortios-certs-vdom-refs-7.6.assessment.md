# Cryptographic assessment: fortios-certs-vdom-refs-7.6.cdx.json

| | |
|---|---|
| CBOM | fortios-certs-vdom-refs-7.6.cdx.json |
| CBOM SHA-256 | `eca0ea84450bbc0cceb84995d58883dff15bcc71dcca173c04ad69273336f101` |
| CBOM serial number | urn:uuid:648cf863-6a76-5708-b021-fc8f6bfefb77 |
| CBOM made | 2026-10-11T00:00:00Z by cbom-netscan test |
| Device | FortiOS 7.6.7 build 3704 on FGVMH6, multi-VDOM |
| Rule set `pqc` | version 7 (2027-01-01), SHA-256 `a2331892c785334ad285bb4f8eb57106ff938646ad9fbbfdb64ef0d62bda13f9` |
| Rule set `classical` | version 6 (2027-01-01), SHA-256 `3729204904249909902fd36e9d2e1b9b7b8593b8b57a33f6155e0c55b1556cf3` |
| Rule set `precaution` | version 1 (2026-12-28), SHA-256 `d686db049597cef4132e704fec5aeba6c7c359699c9fd73a05291c3cd2501cf2` |
| Change table `fortios-changes` | version 6 (2027-01-01), SHA-256 `3ac74d8a5d72804f726f4ff475f4c9d437648e05b1191b38557356637d6c02cf` |
| Fact table `fortios-facts` | version 1 (2026-12-26), SHA-256 `fb6415800b8fa37bdc6f912cc8fe2ea6406fdef1de2c7a98c24999af8ffcd299` |
| Tool | cbom-netscan test |

## How to read it

- **The report describes the configuration** recorded in the CBOM, not what a
  peer negotiates. Each finding gives the configuration lines behind it.
- **It is not a compliance verdict.** It applies the rules listed below, each
  citing its source, and nothing more. A component that no rule matches is
  not thereby strong.
- **Treat it as confidential**, like the CBOM: it lists weak spots.

## Post-quantum key exchange and authentication (`pqc` version 7)

For each protocol, whether a future quantum computer could break its key exchange, which decides whether traffic recorded today stays confidential, and its authentication, which matters only from that day on. Only ML-KEM, ML-DSA and SLH-DSA, the post-quantum algorithms of FIPS 203, 204 and 205, count. An IPsec tunnel that can send its traffic without encryption is named as such, because no key exchange protects that traffic.

**3 of 7 protocols can use post-quantum key exchange; none requires it.**

| Protocol | Key exchange | Verdict | NIST category | Authentication | Config lines |
|---|---|---|---|---|---|
| FortiOS SSL VPN TLS 1.3 (vdom branch) | ECP-521, ECP-384, ML-KEM-768, ML-KEM-1024, SecP384r1MLKEM1024, SecP256r1MLKEM768, X25519MLKEM768, X448, FFDHE-4096, FFDHE-6144, FFDHE-8192 | Post-quantum optional (note 1) | 3 if chosen | Classical: Ed25519 (FortiOS certificate local Fortinet_SSL_ED25519 (global)) | 285–286; defaults (7.6) |
| FortiOS SSL VPN TLS 1.3 (vdom root) | ECP-521, ECP-384, ML-KEM-768, ML-KEM-1024, SecP384r1MLKEM1024, SecP256r1MLKEM768, X25519MLKEM768, X448, FFDHE-4096, FFDHE-6144, FFDHE-8192 | Post-quantum optional (note 1) | 3 if chosen | Classical: ECDSA-P256, ECDSA-SHA384, ECDSA-P384 (FortiOS certificate local Fortinet_SSL_ECDSA256 (global)) | 235; defaults (7.6) |
| FortiOS admin HTTPS TLS 1.3 | At least X25519MLKEM768, and classical groups (no setting chooses them) | Post-quantum optional (note 2) | 3 if chosen | Unknown: the certificate "Fortinet_GUI_Server", a firmware default, is not in the backup (note 3) | defaults (7.6) |
| FortiOS IPsec phase1-interface root-sig (vdom root) | ECP-521 | Classical only | — | Classical. This device: Classical: RSA-2048, ECDSA-SHA384, ECDSA-P384 (FortiOS certificate local Fortinet_Factory (global)). Peer: Unknown: the peer's certificate is not in the configuration | 226–230; defaults (7.6) |
| FortiOS SSL VPN TLS 1.2 (vdom root) | ECP-521, ECP-384, X448, FFDHE-4096, FFDHE-6144, FFDHE-8192 | Classical only | — | Classical: ECDSA-P256, ECDSA-SHA384, ECDSA-P384 (FortiOS certificate local Fortinet_SSL_ECDSA256 (global)) | 235; defaults (7.6) |
| FortiOS admin HTTPS TLS 1.2 | Not recorded; classical before TLS 1.3 | Classical only | — | Unknown: the certificate "Fortinet_GUI_Server", a firmware default, is not in the backup (note 3) | defaults (7.6) |
| FortiOS admin SSH | diffie-hellman-group14-sha256, diffie-hellman-group16-sha512, diffie-hellman-group18-sha512, diffie-hellman-group-exchange-sha256, curve25519-sha256@libssh.org, ecdh-sha2-nistp256, ecdh-sha2-nistp384, ecdh-sha2-nistp521 | Classical only | — | Classical: ssh-ed25519, ecdsa-sha2-nistp256 | 16; defaults (7.6) |

A NIST category with "if chosen" is that of the post-quantum options a peer may or may not pick; only Post-quantum and Hybrid promise their category.

Notes:

1. An option uses ML-KEM without a classical exchange. This is not a weakness of ML-KEM: the Cryptography Incident Review Group found the reported attack far short of the current NIST standards. It encourages hybrids and agile systems.
2. Firmware fact `admin-https-tls-pq-optional`: Admin HTTPS negotiates the hybrid group X25519MLKEM768 automatically with clients that support it, and still accepts clients that do not; no setting chooses the groups.
3. The configuration names a certificate that is not in the backup, so its key is not known and the verdict rests on the other certificates, if there are any: Classical when one of them is classical, otherwise Unknown. A FortiGate generates its default certificates, such as Fortinet_GUI_Server and Fortinet_SSL, the first time it boots. To see the key, go to System > Certificates on the device and double-click the certificate to view its Certificate Details; if the page is hidden, enable Certificates under System > Feature Visibility.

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
- Note `mlkem-alone`: Cryptography Incident Review Group, Initial Assessment of Anthropic's Findings on Lattice Cryptography (2026-11-30): "At present, the reported attack falls far short of compromising the current NIST standards, and delaying the transition would prolong reliance on existing systems that can be broken with far fewer quantum resources than this new attack requires." Checked 2026-12-06, <https://cirg.org/statements/1/>. Cryptography Incident Review Group, Initial Assessment of Anthropic's Findings on Lattice Cryptography (2026-11-30): "We also encourage hybrids that combine schemes based on different mathematical foundations, and we recommend designing agile systems so that individual schemes can be replaced quickly if the need arises." Checked 2026-12-06, <https://cirg.org/statements/1/>.
- Firmware fact `admin-https-tls-pq-optional` (`fortios-facts` version 1): Fortinet, FortiOS 7.6 New Features, Enhanced HTTPS management security with post-quantum TLS algorithms 7.6.5: "There is no option in CLI to specify TLS group(s) for admin GUI connection, but PQC groups should automatically be used as long as the client supports it." Checked 2026-12-17, <https://docs.fortinet.com/document/fortigate/7.6.0/new-features/980825/enhanced-https-management-security-with-post-quantum-tls-algorithms-7-6-5>. Fortinet, FortiOS 7.6.5 Release Notes, New features or enhancements: "FortiGate expands HTTPS management interface capabilities by supporting quantum-resistant TLS algorithms, including hybrid key exchange and PQC certificates." Checked 2026-12-17, <https://docs.fortinet.com/document/fortigate/7.6.5/fortios-release-notes/743723/new-features-or-enhancements>. Fortinet, FortiOS 7.6 New Features, Enhanced HTTPS management security with post-quantum TLS algorithms 7.6.5: "This ensures secure administrative access while maintaining compatibility with non-PQC-capable clients, and strengthens long-term cryptographic resilience while preserving existing administrative workflows." Checked 2026-12-17, <https://docs.fortinet.com/document/fortigate/7.6.0/new-features/980825/enhanced-https-management-security-with-post-quantum-tls-algorithms-7-6-5>. Fortinet, FortiOS 7.6.8 Administration Guide, HTTPS management and post-quantum TLS algorithms: "It supports key exchanges like X25519MLKEM768 and ML-DSA-65-based server authentication, provided the client also supports these mechanisms." Checked 2026-12-17, <https://docs.fortinet.com/document/fortigate/7.6.8/administration-guide/980825>. Fortinet, FortiOS 8.0.1 Administration Guide, HTTPS management and post-quantum TLS algorithms: "Backward compatibility with classical algorithms ensures seamless interoperability, and no manual configuration is required." Checked 2026-12-17, <https://docs.fortinet.com/document/fortigate/8.0.1/administration-guide/980825/https-management-and-post-quantum-tls-algorithms>. Fortinet, FortiOS 8.0.3 Administration Guide, HTTPS management and post-quantum TLS algorithms: "HTTPS management sessions negotiate hybrid post-quantum cryptographic (PQC) algorithms automatically when the client also supports them. Backward compatibility with classical algorithms is preserved. No manual configuration is required." Checked 2026-12-26, <https://docs.fortinet.com/document/fortigate/8.0.3/administration-guide/980825/https-management-and-post-quantum-tls-algorithms>.
- Note `cert-not-in-backup`: Fortinet, FortiOS 7.6.3 Administration Guide, Regenerate default certificates: "The FortiGate includes default certificates that are generated the first time that the FortiGate is booted up." Checked 2026-12-17, <https://docs.fortinet.com/document/fortigate/7.6.3/administration-guide/663527/regenerate-default-certificates>. Fortinet, FortiOS 7.6.3 Administration Guide, Using the default certificate for HTTPS administrative access: "In FortiOS, go to System > Certificates and double-click Fortinet_GUI_Server to view the Certificate Details." Checked 2026-12-17, <https://docs.fortinet.com/document/fortigate/7.6.3/administration-guide/499047/using-the-default-certificate-for-https-administrative-access>. Fortinet, FortiOS 7.6.3 Administration Guide, Certificates: "The certificates feature is hidden by default in FortiOS. In the GUI, go to System > Feature Visibility and enable Certificates." Checked 2026-12-17, <https://docs.fortinet.com/document/fortigate/7.6.3/administration-guide/430005/certificates>.

## Classical weaknesses (`classical` version 6)

IPsec traffic without encryption, and algorithms and protocol versions that a cited source disallows or deprecates for classical, not quantum, reasons: encryption without an integrity check, TLS 1.0 and 1.1, DTLS 1.0, IKEv1 and its aggressive mode, RC4, DES, 3DES, Blowfish, CAST-128, finite-field Diffie-Hellman groups and RSA or DSA keys below 2048 bits, elliptic curves below 224 bits, MD5 and SHA-1. Each finding names the rule and its source. A component that no rule matches is not thereby strong.

**2 of the 22 rules match (2 `disallowed`), in 2 findings.**

| Rule | Status | Found | Where | Line | Source |
|---|---|---|---|---|---|
| `dsa-below-2048` | disallowed | DSA-1024 | vpn certificate local/Fortinet_SSL_DSA1024/certificate (global) | 83 | NIST SP 800-131A Rev. 2, §3, Table 2 |
| `sha1-signature` | disallowed | DSA-SHA1 | vpn certificate local/Fortinet_SSL_DSA1024/certificate (global) | 83 | NIST SP 800-131A Rev. 2, §9, Table 8 (SHA-1, digital signature generation) |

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
| `ec-below-384` | precaution | FortiOS admin SSH: curve25519-sha256@libssh.org, ecdh-sha2-nistp256, ssh-ed25519, ecdsa-sha2-nistp256 | system ssh-config/ssh-hsk-algo | 16 | NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), §1 |
| `ec-below-384` | precaution | FortiOS admin SSH: curve25519-sha256@libssh.org, ecdh-sha2-nistp256, ssh-ed25519, ecdsa-sha2-nistp256 | firmware defaults (7.6) | — | NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), §1 |
| `ec-below-384` | precaution | FortiOS certificate local Fortinet_SSL_ECDSA256 (global): ECDSA-P256 | vpn certificate local/Fortinet_SSL_ECDSA256/certificate (global) | 48 | NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), §1 |
| `ec-below-384` | precaution | FortiOS certificate local Fortinet_SSL_ECDSA256 (global): ECDSA-P256 | vpn certificate local/Fortinet_SSL_ECDSA256/range (vdom root) | 188 | NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), §1 |
| `ec-below-384` | precaution | FortiOS certificate local Fortinet_SSL_ECDSA256 (global): ECDSA-P256 | vpn certificate local/Fortinet_SSL_ECDSA256/range (vdom branch) | 248 | NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), §1 |
| `ec-below-384` | precaution | FortiOS certificate local Fortinet_SSL_ED25519 (global): Ed25519 | vpn certificate local/Fortinet_SSL_ED25519/certificate (global) | 67 | NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), §1 |
| `ec-below-384` | precaution | FortiOS certificate local Fortinet_SSL_ED25519 (global): Ed25519 | vpn certificate local/Fortinet_SSL_ED25519/range (vdom root) | 194 | NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), §1 |
| `ec-below-384` | precaution | FortiOS certificate local Fortinet_SSL_ED25519 (global): Ed25519 | vpn certificate local/Fortinet_SSL_ED25519/range (vdom branch) | 254 | NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), §1 |
| `ffc-below-3072` | precaution | FortiOS admin SSH: diffie-hellman-group14-sha256 | firmware defaults (7.6) | — | NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), Table II, Diffie-Hellman key exchange (RFC 3526) |
| `rsa-below-3072` | precaution | FortiOS certificate local Fortinet_Factory (global): RSA-2048 | vpn certificate local/Fortinet_Factory/certificate (global) | 25 | NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), Table II, RSA for digital signatures |
| `rsa-below-3072` | precaution | FortiOS certificate local Fortinet_Factory (global): RSA-2048 | vpn certificate local/Fortinet_Factory/range (vdom root) | 182 | NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), Table II, RSA for digital signatures |
| `rsa-below-3072` | precaution | FortiOS certificate local Fortinet_Factory (global): RSA-2048 | vpn certificate local/Fortinet_Factory/range (vdom branch) | 242 | NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), Table II, RSA for digital signatures |

Statuses: **precaution**: No practical attack on these keys is public. Security agencies advise longer ones as a precaution, until post-quantum cryptography takes over.

### Rules and sources (`precaution` version 1, 2026-12-28)

- `ec-below-384` (precaution): Elliptic curve below 384 bits. NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), §1: "Record which algorithms each system uses for key establishment, signatures, and certificates, particularly checking for algorithms not approved in CNSA 2.0 or CNSA 1.0 (e.g., DSA, elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA, deprecated Diffie-Hellman groups, pairing-based cryptography)." Checked 2026-12-28, <https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF>. CERT-In Advisory CIAD-2026-0063, Additional Measures for Website Operators, Hosting Providers and Certification Authorities (2026-12-04): "Migrate ECDSA P-256 website and server keys to ECDSA P-384 or higher." Checked 2026-12-28, <https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES02&VLCODE=CIAD-2026-0063>. CERT-In Advisory CIAD-2026-0063, the same section: "Enable P-384 for TLS key exchange as an interim measure, where hybrid post-quantum key exchange cannot yet be deployed." Checked 2026-12-28, <https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES02&VLCODE=CIAD-2026-0063>. BSI, Auswirkungen fortschrittlicher KI-Modelle auf Kryptografie, update of 2026-12-18 (in German: replace 256-bit curves with curves of at least 384 bits soon, as a precaution): "Insbesondere sollten elliptische Kurven mit einer Schlüssellänge von 256 Bit vorsorglich durch Kurven mit einer Schlüssellänge von mindestens 384 Bit zeitnah abgelöst werden." Checked 2026-12-28, <https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/KI-Modelle_Kryptografie_261215.html>. BSI, the same update (in German: the attacks described are probably not practical in their present form, even for attackers with very large resources): "Die beschriebenen Angriffe sind in ihrer jetzigen Form auch für sehr ressourcenstarke Angreifer voraussichtlich nicht praktisch durchführbar." Checked 2026-12-28, <https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/KI-Modelle_Kryptografie_261215.html>. ANSSI, annex on communication protocols to its notice of 2026-12-18, IPsec key exchange (in French: ML-KEM together with one of the curves above 256 bits): "échange de clés multiple (RFC 9370) avec ML-KEM 768 ou ML-KEM 1024 et une des courbes de tailles > 256." Checked 2026-12-28, <https://cyber.gouv.fr/documents/872/ECC256_annexe.pdf>. CISA, NSA and the Office of the National Cyber Director, Joint Statement on Recent Advances in Cryptographic and Cybersecurity Capabilities (2026-12-02; it writes SI for Super Intelligence): "Our current assessment, in consultation with these technology companies, is that recent SI advances do not present an immediate and widespread threat to that cryptography." Checked 2026-12-28, <https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities>.
- `ffc-below-3072` (precaution): Finite-field Diffie-Hellman group below 3072 bits. NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), Table II, Diffie-Hellman key exchange (RFC 3526): "Minimum 3072-bit modulus for all classification levels" Checked 2026-12-28, <https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF>. BSI, Auswirkungen fortschrittlicher KI-Modelle auf Kryptografie, update of 2026-12-18 (in German: where a direct move to post-quantum cryptography is not possible soon, use longer keys with classical public-key methods): "Wenn ein direkter Umstieg auf quantensichere Kryptographie nicht zeitnah möglich ist, rät das BSI, die Schlüssellängen klassischer asymmetrischer kryptographischer Verfahren zu erhöhen." Checked 2026-12-28, <https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/KI-Modelle_Kryptografie_261215.html>.
- `rsa-below-3072` (precaution): RSA key below 3072 bits. NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), Table II, RSA for digital signatures: "Minimum 3072-bit modulus for all classification levels." Checked 2026-12-28, <https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF>. BSI, Auswirkungen fortschrittlicher KI-Modelle auf Kryptografie, update of 2026-12-18 (in German: where a direct move to post-quantum cryptography is not possible soon, use longer keys with classical public-key methods): "Wenn ein direkter Umstieg auf quantensichere Kryptographie nicht zeitnah möglich ist, rät das BSI, die Schlüssellängen klassischer asymmetrischer kryptographischer Verfahren zu erhöhen." Checked 2026-12-28, <https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/KI-Modelle_Kryptografie_261215.html>.

## What to change

Changes that remove what this report finds, from the change table `fortios-changes` version 6.
Each is a suggestion to review, not a script to paste: a change that a peer
or client does not support cuts the connection it protects. Make changes in a
maintenance window, with console or out-of-band access.
In the commands, replace TUNNEL with the tunnel's name.

### Post-quantum key exchange

#### 1. Require an ML-KEM-1024 additional key exchange (`ipsec-mlkem-addke`)

Add ML-KEM-1024 as a required additional key exchange (RFC 9370) after the classical one, so the tunnel is hybrid. Listing only ML-KEM-1024 in addke1, without NONE, makes the round required. ML-KEM-1024 is the highest of the three ML-KEM levels. If the peer does not have it, use ML-KEM-768, NIST's default, on both ends: the tunnel is hybrid with it too.

- **Applies to:** FortiOS IPsec phase1-interface root-sig (vdom root) (lines 226–230; defaults 7.6)
- **Needs:** The peer supports IKEv2 additional key exchanges with ML-KEM-1024 (IANA transform 37) or ML-KEM-768 (36); a FortiGate peer needs FortiOS 7.6.1 or later. An ML-KEM-1024 key is 1568 bytes, more than one packet holds on most networks, so keep IKE fragmentation enabled on both ends, as it is by default in FortiOS. Change both ends together, one tunnel first.

```
config vpn ipsec phase1-interface
    edit TUNNEL
        set addke1 ml-kem-1024
    next
end
# if the peer does not have ML-KEM-1024: set addke1 ml-kem-768
# for a policy-based tunnel: config vpn ipsec phase1
```

- **Sources:** Fortinet, FortiOS 7.6 New Features, Enhancing security with Post-Quantum Cryptography for IPsec key exchange 7.6.1; Cryptography Incident Review Group, Initial Assessment of Anthropic's Findings on Lattice Cryptography (2026-11-30); CERT-In Advisory CIAD-2026-0063, Suggested Algorithms for Migration, key establishment - ML-KEM-1024 (2026-12-04); NIST FIPS 203, section 8; NIST FIPS 203, table 3 (ML-KEM-1024: encapsulation key and ciphertext of 1568 bytes each); Fortinet, FortiOS 7.6.1 CLI Reference, config vpn ipsec phase1-interface, fragmentation (default enable; the same in 7.6.6, 7.6.9 and 8.0.0 to 8.0.3) and fragmentation-mtu (default 1200); Fortinet, FortiOS 7.6.1 CLI Reference, config vpn ipsec phase1-interface, addke1 (value 37 is ML-KEM-1024 and 36 ML-KEM-768, numeric up to 7.6.6); Fortinet, FortiOS 7.6.7 CLI Reference, config vpn ipsec phase1-interface, addke1 (values ml-kem-1024 and ml-kem-768 from 7.6.7); Fortinet, FortiOS 8.0.0 CLI Reference, config vpn ipsec phase1-interface, addke1 (values ml-kem-1024 and ml-kem-768; the 8.0.1 CLI Reference address serves this 8.0.0 page); Fortinet, FortiOS 8.0.3 CLI Reference (PDF), config vpn ipsec phase1-interface, addke1 (values ml-kem-1024 and ml-kem-768; the same in the 8.0.1 and 8.0.2 PDFs).

#### 2. Offer only hybrid groups on the SSL VPN (`sslvpn-hybrid-groups-only`)

Once every client supports them, offer only the hybrid groups, so that no client falls back to a classical exchange that an attacker could record and break later.

- **Applies to:** FortiOS SSL VPN TLS 1.3 (vdom branch) (lines 285–286; defaults 7.6); FortiOS SSL VPN TLS 1.3 (vdom root) (line 235; defaults 7.6)
- **Needs:** Every SSL VPN client supports one of these groups; clients that do not can no longer connect.

```
config vpn ssl settings
    set tls-groups X25519-MLKEM768 P-256-MLKEM768 P-384-MLKEM1024
end
```

- **Sources:** Fortinet, FortiOS 7.6.5 CLI Reference, config vpn ssl settings, tls-groups (the default list includes P-384-MLKEM1024, P-256-MLKEM768 and X25519-MLKEM768); RFC 10024, Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3, abstract.

#### 3. Allow only TLS 1.3 on the SSL VPN (`sslvpn-tls-1.3-only`)

TLS 1.2 has no post-quantum key exchange: the hybrid groups are defined for TLS 1.3 only. Once every client supports TLS 1.3, allow only it.

- **Applies to:** FortiOS SSL VPN TLS 1.2 (vdom root) (line 235; defaults 7.6)
- **Needs:** Every SSL VPN client supports TLS 1.3; clients that do not can no longer connect.

```
config vpn ssl settings
    set ssl-min-proto-ver tls1-3
end
```

- **Sources:** RFC 10024, abstract; Fortinet, FortiOS 7.6.5 CLI Reference, config vpn ssl settings, ssl-min-proto-ver (options tls1-0 to tls1-3).

#### 4. Allow only TLS 1.3 for admin HTTPS (`admin-https-tls-1.3-only`)

TLS 1.2 has no post-quantum key exchange: the hybrid groups are defined for TLS 1.3 only. Once the browsers used for administration support TLS 1.3, allow only it.

- **Applies to:** FortiOS admin HTTPS TLS 1.2 (defaults 7.6)
- **Needs:** The browsers and tools used for administration support TLS 1.3. Keep another way in, such as the console, while you change it.

```
config system global
    set admin-https-ssl-versions tlsv1-3
end
```

- **Sources:** RFC 10024, abstract; Fortinet, FortiOS 7.6.7 CLI Reference, config system global, admin-https-ssl-versions (options tlsv1-1 to tlsv1-3).

### As a precaution

#### 5. Offer only longer keys for admin SSH (`admin-ssh-longer-keys`)

Offer SSH clients only the longer algorithms. The commands replace the whole lists, so leave out what you had removed on purpose. FortiOS 7.0 and 7.2 have no setting for the host-key algorithms. Where there is one, RSA stays in the list for clients without ECDSA; a backup does not say how long that key is.

- **Applies to:** FortiOS admin SSH (line 16; defaults 7.6)
- **Needs:** The SSH clients and the tools that log in, such as backup scripts, support these algorithms. One that remembers another host key of this device asks about the new one, or refuses it, until it is accepted. Keep another way in, such as the console, while you change it.

```
config system ssh-config
    set ssh-kex-algo ecdh-sha2-nistp384 ecdh-sha2-nistp521 diffie-hellman-group16-sha512 diffie-hellman-group18-sha512
    set ssh-hsk-algo ecdsa-sha2-nistp384 ecdsa-sha2-nistp521 rsa-sha2-256 rsa-sha2-512
end
```

- **Sources:** NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), Table II, ECDH key exchange (the same text for ECDSA signatures); Fortinet, FortiOS 7.2.8 CLI Reference, config system global, ssh-kex-algo (also in 7.0.14, 7.0.19 and 7.2.14; no ssh-hsk-algo in any of them); Fortinet, FortiOS 7.4.4 CLI Reference, config system ssh-config, ssh-kex-algo (the same options in 7.4.14, 7.6.0 and 7.6.9; 8.0.0 adds mlkem768x25519-sha256); Fortinet, FortiOS 7.4.4 CLI Reference, config system ssh-config, ssh-hsk-algo (the same options in 7.6.9 and 8.0.0).

#### 6. Give certificates a longer key when you renew them (`certificate-longer-key`)

Create the key of the next certificate as ECDSA P-384, or as RSA with 3072 bits or more. Where a service or a tunnel uses a certificate that came with the device, such as Fortinet_Factory, give it one of your own. The key of a CA certificate can only be changed by whoever runs the CA.

- **Applies to:** FortiOS certificate local Fortinet_Factory (global) (lines 25–242); FortiOS certificate local Fortinet_SSL_ECDSA256 (global) (lines 48–248); FortiOS certificate local Fortinet_SSL_ED25519 (global) (lines 67–254)
- **Needs:** Whoever checks the certificate supports the new key: current browsers accept both kinds, while an older VPN peer may accept only RSA.
- **Sources:** CERT-In Advisory CIAD-2026-0063, Additional Measures for Website Operators, Hosting Providers and Certification Authorities (2026-12-04); NSA, Immediate Actions to Push Toward Post-Quantum (PP-26-4956, December 2026), Table II, RSA for digital signatures.

### No change suggested

- **FortiOS admin HTTPS TLS 1.3**: the firmware chooses the groups: it offers post-quantum ones and still accepts classical clients, and no setting makes post-quantum required.
- **FortiOS admin SSH**: no sourced post-quantum change for this protocol on FortiOS 7.6.7 in this version.
- **FortiOS certificate local Fortinet_SSL_DSA1024 (global)**: finding dsa-below-2048: built in, and not set for any tunnel or service in this report.
- **FortiOS certificate local Fortinet_SSL_DSA1024 (global)**: finding sha1-signature: built in, and not set for any tunnel or service in this report.
- **Authentication**: no change in this version; post-quantum authentication, with ML-DSA or SLH-DSA certificates, is the step after key exchange.

## Coverage

- **Device:** FortiOS 7.6.7 build 3704 on FGVMH6, multi-VDOM.
- **In the CBOM:** 7 protocols and 7 certificates.
- **Read:** `system global`, `system ssh-config`, `vpn certificate ca`, `vpn certificate local`, `vpn ipsec phase1-interface` and `vpn ssl settings`.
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
- IKEv1 tunnels whose mode or authentication the CBOM does not record, as in one made by an earlier version of cbom-netscan: they are listed for IKEv1 only.
- Cipher suites the CBOM does not list, such as TLS 1.2 suites that a firewall's configuration does not record.
- Shorter keys: those are in the classical rule set.
- Keys whose length the CBOM does not record, such as RSA host keys of SSH, the group an SSH server picks in diffie-hellman-group-exchange, and TLS groups that the firmware chooses by itself.
- The key that signed a certificate, unless the certificate of that key is in the CBOM too.
- DSA keys of 2048 bits or more, symmetric ciphers and hash functions.

## Could not assess

Nothing: every component was read.
