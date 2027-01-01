# Fleet summary: post-quantum key exchange

| | |
|---|---|
| CBOMs | 4 read, 1 not read |
| Rule set | `pqc` version 7 (2027-01-01), SHA-256 `a2331892c785334ad285bb4f8eb57106ff938646ad9fbbfdb64ef0d62bda13f9` |
| Fact table | `fortios-facts` version 1 (2026-12-26), SHA-256 `fb6415800b8fa37bdc6f912cc8fe2ea6406fdef1de2c7a98c24999af8ffcd299` |
| Tool | cbom-netscan test |

## How to read it

- **Each row is one protocol of one device** as its configuration records it, not what a peer negotiates. A phase 2 that always encrypts takes its phase 1's verdict, so a tunnel with several phase 2s appears once per phase 2 as well.
- **It is not a compliance verdict.** It applies the `pqc` rule set and nothing more. The report of each device (`cbom-netscan assess`) gives the key exchange options, the sources of the rules, and the classical findings.
- **A NIST category with "if chosen"** is that of the post-quantum options a peer may or may not pick; only Post-quantum and Hybrid promise their category.
- **Treat it as confidential**, like the CBOMs: it lists a fleet's weak spots.

**3 of 16 protocols can use post-quantum key exchange; 1 requires it.**

## Devices

| Device | Protocols | Classical only, unknown or without encryption | Status |
|---|---|---|---|
| cboms/fortios-certs-sslvpn-7.6.cdx.json | 7 | 4 | Read |
| cboms/fortios-ipsec-multivdom-7.6.cdx.json | 3 | 3 | Read |
| cboms/fortios-fgvm-multivdom-7.6.cdx.json | 6 | 6 | Read |
| cboms/broken.cdx.json | — | — | Not read: unexpected end of JSON input |
| cboms/sbom-not-cbom.cdx.json | 0 | — | No protocol in the CBOM |

## Totals

| Protocol | All | Post-quantum | Hybrid | Post-quantum, not NIST-standardised | Classical + post-quantum preshared key | Post-quantum optional | Classical only | Unknown | Encryption optional | Not encrypted |
|---|---|---|---|---|---|---|---|---|---|---|
| IPsec phase 1 (IKE) | 6 | 0 | 1 | 0 | 0 | 0 | 5 | 0 | 0 | 0 |
| IPsec phase 2 | 2 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 |
| TLS | 6 | 0 | 0 | 0 | 0 | 2 | 4 | 0 | 0 | 0 |
| SSH | 2 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 | 0 |
| **All** | **16** | **0** | **1** | **0** | **0** | **2** | **13** | **0** | **0** | **0** |

## Protocols, worst first

| Device | Protocol | Scope | Key exchange | NIST category | Notes | Authentication | Config lines |
|---|---|---|---|---|---|---|---|
| cboms/fortios-certs-sslvpn-7.6.cdx.json | FortiOS IPsec phase1-interface partner-sig | — | Classical only | — | — | Unknown (`cert-not-in-backup`) | 142–146; defaults (7.6) |
| cboms/fortios-certs-sslvpn-7.6.cdx.json | FortiOS SSL VPN TLS 1.2 | — | Classical only | — | — | Classical | 151–157 |
| cboms/fortios-certs-sslvpn-7.6.cdx.json | FortiOS admin HTTPS TLS 1.2 | — | Classical only | — | — | Unknown (`cert-not-in-backup`) | 7; defaults (7.6) |
| cboms/fortios-certs-sslvpn-7.6.cdx.json | FortiOS admin SSH | — | Classical only | — | — | Classical | defaults (7.6) |
| cboms/fortios-certs-sslvpn-7.6.cdx.json | FortiOS SSL VPN TLS 1.3 | — | Post-quantum optional | 3 if chosen | `mlkem-alone` | Classical | 151–157 |
| cboms/fortios-certs-sslvpn-7.6.cdx.json | FortiOS admin HTTPS TLS 1.3 | — | Post-quantum optional | 3 if chosen | `admin-https-tls-pq-optional` | Unknown (`cert-not-in-backup`) | 7; defaults (7.6) |
| cboms/fortios-certs-sslvpn-7.6.cdx.json | FortiOS IPsec phase1-interface dc-sig | — | Hybrid | 3 | `addke-responder` | Classical | 132–137; defaults (7.6) |
| cboms/fortios-ipsec-multivdom-7.6.cdx.json | FortiOS IPsec phase1-interface to-dc (vdom branch) | vdom branch | Classical only | — | — | Pre-shared key | 36–38; defaults (7.6) |
| cboms/fortios-ipsec-multivdom-7.6.cdx.json | FortiOS IPsec phase1-interface to-dc (vdom root) | vdom root | Classical only | — | — | Pre-shared key | 20–21; defaults (7.6) |
| cboms/fortios-ipsec-multivdom-7.6.cdx.json | FortiOS IPsec phase2-interface to-dc-p2 (vdom root) | vdom root | Classical only, from phase 1 FortiOS IPsec phase1-interface to-dc (vdom root) | — | — | Pre-shared key, from phase 1 | 28; defaults (7.6) |
| cboms/fortios-fgvm-multivdom-7.6.cdx.json | FortiOS IPsec phase1-interface test-vpn1 (vdom root) | vdom root | Classical only | — | — | Pre-shared key | 100–104; defaults (7.6) |
| cboms/fortios-fgvm-multivdom-7.6.cdx.json | FortiOS IPsec phase1-interface test-vpn2 (vdom testvdom) | vdom testvdom | Classical only | — | `ikev1-psk` | Pre-shared key | 136–137; defaults (7.6) |
| cboms/fortios-fgvm-multivdom-7.6.cdx.json | FortiOS IPsec phase2-interface test-vpn1-p2 (vdom root) | vdom root | Classical only, from phase 1 FortiOS IPsec phase1-interface test-vpn1 (vdom root) | — | — | Pre-shared key, from phase 1 | 112–113; defaults (7.6) |
| cboms/fortios-fgvm-multivdom-7.6.cdx.json | FortiOS admin HTTPS TLS 1.1 | — | Classical only | — | — | Unknown (`cert-not-in-backup`) | 13; defaults (7.6) |
| cboms/fortios-fgvm-multivdom-7.6.cdx.json | FortiOS admin HTTPS TLS 1.2 | — | Classical only | — | — | Unknown (`cert-not-in-backup`) | 13; defaults (7.6) |
| cboms/fortios-fgvm-multivdom-7.6.cdx.json | FortiOS admin SSH | — | Classical only | — | — | Classical | defaults (7.6) |

## What the verdicts mean

- **Post-quantum**: Every option a peer can choose includes a NIST-standardised post-quantum KEM, and at least one uses it without a classical exchange.
- **Hybrid**: Every option combines a classical exchange with a NIST-standardised post-quantum KEM.
- **Post-quantum, not NIST-standardised**: Every option includes a post-quantum KEM, but in at least one it is not a NIST standard, such as sntrup761 or FrodoKEM. Recorded traffic is protected only as far as that KEM holds, and a policy that requires NIST-standardised algorithms is not met.
- **Classical + post-quantum preshared key**: An IKEv2 tunnel requires an RFC 8784 post-quantum preshared key, which protects the IPsec traffic keys if it is strong, although its key exchange options are not all post-quantum.
- **Post-quantum optional**: Some options include a NIST-standardised post-quantum KEM and some do not, so a handshake can end up classical: with a peer that has no post-quantum support, or by the peers' choice among the options. Also when an RFC 8784 post-quantum preshared key is optional.
- **Classical only**: No option includes a NIST-standardised post-quantum KEM, and at least one has no post-quantum KEM at all. A post-quantum KEM that is not a NIST standard is named in a note.
- **Unknown**: The CBOM does not record which options a peer can choose, or an option is not recognised.
- **Encryption optional**: An IPsec tunnel with NULL encryption, which encrypts nothing, as one of its options. If the two ends settle on it, whoever can see the traffic can read it today, whatever the key exchange is.
- **Not encrypted**: An IPsec tunnel for which the CBOM lists no cipher but NULL encryption, which encrypts nothing, or that uses AH alone, which has no encryption. Whoever can see the traffic can read it today, whatever the key exchange is.

Notes:

- `mlkem-alone`: An option uses ML-KEM without a classical exchange. This is not a weakness of ML-KEM: the Cryptography Incident Review Group found the reported attack far short of the current NIST standards. It encourages hybrids and agile systems.
- `ikev1-psk`: In IKEv1 the pre-shared key is one of the inputs to the key derivation, so a strong key would keep the keys from a quantum computer. The CBOM cannot show the key's strength, and pre-shared keys are often passwords, so this is noted, not counted.
- `addke-responder`: As the initiator, the device requires the additional key exchange: RFC 9370 makes the peer choose one of the algorithms offered, and NONE is not among them. As the responder, whether it refuses a peer that offers no additional key exchange depends on the implementation, which the CBOM does not show.
- `cert-not-in-backup`: The configuration names a certificate that is not in the backup, so its key is not known and the verdict rests on the other certificates, if there are any: Classical when one of them is classical, otherwise Unknown. A FortiGate generates its default certificates, such as Fortinet_GUI_Server and Fortinet_SSL, the first time it boots. To see the key, go to System > Certificates on the device and double-click the certificate to view its Certificate Details; if the page is hidden, enable Certificates under System > Feature Visibility.

Firmware facts, for what a backup does not show:

- Firmware fact `admin-https-tls-pq-optional`: Admin HTTPS negotiates the hybrid group X25519MLKEM768 automatically with clients that support it, and still accepts clients that do not; no setting chooses the groups.

Authentication:

- **Post-quantum**: Every authentication key, and every certificate signature up to a self-signed certificate recorded in the CBOM, is a NIST-standardised post-quantum signature. For IKE this must hold in both directions, and a peer's own certificate is never in a configuration, so an IKE tunnel is not pq from one device's configuration.
- **Classical**: At least one authentication key or certificate signature is a classical public-key algorithm, such as RSA, ECDSA or EdDSA. For IKE, in either direction, including the key of a CA the peer's certificate can chain to.
- **Pre-shared key**: A pre-shared key: symmetric, so not broken by Shor's algorithm. Its strength depends on the key, which the CBOM does not show. For IKE, the peer uses a pre-shared key that the configuration records, and this device a pre-shared key or a post-quantum certificate chain (the peer's side is never post-quantum from one configuration).
- **Unknown**: No authentication is recorded, for example a certificate that is not in the backup; an algorithm is not recognised; a post-quantum certificate's chain is not recorded; or, for IKE, the peer's side is not known, as for a peer certificate, which is never in a configuration, or EAP.
