# PAN-OS offline config → CycloneDX 1.6 CBOM: parser research (cbom-netscan)

Compiled 2026-12-30 (IST). Targets PAN-OS 10.2, 11.1, 11.2, 12.1 and 12.2. Every PAN-OS claim cites a document of Palo Alto Networks. Text in double quotes is verbatim. Items labelled **KB** come from the Palo Alto Networks knowledge base. Items labelled **OBS** are not documented: they were seen in configuration files that are public on the internet (about 200 files of releases 6.1 to 12.1, read for this purpose and not kept). Items labelled **3rd-party** are not sources of Palo Alto Networks. A default is only given where a document states it. Anything a document does not state is marked *unknown*.

No firewall was used for these notes. What a firewall would have to confirm is listed in §6; §2.4 has one report by others who used firewalls.

## 0. Sources and citation key

All pages were read in December 2026.

| Key | Document | URL |
|---|---|---|
| CLI-11.1 | PAN-OS 11.1 Configure CLI Command Hierarchy | https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start/cli-command-hierarchy/pan-os-11-1-configure-cli-command-hierarchy |
| CLI-11.2 | PAN-OS 11.2 Configure CLI Command Hierarchy | https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start/cli-command-hierarchy/pan-os-11-2-configure-cli-command-hierarchy |
| CLI-12.1 | PAN-OS 12.1 Configure CLI Command Hierarchy | https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start/cli-command-hierarchy/pan-os-12-1-configure-cli-command-hierarchy |
| CLI-12.2 | PAN-OS 12.2 Configure CLI Command Hierarchy | https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start/cli-command-hierarchy/pan-os-12-2-configure-cli-command-hierarchy |
| CLI-NEW-11.2 | New Set Commands, PAN-OS 11.2 | https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start/cli-changes/new-set-commands-11-2 |
| CLI-MODIFY | CLI Quick Start: Modify the Configuration | https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start/use-the-cli/modify-the-configuration |
| CLI-COMMIT | CLI Quick Start: Commit Configuration Changes | https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start/use-the-cli/commit-configuration-changes |
| SPEC | PaloAltoNetworks/pan-os-codegen, folder `specs`, commit ee44e33 (2026-10-19): the format that the vendor's own Terraform provider and Go SDK are generated from | https://github.com/PaloAltoNetworks/pan-os-codegen/tree/ee44e33cf576db65645123c4dc6eff6407e040ac/specs |
| LAB | PaloAltoNetworks/google-cloud-nsi-pqc, README, commit 6762a88 (2026-12-22): a VPN between two firewalls with ML-KEM and PPK, "PAN-OS 12.1.2+ (12.2.3+ for the IPsec VPN use case)" | https://github.com/PaloAltoNetworks/google-cloud-nsi-pqc/blob/6762a88f50e85cf2fc17807bf989f37f842ca791/README.md |
| EXPORT | Save and Export Firewall Configurations | https://docs.paloaltonetworks.com/ngfw/administration/firewall-administration/manage-configuration-backups/save-and-export-firewall-configurations |
| OPERATIONS | Web interface help 10.2, Device > Setup > Operations | https://docs.paloaltonetworks.com/pan-os/10-2/pan-os-web-interface-help/device/device-setup-operations |
| KB-MERGED | **KB** CLI Commands to View Panorama Pushed Configurations | https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA10g000000CmAYCA0 |
| OVERRIDE | XML API guide 10.2, Configuration (API): Override Configuration | https://docs.paloaltonetworks.com/pan-os/10-2/pan-os-panorama-api/pan-os-xml-api-request-types/configuration-api/override-configuration |
| UPGRADE-TESTS | PaloAltoNetworks/pan-os-upgrade-assurance, commit 65489b7: answers of a firewall in the tests of the vendor's own library | https://github.com/PaloAltoNetworks/pan-os-upgrade-assurance/blob/65489b7ee9b7093646c2b74e224dd60622e73c92/tests/test_firewall_proxy.py |
| MASTER-KEY | Configure a Master Key | https://docs.paloaltonetworks.com/ngfw/administration/certificate-management/master-key-encryption/configure-master-key |
| KB-LIST | **KB** How to Add/Delete Users from Ignore User List | https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA10g000000ClZBCA0 |
| KB-SSH | **KB** How to fix Weak Ciphers and Keys on the Management Interface for SSH Access | https://knowledgebase.paloaltonetworks.com/kcsArticleDetail?id=kA10g000000PN5b |
| GW-GENERAL | Web interface help 11.1, IKE Gateway General Tab | https://docs.paloaltonetworks.com/ngfw/help/11-1/network/network-network-profiles/network-network-profiles-ike-gateways/ike-gateway-general-tab |
| GW-11.1 | Web interface help 11.1, IKE Gateway Advanced Options Tab | https://docs.paloaltonetworks.com/ngfw/help/11-1/network/network-network-profiles/network-network-profiles-ike-gateways/ike-gateway-advanced-options-tab |
| GW-11.2 | The same, 11.2 | https://docs.paloaltonetworks.com/ngfw/help/11-2/network/network-network-profiles/network-network-profiles-ike-gateways/ike-gateway-advanced-options-tab |
| GW-12.1 | The same, 12.1 | https://docs.paloaltonetworks.com/ngfw/help/12-1/network/network-network-profiles/network-network-profiles-ike-gateways/ike-gateway-advanced-options-tab |
| GW-12.2 | The same, 12.2 | https://docs.paloaltonetworks.com/ngfw/help/12-2/network/network-network-profiles/network-network-profiles-ike-gateways/ike-gateway-advanced-options-tab |
| GW-SETUP | Set Up an IKE Gateway | https://docs.paloaltonetworks.com/network-security/ipsec-vpn/administration/set-up-site-to-site-vpn/set-up-an-ike-gateway |
| IKE-HELP | Web interface help 12.1, IKE Crypto profiles | https://docs.paloaltonetworks.com/ngfw/help/12-1/network/network-network-profiles/network-network-profiles-ike-crypto |
| IKE-DEFINE | Define IKE Crypto Profiles | https://docs.paloaltonetworks.com/network-security/ipsec-vpn/administration/set-up-site-to-site-vpn/define-cryptographic-profiles/define-ike-crypto-profiles |
| IPSEC-HELP | Web interface help 11.2, IPSec Crypto profiles | https://docs.paloaltonetworks.com/ngfw/help/11-2/network/network-network-profiles/network-network-profiles-ipsec-crypto |
| IPSEC-DEFINE | Define IPSec Crypto Profiles | https://docs.paloaltonetworks.com/network-security/ipsec-vpn/administration/set-up-site-to-site-vpn/define-cryptographic-profiles/define-ipsec-crypto-profiles |
| PROFILES | Define Cryptographic Profiles | https://docs.paloaltonetworks.com/network-security/ipsec-vpn/administration/set-up-site-to-site-vpn/define-cryptographic-profiles |
| PQ-8784 | Configure Post-Quantum IKEv2 VPNs with RFC 8784 PPKs | https://docs.paloaltonetworks.com/network-security/quantum-security/administration/configure-quantum-resistant-ikev2-vpns/configure-post-quantum-ikev2-vpns |
| PQ-9370 | Configure Post-Quantum IKEv2 VPNs with RFC 9242 and RFC 9370 Hybrid Keys | https://docs.paloaltonetworks.com/network-security/quantum-security/administration/configure-quantum-resistant-ikev2-vpns/configure-post-quantum-ikev2-vpns-with-rfc-9242-and-rfc-9370-hybrid-keys |
| PQ-HOW | How RFC 9242 and RFC 9370 Resist Quantum Computing Threats | https://docs.paloaltonetworks.com/network-security/quantum-security/administration/quantum-security-concepts/how-rfc-9242-and-rfc-9370-resist-quantum-computing-threats |
| PQ-BEST | Best Practices for Resisting Post-Quantum Attacks | https://docs.paloaltonetworks.com/network-security/quantum-security/administration/quantum-security-concepts/best-practices-for-resisting-post-quantum-attacks |
| PQ-REMEDY | How Site-to-Site Tunnel PQC Remediation Works | https://docs.paloaltonetworks.com/network-security/quantum-security/administration/quantum-safe-security/how-site-to-site-tunnel-pqc-remediation-works |
| RN-11.2 | Release notes 11.2, Changes to Default Behavior | https://docs.paloaltonetworks.com/pan-os/11-2/pan-os-release-notes/changes-to-default-behavior/changes-to-default-behavior-in-pan-os-11-2 |
| RN-11.2-NET | Release notes 11.2, Networking Features | https://docs.paloaltonetworks.com/pan-os/11-2/pan-os-release-notes/features-introduced-in-pan-os/networking-features |
| RN-11.1-CERT | Release notes 11.1, Certificate Management Features | https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-release-notes/features-introduced-in-pan-os/certificate-management-features |
| RN-12.1-CERT | Release notes 12.1, Certificate Management Features | https://docs.paloaltonetworks.com/ngfw/release-notes/12-1/features-introduced-in-pan-os/certificate-management-features |
| NF-11.0 | New features 11.0, TLSv1.3 Support for Management Access | https://docs.paloaltonetworks.com/pan-os/11-0/pan-os-new-features/management-features/tlsv13-support-for-administrative-access |
| NF-12.2 | New features 12.2 | https://docs.paloaltonetworks.com/ngfw/new-features/by-version/panos/12-2 |
| NF-PANORAMA | Panorama new features 12.1 | https://docs.paloaltonetworks.com/panorama/new-features/by-version/panorama/12-1 |
| TLS-GUIDE | Configure an SSL/TLS Service Profile | https://docs.paloaltonetworks.com/ngfw/administration/certificate-management/configure-ssl-tls-service-profile |
| TLS-HELP-10.1 | Web interface help 10.1, SSL/TLS Service Profile | https://docs.paloaltonetworks.com/pan-os/10-1/pan-os-web-interface-help/device/device-certificate-management-ssltls-service-profile |
| TLS-HELP-12.1 | The same, 12.1 | https://docs.paloaltonetworks.com/ngfw/help/12-1/device/device-certificate-management-ssltls-service-profile |
| MGMT-HELP | Web interface help 11.2, Device > Setup > Management | https://docs.paloaltonetworks.com/ngfw/help/11-2/device/device-setup-management |
| MGMT-CERT | Replace the Certificate for Inbound Management Traffic (10.2) | https://docs.paloaltonetworks.com/pan-os/10-2/pan-os-admin/certificate-management/replace-the-certificate-for-inbound-management-traffic |
| PORTAL | Configure Authentication Portal | https://docs.paloaltonetworks.com/ngfw/administration/user-id/map-ip-addresses-to-users/map-ip-addresses-to-usernames-using-captive-portal/configure-captive-portal |
| PORTAL-HELP-12.1 | Web interface help 12.1, Authentication Portal Settings | https://docs.paloaltonetworks.com/ngfw/help/12-1/user-identification/device-user-identification-captive-portal-settings |
| PORTAL-HELP-12.2 | The same, 12.2 | https://docs.paloaltonetworks.com/ngfw/help/12-2/user-identification/device-user-identification-captive-portal-settings |
| GP-CERT | GlobalProtect: Deploy Server Certificates | https://docs.paloaltonetworks.com/globalprotect/administration/get-started/enable-ssl-between-globalprotect-components/deploy-server-certificates-to-the-globalprotect-components |
| SSH | Refresh SSH Keys and Configure Key Options for Management Interface Connection | https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start/get-started-with-the-cli/refresh-ssh-keys-mgt-port-connection |
| SUITES-IKE-10.2 | PAN-OS 10.2 IKE and Web Certificate Cipher Suites | https://docs.paloaltonetworks.com/compatibility-matrix/reference/supported-cipher-suites/cipher-suites-supported-in-pan-os-10-2/cipher-suites-supported-in-pan-os-10-2-ike-web-certs |
| SUITES-IKE-11.1 | The same, 11.1 | https://docs.paloaltonetworks.com/compatibility-matrix/reference/supported-cipher-suites/cipher-suites-supported-in-pan-os-11-1/cipher-suites-supported-in-pan-os-11-1-ike-web-certs |
| SUITES-IKE-11.2 | The same, 11.2 | https://docs.paloaltonetworks.com/compatibility-matrix/reference/supported-cipher-suites/cipher-suites-supported-in-pan-os-11-2/cipher-suites-supported-in-pan-os-11-2-ike-web-certs |
| SUITES-IKE-12.1 | The same, 12.1 | https://docs.paloaltonetworks.com/compatibility-matrix/reference/supported-cipher-suites/cipher-suites-supported-in-pan-os-12-1/cipher-suites-supported-in-pan-os-12-1-ike-web-certs |
| SUITES-IKE-12.2 | The same, 12.2 | https://docs.paloaltonetworks.com/compatibility-matrix/reference/supported-cipher-suites/cipher-suites-supported-in-pan-os-12-2/cipher-suites-supported-in-pan-os-12-2-ike-web-certs |
| SUITES-IPSEC-10.2 | PAN-OS 10.2 IPSec Cipher Suites | https://docs.paloaltonetworks.com/compatibility-matrix/reference/supported-cipher-suites/cipher-suites-supported-in-pan-os-10-2/cipher-suites-supported-in-pan-os-10-2-ipsec |
| SUITES-IPSEC-11.1 | The same, 11.1 | https://docs.paloaltonetworks.com/compatibility-matrix/reference/supported-cipher-suites/cipher-suites-supported-in-pan-os-11-1/cipher-suites-supported-in-pan-os-11-1-ipsec |
| SUITES-IPSEC-11.2 | The same, 11.2 | https://docs.paloaltonetworks.com/compatibility-matrix/reference/supported-cipher-suites/cipher-suites-supported-in-pan-os-11-2/cipher-suites-supported-in-pan-os-11-2-ipsec |
| SUITES-IPSEC-12.1 | The same, 12.1 | https://docs.paloaltonetworks.com/compatibility-matrix/reference/supported-cipher-suites/cipher-suites-supported-in-pan-os-12-1/cipher-suites-supported-in-pan-os-12-1-ipsec |
| SUITES-IPSEC-12.2 | The same, 12.2 | https://docs.paloaltonetworks.com/compatibility-matrix/reference/supported-cipher-suites/cipher-suites-supported-in-pan-os-12-2/cipher-suites-supported-in-pan-os-12-2-ipsec |
| CIPHERS-9.1 | Cipher Suites Supported in PAN-OS 9.1: Administrative Sessions | https://docs.paloaltonetworks.com/compatibility-matrix/reference/supported-cipher-suites/cipher-suites-supported-in-pan-os-9-1/cipher-suites-supported-in-pan-os-9-1-admin-sessions |
| CIPHERS-10.1 | The same, 10.1 | https://docs.paloaltonetworks.com/compatibility-matrix/reference/supported-cipher-suites/cipher-suites-supported-in-pan-os-10-1/cipher-suites-supported-in-pan-os-10-1-admin-sessions |
| CIPHERS-10.2 | The same, 10.2 | https://docs.paloaltonetworks.com/compatibility-matrix/reference/supported-cipher-suites/cipher-suites-supported-in-pan-os-10-2/cipher-suites-supported-in-pan-os-10-2-admin-sessions |
| CIPHERS-11.0 | The same, 11.0 | https://docs.paloaltonetworks.com/compatibility-matrix/reference/supported-cipher-suites/cipher-suites-supported-in-pan-os-11-0/cipher-suites-supported-in-pan-os-11-0-admin-sessions |
| CIPHERS-11.1 | The same, 11.1 | https://docs.paloaltonetworks.com/compatibility-matrix/reference/supported-cipher-suites/cipher-suites-supported-in-pan-os-11-1/cipher-suites-supported-in-pan-os-11-1-admin-sessions |
| CIPHERS-11.2 | The same, 11.2 | https://docs.paloaltonetworks.com/compatibility-matrix/reference/supported-cipher-suites/cipher-suites-supported-in-pan-os-11-2/cipher-suites-supported-in-pan-os-11-2-admin-sessions |
| CIPHERS-12.1 | The same, 12.1 | https://docs.paloaltonetworks.com/compatibility-matrix/reference/supported-cipher-suites/cipher-suites-supported-in-pan-os-12-1/cipher-suites-supported-in-pan-os-12-1-admin-sessions |
| CIPHERS-12.2 | The same, 12.2 | https://docs.paloaltonetworks.com/compatibility-matrix/reference/supported-cipher-suites/cipher-suites-supported-in-pan-os-12-2/cipher-suites-supported-in-pan-os-12-2-admin-sessions |

There is no command hierarchy for 10.2 and older, and none for 11.0. CLI-11.1 and CLI-11.2 give the firewall's own commands (`set network ike …`). CLI-12.1 and CLI-12.2 give those of Panorama (`set template <name> config network ike …`); the firewall's own command is what stands after `config`, with `vsys <name>` in front of the settings of a virtual system. For a list, a hierarchy prints no options (`encryption [ <encryption1> <encryption2>... ]`); the notes take those from the other documents.

---

## 1. File format

| Item | Source |
|---|---|
| "Export named configuration snapshot—Export the current running configuration, a named candidate configuration snapshot, or a previously imported configuration (candidate or running). The firewall exports the configuration as an XML file with the Name you specify." | EXPORT |
| "Export device state—Export the firewall state information as a bundle. Besides the running configuration, the state information includes device group and template settings pushed from Panorama." So an exported configuration lacks what Panorama pushes | EXPORT |
| `show config merged` is there "To view templates pushed from Panorama, along with the local running config on the firewall". Its output, like that of the other `show config` commands of the article, is "displayed in XML format" | KB-MERGED |
| An element that a template of Panorama set has the attribute `src="tpl"`, and `ptpl` with the name of the template. The API guide shows `src` where it says "Use action=override to override a setting that was pushed to a firewall from a template."; the vendor's tests have an answer of a firewall with both (`<update-schedule ptpl="lab" src="tpl">`). No public file has either | OVERRIDE, UPGRADE-TESTS; **OBS** |
| `deviceconfig system` says what manages the firewall: `panorama` has either `local-panorama` with `panorama-server` and `panorama-server-2`, or `cloud-service`. "Specify whether the firewall is managed by Panorama or by a Cloud Service."; the cloud service is Strata Cloud Manager: "Select the port used for firewall and Strata Cloud Manager communication." | CLI-11.1, CLI-11.2, MGMT-HELP |
| Older files have `panorama-server` directly below `deviceconfig system`. Most files with `panorama` have an empty `local-panorama`: nothing manages these firewalls | **OBS** |
| What Strata Cloud Manager sets is not part of the local configuration: "Local configuration version snapshots represent the local firewall running configuration only — they do not include the SCM-pushed configuration." | MASTER-KEY |
| Outer element `<config version="11.2.0" urldb="paloaltonetworks" detail-version="11.2.7">`. `version` is the release family (`x.y.0` for every release of x.y); `detail-version` is the exact release, and most files before 10.1 have none | **OBS** |
| Answer of the XML API: `<response status="success"><result><config …>`; an error has `status="error"` | **OBS** |
| Below `<config>`: `mgt-config`, `shared`, and `devices/entry`, always named `localhost.localdomain`, with `network`, `deviceconfig` and `vsys/entry` | **OBS**; the elements are those of the command hierarchies |
| A table is a list of `<entry name="…">`, a list of values a list of `<member>`, a single value the text of its element. In a hierarchy, `[ <a> <b>… ]` is a list and `<a\|b>` a single value | CLI-11.1; **OBS** |
| The file of a Panorama server has `device-group`, `template` or `template-stack` below `devices/entry` | CLI-12.1; **OBS** |
| The file does not name the firewall's model or serial number, and does not say whether FIPS-CC mode is on | **OBS** |
| The built-in crypto profiles are part of the file (§2.2) | **OBS** |
| Names are short: "Enter a Name to identify the gateway (up to 31 characters)." No name in the public files is longer than 63 characters. The reader refuses a file with one of more than 255 | GW-GENERAL; **OBS** |

**A managed firewall.** When something manages the firewall and no element has the attribute `src="tpl"`, the file may lack settings. The extractor then assumes nothing about a service that names no profile, because the profile can come from there: its versions and algorithms are unknown, and the defaults of §3 are not used. A file with such an element counts as complete.

**Secrets.** "The master key is required to decrypt all the passwords and private keys within the configuration." (OPERATIONS). In the file, such a value starts with `-AQ==`, followed by base64 data (**OBS**; the form is not documented). The reader takes a value for encrypted when it is a hyphen, one byte in base64 with `==`, and at least 16 base64 characters. It takes asterisks for a masked value, a PEM header for a key in PEM form, and anything else for plaintext. Only this form is kept, never the value.

---

## 2. Settings that matter, and their options

Paths are those of the XML elements below `devices/entry` (or `shared`), which are the words of the CLI command.

### 2.1 IKE gateways: `network ike gateway <name>`

| Setting | Options | Source |
|---|---|---|
| `disabled` | yes, no | CLI-11.1 |
| `authentication pre-shared-key key` | secret | CLI-11.1 |
| `authentication certificate` | `local-certificate name`, `certificate-profile`, and settings that do not name algorithms | CLI-11.1 |
| `protocol version` | `ikev1`, `ikev2`, `ikev2-preferred` | CLI-11.1, CLI-11.2 |
| `protocol ikev1 exchange-mode` | `auto`, `main`, `aggressive` | CLI-11.1 |
| `protocol ikev1 ike-crypto-profile`, `protocol ikev2 ike-crypto-profile` | the name of a profile (§2.2) | CLI-11.1 |
| `protocol ikev2 pq-ppk` | `enabled`, `negotiation-mode` (`preferred`, `mandatory`), `keys <KeyID> key`, `keys <KeyID> enabled` (§2.3) | CLI-11.2, CLI-NEW-11.2 |
| `protocol ikev2 pq-kem` | `enable`, `block-vulnerable-cipher`; in 11.2 also `negotiation-mode` (`preferred`, `mandatory`) (§2.4) | CLI-11.2, CLI-12.1 |
| `protocol ikev2 pq-qkd` | keys from a QKD system; from 12.1. Not evaluated, a warning is given | CLI-12.1 |

- **IKEv2 preferred can fall back to IKEv1.** "IKEv2 preferred mode causes the gateway to negotiate for IKEv2 and that is what they will use if the peer also supports IKEv2; otherwise, the gateway falls back to IKEv1." (GW-GENERAL). The post-quantum settings need IKEv2: "the VPN must negotiate IKEv2 to use the post-quantum VPN features, so if the firewall falls back to IKEv1, those features are not available." (PQ-9370), and IKEv1 "does not support post-quantum VPNs." (PQ-BEST). So such a gateway is two protocol components, IKEv2 and an IKEv1 fallback.
- **IKEv2 fragmentation** (`protocol ikev2 ikev2-fragment enable`, from 11.2, CLI-11.2) is not evaluated, but goes with `pq-kem`: "IKEv2 Fragmentation should be enabled when using PQC KEMs as the key sizes and data payloads are larger." (PQ-9370).
- **Exchange mode auto accepts aggressive mode.** "When you set a firewall to use auto exchange mode, it can accept both main mode and aggressive mode negotiation requests; however, when possible, it will initiate exchanges in main mode." (GW-SETUP).
- **The 11.1 hierarchy has no `pq-ppk`**, although PAN-OS 11.1 has the feature: "PAN-OS 11.1 or later." (PQ-8784), and GW-11.1 documents the tab. CLI-NEW-11.2 lists the command as new in 11.2.

### 2.2 IKE crypto profiles: `network ike crypto-profiles ike-crypto-profiles <name>`

| Setting | Options | Source |
|---|---|---|
| `encryption` (list) | `des`, `3des`, `aes-128-cbc`, `aes-192-cbc`, `aes-256-cbc`, `aes-128-gcm`, `aes-256-gcm` | IKE-DEFINE; SPEC `objects/profiles/ike-crypto-profile.yaml` and SUITES-IKE-10.2 to SUITES-IKE-12.2, both without `des` |
| `hash` (list) | `md5`, `sha1`, `sha256`, `sha384`, `sha512`, `non-auth` | IKE-DEFINE; the same file of SPEC |
| `dh-group` (list) | `group1`, `group2`, `group5`, `group14`, `group15`, `group16`, `group19`, `group20`, `group21`; from 11.2 also the post-quantum names of §2.4 | IKE-DEFINE; the same file of SPEC; SUITES-IKE-10.2 to SUITES-IKE-12.2 |
| `ake ake-1` … `ake ake-7` (lists) | additional key exchange rounds, from 11.2 (§2.4) | CLI-11.2 |
| `ake enabled` | yes, no; from 11.2 | CLI-11.2, CLI-12.1 |

- **`des`** exists only in old releases: "PAN-OS 10.1.0 and earlier releases" (IKE-DEFINE). Three of the public files write `aes128` and `aes256` for the CBC ciphers (**OBS**); the extractor reads these, and `aes192` as well.
- **AES-GCM needs IKEv2**: "(requires IKEv2; DH Group should be set to group20)" for aes-256-gcm (IKE-HELP). An IKEv1 proposal therefore leaves it out.
- **Groups 15, 16 and 21 need IKEv2** in a phase 1: each is marked "(on IKEv2 only mode)", and they exist from "PAN-OS 10.2.0 and later releases" on (IKE-DEFINE). IKEv1 leaves them out too. IPsec profiles have them without that condition: "Beginning with PAN-OS 10.2.0 and later releases, group15, group16, and group21 Diffie-Hellman (DH) groups are supported." (IPSEC-DEFINE).
- **AES-GCM has no hash of its own**: "If you select an AES-GCM algorithm for encryption, you must select the Authentication setting non-auth or the commit will fail. The hash is automatically selected based on the DH Group selected. DH Group 19 and below uses sha256; DH Group 20 uses sha384." (IKE-DEFINE). It is the pseudorandom function. For group 21 it is *unknown*.
- **Several options are all offers**: "the peers negotiate the strongest supported group or algorithm to establish the tunnel." (IKE-DEFINE).
- **Built-in profiles.** "The firewall includes a default IKE Crypto profile and a default IPSec Crypto profile that are ready for use." (PROFILES). They are in the file (**OBS**): `default` (aes-128-cbc and 3des, sha1, group2), `Suite-B-GCM-128` and `Suite-B-GCM-256`. The extractor reads what the file says and assumes nothing about their content.

### 2.3 Postquantum preshared keys (RFC 8784): `protocol ikev2 pq-ppk`

| Fact | Source |
|---|---|
| "Enable Post-Quantum Pre-Shared Key (PPK) is disabled by default." | GW-11.1, GW-11.2, GW-12.1, GW-12.2 |
| "Preferred (default mode)—When the firewall negotiates with the peer, the firewall first attempts to negotiate using PQ PPKs. If the peer doesn't support RFC 8784, the firewall falls back to a classical key exchange for the connection." | PQ-8784 |
| "Mandatory—" and "If the responding peer doesn't support RFC 8784, the firewall aborts the connection." | PQ-8784 |
| "New PPKs are activated by default", so a key without `enabled` counts as active | GW-11.1, GW-11.2, GW-12.2 |
| "Both IKEv2 peers must have the same active Key IDs and associated pre-shared secrets to bring up the post-quantum VPN connection." | PQ-8784 |
| "Specify a unique PPK KeyID of up to 31 characters." It is the name of the entry. RFC 8784 sends it in clear, so it is no secret | PQ-8784 |

A preferred PPK is therefore recorded as optional and a mandatory one as required.

### 2.4 Additional key exchange rounds (RFC 9370): `ake` and `protocol ikev2 pq-kem`

| Release | Options of a round |
|---|---|
| 11.2 | the DH groups of §2.2, `kyber-512\|768\|1024`, `bike-L1\|L3\|L5`, `frodokem-640\|976\|1344-aes\|-shake`, `hqc-128\|192\|256`, `classic-mceliece-…`, `ntruprime-sntrup761` (CLI-11.2, SUITES-IKE-11.2, SUITES-IPSEC-11.2). **No ML-KEM**: these are the ciphers of "the NIST round 3 and round 4 cryptographic suites" (RN-11.2-NET) |
| 12.1, 12.2 | the same with fewer Classic McEliece sizes, `ml-kem-512\|768\|1024`, and `none` (CLI-12.1, CLI-12.2). "ML-KEM—512-bit, 768-bit, and 1024-bit keys" are in the lists of supported suites for IKE and IPsec (SUITES-IKE-12.1, SUITES-IPSEC-12.1, SUITES-IKE-12.2, SUITES-IPSEC-12.2), which no longer have Kyber |

The hierarchies print these options for the rounds of an IPsec profile. For those of an IKE profile, which are lists, the lists of supported suites name the same algorithms, and LAB has `ml-kem-768`, `ml-kem-1024` and `hqc-192` there.

Such a name can also stand in `dh-group`: in an IPsec profile the Kyber and other names in 11.2 (CLI-11.2) and ML-KEM from 12.1 (CLI-12.1); in an IKE profile, ML-KEM "either as the DH group or in one of the additional key exchange rounds" (PQ-REMEDY). For the names of 11.2 in the `dh-group` of an IKE profile there is no document; the extractor reads them there too.

| Fact | Source |
|---|---|
| Rounds are used only when the gateway has them switched on: "Select PQ KEM, and then Enable Post-Quantum Key Exchange. This option is disabled by default." | PQ-9370 |
| A profile can have the rounds listed and switched off with `ake enabled no`. Without the setting they are on: LAB never sets it, and its tunnel comes up with both rounds | CLI-12.1, LAB |
| Several algorithms in one round are a preference: "The PQC listed at the top is preferred and is selected if the VPN termination device on the other side of the tunnel supports it." | PQ-9370 |
| "RFC 9370 allows additional key exchange rounds to be skipped. For skipped rounds, they can be left blank or set to None." | PQ-9370 |
| "IKEv2 backward compatibility allows fallback if the peer can't support the RFCs." | PQ-HOW |
| An IPsec profile has one algorithm for each round, and both sides must have the same: "If there is a mismatch, the re-key operation fails." | PQ-9370 |
| Gateways for peers with changing addresses must agree when they have one local address: "Dynamic peer IKE gateways on the same local IP address must have the same IKE Crypto profile and Enable NAT Traversal and IKEv2 Fragmentation settings." For `pq-kem enable`: "Select (or deselect) this option for all dynamic peer IKE gateways on the same local IP address." | PQ-9370 |
| `block-vulnerable-cipher` does not refuse classical peers: "If this option is enabled, the firewall blocks all new IKEv2 peerings if it detects a vulnerable KEM is being used in the IKE Crypto profile." In LAB it refuses HQC at commit | PQ-9370, LAB |

**A round is optional.** The documents name the fallback and, from 12.1 on, no setting that forbids it. Every round of an IKE profile is therefore recorded with the option `none`, also when the profile does not list it. The one exception is `pq-kem negotiation-mode mandatory`, which only 11.2 has. Its default is *unknown*, so a gateway without it counts as optional. A tunnel that asks for quantum resistance in every case can use a mandatory PPK (§2.3).

**3rd-party**: https://github.com/nkean97/panw-ha-with-ipsec-tunnel-gcp/pull/1 (2026-12-11) reports a tunnel between firewalls with 12.2.3 that has two ML-KEM rounds in the IKE profile, one in the IPsec profile, and a mandatory PPK. Its script writes the settings as XML with the element names of §2.1 to §2.5, and `show vpn ike-sa` then named the PPK and both rounds. It adds that PAN-OS refuses `pq-kem` at commit without `ikev2-fragment`.

A round of an IPsec profile is no option but a requirement, because a mismatch fails. It is used only when a phase 1 can negotiate it, so with an IKEv1 phase 1 or one without `pq-kem` the phase 2 has none.

### 2.5 IPsec crypto profiles and tunnels

`network ike crypto-profiles ipsec-crypto-profiles <name>`:

| Setting | Options | Source |
|---|---|---|
| `esp encryption` (list) | `des`, `3des`, `aes-128-cbc`, `aes-192-cbc`, `aes-256-cbc`, `aes-128-ccm`, `aes-128-gcm`, `aes-256-gcm`, `null` ("null (no encryption)"). DES is for "PAN-OS 10.1.0 and earlier releases" | IPSEC-DEFINE, IPSEC-HELP; SPEC `objects/profiles/ipsec-crypto-profile.yaml` and SUITES-IPSEC-10.2 to SUITES-IPSEC-12.2, both without `des` |
| `esp authentication` (list) | `md5`, `sha1`, `sha256`, `sha384`, `sha512`; for ESP "you can also select none (no authentication)" | IPSEC-HELP, SUITES-IPSEC-11.1 |
| `ah authentication` (list) | `md5`, `sha1`, `sha256`, `sha384`, `sha512`. AH does not encrypt | the same file of SPEC |
| `dh-group` | one of `no-pfs`, the groups of §2.2, from 11.2 also the post-quantum names of §2.4 | CLI-11.1, CLI-12.1 |
| `ake ake-1` … `ake ake-7` | one algorithm each, from 11.2 (§2.4) | CLI-11.2 |

`network tunnel ipsec <name>`: `disabled`, `auto-key ike-gateway` (one gateway or several), `auto-key ipsec-crypto-profile` (CLI-11.1). With `no-pfs`, "the firewall reuses the current key for the IPSec security association (SA) negotiations." (IPSEC-HELP), so the phase 2 depends on the key exchange of its phase 1 alone. A tunnel with several gateways can use any of them: the verdict is that of the weakest.

`manual-key` and `global-protect-satellite` tunnels are not evaluated; a warning names them.

### 2.6 TLS: `shared ssl-tls-service-profile <name>` (also below a vsys)

| Setting | Options | Source |
|---|---|---|
| `protocol-settings min-version` | `tls1-0`, `tls1-1`, `tls1-2`; from 11.2 also `tls1-3` | CLI-11.1, CLI-11.2 |
| `protocol-settings max-version` | the same; up to 11.1 also `max`, "Max (the latest available version)" (TLS-HELP-10.1). From 11.2, `tls1-3` stands in its place, but PORTAL-HELP-12.1 still says "set the Max Version to Max", so `max` is read in every release | CLI-11.1, CLI-11.2 |
| `protocol-settings keyxchg-algo-rsa`, `-dhe`, `-ecdhe` | yes, no | CLI-11.1 |
| `protocol-settings enc-algo-…` | yes, no for `aes-128-cbc`, `aes-256-cbc`, `aes-128-gcm`, `aes-256-gcm`; `3des` and `rc4` only up to 11.1; `aes-chacha20-poly1305` from 11.2 | CLI-11.1, CLI-11.2 |
| `protocol-settings auth-algo-sha1`, `-sha256`, `-sha384` | yes, no | CLI-11.1 |
| `protocol-settings post-quantum-cryptography keyxchg-algo-…` | yes, no for each group: ML-KEM and Kyber alone, and hybrids with X25519, X448, P-256, P-384 or P-521; from 12.1. "PQC support is limited to TLSv1.3 connections." (TLS-HELP-12.1) | CLI-12.1 |
| `certificate` | the name of a certificate | CLI-11.1 |

Who uses a profile: `deviceconfig system ssl-tls-service-profile` (the web interface), `global-protect global-protect-portal <name> portal-config ssl-tls-service-profile`, `global-protect global-protect-gateway <name> ssl-tls-service-profile`, and `captive-portal ssl-tls-service-profile` (the Authentication Portal) (CLI-11.1). `url-admin-override`, DNS proxies and other users are listed as not inventoried, and so is the IPsec tunnel of the GlobalProtect app, which "is secured using IKEv2 with ML-KEM" when both sides can (NF-PANORAMA).

**Which service has TLS 1.3 from which release:**

| Service | TLS 1.3 from | Source |
|---|---|---|
| Web interface | 11.0 with `tls-mode` (below), 11.1 with a service profile: "You can only use TLSv1.3-enabled SSL/TLS service profiles for administrative access and GlobalProtect® portals and gateways." | NF-11.0, RN-11.1-CERT |
| GlobalProtect portals and gateways | 11.1 | RN-11.1-CERT |
| Authentication Portal | 12.2: "Authentication Portal now supports TLSv1.3" ; before, without a profile, "TLS 1.2 only" | NF-12.2, PORTAL |

So `max` is TLS 1.2 up to 11.0, and TLS 1.3 from 11.1, but for the Authentication Portal only from 12.2. (TLS-HELP-10.1 already lists TLSv1.3 as an option, although RN-11.1-CERT introduces it with 11.1.0; the release notes count.) A profile that allows TLS 1.3 for a service without it does not give it TLS 1.3.

**Post-quantum key exchange for TLS:** "Starting in PAN-OS 12.1.2, you can enable post-quantum key exchange algorithms for TLSv1.3 sessions." (TLS-GUIDE). For GlobalProtect it needs "GlobalProtect 6.4.1 Innovation and PAN-OS 12.1.8 or later, and TLSv1.3 or later." (GP-CERT). For the Authentication Portal it needs TLS 1.3, which that has from 12.2. So one profile can give post-quantum groups to one service and not to another. It is an offer beside the classical groups: "The NGFW or Panorama ensures interoperability by automatically negotiating a supported classical algorithm if a web browser doesn't support PQC." (RN-12.1-CERT). What happens when ECDHE and DHE are both switched off and only post-quantum groups are on is *unknown*; the CBOM then says so.

**Cipher suites** "are automatically selected based on the protocol versions chosen. However, you can disable individual ciphers as needed." (TLS-GUIDE). Which ones a version has is not documented completely, so the suites are reported as unknown and only the algorithms that the file names are inventoried.

**No profile.** The web interface then "uses a predefined certificate" (MGMT-HELP), which is generated on the firewall: "You cannot view, modify, or delete the default certificate." (MGMT-CERT). It is not in the file. Up to 11.0 its TLS versions are 1.0 to 1.2, by the default of `tls-mode` (below): "allowing web management interface connections secured by either TLSv1.0, TLSv1.1, or TLSv1.2. This mode is the default configuration for PAN-OS 11.0 and maintains the functionality of previous releases." (NF-11.0). The lists of supported suites do not name TLS 1.0: "TLSv1.1 and TLSv1.2 cipher suites" (CIPHERS-10.1, CIPHERS-10.2); the CBOM follows NF-11.0, which speaks of the versions (§6). From 11.1 on they are not documented, and the CBOM has no version. The Authentication Portal "uses its local default certificate for SSL/TLS connections." (PORTAL-HELP-12.1, PORTAL-HELP-12.2).

**`deviceconfig system tls-mode`** exists in 11.0 and 11.1 only, for the web interface: `tlsv1.3-only`, `mixed-mode` ("TLSv1.0-TLSv1.3") and `exclude-tlsv1.3` (CLI-11.1, NF-11.0). "(Default) exclude_tlsv1.3 disables TLSv1.3 support" (NF-11.0). In that mode the service profile applies; in the other two, `deviceconfig system certificate` names the certificate. In 11.1, where a profile can allow TLS 1.3 itself, two things are *unknown*: the default, and which of the two applies when a mode with TLS 1.3 and a profile are both set, or when a manager may have set the profile (§1). In a file of another release the setting decides nothing.

### 2.7 SSH to the firewall: `deviceconfig system ssh`

`ssh mgmt server-profile` names the profile in use; `ssh profiles mgmt-profiles server-profiles <name>` has the lists `ciphers`, `kex` and `mac`, and `default-hostkey key-type` with one of `ECDSA` (256, 384, 521), `RSA` (2048, 3072, 4096) or `all` (CLI-11.1). A profile that `server-profile` does not name has no effect. SSH names the options of the three lists, such as `aes256-ctr`, `ecdh-sha2-nistp384` and `hmac-sha2-512`. For the algorithms that only the lists of supported ciphers below have, the extractor takes their usual SSH names.

| Fact | Source |
|---|---|
| "By default, SSH allows all supported ciphers for encryption of CLI management sessions." | SSH |
| "By default, the SSH server advertises all the key exchange algorithms to the SSH client." | SSH |
| "By default, the server advertises all of the MAC algorithms to the client." | SSH |
| "When you set one or more ciphers in an SSH service profile, the SSH server advertises only those ciphers while connecting" | SSH |
| "The firewall uses a default host key type of RSA 2048 unless you change it." | SSH |

Supported algorithms, that is, the defaults:

| | 10.1, 10.2 (CIPHERS-10.1, CIPHERS-10.2) | 11.0, 11.1, 11.2, 12.1, 12.2 (CIPHERS-11.0, CIPHERS-11.1, CIPHERS-11.2, CIPHERS-12.1, CIPHERS-12.2) |
|---|---|---|
| Encryption | AES-128/192/256-CTR, AES-128/256-GCM, ChaCha20-Poly1305 | the same |
| Key exchange | curve25519-sha256, diffie-hellman-group14-sha1, -group14-sha256, -group16-sha512, -group-exchange-sha256, ecdh-sha2-nistp256/384/521 | the same and diffie-hellman-group14-sha384 |
| MAC | UMAC-64, UMAC-128, HMAC-SHA1, HMAC-SHA2-256, HMAC-SHA2-512 | the same and HMAC-SHA2-384 |

For 10.0 there is no such list, so the defaults are unknown. No release up to 12.2 has a post-quantum key exchange for SSH.

SSH also has `aes128-cbc`, `aes192-cbc` and `aes256-cbc` as options of a profile. The lists from 10.1 on do not have them, so they are not among the defaults here (§6).

**Up to 9.1** there are no service profiles. `ssh ciphers mgmt`, `ssh mac mgmt`, `ssh kex mgmt` and `ssh default-hostkey mgmt key-type` choose the algorithms ("PAN-OS 8.0, 9.0 and 9.1", KB-SSH), and what 9.1 supports is another list, with 3DES, ARCFOUR, Blowfish, CAST-128, AES-CBC, HMAC-MD5 and diffie-hellman-group1-sha1 (CIPHERS-9.1). These settings are not read: a file that has them gets a warning, and its SSH algorithms and host key are unknown.

### 2.8 Certificates: `shared certificate <name>` (also below a vsys)

`public-key` is the certificate in PEM, `private-key` the encrypted key (**OBS**). `certificate-profile <name> CA <certificate>` lists the CAs that a gateway accepts for its peer (CLI-11.1). Certificates that Panorama pushes are not in an exported file (§1), so a name that is missing gets the reason that it can come from Panorama.

A setting of a virtual system names an entry of the same virtual system or a shared one. A gateway and the web interface belong to no virtual system, so they name a shared one, as they do in all the public files (**OBS**). What a file means that has the name only in a virtual system is *unknown* (§6).

---

## 3. Defaults

A default is used when the file leaves the setting out. The CBOM records it with its source.

| Setting | Default | Source |
|---|---|---|
| IKE gateway `protocol version` | IKEv1 before 11.2; IKEv2 from 11.2: "We have changed the default IKE protocol version support from IKEv1 to IKEv2. If you have not configured the IKE protocol version in the IKE gateway configuration, then PAN-OS supports the IKEv2 protocol version by default." | RN-11.2; SPEC `network/ike-gateway.yaml` (`ikev1`) |
| `protocol ikev1 exchange-mode` | `auto`: "In auto mode (default), the device can accept both main mode and aggressive mode negotiation requests" | GW-11.1; SPEC `network/ike-gateway.yaml` |
| `ike-crypto-profile` | `default`: "(Optional) Select an IKE Crypto Profile. Otherwise, the default profile is used." | PQ-8784; SPEC `network/ike-gateway.yaml` |
| `pq-ppk enabled`, `pq-kem enable` | no (§2.3, §2.4) | GW-11.1, GW-11.2, PQ-9370 |
| `pq-ppk negotiation-mode` | `preferred`: "This is the default Negotiation Mode." | GW-11.1, GW-11.2 |
| `pq-ppk keys <KeyID> enabled` | yes (§2.3) | GW-11.1 |
| IPsec tunnel `ipsec-crypto-profile` | `default` | SPEC `network/tunnels/ipsec.yaml` |
| IPsec crypto profile `dh-group` | `group2` | SPEC `objects/profiles/ipsec-crypto-profile.yaml` |
| TLS `min-version` | `tls1-0` | SPEC `objects/profiles/ssl-tls-service.yaml` |
| TLS `max-version` | up to 11.1 `max`. SPEC does not know `tls1-3`, which stands in its place from 11.2 on (§2.6), so for later releases the default is *unknown* | SPEC `objects/profiles/ssl-tls-service.yaml` |
| TLS `keyxchg-algo-rsa`, `-dhe`, `-ecdhe` | yes: "By default, RSA, DHE, and ECDHE are enabled." | TLS-GUIDE |
| Web interface `ssl-tls-service-profile` | none: "If you select none (default), the firewall or Panorama uses a predefined certificate." For the TLS versions see §2.6 | MGMT-HELP |
| Web interface `tls-mode` in 11.0 | `exclude-tlsv1.3` (§2.6) | NF-11.0 |
| `captive-portal enable-captive-portal` | yes: "Enable Authentication Portal (default is enabled)." | PORTAL |
| Authentication Portal without a profile | "PAN-OS 12.1 and earlier: TLS 1.2 only", "PAN-OS 12.2 and later: TLS 1.2 or TLS 1.3" | PORTAL |
| SSH algorithms and host key | §2.7 | SSH, CIPHERS-10.1 to CIPHERS-12.2 |

The default for the IKE version has one exception that a file does not show: RN-11.2 says that firewalls "running versions between 11.2.0 and 11.2.4 when they receive configurations from Panorama running version 11.2 or later versions" misread it.

---

## 4. Which release has which post-quantum feature

| Feature | From | Source |
|---|---|---|
| PPK for IKEv2 (RFC 8784) | 11.1 | PQ-8784 |
| Additional key exchange rounds (RFC 9370) with Kyber and other round 3 and 4 candidates | 11.2: "Post Quantum Hybrid Key Exchange VPN" | RN-11.2-NET |
| ML-KEM (FIPS 203) in the rounds and as `dh-group` | 12.1; LAB asks for 12.2.3 for its tunnel, and does not say why | SUITES-IKE-12.1, SUITES-IPSEC-12.1, CLI-12.1; not in SUITES-IKE-11.2, CLI-11.2 |
| Post-quantum groups in TLS service profiles, for the web interface | 12.1.2 | TLS-GUIDE, RN-12.1-CERT |
| The same for GlobalProtect | 12.1.8 | GP-CERT |
| The same for the Authentication Portal | 12.2 | NF-12.2 |
| ML-DSA and SLH-DSA certificates | 12.1.2, "for testing only while industry standards are under development" | RN-12.1-CERT |
| Post-quantum key exchange for SSH | none up to 12.2 | CIPHERS-12.2 |

**Kyber is not ML-KEM.** The draft versions of Kyber and ML-KEM as standardised in FIPS 203 do not work together. An 11.2 tunnel with Kyber rounds is therefore reported as using a post-quantum key exchange that is not a NIST standard.

The vendor's own check calls a tunnel compliant when "The IKE gateway uses IKEv2 or IKEv2 preferred, and its IKE crypto profile uses an ML-KEM key exchange, either as the DH group or in one of the additional key exchange rounds" (PQ-REMEDY), and says of itself: "The assessment evaluates the settings that the profiles offer, not the algorithms that the peers negotiate." cbom-netscan also reads offers, but tells apart what is only offered from what is required.

---

## 5. Changing a configuration in the CLI

What the commands of the change table rest on.

| Rule | Source |
|---|---|
| "To change the value of a setting, use a set command." "To delete an existing configuration setting, use a delete command." | CLI-MODIFY |
| "The change only takes effect on the device when you commit it." `validate full` checks a change without committing it | CLI-MODIFY, CLI-COMMIT |
| `set` with a list **adds** to it; `delete … <list> <value>` takes one value out, without brackets. So a weak algorithm is replaced by a `set` of the strong one and a `delete` of the weak one | KB-LIST |
| With one virtual system, the CLI leaves out `vsys <name>` | CLI-11.1 |
| After a change of an SSH profile: `set ssh service-restart mgmt` | SSH |

The commands of the change table were checked against the hierarchies, word by word, for every release that they name. They have not been run on a firewall.

---

## 6. Unknown, or to be confirmed on a firewall

- Whether the output of `show config merged` marks what a template set, as the XML API does, and whether it has what Strata Cloud Manager sets (§1).
- Whether 12.1 and 12.2 refuse a classical peer when no round lists `none` (§2.4). The documents describe a fallback, so the CBOM assumes one.
- The default of `pq-kem negotiation-mode` in 11.2.
- What 12.1 lacks for the tunnel of LAB, which asks for 12.2.3, although the lists of 12.1 have ML-KEM.
- What IKEv1 does with a profile whose groups all need IKEv2 (§2.2).
- The default of `max-version` from 11.2 on (§3).
- The hash that goes with AES-GCM and group 21, or with a post-quantum method as `dh-group`.
- TLS 1.3 with ECDHE and DHE switched off (§2.6).
- The TLS versions of the web interface without a service profile from 11.1 on, and whether it really accepts TLS 1.0 before that (§2.6).
- The suites that a profile with certain versions and algorithms offers.
- In 11.1, the default of `tls-mode`, and whether it or a service profile applies when both are set (§2.6).
- Whether SSH offers AES-CBC without a service profile (§2.7).
- What a gateway or the web interface means by a certificate or profile that only virtual systems have (§2.8). The CBOM takes it from the only virtual system that has the name, and from none when several have it.
- How the firewall marks FIPS-CC mode, which limits algorithms; the file does not say.
- The numbers (transform IDs) that PAN-OS 11.2 uses for Kyber, BIKE, HQC, FrodoKEM, Classic McEliece and sntrup761.
- The commands of the change table (§5).
- The encryption of secrets behind `-AQ==`.
