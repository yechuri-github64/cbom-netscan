# CBOM comparison: fw01-2026q4.cdx.json (old) and fw01-2027q1.cdx.json (new)

| | Old | New |
|---|---|---|
| CBOM | fw01-2026q4.cdx.json | fw01-2027q1.cdx.json |
| SHA-256 | — | — |
| Made | 2026-10-11T00:00:00Z by cbom-netscan test | 2026-10-11T00:00:00Z by cbom-netscan test |
| Components | 58 | 58 |
| Rule set | `pqc` version 1 (2026-12-06) | the same |
| Tool | cbom-netscan test | |

**Before:** 2 of 7 protocols can use post-quantum key exchange; 1 requires it. 1 is unknown.

**After:** 2 of 6 protocols can use post-quantum key exchange; 2 require it. 1 is unknown.

## Verdict changes (`pqc`)

| Protocol | Key exchange | Notes | Authentication |
|---|---|---|---|
| FortiOS IPsec phase1-interface partner-sig | Classical only → not in this CBOM | none → not in this CBOM | Unknown (no authentication is recorded, for example a certificate that is not in the backup) → not in this CBOM |
| FortiOS SSL VPN TLS 1.3 | Post-quantum optional, category 3 → Hybrid, category 3 | `mlkem-alone` → none | Classical |

## Added (1)

| Component | Type |
|---|---|
| ML-KEM-1024-extra | algorithm |

## Removed (1)

| Component | Type |
|---|---|
| FortiOS IPsec phase1-interface partner-sig | protocol |

## Changed (1)

| Component | Type | What changed |
|---|---|---|
| FortiOS SSL VPN TLS 1.3 | protocol | property cbom-netscan:kex:options: X25519MLKEM768 SecP384r1MLKEM1024 ML-KEM-768 X25519 ECP-384 FFDHE-4096 → X25519MLKEM768 SecP384r1MLKEM1024 |

## How to read it

- **Components are matched by bom-ref**, which cbom-netscan derives from a component's type and name since version 0.3.0, so a renamed component shows as removed and added.
- **Compared fields:** name, asset type, OID, primitive, parameter set, mode, NIST quantum level, protocol type and version, references and IKEv2 transforms (as sorted names), dependencies, a certificate's key, signature algorithm, subject, issuer, validity and format, related material's type, algorithm, size and state, and every property.
- **Not compared:** configuration line numbers, which move when unrelated lines change; the sources of firmware defaults; evidence; the order of references.
- **A protocol's result** counts as changed when its key exchange or authentication verdict, either NIST category, its notes, its PPK, the reason for an unknown verdict, or the phase 1 it takes its verdict from changes. `cbom-netscan assess` explains the verdicts for each CBOM.
- **Treat it as confidential**, like the CBOMs.
