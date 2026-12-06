# CBOM comparison: fw01-2026q4.cdx.json and fw01-2027q1.cdx.json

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

| Protocol | Key exchange | NIST category | Authentication |
|---|---|---|---|
| FortiOS IPsec phase1-interface partner-sig | Classical only → absent | — → absent | Unknown → absent |
| FortiOS SSL VPN TLS 1.3 | Post-quantum optional → Hybrid | 3 → 3 | Classical → Classical |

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
- **Configuration line numbers are not compared**: they move when unrelated lines change. Neither are the sources of firmware defaults.
- **The verdicts are those of the `pqc` rule set**; `cbom-netscan assess` explains them for each CBOM.
- **Treat it as confidential**, like the CBOMs.
