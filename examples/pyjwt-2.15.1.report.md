# Quantum-readiness encryption inventory: pyjwt-2.15.1-py3-none-any

Scanned 12 files on 2026-12-01T16:11:18Z with crypto-inventory-mcp 0.1.0.
The tool reads code and never runs it. It finds encryption by name, so every finding needs a human check.

## Headline

- **At risk from future quantum computers:** 102 places
- **Not significantly affected by quantum:** 32 places

## What was found

| Encryption | Rating | Places | Files | What to do |
|---|---|---|---|---|
| EdDSA (Ed25519 / Ed448) | At risk from future quantum computers | 47 | 3 | Plan the move to a post-quantum standard. NIST deprecates these after 2030 and disallows them after 2035. |
| RSA | At risk from future quantum computers | 34 | 3 | Plan the move to a post-quantum standard. NIST deprecates these after 2030 and disallows them after 2035. |
| ECDSA (elliptic-curve signatures) | At risk from future quantum computers | 19 | 3 | Plan the move to a post-quantum standard. NIST deprecates these after 2030 and disallows them after 2035. |
| DSA | At risk from future quantum computers | 2 | 1 | Plan the move to a post-quantum standard. NIST deprecates these after 2030 and disallows them after 2035. |
| SHA-2 (SHA-256/384/512) | Not significantly affected by quantum | 32 | 1 | Keep. NCSC: not significantly affected by quantum computers. For ciphers, use keys of at least 128 bits. |

## Human sign-off

A scan is a starting point, not a decision. Each line needs an owner to confirm it and decide what happens next.

| Encryption | Confirmed real use? | Owner | Decision | Date |
|---|---|---|---|---|
| EdDSA (Ed25519 / Ed448) |  |  |  |  |
| RSA |  |  |  |  |
| ECDSA (elliptic-curve signatures) |  |  |  |  |
| DSA |  |  |  |  |
| SHA-2 (SHA-256/384/512) |  |  |  |  |

## Sources

- NCSC, Next steps in preparing for post-quantum cryptography: Symmetric cryptography and hash functions such as SHA-256 are not significantly affected by quantum computers; symmetric algorithms with at least 128-bit keys (such as AES) can continue to be used. Hybrid PQ/T schemes are recommended only as an interim measure. <https://www.ncsc.gov.uk/whitepaper/next-steps-preparing-for-post-quantum-cryptography>
- NCSC, Timelines for migration to post-quantum cryptography: By 2028: full discovery exercise and initial plan. By 2031: highest-priority migrations. By 2035: migration complete. <https://www.ncsc.gov.uk/guidance/pqc-migration-timelines>
- NIST IR 8547, Transition to Post-Quantum Cryptography Standards (final, 27 Oct 2026): Quantum-vulnerable public-key algorithms (RSA, ECDSA, EdDSA, DH, ECDH) are deprecated after 2030 and disallowed after 2035 under NIST standards. <https://csrc.nist.gov/pubs/ir/8547/final>
