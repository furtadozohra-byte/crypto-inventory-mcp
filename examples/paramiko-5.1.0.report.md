# Quantum-readiness encryption inventory: paramiko-5.1.0-py3-none-any

Scanned 42 files on 2026-12-01T16:11:18Z with crypto-inventory-mcp 0.1.0.
The tool reads code and never runs it. It finds encryption by name, so every finding needs a human check.

## Headline

- **Already weak today (quantum or not):** 42 places
- **At risk from future quantum computers:** 190 places
- **Hybrid (classic + quantum-safe together):** 8 places
- **Quantum-safe standard, on watch:** 22 places
- **Not significantly affected by quantum:** 75 places

## What was found

| Encryption | Rating | Places | Files | What to do |
|---|---|---|---|---|
| SHA-1 | Already weak today (quantum or not) | 19 | 5 | Plan to replace. Already retired or restricted for security use, quantum or not (see the source for each). |
| MD5 | Already weak today (quantum or not) | 14 | 4 | Plan to replace. Already retired or restricted for security use, quantum or not (see the source for each). |
| Triple DES (3DES) | Already weak today (quantum or not) | 9 | 2 | Plan to replace. Already retired or restricted for security use, quantum or not (see the source for each). |
| ECDSA (elliptic-curve signatures) | At risk from future quantum computers | 72 | 5 | Plan the move to a post-quantum standard. NIST deprecates these after 2030 and disallows them after 2035. |
| RSA | At risk from future quantum computers | 55 | 6 | Plan the move to a post-quantum standard. NIST deprecates these after 2030 and disallows them after 2035. |
| EdDSA (Ed25519 / Ed448) | At risk from future quantum computers | 26 | 5 | Plan the move to a post-quantum standard. NIST deprecates these after 2030 and disallows them after 2035. |
| ECDH / X25519 / X448 (elliptic-curve key exchange) | At risk from future quantum computers | 26 | 4 | Plan the move to a post-quantum standard. NIST deprecates these after 2030 and disallows them after 2035. |
| Diffie-Hellman (finite field) | At risk from future quantum computers | 11 | 4 | Plan the move to a post-quantum standard. NIST deprecates these after 2030 and disallows them after 2035. |
| Hybrid key exchange (X25519 or P-256 + ML-KEM) | Hybrid (classic + quantum-safe together) | 8 | 2 | Keep for now. NCSC sees hybrids as an interim step: they aim to stay secure even if one of the two implementations is flawed, at the cost of extra complexity. |
| ML-KEM (Kyber) | Quantum-safe standard, on watch | 22 | 2 | Keep. Approved NIST standard, no practical threat reported. Track research: papers published on 30 Nov 2026 lowered long-term confidence in the structured-lattice maths behind it. Design so it can be swapped. |
| SHA-2 (SHA-256/384/512) | Not significantly affected by quantum | 44 | 10 | Keep. NCSC: not significantly affected by quantum computers. For ciphers, use keys of at least 128 bits. |
| AES | Not significantly affected by quantum | 31 | 2 | Keep. NCSC: not significantly affected by quantum computers. For ciphers, use keys of at least 128 bits. |

## Human sign-off

A scan is a starting point, not a decision. Each line needs an owner to confirm it and decide what happens next.

| Encryption | Confirmed real use? | Owner | Decision | Date |
|---|---|---|---|---|
| SHA-1 |  |  |  |  |
| MD5 |  |  |  |  |
| Triple DES (3DES) |  |  |  |  |
| ECDSA (elliptic-curve signatures) |  |  |  |  |
| RSA |  |  |  |  |
| EdDSA (Ed25519 / Ed448) |  |  |  |  |
| ECDH / X25519 / X448 (elliptic-curve key exchange) |  |  |  |  |
| Diffie-Hellman (finite field) |  |  |  |  |
| Hybrid key exchange (X25519 or P-256 + ML-KEM) |  |  |  |  |
| ML-KEM (Kyber) |  |  |  |  |
| SHA-2 (SHA-256/384/512) |  |  |  |  |
| AES |  |  |  |  |

## Sources

- Theoretical papers on lattice cryptography published 30 Nov 2026, as reported by The Block: No practical threat to real-world key sizes, but the results lowered the authors' long-term confidence in structured lattices, the maths behind ML-KEM and ML-DSA. <https://www.theblock.co/news/ecosystems/2026-12-01-a-complete-nothingburger-anthropic-releases-lattice-cryptography-research-says-findings-pose-no-practical-threat-today-448218>
- FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), effective 14 Aug 2024: NIST's first post-quantum standards: ML-KEM for key establishment, ML-DSA and SLH-DSA for signatures. <https://www.govinfo.gov/content/pkg/FR-2024-08-14/html/2024-17956.htm>
- NCSC, Next steps in preparing for post-quantum cryptography: Symmetric cryptography and hash functions such as SHA-256 are not significantly affected by quantum computers; symmetric algorithms with at least 128-bit keys (such as AES) can continue to be used. Hybrid PQ/T schemes are recommended only as an interim measure. <https://www.ncsc.gov.uk/whitepaper/next-steps-preparing-for-post-quantum-cryptography>
- NCSC, Timelines for migration to post-quantum cryptography: By 2028: full discovery exercise and initial plan. By 2031: highest-priority migrations. By 2035: migration complete. <https://www.ncsc.gov.uk/guidance/pqc-migration-timelines>
- NIST SP 800-131A Rev. 2, Transitioning the Use of Cryptographic Algorithms and Key Lengths (Mar 2019): Three-key Triple DES (TDEA) encryption is disallowed after 2023. <https://doi.org/10.6028/NIST.SP.800-131Ar2>
- NIST IR 8547, Transition to Post-Quantum Cryptography Standards (final, 27 Oct 2026): Quantum-vulnerable public-key algorithms (RSA, ECDSA, EdDSA, DH, ECDH) are deprecated after 2030 and disallowed after 2035 under NIST standards. <https://csrc.nist.gov/pubs/ir/8547/final>
- NIST, Transitioning away from SHA-1 for all applications (15 Dec 2022): NIST will transition away from SHA-1 for all applications by 31 Dec 2030. <https://csrc.nist.gov/news/2022/nist-transitioning-away-from-sha-1-for-all-apps>
- RFC 6151, Updated Security Considerations for MD5 (Mar 2011): MD5 is no longer acceptable where collision resistance is required, such as digital signatures. <https://www.rfc-editor.org/rfc/rfc6151>
