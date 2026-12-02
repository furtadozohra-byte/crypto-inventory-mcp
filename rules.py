"""Detection rules and risk ratings for the quantum-readiness encryption inventory.

Every rating points to a published source in SOURCES. Nothing here is a guess:
if a rating cannot be tied to a source, it is not in this file.
"""
import re

# ---------------------------------------------------------------------------
# Sources (checked 1 Dec 2026)
# ---------------------------------------------------------------------------
SOURCES = {
    "NIST_IR_8547": {
        "title": "NIST IR 8547, Transition to Post-Quantum Cryptography Standards (final, 27 Oct 2026)",
        "url": "https://csrc.nist.gov/pubs/ir/8547/final",
        "says": "Quantum-vulnerable public-key algorithms (RSA, ECDSA, EdDSA, DH, ECDH) are deprecated "
                "after 2030 and disallowed after 2035 under NIST standards.",
    },
    "FIPS_203_205": {
        "title": "FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), effective 14 Aug 2024",
        "url": "https://www.govinfo.gov/content/pkg/FR-2024-08-14/html/2024-17956.htm",
        "says": "NIST's first post-quantum standards: ML-KEM for key establishment, ML-DSA and SLH-DSA for signatures.",
    },
    "ANTHROPIC_LATTICE_2026": {
        "title": "Theoretical papers on lattice cryptography published 30 Nov 2026, as reported by The Block",
        "url": "https://www.theblock.co/news/ecosystems/2026-12-01-a-complete-nothingburger-anthropic-releases-lattice-cryptography-research-says-findings-pose-no-practical-threat-today-448218",
        "says": "No practical threat to real-world key sizes, but the results lowered the authors' long-term "
                "confidence in structured lattices, the maths behind ML-KEM and ML-DSA.",
    },
    "NCSC_NEXT_STEPS": {
        "title": "NCSC, Next steps in preparing for post-quantum cryptography",
        "url": "https://www.ncsc.gov.uk/whitepaper/next-steps-preparing-for-post-quantum-cryptography",
        "says": "Symmetric cryptography and hash functions such as SHA-256 are not significantly affected by "
                "quantum computers; symmetric algorithms with at least 128-bit keys (such as AES) can continue to be "
                "used. Hybrid PQ/T schemes are recommended only as an interim measure.",
    },
    "NCSC_TIMELINES": {
        "title": "NCSC, Timelines for migration to post-quantum cryptography",
        "url": "https://www.ncsc.gov.uk/guidance/pqc-migration-timelines",
        "says": "By 2028: full discovery exercise and initial plan. By 2031: highest-priority migrations. "
                "By 2035: migration complete.",
    },
    "NIST_SHA1": {
        "title": "NIST, Transitioning away from SHA-1 for all applications (15 Dec 2022)",
        "url": "https://csrc.nist.gov/news/2022/nist-transitioning-away-from-sha-1-for-all-apps",
        "says": "NIST will transition away from SHA-1 for all applications by 31 Dec 2030.",
    },
    "NIST_800_131A": {
        "title": "NIST SP 800-131A Rev. 2, Transitioning the Use of Cryptographic Algorithms and Key Lengths (Mar 2019)",
        "url": "https://doi.org/10.6028/NIST.SP.800-131Ar2",
        "says": "Three-key Triple DES (TDEA) encryption is disallowed after 2023.",
    },
    "RFC_6151": {
        "title": "RFC 6151, Updated Security Considerations for MD5 (Mar 2011)",
        "url": "https://www.rfc-editor.org/rfc/rfc6151",
        "says": "MD5 is no longer acceptable where collision resistance is required, such as digital signatures.",
    },
    "RFC_7465": {
        "title": "RFC 7465, Prohibiting RC4 Cipher Suites (Feb 2015)",
        "url": "https://www.rfc-editor.org/rfc/rfc7465",
        "says": "TLS clients and servers must not agree RC4 cipher suites, in any version of TLS.",
    },
}

# ---------------------------------------------------------------------------
# Ratings: plain-English labels a non-specialist can act on
# ---------------------------------------------------------------------------
RATINGS = {
    "AT_RISK": {
        "label": "At risk from future quantum computers",
        "action": "Plan the move to a post-quantum standard. NIST deprecates these after 2030 and disallows them after 2035.",
        "order": 1,
    },
    "RETIRE": {
        "label": "Already weak today (quantum or not)",
        "action": "Plan to replace. Already retired or restricted for security use, quantum or not (see the source for each).",
        "order": 0,
    },
    "PQC_WATCH": {
        "label": "Quantum-safe standard, on watch",
        "action": "Keep. Approved NIST standard, no practical threat reported. Track research: papers published on 30 Nov "
                  "2026 lowered long-term confidence in the structured-lattice maths behind it. Design so it can be swapped.",
        "order": 3,
    },
    "PQC_OK": {
        "label": "Quantum-safe standard",
        "action": "Keep. Approved NIST post-quantum standard.",
        "order": 4,
    },
    "HYBRID": {
        "label": "Hybrid (classic + quantum-safe together)",
        "action": "Keep for now. NCSC sees hybrids as an interim step: they aim to stay secure even if one of the two "
                  "implementations is flawed, at the cost of extra complexity.",
        "order": 2,
    },
    "OK": {
        "label": "Not significantly affected by quantum",
        "action": "Keep. NCSC: not significantly affected by quantum computers. For ciphers, use keys of at least 128 bits.",
        "order": 5,
    },
}

# ---------------------------------------------------------------------------
# Rules. Order matters: earlier rules claim their text first, so "X25519MLKEM768"
# is counted once as HYBRID, not also as X25519 and ML-KEM; "ML-DSA" is never DSA.
#   primitive: CycloneDX 1.6 algorithmProperties.primitive value
#   nistq:     CycloneDX nistQuantumSecurityLevel (0 = meets no NIST quantum category);
#              None = depends on parameter set, left out
# ---------------------------------------------------------------------------
# Letters and digits count as "inside a word"; underscores and punctuation do not,
# so EVP_aes_256_gcm and HMAC_MD5 are found, but "vice versa" is not RSA.
_NOT_WORD_BEFORE = r"(?<![A-Za-z0-9])"
_NOT_WORD_AFTER = r"(?![A-Za-z0-9])"


def _rx(body, flags=re.IGNORECASE):
    return re.compile(body, flags)


RULES = [
    # --- hybrids first -----------------------------------------------------
    dict(id="hybrid-kem", name="Hybrid key exchange (X25519 or P-256 + ML-KEM)", primitive="kem",
         rating="HYBRID", nistq=None, source=["FIPS_203_205", "NCSC_NEXT_STEPS"],
         pattern=_rx(r"X25519[-_]?MLKEM768|SecP256r1[-_]?MLKEM768|SecP384r1[-_]?MLKEM1024|X25519[-_]?Kyber768"
                     r"|MLKEM768[-_]?X25519")),
    # --- post-quantum standards -------------------------------------------
    dict(id="ml-kem", name="ML-KEM (Kyber)", primitive="kem", rating="PQC_WATCH", nistq=None,
         source=["FIPS_203_205", "ANTHROPIC_LATTICE_2026"],
         pattern=_rx(_NOT_WORD_BEFORE + r"(?:ML[-_]?KEM(?:[-_]?(?:512|768|1024))?|Kyber(?:[-_]?(?:512|768|1024))?)" + _NOT_WORD_AFTER)),
    dict(id="ml-dsa", name="ML-DSA (Dilithium)", primitive="signature", rating="PQC_WATCH", nistq=None,
         source=["FIPS_203_205", "ANTHROPIC_LATTICE_2026"],
         pattern=_rx(r"(?:(?<![A-Za-z0-9])|(?<=Hash))(?:ML[-_]?DSA(?:[-_]?(?:44|65|87))?|Dilithium[2-5]?)" + _NOT_WORD_AFTER)),
    dict(id="slh-dsa", name="SLH-DSA (SPHINCS+)", primitive="signature", rating="PQC_OK", nistq=None,
         source=["FIPS_203_205"],
         pattern=_rx(_NOT_WORD_BEFORE + r"(?:SLH[-_]?DSA|SPHINCS\+?)")),
    # --- quantum-vulnerable public key ------------------------------------
    dict(id="rsa", name="RSA", primitive="pke", rating="AT_RISK", nistq=0, source=["NIST_IR_8547"],
         pattern=_rx(r"withRSA|" + _NOT_WORD_BEFORE + r"(?:RSA(?:[-_]?(?:OAEP|PSS|PKCS1(?:v1_5)?))?|[RP]S(?:256|384|512))"
                     + _NOT_WORD_AFTER + r"|ssh-rsa")),
    dict(id="ecdsa", name="ECDSA (elliptic-curve signatures)", primitive="signature", rating="AT_RISK", nistq=0,
         source=["NIST_IR_8547"],
         pattern=_rx(r"ECDSA|ecdsa-sha2|" + _NOT_WORD_BEFORE + r"ES(?:256K?|384|512)" + _NOT_WORD_AFTER)),
    dict(id="eddsa", name="EdDSA (Ed25519 / Ed448)", primitive="signature", rating="AT_RISK", nistq=0,
         source=["NIST_IR_8547"],
         pattern=_rx(r"Ed25519|Ed448|EdDSA|ssh-ed25519")),
    dict(id="ecdh", name="ECDH / X25519 / X448 (elliptic-curve key exchange)", primitive="key-agree", rating="AT_RISK",
         nistq=0, source=["NIST_IR_8547"],
         pattern=_rx(_NOT_WORD_BEFORE + r"(?:ECDHE?|X25519|X448)" + _NOT_WORD_AFTER)),
    dict(id="dh", name="Diffie-Hellman (finite field)", primitive="key-agree", rating="AT_RISK", nistq=0,
         source=["NIST_IR_8547"],
         pattern=_rx(r"diffie[-_ ]?hellman|" + _NOT_WORD_BEFORE + r"(?:DHE|ffdhe\d{4})" + _NOT_WORD_AFTER
                     + r"|asymmetric\.dh\b|asymmetric import dh\b|getInstance\(\s*\"DH\"")),
    dict(id="dsa", name="DSA", primitive="signature", rating="AT_RISK", nistq=0, source=["NIST_IR_8547"],
         pattern=_rx(r"(?<![A-Za-z0-9\-])DSA" + _NOT_WORD_AFTER + r"|ssh-dss")),
    # --- already weak ------------------------------------------------------
    dict(id="md5", name="MD5", primitive="hash", rating="RETIRE", nistq=None, source=["RFC_6151"],
         pattern=_rx(_NOT_WORD_BEFORE + r"MD5(?![0-9])")),
    dict(id="sha1", name="SHA-1", primitive="hash", rating="RETIRE", nistq=None, source=["NIST_SHA1"],
         pattern=_rx(_NOT_WORD_BEFORE + r"SHA[-_]?1(?![0-9])")),
    dict(id="rc4", name="RC4", primitive="stream-cipher", rating="RETIRE", nistq=None, source=["RFC_7465"],
         pattern=_rx(_NOT_WORD_BEFORE + r"(?:RC4|ARC4|ARCFOUR)(?![0-9])")),
    dict(id="3des", name="Triple DES (3DES)", primitive="block-cipher", rating="RETIRE", nistq=None,
         source=["NIST_800_131A"],
         pattern=_rx(_NOT_WORD_BEFORE + r"(?:3DES|TripleDES|DES3|DESede|DES-EDE3?)" + _NOT_WORD_AFTER)),
    # --- symmetric and hashes that stay ------------------------------------
    dict(id="aes", name="AES", primitive="block-cipher", rating="OK", nistq=None, source=["NCSC_NEXT_STEPS"],
         pattern=_rx(_NOT_WORD_BEFORE + r"AES(?:[-_]?(?:128|192|256))?(?:[-_]?(?:GCM|CBC|CTR|CCM|SIV|XTS))?" + _NOT_WORD_AFTER)),
    dict(id="chacha20", name="ChaCha20(-Poly1305)", primitive="ae", rating="OK", nistq=None, source=["NCSC_NEXT_STEPS"],
         pattern=_rx(r"X?ChaCha20(?:[-_]?Poly1305)?")),
    dict(id="sha2", name="SHA-2 (SHA-256/384/512)", primitive="hash", rating="OK", nistq=None, source=["NCSC_NEXT_STEPS"],
         pattern=_rx(_NOT_WORD_BEFORE + r"SHA[-_]?(?:256|384|512)(?![0-9])")),
    dict(id="sha3", name="SHA-3 / SHAKE", primitive="hash", rating="OK", nistq=None, source=["NCSC_NEXT_STEPS"],
         pattern=_rx(_NOT_WORD_BEFORE + r"(?:SHA3[-_]?(?:224|256|384|512)|SHAKE(?:128|256))(?![0-9])")),
]

RULES_BY_ID = {r["id"]: r for r in RULES}

# A private key sitting in the code is its own problem, whatever the algorithm.
PRIVATE_KEY_PEM = re.compile(r"-----BEGIN (?:(RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----")
