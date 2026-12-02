"""Tests for the tricky cases. Run: python3 -m pytest -q"""
import json

from scanner import scan_text, to_cbom


def ids(text, py=False):
    return [r for _, r, _, _ in scan_text(text, is_python=py)]


def test_post_quantum_names_are_not_counted_as_old_dsa():
    assert ids('alg = "ML-DSA-65"') == ["ml-dsa"]
    assert ids('alg = "SLH-DSA"') == ["slh-dsa"]
    assert ids('alg = "ML_DSA_44"') == ["ml-dsa"]


def test_hybrid_counted_once():
    assert ids('groups = "X25519MLKEM768"') == ["hybrid-kem"]


def test_java_style_names():
    found = ids('Signature.getInstance("SHA256withRSA"); Signature.getInstance("SHA1withECDSA")')
    assert sorted(found) == sorted(["sha2", "rsa", "sha1", "ecdsa"])


def test_identifiers_with_underscores():
    assert ids("EVP_aes_256_gcm()") == ["aes"]
    assert ids("h = hashlib.md5(data)") == ["md5"]
    assert ids("HMAC_MD5") == ["md5"]


def test_ordinary_words_are_not_matches():
    assert ids('msg = "vice versa, universal, traversal, conversation"') == []
    assert ids('label = "bytes256 dshape aesthetic"') == []


def test_comments_and_docstrings_skipped():
    assert ids("# we used to use RSA here") == []
    assert ids("// TODO: drop MD5") == []
    assert ids('"""\nUses RSA keys.\n"""\nx = 1', py=True) == []


def test_jwt_algorithm_names():
    assert sorted(ids('algs = ["RS256", "ES256", "EdDSA", "HS256", "PS512"]')) == sorted(
        ["rsa", "ecdsa", "eddsa", "rsa"])


def test_ssh_key_types():
    assert sorted(ids('types = ["ssh-rsa", "ssh-ed25519", "ecdsa-sha2-nistp256", "ssh-dss"]')) == sorted(
        ["rsa", "eddsa", "ecdsa", "dsa"])


def test_snippet_hides_key_material():
    line = 'KEY = "' + "A" * 60 + '"'
    (_, _, _, snippet), = scan_text('x = "RSA" ' + line)
    assert "AAAA" not in snippet and "[hidden]" in snippet


def test_cbom_shape():
    result = {"target": "t", "scanned_at": "2026-12-01T00:00:00Z", "files_scanned": 1,
              "findings": [{"file": "a.py", "line": 1, "rule": "rsa", "matched": "RSA", "snippet": ""}],
              "algorithms": [{"id": "rsa", "name": "RSA", "rating": "AT_RISK", "rating_label": "x",
                              "action": "y", "occurrences": 1, "files": ["a.py"], "sources": ["NIST_IR_8547"]}],
              "warnings": []}
    bom = to_cbom(result)
    c = bom["components"][0]
    assert bom["specVersion"] == "1.6"
    assert c["type"] == "cryptographic-asset"
    assert c["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    json.dumps(bom)


def test_ssh_hybrid_and_hash_ml_dsa():
    assert ids('kex = "mlkem768x25519-sha256"') == ["hybrid-kem", "sha2"]
    assert ids("class KexMLKEM768X25519:") == ["hybrid-kem"]
    assert ids("class HashML_DSA(ML_DSA):") == ["ml-dsa", "ml-dsa"]


def test_symlinks_not_followed(tmp_path):
    from scanner import scan_path
    outside = tmp_path / "outside.py"
    outside.write_text('k = "RSA"')
    inside = tmp_path / "repo"
    inside.mkdir()
    (inside / "link.py").symlink_to(outside)
    (inside / "real.py").write_text('h = "SHA256"')
    found = {f["rule"] for f in scan_path(str(inside))["findings"]}
    assert found == {"sha2"}


def test_cbom_validates_against_official_schema(tmp_path):
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator
    from scanner import scan_path
    (tmp_path / "a.py").write_text('k = "RSA"\nalg = "ML-KEM-768"\nh = "SHA1"\n')
    bom = to_cbom(scan_path(str(tmp_path)))
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(bom)) is None
