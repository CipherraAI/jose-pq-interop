"""Independently validate the vectors with the OpenSSL CLI (>= 3.5), so the corpus is not graded only
by our own reference code.

For every `verify` vector whose key is a well-formed ML-DSA public key, OpenSSL must agree with the
vector's intent:
  * accept vectors: the signature verifies over the JWS signing input;
  * corrupted signatures/payloads: it does not;
  * "wrong mode" negatives are *genuine* signatures in that mode: ctx="jose", HashML-DSA-SHA512 M',
    raw payload, or a valid signature under a header alg that differs from the key alg.
Usage (from the repo root): python -I tools/selfcheck.py
"""
import base64, hashlib, json, os, subprocess, sys, tempfile
from cryptography.hazmat.primitives import serialization as ser

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "reference"))
import jpi_ref  # noqa: E402

SHA512_OID = bytes.fromhex("0609608648016503040203")


def d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def ossl_verify(pub_pem, msg, sig, *opts):
    with tempfile.TemporaryDirectory() as t:
        paths = {}
        for n, data in (("pub.pem", pub_pem), ("msg", msg), ("sig", sig)):
            paths[n] = os.path.join(t, n)
            open(paths[n], "wb").write(data)
        cmd = ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", paths["pub.pem"], "-rawin",
               "-in", paths["msg"], "-sigfile", paths["sig"]]
        for o in opts:
            cmd += ["-pkeyopt", o]
        return subprocess.run(cmd, capture_output=True).returncode == 0


def main():
    vectors = json.load(open(os.path.join(ROOT, "vectors", "mldsa-jose.json")))["vectors"]
    checked, problems = 0, []
    for v in vectors:
        if v["op"] != "verify":
            continue
        jwk = {k: x for k, x in v["jwk"].items() if k != "priv"}
        try:
            alg, pk = jpi_ref.import_public(jwk)
        except jpi_ref.Reject:
            continue
        pem = pk.public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo)
        h, p, s = v["jws"].split(".")
        si = f"{h}.{p}".encode()
        try:
            sig = d(s.rstrip("="))
        except Exception:  # noqa: BLE001
            continue
        vid = v["id"]
        expect = []  # (description, ok)
        if v["expected"] == "accept":
            expect.append(("verifies over signing input", ossl_verify(pem, si, sig)))
        elif vid.endswith("-nonempty-ctx"):
            expect += [("fails as pure", not ossl_verify(pem, si, sig)),
                       ("verifies with ctx 'jose'", ossl_verify(pem, si, sig, "hexcontext-string:6a6f7365"))]
        elif vid.endswith("-hashmldsa"):
            m_prime = b"\x01\x00" + SHA512_OID + hashlib.sha512(si).digest()
            expect += [("fails as pure", not ossl_verify(pem, si, sig)),
                       ("verifies as HashML-DSA M'", ossl_verify(pem, m_prime, sig, "message-encoding:0"))]
        elif vid.endswith("-payload-only-signed"):
            expect += [("fails over signing input", not ossl_verify(pem, si, sig)),
                       ("verifies over raw payload", ossl_verify(pem, d(p), sig))]
        elif vid.endswith("-header-alg-mismatch") or vid.endswith("-unknown-crit") \
                or vid.endswith(("-sig-padded", "-sig-excess-padding")) \
                or vid.endswith("-verify-with-priv-in-jwks"):
            expect.append(("signature itself is valid (only JOSE rules reject it)", ossl_verify(pem, si, sig)))
        elif vid.endswith(("-sig-bitflip", "-sig-truncated", "-sig-extended", "-payload-modified", "-wrong-key",
                           "-other-paramset-token")):
            expect.append(("does not verify", not ossl_verify(pem, si, sig)))
        else:
            continue
        checked += 1
        for desc, ok in expect:
            if not ok:
                problems.append(f"{vid}: expected '{desc}'")
    print(f"OpenSSL cross-checked {checked} verify vectors; problems: {len(problems)}")
    for x in problems:
        print("  -", x)
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
