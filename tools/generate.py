"""Generate the jose-pq-interop test vectors for RFC 9964 (ML-DSA in JOSE).

Usage (from the repo root): python -I tools/generate.py
Needs: cryptography >= 48 (ML-DSA) and an `openssl` >= 3.5 CLI on PATH (only for the expanded-key vector).

ML-DSA's default signing is hedged (randomized), so re-running produces *equivalent* vectors with
different signature bytes. The committed vectors/mldsa-jose.json is the canonical artifact.
"""
import base64, hashlib, hmac, json, os, subprocess, tempfile
from collections import Counter
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import mldsa, ec, ed25519

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Bump on any vector change: major = schema change, minor = vectors added or re-levelled, patch = text only.
CORPUS_VERSION = "1.1.0"
PARAMS = {
    "ML-DSA-44": mldsa.MLDSA44PrivateKey,
    "ML-DSA-65": mldsa.MLDSA65PrivateKey,
    "ML-DSA-87": mldsa.MLDSA87PrivateKey,
}
ALL_MLDSA = list(PARAMS)
PAYLOAD = json.dumps({"iss": "https://issuer.example", "sub": "jose-pq-interop", "aud": "rp.example",
                      "iat": 1764892800, "exp": 4102444800}, separators=(",", ":")).encode()
SHA512_OID = bytes.fromhex("0609608648016503040203")  # DER OID 2.16.840.1.101.3.4.2.3


def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def hdr(h: dict) -> str:
    return b64e(json.dumps(h, separators=(",", ":")).encode())


def seed_for(label: str) -> bytes:
    return hashlib.sha256(b"jose-pq-interop/v1/" + label.encode()).digest()


def keypair(alg, label):
    seed = seed_for(f"{alg}/{label}")
    sk = PARAMS[alg].from_seed_bytes(seed)
    return seed, sk, sk.public_key().public_bytes_raw()


def pub_jwk(alg, pub, **extra):
    return {"kty": "AKP", "alg": alg, "pub": b64e(pub), **extra}


def priv_jwk(alg, pub, seed, **extra):
    return {"kty": "AKP", "alg": alg, "pub": b64e(pub), "priv": b64e(seed), **extra}


def thumbprint(alg, pub_b64):
    canon = json.dumps({"alg": alg, "kty": "AKP", "pub": pub_b64}, separators=(",", ":"), sort_keys=True)
    return b64e(hashlib.sha256(canon.encode()).digest())


def jws(header: dict, payload: bytes, signer) -> str:
    h, p = hdr(header), b64e(payload)
    return h + "." + p + "." + b64e(signer((h + "." + p).encode()))


def shake256(data: bytes, n=64) -> bytes:
    return hashlib.shake_256(data).digest(n)


def mu_sign(sk, pub: bytes, m_prime: bytes) -> bytes:
    """Sign an arbitrary FIPS 204 M' through external mu: mu = H(H(pk, 64) || M', 64)."""
    return sk.sign_mu(shake256(shake256(pub) + m_prime))


def expanded_private_key(sk) -> bytes:
    pem = sk.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())
    with tempfile.NamedTemporaryFile(suffix=".pem") as f:
        f.write(pem)
        f.flush()
        txt = subprocess.run(["openssl", "pkey", "-in", f.name, "-text", "-noout"],
                             capture_output=True, text=True, check=True).stdout
    hexs, on = [], False
    for line in txt.splitlines():
        if line.startswith("priv:"):
            on = True
            continue
        if on and line and not line.startswith(" "):
            break
        if on:
            hexs.append(line.strip().replace(":", ""))
    return bytes.fromhex("".join(hexs))


vectors = []


def add(id, op, expected, rfc, level, desc, **inputs):
    assert level in ("must", "should"), level
    assert all(v["id"] != id for v in vectors), id
    if op == "verify":
        # JWT-only libraries can only verify JSON-object payloads; they may report the rest as unsupported.
        try:
            inputs["payload_is_json_object"] = isinstance(json.loads(b64d(inputs["jws"].split(".")[1])), dict)
        except ValueError:
            inputs["payload_is_json_object"] = False
    vectors.append({"id": id, "op": op, "expected": expected, "rfc": rfc, "level": level,
                    "description": desc, **inputs})


def tag_of(alg):
    return alg.lower().replace("-", "")


# 1. RFC 9964 Appendix A known answers ---------------------------------------------------------
appendix = json.load(open(os.path.join(ROOT, "vectors", "rfc9964-appendix-a.json")))["examples"]
for e in appendix:
    j = e["jwk"]
    alg, tag = j["alg"], tag_of(j["alg"])
    public = {k: v for k, v in j.items() if k != "priv"}
    add(f"kat-{tag}-verify", "verify", "accept", "RFC 9964 App. A.1", "must",
        f"Verify the published {alg} JWS with the published public JWK.",
        jwk=public, jws=e["jws"], allowed_algs=[alg])
    add(f"kat-{tag}-thumbprint", "thumbprint", j["kid"], "RFC 9964 §6, App. A.1", "must",
        f"JWK thumbprint (alg, kty, pub) of the published {alg} key equals the published kid.", jwk=public)
    add(f"kat-{tag}-import-private", "import_private", "accept", "RFC 9964 §4, App. A.1", "must",
        f"Import the published {alg} private JWK (32-byte all-zero seed).", jwk=j)
    add(f"kat-{tag}-thumbprint-private", "thumbprint", j["kid"], "RFC 9964 §6, RFC 7638 §3.2.1", "must",
        f"Thumbprint of the published {alg} private JWK equals the published kid (priv is not a required "
        "member).", jwk=j)

# 2. Generated positives -------------------------------------------------------------------------
for alg in ALL_MLDSA:
    tag = tag_of(alg)
    seed, sk, pub = keypair(alg, "a")
    kid = thumbprint(alg, b64e(pub))
    pj = pub_jwk(alg, pub, kid=kid)
    good = jws({"alg": alg, "kid": kid, "typ": "JWT"}, PAYLOAD, sk.sign)
    add(f"pos-{tag}-jwt", "verify", "accept", "RFC 9964 §5", "must",
        f"{alg} JWT with typ and kid headers verifies.", jwk=pj, jws=good, allowed_algs=[alg])
    add(f"pos-{tag}-thumbprint", "thumbprint", kid, "RFC 9964 §6, RFC 7638 §3.2", "must",
        "Thumbprint of a generated key; non-required members (kid, use, key_ops) are ignored.",
        jwk={**pj, "use": "sig", "key_ops": ["verify"]})
    add(f"pos-{tag}-import-public", "import_public", "accept", "RFC 9964 §3", "must",
        f"Import a minimal {alg} public JWK (kty, alg, pub).", jwk=pub_jwk(alg, pub))
    add(f"pos-{tag}-import-private", "import_private", "accept", "RFC 9964 §4", "must",
        f"Import a generated {alg} private JWK.", jwk=priv_jwk(alg, pub, seed))
    add(f"pos-{tag}-sign", "sign", "accept", "RFC 9964 §5", "must",
        f"Library signs with an {alg} private JWK; the reference verifier must accept the result.",
        jwk=priv_jwk(alg, pub, seed), payload_b64=b64e(PAYLOAD))

    # 3. Signature-level negatives -----------------------------------------------------------
    h, p, s = good.split(".")
    sig = b64d(s)
    flip = bytearray(sig)
    flip[len(flip) // 2] ^= 0x01
    neg = lambda name, desc, token, rfc="FIPS 204 Alg. 8", level="must": add(
        f"neg-{tag}-{name}", "verify", "reject", rfc, level, desc, jwk=pj, jws=token, allowed_algs=[alg])
    neg("sig-bitflip", "One bit flipped in the signature.", h + "." + p + "." + b64e(bytes(flip)))
    neg("sig-truncated", "Signature truncated by one byte.", h + "." + p + "." + b64e(sig[:-1]),
        "RFC 9964 §5 (signature size)")
    neg("sig-extended", "Signature with one extra trailing zero byte.",
        h + "." + p + "." + b64e(sig + b"\x00"), "RFC 9964 §5 (signature size)")
    neg("sig-empty", "Empty signature segment.", h + "." + p + ".", "RFC 7515 §5.2")
    tampered = b64e(PAYLOAD.replace(b"jose-pq-interop", b"jose-pq-attacker"))
    neg("payload-modified", "Payload changed after signing.", h + "." + tampered + "." + s, "RFC 7515 §5.2")
    _, sk_b, _ = keypair(alg, "b")
    neg("wrong-key", "Valid signature by a different key of the same parameter set.",
        jws({"alg": alg, "kid": kid}, PAYLOAD, sk_b.sign))
    neg("payload-only-signed", "Signature computed over the raw payload instead of the JWS signing input.",
        h + "." + p + "." + b64e(sk.sign(PAYLOAD)), "RFC 7515 §5.1")
    hh = hdr({"alg": alg, "kid": kid})
    si = (hh + "." + p).encode()
    neg("nonempty-ctx", 'Valid ML-DSA signature over the signing input, but with context string "jose".',
        hh + "." + p + "." + b64e(sk.sign(si, b"jose")), "RFC 9964 §5 (ctx MUST be empty)")
    m_prime = b"\x01\x00" + SHA512_OID + hashlib.sha512(si).digest()
    neg("hashmldsa", "Valid HashML-DSA-with-SHA-512 signature over the signing input.",
        hh + "." + p + "." + b64e(mu_sign(sk, pub, m_prime)), "RFC 9964 §7.2 (HashML-DSA not used)")
    # A step-7 decode failure means "the signature cannot be validated" (RFC 7515 §5.2), so this is a MUST.
    # When the signature length is a multiple of 3, standard base64 has no padding; test excess '==' instead.
    pad = "=" * (-len(s) % 4)
    if pad:
        neg("sig-padded", "Signature segment carries standard base64 '=' padding.", h + "." + p + "." + s + pad,
            "RFC 7515 §5.2 step 7, §2 (BASE64URL omits '=')")
    else:
        neg("sig-excess-padding", "'==' appended to a signature segment that needs no padding (invalid in "
            "any base64 variant).", h + "." + p + "." + s + "==", "RFC 7515 §5.2 step 7, §2")
    neg("unknown-crit", "Header marks an unknown extension as critical.",
        jws({"alg": alg, "kid": kid, "crit": ["x-pq"], "x-pq": 1}, PAYLOAD, sk.sign), "RFC 7515 §4.1.11")

    # 4. Algorithm binding and confusion -----------------------------------------------------
    add(f"neg-{tag}-alg-none", "verify", "reject", "RFC 8725 §3.1", "must",
        "Header alg 'none' presented to an AKP key, with 'none' in the app's allowed list.",
        jwk=pj, jws=hdr({"alg": "none"}) + "." + p + ".", allowed_algs=[alg, "none"])
    for variant, secret in (("raw", pub), ("b64", b64e(pub).encode())):
        add(f"neg-{tag}-alg-hs256-{variant}", "verify", "reject", "RFC 8725 §2.1, §3.1", "must",
            f"HS256 token MACed with the AKP public key ({variant} bytes) as secret; app allows HS256 and {alg}.",
            jwk=pj, jws=jws({"alg": "HS256", "kid": kid}, PAYLOAD,
                            lambda m, k=secret: hmac.new(k, m, hashlib.sha256).digest()),
            allowed_algs=[alg, "HS256"])

other = {"ML-DSA-44": "ML-DSA-65", "ML-DSA-65": "ML-DSA-87", "ML-DSA-87": "ML-DSA-44"}
for alg in ALL_MLDSA:
    tag, o = tag_of(alg), other[alg]
    seed, sk, pub = keypair(alg, "a")
    pj = pub_jwk(alg, pub)
    add(f"neg-{tag}-header-alg-mismatch", "verify", "reject", "RFC 9964 §3, RFC 7517 §4.4, RFC 8725 §3.1",
        "must", f"Key alg {alg}, header alg {o}, signature valid for the {alg} key. Must reject: the key is bound to {alg}.",
        jwk=pj, jws=jws({"alg": o}, PAYLOAD, sk.sign), allowed_algs=ALL_MLDSA)
    _, sk_o, _ = keypair(o, "a")
    add(f"neg-{tag}-other-paramset-token", "verify", "reject", "RFC 9964 §3, §5", "must",
        f"Genuine {o} token presented to an {alg} key; app allows every ML-DSA alg.",
        jwk=pj, jws=jws({"alg": o}, PAYLOAD, sk_o.sign), allowed_algs=ALL_MLDSA)

_, _, pub44 = keypair("ML-DSA-44", "a")
ed = ed25519.Ed25519PrivateKey.from_private_bytes(seed_for("ed25519"))
add("neg-akp-key-eddsa-token", "verify", "reject", "RFC 9964 §3, RFC 8725 §3.1", "must",
    "AKP (ML-DSA-44) key, EdDSA token from an unrelated key; app allows EdDSA too. (RFC 9864 deprecates "
    "'EdDSA' for 'Ed25519', but libraries still accept it, which is what this tests.)",
    jwk=pub_jwk("ML-DSA-44", pub44), jws=jws({"alg": "EdDSA"}, PAYLOAD, ed.sign),
    allowed_algs=["ML-DSA-44", "EdDSA"])
ec_k = ec.derive_private_key(int.from_bytes(seed_for("p256"), "big") % (2 ** 255), ec.SECP256R1())
nums = ec_k.public_key().public_numbers()
add("neg-ec-key-with-mldsa-alg", "import_public", "reject", "RFC 9964 §5, RFC 7517 §4.4", "should",
    "EC P-256 JWK whose alg claims ML-DSA-44. ML-DSA keys are AKP keys (RFC 9964 §5); no RFC requires the "
    "check at import, and RFC 8725 §3.1 key binding still stops its use at verification.",
    jwk={"kty": "EC", "crv": "P-256", "alg": "ML-DSA-44", "x": b64e(nums.x.to_bytes(32, "big")),
         "y": b64e(nums.y.to_bytes(32, "big"))})

# 5. Public JWK import negatives ---------------------------------------------------------------
_, _, pub44a = keypair("ML-DSA-44", "a")
for alg in ALL_MLDSA:
    tag = tag_of(alg)
    seed, sk, pub = keypair(alg, "a")
    base = pub_jwk(alg, pub)
    pb = b64e(pub)
    cases = [
        ("contains-priv", {**base, "priv": b64e(seed)},
         "RFC 9964 §3 (priv MUST NOT be present in public keys; a producer rule)", "should",
         "Key offered as a public/verification JWK carries the private seed. Not a valid public key, but no "
         "RFC obliges the consumer to reject it; rejecting catches a seed leaked into a JWKS."),
        ("missing-alg", {k: v for k, v in base.items() if k != "alg"}, "RFC 9964 §3 (alg REQUIRED)", "must",
         "AKP key without alg."),
        ("missing-pub", {k: v for k, v in base.items() if k != "pub"}, "RFC 9964 §3 (pub REQUIRED)", "must",
         "AKP key without pub."),
        ("pub-short", {**base, "pub": b64e(pub[:-1])}, "RFC 9964 §5, §7.3", "must", "pub one byte short."),
        ("pub-long", {**base, "pub": b64e(pub + b"\x00")}, "RFC 9964 §5, §7.3", "must", "pub one byte long."),
        ("pub-empty", {**base, "pub": ""}, "RFC 9964 §5, §7.3", "must", "Empty pub."),
        ("pub-not-string", {**base, "pub": len(pub)}, "RFC 9964 §3", "must", "pub is a JSON number."),
        ("pub-padded", {**base, "pub": pb + "=" * (-len(pb) % 4)}, "RFC 9964 §3, RFC 7515 §2 (base64url)",
         "should", "pub with standard base64 '=' padding.") if len(pub) % 3 else
        ("pub-excess-padding", {**base, "pub": pb + "=="}, "RFC 9964 §3, RFC 7515 §2 (base64url)", "should",
         "'==' appended to a pub that needs no padding (invalid in any base64 variant)."),
        ("pub-std-alphabet", {**base, "pub": base64.b64encode(pub).decode().rstrip("=")},
         "RFC 9964 §3, RFC 7515 §2 (base64url)", "should", "pub in the standard (+/) base64 alphabet."),
        ("alg-unknown", {**base, "alg": "ML-DSA-128"}, "RFC 9964 §8", "must", "Unregistered ML-DSA alg."),
        ("alg-lowercase", {**base, "alg": alg.lower()}, "RFC 7517 §4.4 (JWK alg is case-sensitive)", "must",
         "alg in lower case."),
        ("alg-eddsa", {**base, "alg": "EdDSA"}, "RFC 9964 §3", "must", "AKP key with alg EdDSA."),
        ("kty-lowercase", {**base, "kty": "akp"}, "RFC 7517 §4.1 (case-sensitive)", "must", "kty 'akp'."),
        ("kty-okp", {**base, "kty": "OKP"}, "RFC 9964 §3", "must", "ML-DSA pub under kty OKP."),
    ]
    if alg != "ML-DSA-44":
        cases.append(("pub-of-mldsa44", {**base, "pub": b64e(pub44a)}, "RFC 9964 §5, §7.3", "must",
                      f"alg {alg} with a 1312-byte ML-DSA-44 pub."))
    for name, jwk, rfc, level, desc in cases:
        add(f"neg-{tag}-public-{name}", "import_public", "reject", rfc, level, desc, jwk=jwk)
    add(f"neg-{tag}-verify-with-priv-in-jwks", "verify", "reject",
        "RFC 9964 §3 (priv MUST NOT be present in public keys; a producer rule)", "should",
        "Valid token, but the configured verification JWK carries priv (private key leaked into a JWKS). "
        "No RFC obliges the verifier to reject; rejecting surfaces the leak.",
        jwk={**base, "priv": b64e(seed)}, jws=jws({"alg": alg}, PAYLOAD, sk.sign), allowed_algs=[alg])

# 6. Private JWK import negatives --------------------------------------------------------------
for alg in ALL_MLDSA:
    tag = tag_of(alg)
    seed, sk, pub = keypair(alg, "a")
    seed_b, _, _ = keypair(alg, "b")
    base = priv_jwk(alg, pub, seed)
    for name, jwk, rfc, level, desc in [
        ("seed-31", {**base, "priv": b64e(seed[:-1])}, "RFC 9964 §4, §7.3 (seed length MUST be checked)",
         "must", "31-byte seed."),
        ("seed-33", {**base, "priv": b64e(seed + b"\x00")}, "RFC 9964 §4, §7.3", "must", "33-byte seed."),
        ("expanded", {**base, "priv": b64e(expanded_private_key(sk))}, "RFC 9964 §4 (priv MUST be the seed)",
         "must", "priv holds the FIPS 204 expanded private key instead of the seed."),
        ("seed-pub-mismatch", {**base, "priv": b64e(seed_b)}, "RFC 9964 §7.3, §7.4", "should",
         "priv is a valid seed of a different key than pub."),
        ("missing-pub", {k: v for k, v in base.items() if k != "pub"},
         "RFC 9964 §3 (pub REQUIRED), RFC 7517 §5 (SHOULD ignore keys missing required members)", "should",
         "Private AKP key without pub. Invalid JWK, but pub is derivable from the seed, so accepting it is "
         "well defined."),
        ("missing-alg", {k: v for k, v in base.items() if k != "alg"}, "RFC 9964 §3 (alg REQUIRED)", "must",
         "Private AKP key without alg."),
        ("alg-unknown", {**base, "alg": "ML-DSA-128"}, "RFC 9964 §8", "must",
         "Private AKP key with an unregistered alg (also checks the error does not echo priv)."),
        ("pub-short", {**base, "pub": b64e(pub[:-1])}, "RFC 9964 §5, §7.3", "must",
         "Private AKP key whose pub is one byte short."),
    ]:
        add(f"neg-{tag}-private-{name}", "import_private", "reject", rfc, level, desc, jwk=jwk)

# write ----------------------------------------------------------------------------------------
out = {
    "schema": "jose-pq-interop/v1",
    "version": CORPUS_VERSION,
    "spec": "RFC 9964: ML-DSA for JOSE",
    "seeds": "Generated keys use seed = SHA-256('jose-pq-interop/v1/<alg>/<label>').",
    "count": len(vectors),
    "vectors": vectors,
}
with open(os.path.join(ROOT, "vectors", "mldsa-jose.json"), "w") as f:
    json.dump(out, f, indent=1)
print(len(vectors), "vectors:", dict(Counter((v["op"], v["level"]) for v in vectors)))
