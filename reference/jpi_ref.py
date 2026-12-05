"""Strict reference implementation of RFC 9964 JOSE handling, on top of pyca/cryptography >= 48.

This is deliberately small and literal: every check cites the clause it enforces. It is the yardstick
the vectors are validated against (tools/selfcheck.py) and the verifier tools/grade.py uses to grade
`sign` results from other libraries. It is not a general-purpose JOSE library.
"""
import base64, hashlib, json, re
from cryptography.hazmat.primitives.asymmetric import mldsa

PARAMS = {  # alg: (private class, public class, pub bytes, signature bytes)  RFC 9964 §5 Table 1
    "ML-DSA-44": (mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey, 1312, 2420),
    "ML-DSA-65": (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey, 1952, 3309),
    "ML-DSA-87": (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey, 2592, 4627),
}
_B64URL = re.compile(r"^[A-Za-z0-9_-]*$")


class Reject(Exception):
    pass


def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64d_strict(s, what) -> bytes:
    """RFC 7515 §2 BASE64URL: URL-safe alphabet, no padding, canonical."""
    if not isinstance(s, str):
        raise Reject(f"{what}: not a string")
    if not _B64URL.match(s) or len(s) % 4 == 1:
        raise Reject(f"{what}: not canonical base64url")
    raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if b64e(raw) != s:
        raise Reject(f"{what}: non-canonical base64url")
    return raw


def _check_common(jwk):
    if not isinstance(jwk, dict):
        raise Reject("JWK is not an object")
    if jwk.get("kty") != "AKP":  # RFC 7517 §4.1 (case-sensitive); RFC 9964 §3
        raise Reject("kty is not 'AKP'")
    alg = jwk.get("alg")
    if alg is None:  # RFC 9964 §3: alg REQUIRED
        raise Reject("alg missing")
    if alg not in PARAMS:  # RFC 9964 §8 registered values, case-sensitive
        raise Reject("alg is not an ML-DSA algorithm registered by RFC 9964")
    if "pub" not in jwk:  # RFC 9964 §3: pub REQUIRED
        raise Reject("pub missing")
    pub = b64d_strict(jwk["pub"], "pub")
    if len(pub) != PARAMS[alg][2]:  # RFC 9964 §5, §7.3
        raise Reject("pub has the wrong length for alg")
    return alg, pub


def import_public(jwk):
    alg, pub = _check_common(jwk)
    if "priv" in jwk:  # RFC 9964 §3: priv MUST NOT be present in public keys
        raise Reject("priv present in a public key")
    return alg, PARAMS[alg][1].from_public_bytes(pub)


def import_private(jwk):
    alg, pub = _check_common(jwk)
    seed = b64d_strict(jwk.get("priv"), "priv")
    if len(seed) != 32:  # RFC 9964 §4, §7.3: priv is the 32-byte seed; length check MUST be performed
        raise Reject("priv is not a 32-byte seed")
    sk = PARAMS[alg][0].from_seed_bytes(seed)
    if sk.public_key().public_bytes_raw() != pub:  # RFC 9964 §7.3, §7.4: mismatched parameters
        raise Reject("pub does not match the public key derived from priv")
    return alg, sk


def thumbprint(jwk):
    """RFC 7638 with the RFC 9964 §6 member set (alg, kty, pub)."""
    alg, _ = import_public({k: v for k, v in jwk.items() if k != "priv"})
    canon = json.dumps({"alg": alg, "kty": "AKP", "pub": jwk["pub"]}, separators=(",", ":"), sort_keys=True)
    return b64e(hashlib.sha256(canon.encode()).digest())


def verify(jwk, token, allowed_algs):
    alg, pk = import_public(jwk)
    if not isinstance(token, str) or token.count(".") != 2:
        raise Reject("not a compact JWS")
    h, p, s = token.split(".")
    header = json.loads(b64d_strict(h, "header"))
    b64d_strict(p, "payload")
    if not isinstance(header, dict) or "alg" not in header:
        raise Reject("header has no alg")
    if header["alg"] not in allowed_algs:  # RFC 8725 §3.1
        raise Reject("alg not allowed")
    if header["alg"] != alg:  # RFC 7517 §4.4, RFC 8725 §3.1: key is bound to its alg
        raise Reject("header alg does not match the key's alg")
    if "crit" in header:  # RFC 7515 §4.1.11: no extensions understood
        raise Reject("unsupported critical header")
    sig = b64d_strict(s, "signature")
    if len(sig) != PARAMS[alg][3]:  # RFC 9964 §5
        raise Reject("signature has the wrong length")
    try:
        pk.verify(sig, f"{h}.{p}".encode())  # pure ML-DSA, empty ctx (RFC 9964 §5)
    except Exception as e:
        raise Reject("signature verification failed") from e
    return True


def sign(jwk, payload: bytes) -> str:
    alg, sk = import_private(jwk)
    h = b64e(json.dumps({"alg": alg}, separators=(",", ":")).encode())
    p = b64e(payload)
    return f"{h}.{p}.{b64e(sk.sign(f'{h}.{p}'.encode()))}"
