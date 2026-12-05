"""Template adapter: copy this file into your library's test tree and replace the five functions.

An adapter loads the vectors, calls YOUR library the way an application would, and prints one result
per vector as JSON on stdout. tools/grade.py does all the grading, so the adapter stays dumb:

    python -I examples/python_adapter.py vectors/mldsa-jose.json > results.json
    python -I tools/grade.py results.json
    # or in one step:
    python -I tools/grade.py --run "python -I examples/python_adapter.py {vectors}"

As shipped, the five functions call this repo's strict reference implementation (reference/jpi_ref.py),
so running it unchanged should grade 100%. Rules for a real adapter (see SPEC.md):
  * use your library's normal public API; do not add your own validation here,
  * raise (any exception) to mean "reject"; its text is checked for leaked private key material,
  * raise Unsupported for an op your library has no API for (e.g. thumbprints).
"""
import base64, json, os, sys

# --- replace this block with imports of your library ------------------------------------------
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "reference"))
import jpi_ref as lib  # noqa: E402

LIBRARY, VERSION = "jpi_ref (reference)", "1"


class Unsupported(Exception):
    pass


def verify(jwk: dict, jws: str, allowed_algs: list) -> None:
    """Verify compact JWS `jws` with the public key `jwk`, allowing only `allowed_algs`. Raise to reject."""
    lib.verify(jwk, jws, allowed_algs)


def import_public(jwk: dict):
    """Load `jwk` as a verification key (as from a JWKS). Return the key object; raise to reject."""
    return lib.import_public(jwk)


def import_private(jwk: dict):
    """Load `jwk` as a signing key. Return the key object; raise to reject."""
    return lib.import_private(jwk)


def thumbprint(jwk: dict) -> str:
    """Return the RFC 7638 SHA-256 thumbprint of `jwk`, base64url without padding."""
    return lib.thumbprint(jwk)


def sign(jwk: dict, payload: bytes) -> str:
    """Sign `payload` with private key `jwk` using jwk["alg"]; return the compact JWS."""
    return lib.sign(jwk, payload)
# --- end of the part you replace ---------------------------------------------------------------


def main():
    vectors = json.load(open(sys.argv[1]))["vectors"]
    results = {}
    for v in vectors:
        try:
            if v["op"] == "verify":
                verify(v["jwk"], v["jws"], v["allowed_algs"])
                results[v["id"]] = {"result": "accept"}
            elif v["op"] in ("import_public", "import_private"):
                key = (import_public if v["op"] == "import_public" else import_private)(v["jwk"])
                # The repr is reported so the grader can check it doesn't print the private seed.
                results[v["id"]] = {"result": "accept", "repr": f"{key!r} {key!s}"}
            elif v["op"] == "thumbprint":
                results[v["id"]] = {"result": "value", "value": thumbprint(v["jwk"])}
            elif v["op"] == "sign":
                p = v["payload_b64"]
                payload = base64.urlsafe_b64decode(p + "=" * (-len(p) % 4))
                results[v["id"]] = {"result": "value", "value": sign(v["jwk"], payload)}
            else:
                raise Unsupported(f"unknown op {v['op']}")
        except Unsupported as e:
            results[v["id"]] = {"result": "unsupported", "message": str(e)}
        except Exception as e:  # noqa: BLE001 - every library error is a rejection
            results[v["id"]] = {"result": "reject", "message": f"{type(e).__name__}: {e}"}
    json.dump({"adapter": LIBRARY, "version": VERSION, "results": results}, sys.stdout)


if __name__ == "__main__":
    main()
