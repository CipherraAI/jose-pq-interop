# Adapter specification

An **adapter** connects one JOSE library to this corpus. It is a small program in your library's own language, usually kept in your own test tree, that:

1. reads `vectors/mldsa-jose.json`, whose path it gets as its only argument;
2. calls your library's normal public API for each vector;
3. prints one JSON document to stdout with one result per vector.

`tools/grade.py` does all the grading. The adapter never decides pass or fail, so it stays small: about 60 lines in Python (see `examples/python_adapter.py`).

## Vector file

```json
{
 "schema": "jose-pq-interop/v1",
 "version": "1.1.0",
 "count": 148,
 "vectors": [
  {
   "id": "neg-mldsa65-header-alg-mismatch",
   "op": "verify",
   "expected": "reject",
   "level": "must",
   "rfc": "RFC 9964 §3, RFC 7517 §4.4, RFC 8725 §3.1",
   "description": "Key alg ML-DSA-65, header alg ML-DSA-87, signature valid for the ML-DSA-65 key...",
   "jwk": {"kty": "AKP", "alg": "ML-DSA-65", "pub": "..."},
   "jws": "eyJhbGciOi...",
   "allowed_algs": ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
  }
 ]
}
```

`version` follows semantic versioning:
- **major**: the schema changed.
- **minor**: vectors were added, or a vector's level or expected result changed.
- **patch**: only descriptions or citations changed.

Pin a version in CI, and say which one you ran when you report results.

## Operations

| `op` | Inputs | What the adapter does | Correct result |
|---|---|---|---|
| `verify` | `jwk`, `jws`, `allowed_algs`, `payload_is_json_object` | Verify the compact JWS with `jwk` as the verification key, allowing only `allowed_algs`, as an application would configure it | `accept` or `reject`, per `expected` |
| `import_public` | `jwk` | Load the JWK as a *verification* key, as when reading a JWKS | `accept` or `reject`, per `expected` |
| `import_private` | `jwk` | Load the JWK as a *signing* key | `accept` or `reject`, per `expected` |
| `thumbprint` | `jwk` | Compute the RFC 7638 SHA-256 thumbprint, base64url without padding | `value` equal to `expected` |
| `sign` | private `jwk`, `payload_b64` | Sign the decoded payload with `jwk["alg"]` and return the compact JWS | `value`; the grader checks it with the strict reference verifier |

JWT-only libraries that can't verify a non-JSON payload may report `unsupported` for a `verify` vector whose `payload_is_json_object` is `false`. The RFC 9964 Appendix A examples sign a text payload.

## Adapter output

```json
{"adapter": "mylib", "version": "2.3.0",
 "results": {
  "neg-mldsa65-header-alg-mismatch": {"result": "reject", "message": "InvalidAlgorithm: ..."},
  "pos-mldsa65-import-public":       {"result": "accept", "repr": "<MLDSAPublicKey ...>"},
  "pos-mldsa65-thumbprint":          {"result": "value",  "value": "Q2l..."},
  "neg-mldsa44-private-expanded":    {"result": "unsupported", "message": "no private JWK API"}
 }}
```

- `result` is one of `accept`, `reject`, `value` or `unsupported`.
- `message` is optional. It is the library's error text when the result is `reject`.
- `repr` is optional. It is the string form of an imported key object.
- `value` holds the thumbprint or the JWS.

Every vector id should appear in the output. A missing id fails the run, so a crashed adapter can't pass silently.

## Rules for adapters

1. **Use the API an application would use.** Don't add your own checks in the adapter. The point is to measure the library.
2. **Any library error means `reject`.** Put its text in `message`.
3. **Report the error text and the key's `repr`.** The grader scans both for the vector's `priv` value, in base64url and in hex. If any is found, that's a *leak*, and the run fails even if the vector passed. Leaked seeds in logs are the most serious class of bug found so far.
4. **Force lazy parsing.** If your library parses keys lazily, make it fully load the key, as a real signer or verifier would on first use.
5. **Use `unsupported` only for missing APIs.** Report it for an operation your library has no API for, never to hide a failure. Unsupported vectors aren't counted as passes.

## Levels

`level` states what the RFCs require of a *consumer*. Each vector cites the clause its level comes from.

- **`must`**: an RFC requires the consumer to reject, or the input has no defined meaning. Examples: RFC 7515 §4.1.11 (unknown `crit`), RFC 7515 §5.2 (signature not cleanly base64url-decodable), RFC 8725 §3.1 (a key bound to one algorithm), RFC 9964 §7.3 (seed length). A conformant library passes all of them.
- **`should`**: the input breaks a rule aimed at the *producer* but still has a well-defined meaning (e.g. `priv` in a public key), or the consumer rule is itself a SHOULD (e.g. RFC 7517 §5). Failing these is a hardening gap, not non-conformance.

## Grading

```sh
python -I tools/grade.py results.json            # grade a file
python -I tools/grade.py --run "CMD {vectors}"   # run the adapter, then grade
```

| Flag | Effect |
|---|---|
| `--vectors PATH` | Use another corpus file |
| `--strict` | Also fail on SHOULD vectors |
| `--all` | List passing vectors too |
| `--json OUT` | Write the graded results, with any leaked material redacted |

Exit status:
- `0`: every MUST vector passes, none is missing, and nothing leaked.
- `1`: at least one of those conditions is not met.
- `2`: the adapter failed or its output is unusable.

Only `sign` grading needs pyca/cryptography ≥ 48. Without it, `sign` vectors are reported as *ungraded*.
