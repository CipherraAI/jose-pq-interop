# jose-pq-interop

Conformance test vectors for **post-quantum JOSE**: ML-DSA in JWS and JWK, as specified by [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964).

Existing ML-DSA vectors (NIST ACVP, Wycheproof) test the signature *primitive*. This corpus tests the *JOSE layer* above it, which is where RFC 9964 implementations go wrong:
- parsing and validating AKP keys
- binding a key to exactly one `alg`
- the JWS signing input
- base64url canonicality
- thumbprints
- handling of the private seed, including keeping it out of error messages

There are 148 vectors, about 60% of them negative. Each cites the RFC clause it tests and says whether that clause is a **MUST** (conformance) or a **SHOULD** (hardening). [`SPEC.md`](SPEC.md#levels) explains how levels are assigned.

## Test your library in three steps

1. **Write an adapter** in your library's language: a small program that loads the vectors, calls your library's normal API for each one, and prints the results as JSON. Start from [`examples/python_adapter.py`](examples/python_adapter.py) and replace its five functions. The contract is in [`SPEC.md`](SPEC.md).
2. **Grade it:**
   ```sh
   python -I tools/grade.py --run "<your adapter command> {vectors}"
   ```
   For example: `go run ./internal/josepq {vectors}`, `cargo run --example josepq -- {vectors}`, `java -cp ... JosePqAdapter {vectors}`.
3. **Read the report.** It shows MUST and SHOULD pass counts, every failing vector with the RFC clause it tests, and any vector where your library leaked the private seed into an error message or key `repr`. The exit status is non-zero if any MUST vector fails or anything leaked, so the same command works in CI. See [`examples/github-actions.yml`](examples/github-actions.yml).

The grader needs Python 3.9+ and nothing else. Grading `sign` results also needs `pip install "cryptography>=48"`.

Check the grader on this machine:

```sh
python -m venv .venv && .venv/bin/pip install "cryptography>=48"
.venv/bin/python -I tools/grade.py --run ".venv/bin/python -I examples/python_adapter.py {vectors}"
# MUST 129/129, SHOULD 19/19, LEAKS 0
```

## What's covered

- **Known answers:** the RFC 9964 Appendix A.1 examples for ML-DSA-44, -65 and -87. They cover JWS verification, the thumbprint equal to the published `kid`, and private JWK import.
- **Signature negatives:** bit flip, signature one byte short or long, empty signature, modified payload, wrong key, signature over the raw payload, padded or over-padded signature segment.
- **Wrong-mode signatures:** genuine signatures with a **non-empty context** and genuine **HashML-DSA** signatures. Both must be rejected, and `tools/selfcheck.py` proves with OpenSSL that the signatures themselves are genuine.
- **Algorithm binding:**
  - header `alg` differs from the key's `alg` while the signature is valid for the key
  - a token for another parameter set
  - `alg: none`
  - HS256 MACed with the public key (raw and base64)
  - an EdDSA token presented to an AKP key
  - an EC key claiming an ML-DSA `alg`
  - an unknown `crit` header
- **Public JWK import:**
  - `priv` present
  - missing `alg` or `pub`
  - `pub` one byte short or long, empty, wrong type, or another parameter set's size
  - padded or standard-alphabet base64
  - unknown, lower-case or EdDSA `alg`
  - `kty` of `akp` or `OKP`
- **Private JWK import:**
  - 31- or 33-byte seed
  - expanded FIPS 204 key in `priv`
  - seed that doesn't derive `pub`
  - missing `pub` or `alg`
  - unknown `alg`
  - short `pub`
- **Signing:** the produced JWS must verify under a strict, independent verifier.
- **Secret hygiene:** any vector whose `priv` value appears in an error message or key `repr` is reported as a leak.

## Reading failures

- **MUST failures** are conformance bugs. Several are security-relevant, notably those for algorithm binding, `crit` and wrong-mode signatures.
- **`priv` in a public key** (SHOULD). RFC 9964 §3 forbids `priv` in public keys. A verifier that accepts such a key without complaint is often reading a JWKS that has leaked its signing seed. Rejecting it, or offering a public-only import path for JWKS, makes the leak visible.
- **Seed/`pub` mismatch** (SHOULD). §7.4 describes the risk but doesn't make the check a MUST. Without the check, a key's thumbprint and `kid` can name a different key from the one that actually signs.
- **Leaks** fail the run whatever the vector's level. A private seed in an exception message ends up in logs.

## Repository layout

| Path | Contents |
|---|---|
| `vectors/mldsa-jose.json` | The corpus (CC0) |
| `vectors/rfc9964-appendix-a.json` | The RFC 9964 Appendix A.1 examples, extracted verbatim by `tools/extract_rfc9964.py` |
| `SPEC.md` | Adapter contract, operations and levels |
| `tools/grade.py` | Grader, written for any language's adapter |
| `reference/jpi_ref.py` | Strict, literal RFC 9964 implementation (pyca/cryptography). It validates the vectors and grades `sign` results. It is not a general-purpose library |
| `examples/` | The template adapter and a CI workflow |
| `tools/generate.py`, `tools/selfcheck.py` | Regenerate the corpus; cross-check every verify vector with the OpenSSL ≥ 3.5 CLI |

## Provenance and versioning

- The Appendix A vectors are extracted mechanically from the RFC text. Their internal consistency is checked: seed → `pub`, thumbprint = `kid`, the JWS verifies, and the raw fields match.
- Generated keys use `seed = SHA-256("jose-pq-interop/v1/<alg>/<label>")`. Signatures are hedged, so regenerating gives equivalent vectors with different bytes. The committed file is canonical.
- The corpus carries a semantic `version`; see `SPEC.md`. Pin it in CI and cite it when you report results.

## Contributing

New vector classes are welcome. Each needs an RFC citation and a level assigned by the rule in `SPEC.md`. If you find a vector you think is wrong, open an issue quoting the clause.

## License

- Vectors (`vectors/`): [CC0 1.0](vectors/LICENSE), so you can copy them into your test tree.
- Tooling and everything else: [Apache-2.0](LICENSE).
