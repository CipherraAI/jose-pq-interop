"""Grade a JOSE library's adapter output against the RFC 9964 vectors.

An adapter is a small program, in any language, that loads the vectors with your library and writes one
result per vector (see SPEC.md). This script grades that output.

  # grade a results file your adapter already wrote
  python -I tools/grade.py results.json

  # or let this script run the adapter; {vectors} is replaced by the absolute vectors path
  python -I tools/grade.py --run "go run ./jose-pq-adapter {vectors}"

Exit status: 0 if every MUST vector passes, none is missing, and no private key material leaked;
1 otherwise (--strict also fails on SHOULD vectors); 2 if the adapter or its output is unusable.

Only grading `sign` results needs pyca/cryptography >= 48 (for the strict reference verifier).
Without it, `sign` vectors are reported as "ungraded" and nothing else changes.
"""
import argparse, base64, json, os, shlex, subprocess, sys
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_VECTORS = os.path.join(ROOT, "vectors", "mldsa-jose.json")
RESULTS = ("accept", "reject", "value", "unsupported")


def secret_markers(jwk):
    """Strings that must never appear in errors or key reprs: the priv value, in base64url and hex."""
    priv = jwk.get("priv") if isinstance(jwk, dict) else None
    if not isinstance(priv, str) or len(priv) < 16:
        return []
    out = [priv[:24]]
    try:
        out.append(base64.urlsafe_b64decode(priv + "=" * (-len(priv) % 4)).hex()[:32])
    except Exception:  # noqa: BLE001
        pass
    return out


def redact(text, markers):
    for m in markers:
        text = text.replace(m, "<REDACTED-PRIV>")
    return text


_ref = None


def reference():
    """The strict reference verifier, loaded only when a `sign` result needs grading."""
    global _ref
    if _ref is None:
        sys.path.insert(0, os.path.join(ROOT, "reference"))
        try:
            import jpi_ref
            _ref = jpi_ref
        except ImportError:  # cryptography missing or without ML-DSA
            _ref = False
    return _ref


def grade(v, r):
    res = r.get("result")
    if res is None:
        return "missing"
    if res not in RESULTS:
        return "fail"
    if res == "unsupported":
        return "unsupported"
    if v["op"] == "thumbprint":
        return "pass" if res == "value" and r.get("value") == v["expected"] else "fail"
    if v["op"] == "sign":
        if res != "value" or not isinstance(r.get("value"), str):
            return "fail"
        ref = reference()
        if not ref:
            return "ungraded"
        public = {k: x for k, x in v["jwk"].items() if k != "priv"}
        try:
            ref.verify(public, r["value"], [v["jwk"]["alg"]])
            return "pass"
        except Exception:  # noqa: BLE001
            return "fail"
    return "pass" if res == v["expected"] else "fail"


def die(msg):
    print(msg, file=sys.stderr)
    sys.exit(2)


def run_adapter(command, vectors_path):
    args = shlex.split(command)
    if any("{vectors}" in a for a in args):
        args = [a.replace("{vectors}", vectors_path) for a in args]
    else:
        args.append(vectors_path)
    p = subprocess.run(args, capture_output=True, text=True)
    if p.returncode != 0:
        die(f"adapter exited {p.returncode}:\n{p.stderr[-3000:]}")
    return p.stdout


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("results", nargs="?", help="adapter output file (JSON); '-' for stdin")
    src.add_argument("--run", metavar="CMD", help="adapter command to run; {vectors} is replaced by the vectors path")
    ap.add_argument("--vectors", default=DEFAULT_VECTORS, help="vectors file (default: vectors/mldsa-jose.json)")
    ap.add_argument("--strict", action="store_true", help="also fail on SHOULD vectors")
    ap.add_argument("--all", action="store_true", help="list every vector, not just failures")
    ap.add_argument("--json", metavar="OUT", help="write the graded results to OUT as JSON")
    a = ap.parse_args()

    vectors_path = os.path.abspath(a.vectors)
    corpus = json.load(open(vectors_path))
    vectors = corpus["vectors"]
    if a.run:
        raw = run_adapter(a.run, vectors_path)
    else:
        raw = sys.stdin.read() if a.results == "-" else open(a.results).read()
    try:
        out = json.loads(raw)
        results = out["results"]
        assert isinstance(results, dict)
    except Exception as e:  # noqa: BLE001
        die(f"adapter output is not valid results JSON ({e!r}). See SPEC.md, 'Adapter output'.\n"
            f"First 500 bytes:\n{raw[:500]}")
    known = {v["id"] for v in vectors}
    extra = sorted(set(results) - known)

    graded, leaks = [], []
    for v in vectors:
        r = results.get(v["id"], {})
        if not isinstance(r, dict):
            r = {"result": r}
        g = grade(v, r)
        markers = secret_markers(v.get("jwk"))
        text = f"{r.get('message') or ''}{r.get('repr') or ''}"
        leaked = any(m in text for m in markers)
        if leaked:
            leaks.append(v["id"])
        graded.append({"id": v["id"], "op": v["op"], "level": v["level"], "rfc": v["rfc"],
                       "expected": "thumbprint" if v["op"] == "thumbprint" else v["expected"],
                       "got": r.get("result"), "grade": g, "leak": leaked,
                       "message": redact(str(r.get("message") or ""), markers)[:300]})

    c = Counter((g["level"], g["grade"]) for g in graded)
    name = out.get("harness") or out.get("adapter") or "adapter"
    print(f"{name} {out.get('version') or ''}".strip())
    print(f"corpus {corpus.get('version', '?')} ({os.path.relpath(vectors_path)}, {len(vectors)} vectors)\n")
    for level in ("must", "should"):
        tot = sum(n for (lv, _), n in c.items() if lv == level)
        parts = [f"{c[(level, k)]} {k}" for k in ("pass", "fail", "unsupported", "missing", "ungraded") if c[(level, k)]]
        print(f"  {level.upper():6} {c[(level, 'pass')]}/{tot - c[(level, 'unsupported')] - c[(level, 'ungraded')]} pass"
              f"   ({', '.join(parts)})")
    print(f"  LEAKS  {len(leaks)}" + (f"   private key material in error/repr: {', '.join(leaks)}" if leaks else ""))
    if extra:
        print(f"  note: {len(extra)} result id(s) not in this corpus, ignored (e.g. {extra[0]})")

    shown = graded if a.all else [g for g in graded if g["grade"] in ("fail", "missing") or g["leak"]]
    if shown:
        print(f"\n{'grade':9} {'level':6} {'expected':10} {'got':11} vector / clause")
        for g in sorted(shown, key=lambda g: (g["level"] != "must", g["grade"] == "pass", g["id"])):
            flag = " LEAK" if g["leak"] else ""
            print(f"{g['grade']:9} {g['level']:6} {g['expected']:10} {str(g['got']):11} {g['id']}{flag}\n"
                  f"{'':39}{g['rfc']}" + (f"\n{'':39}{g['message'][:160]}" if g["message"] and g["grade"] != "pass" else ""))
    if c[("must", "ungraded")] + c[("should", "ungraded")]:
        print("\nsign results are ungraded: install pyca/cryptography >= 48 to verify them with the reference.")

    if a.json:
        json.dump({"adapter": name, "version": out.get("version"), "corpus": corpus.get("version"),
                   "leaks": leaks, "results": graded}, open(a.json, "w"), indent=1)

    bad = c[("must", "fail")] + c[("must", "missing")] + c[("should", "missing")] + len(leaks)
    if a.strict:
        bad += c[("should", "fail")]
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
