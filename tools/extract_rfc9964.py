"""Extract the RFC 9964 Appendix A.1 (JOSE) examples from the RFC plain text.

Usage: python -I tools/extract_rfc9964.py rfc9964.txt vectors/rfc9964-appendix-a.json
"""
import json, re, sys

src, out = sys.argv[1], sys.argv[2]
lines = open(src, encoding="utf-8").read().split("\n")
start = next(i for i, l in enumerate(lines) if l.startswith("A.1.  JOSE"))
end = next(i for i, l in enumerate(lines) if l.startswith("A.2.  COSE"))
page_junk = re.compile(r"^(RFC 9964 .*\d{4}|.*\[Page \d+\]|\f.*)$")
figures, buf = [], []
for l in lines[start + 1:end]:
    l = l.replace("\f", "")
    if page_junk.match(l):
        continue
    m = re.match(r"^\s+Figure \d+: (ML_DSA_\d+)\s*$", l)
    if m:
        doc = json.loads("".join(x.strip() if x.startswith(" ") else x for x in buf))
        figures.append({"figure": m.group(1), **doc})
        buf = []
        continue
    if l.strip():
        buf.append(l)
json.dump({"source": "RFC 9964 Appendix A.1 (JOSE)", "examples": figures}, open(out, "w"), indent=1)
print(f"extracted {len(figures)} examples:", [ (f['jwk']['alg'], len(f['jws'])) for f in figures])
