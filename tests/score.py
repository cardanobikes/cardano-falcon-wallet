"""Compares a judge result file with the expected results: python3 tests/score.py tests/result.json tests/expected.json"""
import json, sys
d = json.load(open(sys.argv[1])); e = json.load(open(sys.argv[2]))
assert d.get("ok"), d
bad = [c["id"] for c in d["cases"] if (c["result"] == {"unit": True}) != e[c["id"]]]
for c in d["cases"]:
    acc = "accepted" if c["result"] == {"unit": True} else "rejected"
    print(f'{c["id"]:34s} {acc:9s} cpu {c["cpu"] / 1e6:8.1f}M  mem {c["mem"] / 1e6:6.3f}M  fee {c["fee_lovelace"] / 1e6:.4f} ADA')
print("mismatches:", bad or "none")
