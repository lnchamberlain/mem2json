#!/usr/bin/env python3
"""Validate an ISF against Volatility's schemas and look for dangling type references.

usage: python3 validate_isf.py ISF.json SCHEMA.json [SCHEMA.json ...]
       (schemas are in volatility3/schemas/, e.g. schema-6.2.0.json)
needs: pip install jsonschema
"""
import json, lzma, sys
import jsonschema

path = sys.argv[1]
opener = lzma.open if path.endswith(".xz") else open
isf = json.load(opener(path, "rt"))

for sp in sys.argv[2:]:
    errs = list(jsonschema.Draft4Validator(json.load(open(sp))).iter_errors(isf))
    print(f"{sp}: {len(errs)} schema errors")
    for e in errs[:5]:
        print("   ", list(e.path)[:6], e.message[:200])

ut, en, bt = isf["user_types"], isf["enums"], isf["base_types"]
missing = {}
def walk(t, where):
    if not isinstance(t, dict):
        return
    k = t.get("kind")
    if k in ("struct", "union") and t["name"] not in ut:
        missing.setdefault(f"{k} {t['name']}", where)
    if k == "enum" and t["name"] not in en:
        missing.setdefault(f"enum {t['name']}", where)
    if k == "base" and t["name"] not in bt:
        missing.setdefault(f"base {t['name']}", where)
    for key in ("subtype", "type"):
        if key in t:
            walk(t[key], where)

for n, u in ut.items():
    for f, fld in u["fields"].items():
        walk(fld["type"], f"{n}.{f}")
for n, s in isf["symbols"].items():
    walk(s.get("type"), f"symbol {n}")
for n, e in en.items():
    if e["base"] not in bt:
        missing.setdefault(f"enum base {e['base']}", n)

print(f"counts: base_types={len(bt)} user_types={len(ut)} enums={len(en)} symbols={len(isf['symbols'])}")
print(f"dangling references: {len(missing)} (forward-declared structs are normal: dwarf2json's Debian ISF has 98)")
for k, v in list(missing.items())[:10]:
    print("   ", k, "<-", v)
