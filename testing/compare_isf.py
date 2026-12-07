#!/usr/bin/env python3
"""Compare a mem2json ISF against a dwarf2json reference ISF for the same kernel.

Expect to find some minor differences, if it really doesn't work this output will be useful in handling the edge case. 

usage: python3 compare_isf.py OURS.json[.xz] REFERENCE.json[.xz]

Checks, for everything both files define:
  - base types:  size, signedness, kind
  - user types:  size, the set of named fields, each field's offset and type
                 (unnamed_* type names are ignored, since they're generated
                 differently by each tool)
  - enums:       size, base, constants
  - symbols:     address and type
"""
import json, lzma, sys
from collections import Counter

def load(p):
    return json.load((lzma.open if p.endswith(".xz") else open)(p, "rt"))

ours, ref = load(sys.argv[1]), load(sys.argv[2])

def norm(t):
    """Normalize a type descriptor for comparison: anonymous names are tool-specific."""
    if not isinstance(t, dict):
        return t
    out = {}
    for k, v in t.items():
        if k == "name" and isinstance(v, str) and v.startswith("unnamed_"):
            out[k] = "unnamed_*"
        elif isinstance(v, dict):
            out[k] = norm(v)
        else:
            out[k] = v
    return out

def report(title, both, diffs, only_ours, only_ref, show=8):
    print(f"\n== {title}: {both} in both, {len(diffs)} differ, "
          f"{only_ours} only in ours, {only_ref} only in reference")
    for d in diffs[:show]:
        print("   ", d)

# ---- base types
o, r = ours["base_types"], ref["base_types"]
common = sorted(set(o) & set(r))
diffs = [f"{n}: ours={o[n]} ref={r[n]}" for n in common if o[n] != r[n]]
report("base_types", len(common), diffs, len(set(o) - set(r)), len(set(r) - set(o)))

# ---- user types (named only)
o, r = ours["user_types"], ref["user_types"]
common = sorted(n for n in set(o) & set(r) if not n.startswith("unnamed_"))
diffs, kinds = [], Counter()
for n in common:
    a, b = o[n], r[n]
    if a["size"] != b["size"] or a["kind"] != b["kind"]:
        diffs.append(f"{n}: size/kind ours={a['kind']}/{a['size']} ref={b['kind']}/{b['size']}")
        kinds["size"] += 1
        continue
    fa = {k: v for k, v in a["fields"].items() if not k.startswith("unnamed_field_")}
    fb = {k: v for k, v in b["fields"].items() if not k.startswith("unnamed_field_")}
    if set(fa) != set(fb):
        diffs.append(f"{n}: field names differ: only ours={sorted(set(fa)-set(fb))[:4]} only ref={sorted(set(fb)-set(fa))[:4]}")
        kinds["fields"] += 1
        continue
    for f in fa:
        if fa[f]["offset"] != fb[f]["offset"]:
            diffs.append(f"{n}.{f}: offset ours={fa[f]['offset']} ref={fb[f]['offset']}")
            kinds["offset"] += 1
            break
        if norm(fa[f]["type"]) != norm(fb[f]["type"]):
            diffs.append(f"{n}.{f}: type ours={json.dumps(norm(fa[f]['type']))} ref={json.dumps(norm(fb[f]['type']))}")
            kinds["type"] += 1
            break
report("user_types (named)", len(common), diffs,
       len([n for n in set(o) - set(r) if not n.startswith("unnamed_")]),
       len([n for n in set(r) - set(o) if not n.startswith("unnamed_")]))
if kinds:
    print("    by kind:", dict(kinds))

# ---- enums (named only)
o, r = ours["enums"], ref["enums"]
common = sorted(n for n in set(o) & set(r) if not n.startswith("unnamed_"))
diffs = [f"{n}: ours={o[n]['size']}/{o[n]['base']}/{len(o[n]['constants'])} consts "
         f"ref={r[n]['size']}/{r[n]['base']}/{len(r[n]['constants'])} consts"
         for n in common if o[n] != r[n]]
report("enums (named)", len(common), diffs,
       len([n for n in set(o) - set(r) if not n.startswith("unnamed_")]),
       len([n for n in set(r) - set(o) if not n.startswith("unnamed_")]))

# ---- symbols
o, r = ours["symbols"], ref["symbols"]
common = sorted(set(o) & set(r))
addr_diffs = [f"{n}: ours=0x{o[n]['address']:x} ref=0x{r[n]['address']:x}"
              for n in common if o[n]["address"] != r[n]["address"]]
report("symbol addresses", len(common), addr_diffs, len(set(o) - set(r)), len(set(r) - set(o)))
# Only compare types for symbols we gave a type (the rest are void by design).
typed = [n for n in common if (o[n].get("type") or {}).get("name") != "void"]
type_diffs = [f"{n}: ours={json.dumps(norm(o[n].get('type')))} ref={json.dumps(norm(r[n].get('type')))}"
              for n in typed if norm(o[n].get("type")) != norm(r[n].get("type"))]
report("symbol types (typed by mem2json)", len(typed), type_diffs, 0, 0)

for key in ("linux_banner",):
    if key in o and key in r:
        same = o[key].get("constant_data") == r[key].get("constant_data")
        print(f"\n== {key} constant_data identical: {same}")
