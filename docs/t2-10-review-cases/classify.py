import json, sys, collections
from omna_plugin import smart as SM
SM.download_models()
texts = []
for f in sys.argv[1:]:
    for l in open(f):
        r = json.loads(l); m = r.get("message")
        if not isinstance(m, dict): continue
        c = m.get("content")
        if isinstance(c, str): texts.append(c)
        elif isinstance(c, list):
            for b in c:
                if b.get("type") == "text": texts.append(b["text"])
                elif b.get("type") == "tool_result":
                    cc = b.get("content")
                    if isinstance(cc, str): texts.append(cc)
                    elif isinstance(cc, list): texts += [x.get("text","") for x in cc if isinstance(x, dict)]
seen = collections.Counter()
for t in texts:
    if not t or len(t) > 20000: continue
    raw = SM.mask(t, True)
    for x in raw["spans"]:
        if x.get("layer") == "L3" and "SECRET" in x.get("entity","") or x.get("entity") in ("PASSWORD",) and x.get("layer")=="L3":
            seen[(t.encode()[x["start"]:x["end"]].decode("utf-8","replace"), x["entity"])] += 1
by_len = collections.Counter()
for (v, e), n in seen.most_common():
    by_len[min(len(v), 12)] += n
print("L3-only secret catches by length (12 = 12+):", sorted(by_len.items()))
print("distinct values:", len(seen))
for (v, e), n in sorted(seen.items(), key=lambda kv: len(kv[0][0]))[:60]:
    print(f"{n:3d}  len={len(v):3d}  {e:16s} {v[:40]!r}")
