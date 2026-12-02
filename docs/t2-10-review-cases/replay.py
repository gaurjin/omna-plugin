# Replay this chat's real conversation into a test Omna, as Claude Code sends it, and
# report whether the owner's "fix T2-10" message gets changed. Prints yes/no only.
import json, sys
from omna_plugin.engine import MaskingSession
from omna_plugin.body import mask_body
rows = [json.loads(l) for l in open(sys.argv[1])]
msgs = []
for r in rows:
    m = r.get("message")
    if r.get("type") in ("user", "assistant") and isinstance(m, dict) and m.get("role") in ("user", "assistant"):
        msgs.append({"role": m["role"], "content": m["content"]})
target = next(i for i, m in enumerate(msgs) if isinstance(m["content"], str) and "fix T2-10" in m["content"])
from omna_plugin import smart as SM
if sys.argv[2] == "smart":
    SM.download_models(); print("models ready:", SM.ready_models())
s = MaskingSession(smart=sys.argv[2] == "smart")
req = {"model": "claude-opus-5-5", "max_tokens": 10, "messages": msgs[:target + 1]}
out = mask_body(s, req)[0]
got = out["messages"][target]["content"]
print("messages:", target + 1, "| owner message changed:", got != msgs[target]["content"])
print("contains T2-10 still:", "T2-10" in got)
blob = json.dumps(out)
print("count 'PASS ' original vs masked:", json.dumps(req).count("PASS "), blob.count("PASS "))
import re
a, b = json.dumps(req), blob
for m in re.finditer(r"PASS ", a):
    ctx = a[max(0, m.start()-60):m.start()+40]
    if ctx not in b: print("STILL MASKED near:", repr(ctx))
