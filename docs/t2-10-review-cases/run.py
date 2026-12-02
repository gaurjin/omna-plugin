import os, sys, tempfile, json
os.environ["OMNA_HOME"] = tempfile.mkdtemp()
from omna_plugin import smart as sm, engine
sm._ready[sm.COMPACT].set()
orig = engine._code_not_secret
cases = [l.rstrip("\n").replace("\\n","\n") for l in open(sys.argv[1]) if l.strip() and not l.startswith("#")]
for t in cases:
    engine._code_not_secret = lambda *a: False
    b = engine.MaskingSession(smart=True).mask_text(t).masked
    engine._code_not_secret = orig
    a = engine.MaskingSession(smart=True).mask_text(t).masked
    flag = "LEAK?" if a != b else "same"
    print(f"{flag} | {t!r}\n   B: {b!r}\n   A: {a!r}")
