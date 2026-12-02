import os, tempfile
os.environ["OMNA_HOME"] = tempfile.mkdtemp()
from omna_plugin import smart as sm, engine
sm._ready[sm.COMPACT].set()
texts = ["passphrase CORRECT_HORSE_BATTERY_STAPLE","Steam Guard code 7KXQ2","use this recovery code: XK7P2",
 "my backup code is K7P2Q","my vault passphrase is PURPLE_MONKEY_DISHWASHER","the api secret is ABCD_EFGH_IJKL_42",
 "export SIGNING_SECRET=BLUE_FALCON_77","my ssh key passphrase is ORANGE_TIGER","door code AB12, pls note","pin: 1234"]
for label in ("after", "before"):
    if label == "before":
        engine._code_not_secret = lambda v, e: False
    s = engine.MaskingSession(smart=True)
    for t in texts:
        r = sm.mask(t, True)
        sp = [(t.encode()[x["start"]:x["end"]].decode(), x["entity"], x.get("layer")) for x in r["spans"]]
        print(label, repr(t), sp, "=>", repr(s.mask_text(t).masked))
