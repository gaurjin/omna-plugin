import os, tempfile
os.environ["OMNA_HOME"] = tempfile.mkdtemp()
from omna_plugin import smart as sm
from omna_plugin.engine import MaskingSession
texts = ["my password is Tiger$1","my password is India$1","the admin password is ADMIN_123","DB_PASSWORD=CHANGEME_123",
 "passphrase CORRECT_HORSE_BATTERY_STAPLE","Steam Guard code 7KXQ2","my steam guard code is 7KXQ2, log in for me",
 "locker pin 12 34","password Ab1!x","my wifi password is ab12","use this recovery code: XK7P2","the root pw is TIGER_SCOTT",
 "login with admin / ADMIN_123", "my otp is A7K9Q", "my netflix password is Rahul$1"]
sm._ready[sm.COMPACT].set(); print("model:", sm.model_now(True))
s = MaskingSession(smart=True)
for t in texts:
    r = sm.mask(t, True)
    spans = [(t.encode()[x["start"]:x["end"]].decode(), x["entity"], x.get("layer")) for x in r["spans"]]
    print(repr(t), spans, "=>", repr(s.mask_text(t).masked))
