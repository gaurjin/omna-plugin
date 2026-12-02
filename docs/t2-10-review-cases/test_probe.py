import sys, pytest
sys.path.insert(0, "/Users/gaurav/Developer/Omna Labs/omna-plugin/tests")
from test_engine import home, keychain, _catches  # noqa
import omna_pii_mask
from omna_plugin import receipts

CASES = [
    ("my password is Tiger$1", "Tiger$1", "PASSWORD"),
    ("my password is India$1", "India$1", "GENERIC_SECRET"),
    ("wifi password: abc12$1", "abc12$1", "GENERIC_SECRET"),
    ("the admin password is ADMIN_123", "ADMIN_123", "PASSWORD"),
    ("DB_PASSWORD=CHANGEME_123", "CHANGEME_123", "GENERIC_SECRET"),
    ("export DB_PASS=WELCOME_1", "WELCOME_1", "GENERIC_SECRET"),
    ("passphrase CORRECT_HORSE_BATTERY_STAPLE", "CORRECT_HORSE_BATTERY_STAPLE", "PASSWORD"),
    ("Steam Guard code 7KXQ2", "7KXQ2", "GENERIC_SECRET"),
    ("my password is $abc12", "$abc12", "PASSWORD"),
    ("locker pin 12 34", "12 34", "PASSWORD"),
    ("password Ab1!x", "Ab1!x", "PASSWORD"),
    ("redis password is QUJD==", "QUJD==", "GENERIC_SECRET"),
    ("PASSWORD=hunter2x9", "hunter2x9", "PASSWORD"),
    ("my password is hunter2x9 ok", "hunter2x9 ", "PASSWORD"),
]

@pytest.mark.parametrize("text,val,ent", CASES)
def test_probe(home, monkeypatch, text, val, ent):
    rules = omna_pii_mask.mask(text, model=False, audit_key=receipts.fingerprint_key())
    l2 = [(text.encode()[s["start"]:s["end"]].decode(), s["entity"], s.get("layer")) for s in rules["spans"]]
    out = _catches(monkeypatch, text, [(val, ent)])
    core = val.strip().strip("$")
    print(f"\nPROBE {text!r} rules={l2} out={out!r} LEAK={core in out}")
