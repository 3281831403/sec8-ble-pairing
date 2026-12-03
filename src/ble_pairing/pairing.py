"""BLE pairing capability parsing, association model choice and key derivation.

Capabilities are a semicolon separated ``key=value`` list with five switches
that only accept ``0`` or ``1``.  The association model follows the IO matrix:
OOB needs both sides, numeric comparison needs two displays, passkey entry needs
one keyboard and one display, and a MITM requirement that cannot be satisfied is
an error rather than a downgrade.  ``evaluate`` runs parse, method, passkey,
derive, state and settle in that order.
"""

from __future__ import annotations

import hashlib

IO_CAPS = (
    "no_input_no_output",
    "display_only",
    "display_yes_no",
    "keyboard_only",
    "keyboard_display",
)
METHODS = ("just_works", "passkey_entry", "numeric_comparison", "oob")
SWITCHES = ("oob", "mitm", "bonding", "sc", "keypress")
STATES = ("idle", "feature_exchange", "key_exchange", "encrypted", "failed")
EVENTS = ("start", "confirm", "encrypt", "fail")
TERMINAL = ("failed",)
_TRANSITIONS = {
    ("idle", "start"): "feature_exchange",
    ("feature_exchange", "confirm"): "key_exchange",
    ("key_exchange", "encrypt"): "encrypted",
    ("idle", "fail"): "failed",
    ("feature_exchange", "fail"): "failed",
    ("key_exchange", "fail"): "failed",
    ("encrypted", "fail"): "failed",
}
_HEX = set("0123456789abcdef")
_DISPLAY = ("display_yes_no", "keyboard_display")
_DISPLAY_ANY = ("display_only", "display_yes_no", "keyboard_display")
_KEYBOARD = ("keyboard_only", "keyboard_display")
_ERROR = "invalid ble pairing input"


def parse_capabilities(text):
    """Parse the capability block; duplicates and switch values are strict."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    fields = {}
    seen = []
    for part in (item.strip() for item in text.split(";")):
        if not part:
            continue
        key, separator, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key in fields:
            raise ValueError(_ERROR)
        fields[key] = value
        seen.append(key)
    if "io" not in fields:
        raise ValueError(_ERROR)
    io_cap = fields["io"].lower()
    if io_cap not in IO_CAPS:
        raise ValueError(_ERROR)
    parsed = {"io": io_cap}
    for name in SWITCHES:
        raw = fields.get(name, "0")
        if raw not in ("0", "1"):
            raise ValueError(_ERROR)
        parsed[name] = int(raw)
    for name in ("oob", "mitm", "bonding", "sc"):
        if name not in fields:
            raise ValueError(_ERROR)
    parsed["fields"] = tuple(sorted(seen))
    return parsed


def select_method(local, peer):
    """Return the association model, refusing to downgrade a MITM request."""
    if local["oob"] and peer["oob"]:
        return "oob"
    if not (local["mitm"] or peer["mitm"]):
        return "just_works"
    local_display = local["io"] in _DISPLAY
    peer_display = peer["io"] in _DISPLAY
    local_display_any = local["io"] in _DISPLAY_ANY
    peer_display_any = peer["io"] in _DISPLAY_ANY
    local_keyboard = local["io"] in _KEYBOARD
    peer_keyboard = peer["io"] in _KEYBOARD
    if local_display and peer_display:
        return "numeric_comparison"
    if (local_keyboard and peer_display_any) or (peer_keyboard and local_display_any):
        return "passkey_entry"
    raise ValueError(_ERROR)


def check_passkey(value):
    """Return the numeric passkey; exactly six digits are required."""
    if not isinstance(value, str):
        raise ValueError(_ERROR)
    if len(value) != 6 or not value.isdigit():
        raise ValueError(_ERROR)
    number = int(value)
    if not 0 <= number <= 999999:
        raise ValueError(_ERROR)
    return number


def derive_ltk(method, passkey, rand, ediv):
    """Derive the long term key from the model, passkey, random and ediv."""
    if method not in METHODS:
        raise ValueError(_ERROR)
    if isinstance(passkey, bool) or not isinstance(passkey, int):
        raise ValueError(_ERROR)
    if not 0 <= passkey <= 999999:
        raise ValueError(_ERROR)
    for part, size in ((rand, 16), (ediv, 4)):
        if not isinstance(part, str):
            raise ValueError(_ERROR)
        text = part.strip().lower()
        if len(text) != size or not set(text) <= _HEX:
            raise ValueError(_ERROR)
    payload = "|".join((method, str(passkey), rand.strip().lower(), ediv.strip().lower()))
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


def pairing_state(state, event):
    """Return the successor pairing state; failed is terminal."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        raise ValueError(_ERROR)
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def evaluate(text, ctx):
    """Walk the six ordered stages and return one atomic result."""
    result = {
        "verdict": "none",
        "stage": "parse",
        "reason": "malformed",
        "method": None,
        "key": None,
        "state": None,
    }
    try:
        local = parse_capabilities(text)
        peer = parse_capabilities(ctx["peer"])
        state = ctx["state"]
        event = ctx["event"]
    except (ValueError, KeyError, TypeError):
        return result
    if state not in STATES or event not in EVENTS:
        return result
    result["state"] = state
    result["stage"] = "method"
    result["reason"] = "no_mitm"
    try:
        method = select_method(local, peer)
    except (ValueError, KeyError, TypeError):
        return result
    result["stage"] = "passkey"
    result["reason"] = "bad_passkey"
    passkey = 0
    if method in ("passkey_entry", "numeric_comparison"):
        try:
            passkey = check_passkey(ctx["passkey"])
        except (ValueError, KeyError, TypeError):
            return result
    result["stage"] = "derive"
    result["reason"] = "bad_key"
    try:
        key = derive_ltk(method, passkey, ctx["rand"], ctx["ediv"])
    except (ValueError, KeyError, TypeError):
        return result
    result["stage"] = "state"
    result["reason"] = "bad_transition"
    try:
        settled = pairing_state(state, event)
    except ValueError:
        return result
    result["method"] = method
    result["key"] = key
    result["state"] = settled
    result["stage"] = "settle"
    result["reason"] = ""
    result["verdict"] = "allow"
    return result