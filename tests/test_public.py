"""Public smoke tests for BLE pairing capability handling."""

from __future__ import annotations

import hashlib

import pytest

from ble_pairing import (
    check_passkey,
    derive_ltk,
    evaluate,
    pairing_state,
    parse_capabilities,
    select_method,
)

RAND = "0011223344556677"
EDIV = "abcd"


def caps(io="display_yes_no", oob=0, mitm=1, bonding=1, sc=1, keypress=0):
    return "; ".join([
        "io=" + io,
        "oob=" + str(oob),
        "mitm=" + str(mitm),
        "bonding=" + str(bonding),
        "sc=" + str(sc),
        "keypress=" + str(keypress),
    ])


def method(io_local, io_peer, oob_local=0, oob_peer=0, mitm_local=1, mitm_peer=1):
    return select_method(
        parse_capabilities(caps(io_local, oob=oob_local, mitm=mitm_local)),
        parse_capabilities(caps(io_peer, oob=oob_peer, mitm=mitm_peer)),
    )


CTX = {
    "peer": caps(),
    "passkey": "123456",
    "rand": RAND,
    "ediv": EDIV,
    "state": "key_exchange",
    "event": "encrypt",
}


def test_capabilities_are_strict() -> None:
    parsed = parse_capabilities(caps(io="keyboard_display", oob=1, mitm=0, bonding=1, sc=0))
    assert parsed["io"] == "keyboard_display"
    assert parsed["oob"] == 1
    assert parsed["mitm"] == 0
    assert parsed["keypress"] == 0
    with pytest.raises(ValueError):
        parse_capabilities(caps(io="camera"))
    with pytest.raises(ValueError):
        parse_capabilities(caps(oob=2))
    with pytest.raises(ValueError):
        parse_capabilities("io=display_only; oob=0; mitm=1; bonding=1")
    with pytest.raises(ValueError):
        parse_capabilities(caps() + "; sc=1")


def test_association_model_matrix() -> None:
    assert method("display_yes_no", "keyboard_display") == "numeric_comparison"
    assert method("keyboard_display", "keyboard_display") == "numeric_comparison"
    assert method("keyboard_only", "display_only") == "passkey_entry"
    assert method("display_only", "keyboard_only") == "passkey_entry"
    assert method("no_input_no_output", "no_input_no_output", oob_local=1, oob_peer=1) == "oob"
    with pytest.raises(ValueError):
        method("no_input_no_output", "no_input_no_output", oob_local=1)
    assert method("no_input_no_output", "no_input_no_output", oob_local=1,
                  mitm_local=0, mitm_peer=0) == "just_works"
    assert method("keyboard_only", "keyboard_only", mitm_local=0, mitm_peer=0) == "just_works"
    with pytest.raises(ValueError):
        method("no_input_no_output", "no_input_no_output")
    with pytest.raises(ValueError):
        method("display_only", "display_only")


def test_passkey_is_six_digits() -> None:
    assert check_passkey("123456") == 123456
    assert check_passkey("000001") == 1
    assert check_passkey("999999") == 999999
    for bad in ("12345", "1234567", "12345a", " 12345", "", 123456):
        with pytest.raises(ValueError):
            check_passkey(bad)


def test_key_derivation_binds_the_model() -> None:
    expected = hashlib.sha256(
        ("|".join(("numeric_comparison", "123456", RAND, EDIV))).encode("ascii")
    ).hexdigest()
    assert derive_ltk("numeric_comparison", 123456, RAND, EDIV) == expected
    assert derive_ltk("passkey_entry", 123456, RAND, EDIV) != expected
    assert derive_ltk("numeric_comparison", 123456, RAND, "abce") != expected
    with pytest.raises(ValueError):
        derive_ltk("advertise", 123456, RAND, EDIV)
    with pytest.raises(ValueError):
        derive_ltk("numeric_comparison", 123456, "0011", EDIV)


def test_state_machine_and_pipeline() -> None:
    assert pairing_state("idle", "start") == "feature_exchange"
    assert pairing_state("feature_exchange", "confirm") == "key_exchange"
    assert pairing_state("key_exchange", "encrypt") == "encrypted"
    assert pairing_state("encrypted", "fail") == "failed"
    with pytest.raises(ValueError):
        pairing_state("failed", "start")
    with pytest.raises(ValueError):
        pairing_state("idle", "encrypt")
    expected_key = hashlib.sha256(
        ("|".join(("numeric_comparison", "123456", RAND, EDIV))).encode("ascii")
    ).hexdigest()
    assert evaluate(caps(), CTX) == {
        "verdict": "allow",
        "stage": "settle",
        "reason": "",
        "method": "numeric_comparison",
        "key": expected_key,
        "state": "encrypted",
    }
    downgraded = evaluate(
        caps(io="no_input_no_output"),
        {"peer": caps(io="no_input_no_output"), "passkey": "123456", "rand": RAND,
         "ediv": EDIV, "state": "key_exchange", "event": "encrypt"},
    )
    assert (downgraded["stage"], downgraded["reason"], downgraded["method"], downgraded["state"]) == (
        "method", "no_mitm", None, "key_exchange"
    )
    bad = evaluate(caps(), dict(CTX, passkey="12345"))
    assert (bad["stage"], bad["reason"], bad["state"]) == ("passkey", "bad_passkey", "key_exchange")