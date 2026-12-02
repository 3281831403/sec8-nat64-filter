"""Public smoke tests for NAT64 prefix handling and filtering."""

from __future__ import annotations

import pytest

from nat64 import (
    acl_lookup,
    conntrack,
    embed_v4,
    evaluate,
    map_port,
    parse_prefix,
    parse_v4,
    parse_v6,
)

PREFIX = "64:ff9b::/96"
SYNTH = "0064ff9b0000000000000000c0000207"
CTX = {
    "prefix": PREFIX,
    "v6": "2001:db8::5",
    "rules": [(0, bytes(16), "deny"), (32, parse_v6("64:ff9b::"), "allow")],
    "port": 2048,
    "low": 1024,
    "high": 65535,
    "state": "new",
    "event": "syn",
}


def test_addresses_are_strict() -> None:
    assert parse_v4("192.0.2.7") == (192, 0, 2, 7)
    assert parse_v4("0.0.0.0") == (0, 0, 0, 0)
    for bad in ("192.0.2.07", "192.00.2.7", "256.0.0.1", "1.2.3", "1.2.3.4.5", "1.2.3.a"):
        with pytest.raises(ValueError):
            parse_v4(bad)
    assert parse_v6("::") == bytes(16)
    assert parse_v6("2001:db8::1") == parse_v6("2001:0db8:0000:0000:0000:0000:0000:0001")
    assert parse_v6("fe80::1")[:2] == b"\xfe\x80"
    for bad in ("1::2::3", "1:2:3:4:5:6:7:8::", ":::", "12345::", "1:2:3:4:5:6:7:8:9"):
        with pytest.raises(ValueError):
            parse_v6(bad)


def test_prefix_and_embedding() -> None:
    prefix, length = parse_prefix(PREFIX)
    assert length == 96
    assert len(prefix) == 16
    with pytest.raises(ValueError):
        parse_prefix("64:ff9b::/64")
    with pytest.raises(ValueError):
        parse_prefix("64:ff9b::")
    assert embed_v4((192, 0, 2, 7), (prefix, length)).hex() == SYNTH
    assert embed_v4((0, 0, 0, 0), (prefix, length)).hex() == "0064ff9b000000000000000000000000"
    with pytest.raises(ValueError):
        embed_v4((256, 0, 0, 1), (prefix, length))


def test_acl_is_longest_prefix_first() -> None:
    narrow = parse_v6("64:ff9b::")
    rules = [(0, bytes(16), "deny"), (32, narrow, "allow")]
    assert acl_lookup(rules, bytes.fromhex(SYNTH)) == "allow"
    assert acl_lookup([(0, bytes(16), "deny")], bytes.fromhex(SYNTH)) == "deny"
    assert acl_lookup([], bytes.fromhex(SYNTH)) == "deny"
    deeper = [(0, bytes(16), "allow"), (96, bytes.fromhex("0064ff9b000000000000000000000000"), "deny")]
    assert acl_lookup(deeper, bytes.fromhex(SYNTH)) == "deny"
    with pytest.raises(ValueError):
        acl_lookup([(97, narrow, "allow")], bytes.fromhex(SYNTH))
    with pytest.raises(ValueError):
        acl_lookup([(32, narrow, "drop")], bytes.fromhex(SYNTH))


def test_port_bounds_and_conntrack() -> None:
    assert map_port(1024, 1024, 65535) == 1024
    assert map_port(65535, 1024, 65535) == 65535
    assert map_port(2048, 1024, 4096) == 2048
    for bad in (80, 1023, 65536, -1):
        with pytest.raises(ValueError):
            map_port(bad, 1024, 65535)
    with pytest.raises(ValueError):
        map_port(3000, 4096, 1024)
    assert conntrack("new", "syn") == "established"
    assert conntrack("established", "fin") == "closing"
    assert conntrack("closing", "fin") == "closed"
    with pytest.raises(ValueError):
        conntrack("closed", "syn")
    with pytest.raises(ValueError):
        conntrack("new", "ack")


def test_pipeline_settles_and_rolls_back() -> None:
    assert evaluate("192.0.2.7", CTX) == {
        "verdict": "allow",
        "stage": "settle",
        "reason": "",
        "plen": 96,
        "synth": SYNTH,
        "action": "allow",
        "port": 2048,
        "state": "established",
    }
    inside = evaluate("192.0.2.7", dict(CTX, v6="64:ff9b::1"))
    assert (inside["stage"], inside["reason"], inside["state"]) == ("address", "client_in_prefix", "new")
    denied = evaluate("192.0.2.7", dict(CTX, rules=[(0, bytes(16), "deny")]))
    assert (denied["stage"], denied["reason"], denied["action"], denied["state"]) == (
        "acl", "denied", "deny", "new"
    )
    reserved = evaluate("192.0.2.7", dict(CTX, port=80))
    assert (reserved["stage"], reserved["reason"], reserved["port"]) == ("port", "bad_port", None)
    late = evaluate("192.0.2.7", dict(CTX, state="established", event="syn"))
    assert (late["stage"], late["reason"], late["state"]) == ("conn", "event_mismatch", "established")