"""Exhaustive contract tests for the NAT64 acceptance specification.

These complement ``test_public.py`` and lock down every rule in the task
brief: strict address grammars, exact /96 prefix, byte-order synthesis,
order-independent longest-prefix ACL, inclusive port bounds with the
1024 reservation, the four-state conntrack machine, and the ordered,
rollback-safe ``evaluate`` pipeline.
"""

from __future__ import annotations

import copy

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
PREFIX_BYTES = parse_v6("64:ff9b::")
SYNTH = "0064ff9b0000000000000000c0000207"

CTX = {
    "prefix": PREFIX,
    "v6": "2001:db8::5",
    "rules": [(0, bytes(16), "deny"), (32, PREFIX_BYTES, "allow")],
    "port": 2048,
    "low": 1024,
    "high": 65535,
    "state": "new",
    "event": "syn",
}

SUCCESS = {
    "verdict": "allow",
    "stage": "settle",
    "reason": "",
    "plen": 96,
    "synth": SYNTH,
    "action": "allow",
    "port": 2048,
    "state": "established",
}


# ---------------------------------------------------------------- parse_v4

def test_v4_accepts_canonical_quad_dots() -> None:
    assert parse_v4("0.0.0.0") == (0, 0, 0, 0)
    assert parse_v4("255.255.255.255") == (255, 255, 255, 255)
    assert parse_v4("192.0.2.7") == (192, 0, 2, 7)
    assert parse_v4("10.0.0.1") == (10, 0, 0, 1)
    assert parse_v4("1.2.3.4") == (1, 2, 3, 4)


@pytest.mark.parametrize(
    "bad",
    [
        "01.2.3.4",      # leading zero
        "1.02.3.4",
        "1.2.03.4",
        "1.2.3.04",
        "000.0.0.0",     # multi-digit zero with leading zero
        "192.00.2.7",
        "256.0.0.1",     # octet too large
        "1.2.3.256",
        "999.999.999.999",
        "1.2.3",         # too few segments
        "1.2.3.4.5",     # too many segments
        "1.2.3.a",       # non-decimal
        "1.2.3.-4",      # sign
        "+1.2.3.4",      # sign
        "1.2..4",        # empty segment
        "...",
        "",
        "１.２.３.４",    # unicode digits
        None,
        1234,
    ],
)
def test_v4_rejects_everything_else(bad) -> None:
    with pytest.raises(ValueError):
        parse_v4(bad)


# ---------------------------------------------------------------- parse_v6

def test_v6_accepts_full_and_compressed_forms() -> None:
    assert parse_v6("::") == bytes(16)
    assert parse_v6("::1") == b"\x00" * 15 + b"\x01"
    assert parse_v6("1::") == b"\x00\x01" + b"\x00" * 14
    assert parse_v6("2001:db8::1") == parse_v6("2001:0db8:0000:0000:0000:0000:0000:0001")
    assert parse_v6("2001:DB8::1") == parse_v6("2001:db8::1")
    assert parse_v6("fe80::1")[:2] == b"\xfe\x80"
    assert parse_v6("1:2:3:4:5:6:7:8") == bytes.fromhex("00010002000300040005000600070008")
    # Compression of exactly one zero group at either end / middle.
    assert parse_v6("1:2:3:4:5:6:7::") == bytes.fromhex(
        "00010002000300040005000600070000"
    )
    assert parse_v6("::1:2:3:4:5:6:7") == bytes.fromhex(
        "00000001000200030004000500060007"
    )
    assert parse_v6("1:2:3:4:5:6::8") == bytes.fromhex(
        "00010002000300040005000600000008"
    )


@pytest.mark.parametrize(
    "bad",
    [
        "1::2::3",                 # two double-colons
        "1:2:3:4:5:6:7:8::",       # eight explicit groups + compression
        "1:2:3:4:5:6:7:8:9",       # nine groups
        "1:2:3:4:5:6:7",           # seven groups, no compression
        ":::",                     # triple colon
        "1:::2",                   # triple colon mid-address
        "12345::",                 # group too long
        "12345:1:1:1:1:1:1:1",     # group too long, full form
        ":1::2",                   # empty explicit group
        "1::2:",                   # empty explicit group
        "gggg::1",                 # non-hex
        "::ffff:192.0.2.1",        # embedded IPv4 notation not in grammar
        "fe80::1%eth0",            # zone id not in grammar
        "",
        None,
    ],
)
def test_v6_rejects_malformed(bad) -> None:
    with pytest.raises(ValueError):
        parse_v6(bad)


# --------------------------------------------------------------- prefix

def test_prefix_must_be_exactly_96() -> None:
    prefix, length = parse_prefix(PREFIX)
    assert length == 96
    assert len(prefix) == 16
    assert prefix.hex().startswith("0064ff9b")
    # Numerically identical length with a leading zero still denotes /96.
    assert parse_prefix("64:ff9b::/096")[1] == 96


@pytest.mark.parametrize(
    "bad",
    [
        "64:ff9b::/0",
        "64:ff9b::/32",
        "64:ff9b::/64",
        "64:ff9b::/95",
        "64:ff9b::/97",
        "64:ff9b::/128",
        "64:ff9b::/129",
        "64:ff9b::",          # no slash / length
        "64:ff9b::/x",        # non-numeric length
        "64:ff9b::/96/extra", # trailing garbage after length
        "/96",                # empty address
        "not-an-address/96",
        None,
        96,
    ],
)
def test_prefix_rejects_other_lengths_and_forms(bad) -> None:
    with pytest.raises(ValueError):
        parse_prefix(bad)


# -------------------------------------------------------------- synthesis

def test_embedding_layout_and_order() -> None:
    prefix = parse_prefix(PREFIX)
    assert embed_v4((192, 0, 2, 7), prefix).hex() == SYNTH
    assert embed_v4((0, 0, 0, 0), prefix).hex() == (
        "0064ff9b000000000000000000000000"
    )
    assert embed_v4((10, 20, 30, 40), prefix).hex() == (
        "0064ff9b00000000000000000a141e28"
    )
    # The prefix's own final four bytes must not leak; only first 12 matter.
    noisy = (parse_v6("64:ff9b:0:0:0:0:1234:5678"), 96)
    assert embed_v4((1, 2, 3, 4), noisy) == bytes.fromhex(
        "0064ff9b000000000000000001020304"
    )


@pytest.mark.parametrize(
    "v4,prefix",
    [
        ((256, 0, 0, 1), parse_prefix(PREFIX)),
        ((-1, 0, 0, 1), parse_prefix(PREFIX)),
        ((1, 2, 3), parse_prefix(PREFIX)),
        ([1, 2, 3, 4], parse_prefix(PREFIX)),
        ((True, 0, 0, 1), parse_prefix(PREFIX)),
        ((1, 2, 3, 4), (PREFIX_BYTES, 64)),
        ((1, 2, 3, 4), (PREFIX_BYTES[:12], 96)),
        ((1, 2, 3, 4), ("not-bytes", 96)),
    ],
)
def test_embedding_rejects_bad_inputs(v4, prefix) -> None:
    with pytest.raises(ValueError):
        embed_v4(v4, prefix)


# ------------------------------------------------------------------- ACL

def test_acl_longest_match_wins_and_is_order_independent() -> None:
    synth = bytes.fromhex(SYNTH)
    wide_allow = [(32, PREFIX_BYTES, "allow"), (0, bytes(16), "deny")]
    assert acl_lookup(wide_allow, synth) == "allow"
    assert acl_lookup(list(reversed(wide_allow)), synth) == "allow"

    exact_deny = [
        (96, bytes.fromhex("0064ff9b0000000000000000c0000207"), "deny"),
        (32, PREFIX_BYTES, "allow"),
        (0, bytes(16), "allow"),
    ]
    assert acl_lookup(exact_deny, synth) == "deny"
    assert acl_lookup(list(reversed(exact_deny)), synth) == "deny"

    # Default deny when nothing matches or rules are empty.
    assert acl_lookup([(32, parse_v6("2001:db8::"), "allow")], synth) == "deny"
    assert acl_lookup([], synth) == "deny"
    assert acl_lookup([(0, bytes(16), "deny")], synth) == "deny"

    # /0 matches every address regardless of its stored prefix bytes.
    assert acl_lookup([(0, b"\xff" * 16, "allow")], bytes(16)) == "allow"

    # Equal-length conflicting rules resolve deny-first, order independent.
    tie = [(32, PREFIX_BYTES, "allow"), (32, PREFIX_BYTES, "deny")]
    assert acl_lookup(tie, synth) == "deny"
    assert acl_lookup(list(reversed(tie)), synth) == "deny"


@pytest.mark.parametrize("plen", [1, 7, 9, 31, 33, 95, 97, 127, 129, -1])
def test_acl_rejects_non_byte_aligned_or_out_of_range_lengths(plen) -> None:
    with pytest.raises(ValueError):
        acl_lookup([(plen, PREFIX_BYTES, "allow")], bytes.fromhex(SYNTH))


@pytest.mark.parametrize(
    "rules,addr",
    [
        ([(97, PREFIX_BYTES, "allow")], bytes.fromhex(SYNTH)),
        ([(32, PREFIX_BYTES, "drop")], bytes.fromhex(SYNTH)),
        ([(32, PREFIX_BYTES, "ALLOW")], bytes.fromhex(SYNTH)),
        ([(32, b"short", "allow")], bytes.fromhex(SYNTH)),
        ([(True, PREFIX_BYTES, "allow")], bytes.fromhex(SYNTH)),
        ([(32, PREFIX_BYTES, "allow")], "not-bytes"),
        ([(32, PREFIX_BYTES, "allow")], bytes(15)),
        (None, bytes.fromhex(SYNTH)),
        ("not-rules", bytes.fromhex(SYNTH)),
    ],
)
def test_acl_rejects_malformed_rules_and_addresses(rules, addr) -> None:
    with pytest.raises(ValueError):
        acl_lookup(rules, addr)


# ------------------------------------------------------------------- port

def test_port_inclusive_bounds_and_reservation() -> None:
    assert map_port(1024, 1024, 65535) == 1024
    assert map_port(65535, 1024, 65535) == 65535
    assert map_port(1024, 1024, 1024) == 1024
    assert map_port(65535, 65535, 65535) == 65535
    assert map_port(2048, 1024, 4096) == 2048
    assert map_port(4096, 1024, 4096) == 4096  # upper end inclusive


def test_port_rejects_invalid_cases() -> None:
    cases = [
        (80, 1024, 65535),
        (1023, 1024, 65535),
        (0, 1024, 65535),
        (65536, 1024, 65535),
        (-1, 1024, 65535),
        (3000, 4096, 1024),
        (2048, 4096, 8192),
        (9000, 1024, 8192),
        (True, 1024, 65535),
        (2048, -1, 65535),
        (2048, 1024, 70000),
        ("2048", 1024, 65535),
    ]
    for port, low, high in cases:
        with pytest.raises(ValueError):
            map_port(port, low, high)


# ------------------------------------------------------------- conntrack

def test_conntrack_full_four_state_machine() -> None:
    assert conntrack("new", "syn") == "established"
    assert conntrack("established", "ack") == "established"
    assert conntrack("established", "fin") == "closing"
    assert conntrack("closing", "fin") == "closed"


@pytest.mark.parametrize(
    "state,event",
    [
        ("closed", "syn"),
        ("closed", "ack"),
        ("closed", "fin"),
        ("new", "ack"),
        ("new", "fin"),
        ("established", "syn"),
        ("closing", "ack"),
        ("closing", "syn"),
        ("bogus", "syn"),
        ("new", "bogus"),
        (None, "syn"),
        ("new", None),
    ],
)
def test_conntrack_rejects_illegal_transitions(state, event) -> None:
    with pytest.raises(ValueError):
        conntrack(state, event)


# --------------------------------------------------------------- evaluate

def test_evaluate_happy_path_matches_contract() -> None:
    assert evaluate("192.0.2.7", CTX) == SUCCESS
    result = evaluate("192.0.2.7", CTX)
    assert set(result) == {
        "verdict", "stage", "reason", "plen", "synth",
        "action", "port", "state",
    }


def test_evaluate_is_deterministic_and_does_not_mutate_ctx() -> None:
    snapshot = copy.deepcopy(CTX)
    first = evaluate("192.0.2.7", CTX)
    second = evaluate("192.0.2.7", CTX)
    assert first == second == SUCCESS
    assert CTX == snapshot
    # Repeated acceptance of the same failing input is stable too.
    inside_ctx = dict(CTX, v6="64:ff9b::1")
    before = copy.deepcopy(inside_ctx)
    assert evaluate("192.0.2.7", inside_ctx) == evaluate("192.0.2.7", inside_ctx)
    assert inside_ctx == before


def test_evaluate_client_in_prefix_is_direct_discard_before_acl() -> None:
    # Even with malformed ACL rules (which a real ACL stage would reject),
    # the in-prefix client is discarded at the address stage.
    ctx = dict(CTX, v6="64:ff9b::1", rules=[(97, b"x", "drop")])
    out = evaluate("192.0.2.7", ctx)
    assert out["stage"] == "address"
    assert out["reason"] == "client_in_prefix"
    assert out["state"] == "new"
    assert out["plen"] is None and out["synth"] is None
    assert out["action"] is None and out["port"] is None


@pytest.mark.parametrize(
    "overrides,expected_stage,expected_reason",
    [
        ({"prefix": "64:ff9b::/64"}, "prefix", "bad_prefix"),
        ({"prefix": "garbage"}, "prefix", "bad_prefix"),
        ({"v6": "not-an-ipv6"}, "address", "bad_v6"),
        ({"v6": "1::2::3"}, "address", "bad_v6"),
        ({"rules": [(0, bytes(16), "deny")]}, "acl", "denied"),
        ({"rules": [(97, PREFIX_BYTES, "drop")]}, "acl", "denied"),
        ({"port": 80}, "port", "bad_port"),
        ({"port": 1023}, "port", "bad_port"),
        ({"port": 70000}, "port", "bad_port"),
        ({"low": 4096, "high": 1024}, "port", "bad_port"),
        ({"state": "established", "event": "syn"}, "conn", "event_mismatch"),
        ({"state": "new", "event": "ack"}, "conn", "event_mismatch"),
        ({"state": "closed", "event": "fin"}, "conn", "event_mismatch"),
        ({"state": "weird", "event": "syn"}, "parse", "malformed"),
        ({"event": "bogus"}, "parse", "malformed"),
    ],
)
def test_evaluate_stage_rollback(overrides, expected_stage, expected_reason) -> None:
    out = evaluate("192.0.2.7", dict(CTX, **overrides))
    assert out["stage"] == expected_stage
    assert out["reason"] == expected_reason
    # No failure may publish prefix length or synthesis.
    assert out["plen"] is None
    assert out["synth"] is None
    # The reported connection state is the untouched incoming state once the
    # pipeline has read it; malformed context state fails at the parse boundary.
    if expected_stage == "parse":
        assert out["state"] is None
    else:
        assert out["state"] == overrides.get("state", CTX["state"])


def test_evaluate_parse_failure() -> None:
    out = evaluate("not-an-ipv4", CTX)
    assert out["stage"] == "parse"
    assert out["verdict"] == "none"
    assert out["plen"] is None and out["synth"] is None


@pytest.mark.parametrize(
    "state,event,final_state",
    [
        ("new", "syn", "established"),
        ("established", "ack", "established"),
        ("established", "fin", "closing"),
        ("closing", "fin", "closed"),
    ],
)
def test_evaluate_drives_all_conntrack_transitions(state, event, final_state) -> None:
    out = evaluate("192.0.2.7", dict(CTX, state=state, event=event))
    assert out["stage"] == "settle"
    assert out["verdict"] == "allow"
    assert out["state"] == final_state
    assert out["plen"] == 96
    assert out["synth"] == SYNTH
    assert out["port"] == 2048


def test_evaluate_denied_keeps_action_and_state_but_not_leaked_artifacts() -> None:
    out = evaluate("192.0.2.7", dict(CTX, rules=[(0, bytes(16), "deny")]))
    assert out == {
        "verdict": "none",
        "stage": "acl",
        "reason": "denied",
        "plen": None,
        "synth": None,
        "action": "deny",
        "port": None,
        "state": "new",
    }


def test_evaluate_port_failure_shape() -> None:
    out = evaluate("192.0.2.7", dict(CTX, port=80))
    assert out["stage"] == "port"
    assert out["reason"] == "bad_port"
    assert out["port"] is None
    assert out["action"] == "allow"
    assert out["state"] == "new"
