"""NAT64 prefix validation, address synthesis, ACL lookup, port mapping and
connection tracking.

The acceptance pipeline runs eight ordered stages and stops at the first
failure:

1. ``parse``    -- parse the IPv4 literal being translated.
2. ``prefix``   -- validate the NAT64 prefix (standard ``/96`` only).
3. ``address``  -- parse the client IPv6 address and reject clients that
                   already lie inside the translation prefix.
4. ``synth``    -- embed the four IPv4 octets in the prefix's last four bytes.
5. ``acl``      -- longest-prefix-match access control (default deny).
6. ``port``     -- preserve the client port inside the configured inclusive
                   range; ports below 1024 are reserved for the translator.
7. ``conn``     -- drive the four-state conntrack machine.
8. ``settle``   -- commit the result and only then expose plen/synth.

A failed acceptance never leaks ``plen``/``synth`` and never changes the
reported connection state.  ``evaluate`` is pure: it never mutates ``ctx`` and
the same input always yields the same result.
"""

from __future__ import annotations

PREFIX_LEN = 96          # A standard NAT64 translation prefix is exactly /96.
MIN_PORT = 1024          # Ports 0..1023 are reserved for the converter.
MAX_ADDR = 65535         # Largest valid IPv4-style port number.
ACTIONS = ("allow", "deny")
STATES = ("new", "established", "closing", "closed")
EVENTS = ("syn", "ack", "fin")
TERMINAL = ("closed",)

_HEX = frozenset("0123456789abcdef")
_DECIMAL = frozenset("0123456789")

# Four-state conntrack transition table: (current state, event) -> next state.
_TRANSITIONS = {
    ("new", "syn"): "established",
    ("established", "ack"): "established",
    ("established", "fin"): "closing",
    ("closing", "fin"): "closed",
}

# States in which each event is a legal input to the state machine.  ``fin``
# is accepted both while established (opens closing) and while closing (closes).
_EVENT_STATES = {
    "syn": frozenset(("new",)),
    "ack": frozenset(("established",)),
    "fin": frozenset(("established", "closing")),
}

_ERROR = "invalid nat64 input"


def _is_plain_int(value) -> bool:
    """True for real ints (booleans are not ports/lengths)."""
    return isinstance(value, int) and not isinstance(value, bool)


def parse_v4(text):
    """Parse a strict dotted-quad IPv4 literal.

    Four decimal segments, each one to three ASCII digits, no leading zero
    except the single digit ``0``, and every octet at most 255.  Returns a
    tuple of four ints.
    """
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    parts = text.strip().split(".")
    if len(parts) != 4:
        raise ValueError(_ERROR)
    octets = []
    for part in parts:
        if not 1 <= len(part) <= 3:
            raise ValueError(_ERROR)
        if any(ch not in _DECIMAL for ch in part):
            raise ValueError(_ERROR)
        if len(part) > 1 and part[0] == "0":
            raise ValueError(_ERROR)
        value = int(part)
        if value > 255:
            raise ValueError(_ERROR)
        octets.append(value)
    return tuple(octets)


def parse_v6(text):
    """Parse a strict IPv6 literal into its sixteen raw bytes.

    * Colon-separated hex groups of one to four digits.
    * ``::`` appears at most once and must compress at least one zero group
      (so an explicit form already listing all eight groups may not use it).
    * A compressed form always expands back to exactly eight groups.
    * Three consecutive colons (and empty groups around ``::``) are rejected.
    """
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    value = text.strip().lower()
    if not value or ":::" in value:
        raise ValueError(_ERROR)
    if value.count("::") > 1:
        raise ValueError(_ERROR)

    if "::" in value:
        left_text, _, right_text = value.partition("::")
        left = left_text.split(":") if left_text else []
        right = right_text.split(":") if right_text else []
        # A stray single colon next to the compression marker yields an empty
        # explicit group and is not a legal address.
        if any(group == "" for group in left + right):
            raise ValueError(_ERROR)
        if not left and not right:
            return bytes(16)  # "::" is the all-zero address.
        explicit = len(left) + len(right)
        if explicit > 7:
            # With eight explicit groups there is no zero group left to
            # compress; the marker would be meaningless (and usually means
            # there are too many groups).
            raise ValueError(_ERROR)
        groups = left + ["0"] * (8 - explicit) + right
    else:
        groups = value.split(":")
        if len(groups) != 8:
            raise ValueError(_ERROR)

    out = bytearray()
    for group in groups:
        if not 1 <= len(group) <= 4:
            raise ValueError(_ERROR)
        if any(ch not in _HEX for ch in group):
            raise ValueError(_ERROR)
        out.extend(int(group, 16).to_bytes(2, "big"))
    if len(out) != 16:
        raise ValueError(_ERROR)
    return bytes(out)


def parse_prefix(text):
    """Parse a NAT64 prefix written as ``<ipv6-address>/<length>``.

    Only the standard ninety-six bit translation prefix is accepted; every
    other length is rejected.  Returns ``(prefix_bytes_16, 96)``.
    """
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    address, separator, length_text = text.strip().partition("/")
    if not separator or not length_text:
        raise ValueError(_ERROR)
    if any(ch not in _DECIMAL for ch in length_text):
        raise ValueError(_ERROR)
    length = int(length_text)
    if length != PREFIX_LEN:
        raise ValueError(_ERROR)
    return parse_v6(address), length


def embed_v4(v4, prefix):
    """Synthesize an IPv6 address from an IPv4 tuple and a ``/96`` prefix.

    The four IPv4 octets become the prefix's final four bytes, in their
    original order; the first twelve bytes come verbatim from the prefix.
    Bytes belonging to the prefix's own last four bytes are discarded --
    there is no reversal and no zero padding.
    """
    if not isinstance(v4, tuple) or len(v4) != 4:
        raise ValueError(_ERROR)
    for octet in v4:
        if not _is_plain_int(octet) or not 0 <= octet <= 255:
            raise ValueError(_ERROR)
    try:
        address, length = prefix
    except (TypeError, ValueError):
        raise ValueError(_ERROR) from None
    if not isinstance(address, bytes) or len(address) != 16:
        raise ValueError(_ERROR)
    if not _is_plain_int(length) or length != PREFIX_LEN:
        raise ValueError(_ERROR)
    return address[:12] + bytes(v4)


def acl_lookup(rules, addr):
    """Return the action of the longest matching rule.

    Each rule is ``(plen, prefix_bytes, action)`` with ``plen`` a multiple of
    eight in ``[0, 128]`` and ``action`` in ``("allow", "deny")``.  The longest
    matching prefix wins regardless of rule order; with no match the default
    is ``"deny"``.  Equal-length duplicate prefixes with conflicting actions
    resolve to ``"deny"`` so the verdict stays order-independent.
    """
    if not isinstance(addr, bytes) or len(addr) != 16:
        raise ValueError(_ERROR)
    try:
        rules_iter = iter(rules)
    except TypeError:
        raise ValueError(_ERROR) from None

    best_length = -1
    best_action = "deny"
    for rule in rules_iter:
        try:
            plen, prefix, action = rule
        except (TypeError, ValueError):
            raise ValueError(_ERROR) from None
        if not _is_plain_int(plen) or not 0 <= plen <= 128 or plen % 8 != 0:
            raise ValueError(_ERROR)
        if action not in ACTIONS:
            raise ValueError(_ERROR)
        if not isinstance(prefix, bytes) or len(prefix) != 16:
            raise ValueError(_ERROR)

        width = plen // 8  # plen is a multiple of eight: whole bytes only.
        if addr[:width] != prefix[:width]:
            continue

        if plen > best_length:
            best_length = plen
            best_action = action
        elif plen == best_length and action == "deny":
            # Same-length, same-cover match: deny is the conservative,
            # order-independent tie break.
            best_action = "deny"
    return best_action


def map_port(port, low, high):
    """Validate and preserve a client port against its configured range.

    The original port is returned unchanged when valid.  Ports below 1024 are
    reserved for the converter and rejected.  The configured interval is
    inclusive at both ends: ``low <= port <= high``.
    """
    for value in (port, low, high):
        if not _is_plain_int(value) or not 0 <= value <= MAX_ADDR:
            raise ValueError(_ERROR)
    if low > high:
        raise ValueError(_ERROR)
    if port < MIN_PORT:
        raise ValueError(_ERROR)
    if not low <= port <= high:
        raise ValueError(_ERROR)
    return port


def conntrack(state, event):
    """Advance the four-state connection tracker.

    ``new + syn -> established``; ``established + ack -> established``;
    ``established + fin -> closing``; ``closing + fin -> closed``.  ``closed``
    is terminal and every other (state, event) pair is invalid.
    """
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        raise ValueError(_ERROR)
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def evaluate(text, ctx):
    """Run the full ordered acceptance pipeline for one input.

    Returns a result dict with keys ``verdict, stage, reason, plen, synth,
    action, port, state``.  On success ``verdict`` is ``"allow"`` and
    ``stage`` is ``"settle"``; on failure ``stage`` names the stage that
    rejected the input and ``plen``/``synth`` stay ``None``.  The context
    mapping is only read, never mutated.
    """
    result = {
        "verdict": "none",
        "stage": "parse",
        "reason": "malformed",
        "plen": None,
        "synth": None,
        "action": None,
        "port": None,
        "state": None,
    }

    # Stage 1: parse the IPv4 literal.  Connection context fields are read at
    # the same boundary so early failures still report the current state.
    try:
        v4 = parse_v4(text)
        state = ctx["state"]
        event = ctx["event"]
    except (ValueError, KeyError, TypeError):
        return result
    if state not in STATES or event not in EVENTS:
        return result
    result["state"] = state

    # Stage 2: validate the translation prefix (exactly /96).
    result["stage"] = "prefix"
    result["reason"] = "bad_prefix"
    try:
        prefix = parse_prefix(ctx["prefix"])
    except (ValueError, KeyError, TypeError):
        return result

    # Stage 3: parse the client IPv6 address and drop clients that already
    # fall inside the translation prefix.  This is a direct discard and never
    # reaches the ACL stage.
    result["stage"] = "address"
    result["reason"] = "bad_v6"
    try:
        client = parse_v6(ctx["v6"])
    except (ValueError, KeyError, TypeError):
        return result
    if client[: PREFIX_LEN // 8] == prefix[0][: PREFIX_LEN // 8]:
        result["reason"] = "client_in_prefix"
        return result

    # Stage 4: synthesize the translated IPv6 destination.
    result["stage"] = "synth"
    result["reason"] = "bad_synth"
    try:
        synth = embed_v4(v4, prefix)
    except (ValueError, KeyError, TypeError):
        return result

    # Stage 5: access control, longest prefix match, default deny.
    result["stage"] = "acl"
    result["reason"] = "denied"
    try:
        action = acl_lookup(ctx["rules"], synth)
    except (ValueError, KeyError, TypeError):
        return result
    result["action"] = action
    if action != "allow":
        return result

    # Stage 6: port preservation and inclusive configured range.
    result["stage"] = "port"
    result["reason"] = "bad_port"
    try:
        port = map_port(ctx["port"], ctx["low"], ctx["high"])
    except (ValueError, KeyError, TypeError):
        return result
    result["port"] = port

    # Stage 7: connection tracking transition.
    result["stage"] = "conn"
    result["reason"] = "event_mismatch"
    if event not in _EVENT_STATES or state not in _EVENT_STATES[event]:
        return result
    result["reason"] = "bad_transition"
    try:
        settled = conntrack(state, event)
    except ValueError:
        return result
    result["state"] = settled

    # Stage 8: settle.  Prefix length and synthesis are only published here,
    # so no failed stage can leak them.
    result["plen"] = prefix[1]
    result["synth"] = synth.hex()
    result["stage"] = "settle"
    result["reason"] = ""
    result["verdict"] = "allow"
    return result
