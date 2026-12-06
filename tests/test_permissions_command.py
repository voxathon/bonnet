# Copyright 2026 The Bonnet Contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""PERMISSIONS (0x06): what may this principal do.

The point of the opcode is that the answer comes from the same ACLEvaluator
the enforcing paths use, so it cannot drift from what a real request gets.
These tests check that correspondence directly — for each principal class,
what PERMISSIONS reports must match what the command actually does.
"""

import struct

import pytest

from bonnet.core.acl import ACLRule, PrincipalMatcher
from bonnet.core.crypto import Identity
from bonnet.core.kinds import ALL_KNOWN_KINDS
from bonnet.core.record import Intent, encode_intent, sign_intent
from bonnet.net.firehose_commands import FirehoseContext
from bonnet.net.firehose_wire import (
    ProtocolError,
    _enc_text16,
    _expect_end,
    _read_text16,
    _read_u16,
    build_board_list,
    build_permissions,
    build_publish_record,
    parse_board_list_response,
    parse_permissions_response,
    parse_response,
)
from tests.test_firehose_http_server import (  # noqa: F401
    ORIGIN,
    SERVER_IDENTITY,
    server_stack,
)


async def _perms(client, board: str = ""):
    return parse_permissions_response(await client._send_command(build_permissions(board)))


async def test_anonymous_sees_its_own_grants(server_stack):  # noqa: F811
    client = server_stack["client"]
    await client.connect_anonymous()

    perms = await _perms(client)

    assert perms.principal == "anonymous"
    assert "BOARD_LIST" in perms.commands
    assert "PUBLISH_RECORD" not in perms.commands


async def test_admin_sees_write_and_kinds(server_stack):  # noqa: F811
    client = server_stack["client"]
    await client.connect(SERVER_IDENTITY)

    perms = await _perms(client)

    assert "PUBLISH_RECORD" in perms.commands
    assert "bonnet.article" in perms.kinds


async def test_kinds_are_empty_without_publish(server_stack):  # noqa: F811
    """Enumerating kinds for a principal that cannot publish at all would be
    noise; the field is only meaningful alongside PUBLISH_RECORD."""
    client = server_stack["client"]
    await client.connect_anonymous()

    assert (await _perms(client)).kinds == []


async def test_report_matches_enforcement(server_stack):  # noqa: F811
    """The correspondence that justifies the opcode: if PERMISSIONS says a
    command is allowed, issuing it must not return 0x0004 — and vice versa."""
    client = server_stack["client"]
    await client.connect_anonymous()
    perms = await _perms(client)

    assert "BOARD_LIST" in perms.commands
    # Parsed, not just sent: _send_command returns the raw frame, so an error
    # response only surfaces when something decodes it.
    assert parse_board_list_response(await client._send_command(build_board_list(ORIGIN))) == []

    assert "PERMISSIONS" in perms.commands  # it reports itself, having answered


async def test_a_denied_command_disappears_and_stays_denied(server_stack):  # noqa: F811
    """Both halves of the correspondence, against the same rule change: a
    command that becomes denied must drop out of the report *and* start
    returning 0x0004. Either one alone would let the report drift from what
    the enforcing path actually does."""
    client = server_stack["client"]
    await client.connect_anonymous()
    assert "BOARD_LIST" in (await _perms(client)).commands

    server_stack["command_handler"]._acl.add_rule(
        ACLRule(
            effect="deny",
            matcher=PrincipalMatcher(anonymous=True),
            actions=["read"],
            commands=["BOARD_LIST"],
            boards=["*"],
        )
    )

    assert "BOARD_LIST" not in (await _perms(client)).commands
    with pytest.raises(ProtocolError, match="error 4"):
        parse_board_list_response(await client._send_command(build_board_list(ORIGIN)))


async def test_board_scope_distinguishes_boards(server_stack):  # noqa: F811
    """ACL rules carry a board dimension, so the same identity can publish to
    one board and not another. A board-independent answer cannot express that,
    which is why the request takes a board at all."""
    actor = Identity.from_private_key(bytes(range(70, 102)))
    server_stack["command_handler"]._acl.add_rule(
        ACLRule(
            effect="allow",
            matcher=PrincipalMatcher(pubkey=actor.public_key),
            actions=["read", "write"],
            commands=["PUBLISH_RECORD", "PERMISSIONS"],
            kinds=["bonnet.article"],
            boards=["open"],
        )
    )
    client = server_stack["client"]
    await client.connect(actor)

    assert "PUBLISH_RECORD" in (await _perms(client, "open")).commands
    assert "PUBLISH_RECORD" not in (await _perms(client, "locked")).commands


async def test_role_is_reported(server_stack):  # noqa: F811
    """Role drives ACL matching, so a caller checking why it can or cannot do
    something needs to see the role the relay assigned it."""
    client = server_stack["client"]
    await client.connect_anonymous()

    assert (await _perms(client)).role == ""


def test_request_round_trips():
    assert build_permissions("general")[0] == 0x06
    assert build_permissions() == bytes([0x06, 0x00, 0x00])


# ---------------------------------------------------------------------------
# Unknown kinds and selectors, reproduced verbatim from the ACL
# ---------------------------------------------------------------------------

GEK_KEY = Identity.from_private_key(bytes(range(80, 112)))


@pytest.fixture
def gek_stack(server_stack):  # noqa: F811
    """The server stack on a dedicated evaluator holding only GEK's grants.

    The fixture stack carries broad rules for the anonymous and unknown
    principal classes (as a real deployment does); a test asserting the exact
    list needs to see only what it added, so those are swapped out here. The
    wildcard-grant question is checked separately, on the unmodified stack.
    """
    from bonnet.core.acl import ACLEvaluator

    server_stack["command_handler"]._acl = ACLEvaluator([])
    return server_stack


def _grant(
    stack,
    *,
    kinds,
    commands=("PUBLISH_RECORD", "PERMISSIONS"),
    actions=("read", "write"),
    boards=None,
):
    stack["command_handler"]._acl.add_rule(
        ACLRule(
            effect="allow",
            matcher=PrincipalMatcher(pubkey=GEK_KEY.public_key),
            actions=list(actions),
            commands=list(commands),
            kinds=list(kinds),
            boards=boards,
        )
    )


async def test_unknown_glob_selector_is_listed_verbatim(gek_stack):  # noqa: F811
    """The report enumerates ALL_KNOWN_KINDS, so a rule granting `gek.*` used to
    authorise the publish and still list nothing: a caller was told it may not
    publish what it may. The selector is reproduced as written -- not expanded
    into specimen kinds, not normalised."""
    _grant(gek_stack, kinds=["gek.*", "bonnet.article"], actions=["read", "write"])
    client = gek_stack["client"]
    await client.connect(GEK_KEY)

    perms = await _perms(client)

    assert "PUBLISH_RECORD" in perms.commands
    assert perms.kinds.count("gek.*") == 1
    # Known kinds stay listed exactly as they were, then the selectors follow.
    assert "bonnet.article" in perms.kinds
    assert perms.kinds == ["bonnet.article", "gek.*"]


async def test_unknown_plain_kind_name_is_listed_verbatim(gek_stack):  # noqa: F811
    """A selector need not be a glob: a kind from a newer specification is just
    a name this build has not got in its table yet."""
    future = "gek.offer"
    assert future not in ALL_KNOWN_KINDS
    _grant(gek_stack, kinds=[future], actions=["read", "write"])
    client = gek_stack["client"]
    await client.connect(GEK_KEY)

    assert future in (await _perms(client)).kinds


async def test_known_kinds_are_unchanged_by_the_addition(gek_stack):  # noqa: F811
    """Only selectors the server does not know are appended: a rule naming a
    known kind reports it exactly once, from the known-kind sweep."""
    _grant(gek_stack, kinds=["bonnet.article"], actions=["read", "write"])
    client = gek_stack["client"]
    await client.connect(GEK_KEY)

    assert (await _perms(client)).kinds == ["bonnet.article"]


async def test_unknown_selectors_are_sorted_and_deduped(gek_stack):  # noqa: F811
    """Two rules granting overlapping selectors must not duplicate entries: the
    list is behind a u16 count, and a repeated entry is a report bug."""
    _grant(gek_stack, kinds=["gek.zeta", "gek.*"], actions=["read", "write"])
    _grant(gek_stack, kinds=["gek.*", "gek.alpha"], actions=["read", "write"])
    client = gek_stack["client"]
    await client.connect(GEK_KEY)

    unknown = [k for k in (await _perms(client)).kinds if k not in ALL_KNOWN_KINDS]

    assert unknown == ["gek.*", "gek.alpha", "gek.zeta"]


async def test_a_deny_naming_the_selector_still_wins(gek_stack):  # noqa: F811
    """Appending from the rules must not report a selector the evaluator would
    refuse. Where an allow quotes `gek.*` and a deny names it, the selector is
    not granted, so it is not listed -- and the report stays honest about the
    consequence, since the command it would be exercised through goes with
    it."""
    _grant(gek_stack, kinds=["gek.*"], actions=["read", "write"])
    gek_stack["command_handler"]._acl.add_rule(
        ACLRule(
            effect="deny",
            matcher=PrincipalMatcher(pubkey=GEK_KEY.public_key),
            actions=["write"],
            commands=["PUBLISH_RECORD"],
            kinds=["gek.*"],
            boards=["*"],
        )
    )
    client = gek_stack["client"]
    await client.connect(GEK_KEY)

    perms = await _perms(client)

    assert "gek.*" not in perms.kinds
    assert "PUBLISH_RECORD" not in perms.commands  # the denial the report agrees with


async def test_wildcard_kinds_never_appear(server_stack):  # noqa: F811
    """The shipped default admin rule grants kinds=["*"]. Expanding it would
    invent strings and change the answer every admin already gets, so "*" is
    skipped: it is a wildcard, not a kind."""
    client = server_stack["client"]
    await client.connect(SERVER_IDENTITY)

    perms = await _perms(client)

    assert perms.kinds == sorted(ALL_KNOWN_KINDS)
    assert "*" not in perms.kinds


async def test_unknown_selectors_need_publish_grant(gek_stack):  # noqa: F811
    """Same rule as for known kinds: a kinds-only grant with no PUBLISH_RECORD
    is not a publish grant, and enumerating kinds for it would be noise."""
    _grant(gek_stack, kinds=["gek.*"], actions=["read"], commands=["PERMISSIONS"])
    client = gek_stack["client"]
    await client.connect(GEK_KEY)

    perms = await _perms(client)

    assert "PUBLISH_RECORD" not in perms.commands
    assert perms.kinds == []


async def test_unknown_selectors_ignore_the_queried_board(gek_stack):  # noqa: F811
    """The board a PERMISSIONS query names does not change the answer for an
    unknown selector.

    For a kind this build does not recognise `_effective_board` returns
    `(origin, None)`: an unknown kind is board-agnostic, so the publish path
    evaluates the ACL with board=None whatever board the record names. A rule
    `boards = ["staff"], kinds = ["gek.*"]` therefore DOES authorise publishing
    `gek.offer` on "general" -- so reporting the selector only for "staff", or
    only for a board-free query, would be a denial the relay does not enforce.
    Both sides are pinned here: the report lists it for every board, and the
    publish that follows really succeeds (see the test below).
    """
    _grant(gek_stack, kinds=["gek.*"], actions=["read", "write"], boards=["staff"])
    client = gek_stack["client"]
    await client.connect(GEK_KEY)

    assert "gek.*" in (await _perms(client, "general")).kinds
    assert "gek.*" in (await _perms(client, "staff")).kinds
    assert "gek.*" in (await _perms(client)).kinds


async def test_publish_of_unknown_kind_on_a_named_board_matches_the_report(gek_stack):  # noqa: F811
    """Report and enforcement, on the same rule: `boards = ["staff"]` with
    `kinds = ["gek.*"]` lists `gek.*` for a "general" query, and publishing
    `gek.offer` on "general" succeeds. An unknown kind's effective board is
    None, so the board named in the record never reaches the ACL; if that is
    ever changed, this pair fails together rather than drifting apart."""
    _grant(gek_stack, kinds=["gek.*"], actions=["read", "write"], boards=["staff"])
    client = gek_stack["client"]
    await client.connect(GEK_KEY)
    assert "gek.*" in (await _perms(client, "general")).kinds

    intent = Intent(
        event_id=bytes([(90 + i) % 256 for i in range(32)]),
        kind="gek.offer",
        origin=ORIGIN,
        actor_pubkey=GEK_KEY.public_key,
        board="general",
    )
    req = build_publish_record(intent, sign_intent(GEK_KEY, encode_intent(intent)), b"")
    resp = gek_stack["command_handler"].handle(
        req,
        FirehoseContext(peer_pubkey=GEK_KEY.public_key, is_registered=True, origin=ORIGIN),
    )

    assert resp[0] == 0x00, resp
    stored = gek_stack["firehose"].get_event_by_id(ORIGIN, intent.event_id)
    assert stored is not None
    assert stored.kind == "gek.offer"


async def test_response_bytes_still_decode_with_the_existing_decoder(server_stack):  # noqa: F811
    """The wire format must not have moved: same layout, nothing trailing.
    Walked by hand here rather than only through the client helper, so a change
    made consistently on both sides would still fail."""
    _grant(server_stack, kinds=["gek.*", "gek.offer"], actions=["read", "write"])
    client = server_stack["client"]
    await client.connect(GEK_KEY)

    raw = await client._send_command(build_permissions(""))

    # The existing decoder is the first word on it.
    perms = parse_permissions_response(raw)
    assert "gek.*" in perms.kinds and "gek.offer" in perms.kinds

    # ...and then the same bytes, field by field.
    status, payload = parse_response(raw)
    assert status == 0x00
    offset = 0
    principal, offset = _read_text16(payload, offset)
    role, offset = _read_text16(payload, offset)
    board, offset = _read_text16(payload, offset)
    n_commands, offset = _read_u16(payload, offset)
    commands = []
    for _ in range(n_commands):
        name, offset = _read_text16(payload, offset)
        commands.append(name)
    n_kinds, offset = _read_u16(payload, offset)
    kinds = []
    for _ in range(n_kinds):
        name, offset = _read_text16(payload, offset)
        kinds.append(name)
    # _expect_end raises on anything left over; asserted again so a later
    # refactor cannot quietly start dropping a trailing field.
    _expect_end(payload, offset, "permissions response")
    assert offset == len(payload)

    assert (principal, role, board) == (perms.principal, perms.role, perms.board)
    assert (commands, kinds) == (perms.commands, perms.kinds)
    assert n_commands == len(commands)
    assert n_kinds == len(kinds)

    # Length is exactly the sum of the encoded fields: no padding, no extras,
    # and the status byte plus that sum is the whole frame.
    encoded = (
        _enc_text16(principal)
        + _enc_text16(role)
        + _enc_text16(board)
        + struct.pack(">H", n_commands)
        + b"".join(_enc_text16(c) for c in commands)
        + struct.pack(">H", n_kinds)
        + b"".join(_enc_text16(k) for k in kinds)
    )
    assert raw[1:] == encoded
    assert len(raw) == 1 + len(encoded)

    # Request side keeps opcode 0x06.
    assert build_permissions("")[0] == 0x06
