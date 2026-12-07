"""Frozen clause regression suite for sec16-amqp-tls.

These tests encode the design-review 口径 (clauses) that the public acceptance
suite only partially covers: document bounds, exact header equality,
broker-enabled mechanisms, identity/password shapes, inclusive ceilings,
minimum heartbeat negotiation, case-sensitive vhost binding, and the
five-field 20-char digest contract.

Run: python -m pytest tests/test_clause_frozen.py -q
"""

from __future__ import annotations

import hashlib
import re

import pytest

from amqptls import (
    STAGES,
    authenticate,
    check_frame,
    check_header,
    compile_connection,
    consume,
    open_channel,
    profile,
    run_connection,
    settle_heartbeat,
)

BROKER = "mq.example"
IDENT = "spiffe://mq.example/workload-a"
PW = "pw_0123456789abcdef"


def doc(**over):
    raw = {
        "broker": BROKER,
        "mechanisms": ["external", "plain"],
        "frame_max": 8192,
        "channel_max": 4,
        "heartbeat": 60,
        "vhosts": ["prod", "beta"],
    }
    raw.update(over)
    return raw


def req(**over):
    raw = {
        "mechanism": "external",
        "user": "svc_agent",
        "password": PW,
        "identity": IDENT,
        "channel": 1,
        "vhost": "prod",
        "queue": "orders",
        "heartbeat": 30,
    }
    raw.update(over)
    return raw


def frame(**over):
    raw = {"type": 1, "channel": 1, "size": 128}
    raw.update(over)
    return raw


def drive(document=None, request=None, fr=None):
    document = document or doc()
    request = request or req()
    if fr is None:
        fr = frame(channel=request["channel"])
    cfg = compile_connection(document)
    headed = check_header(cfg, "AMQP0-9-1")
    authed = authenticate(headed, request)
    channelled = open_channel(authed, request)
    framed = check_frame(channelled, fr)
    beating = settle_heartbeat(framed, request)
    return cfg, headed, authed, channelled, framed, beating


# ---------- profile ----------

def test_profile_freezes_registered_tables_and_budgets():
    front = profile()
    assert front["stages"] == list(STAGES) and len(STAGES) == 6
    assert STAGES == ("config", "header", "sasl", "channel", "frame", "consume")
    assert front["header"] == "AMQP0-9-1"
    assert front["mechanisms"] == ["external", "plain", "scram-sha-256", "scram-sha-512"]
    assert front["frame"] == [4096, 131072]
    assert front["channel"] == [1, 8]
    assert front["heartbeat"] == [0, 300]


# ---------- connection document: six items and hard bounds ----------

@pytest.mark.parametrize("field", ["broker", "mechanisms", "frame_max",
                                   "channel_max", "heartbeat", "vhosts"])
def test_document_requires_all_six_items(field):
    bad = doc()
    del bad[field]
    with pytest.raises(ValueError):
        compile_connection(bad)


def test_document_rejects_extra_key_and_non_mapping():
    with pytest.raises(ValueError):
        compile_connection(doc(extra=1))
    with pytest.raises(ValueError):
        compile_connection(["not", "a", "dict"])


@pytest.mark.parametrize("bad", ["MQ.Example", "mq.Example", "mq example",
                                 "mq.example!", "", 123, None])
def test_broker_must_be_all_lowercase_dotted_name(bad):
    with pytest.raises(ValueError):
        compile_connection(doc(broker=bad))


def test_broker_lowercase_dotted_names_accepted():
    assert compile_connection(doc(broker="a.b"))["broker"] == "a.b"
    assert compile_connection(doc(broker="my-broker-1.example.com"))["broker"] == \
        "my-broker-1.example.com"


@pytest.mark.parametrize("table", [
    ["external", "plain", "scram-sha-256", "scram-sha-512"],  # four
    [],                                                        # zero
    ["oauth2"],                                                # not registered
    ["plain", "plain"],                                        # duplicate
    ["external", "external"],                                  # duplicate
    ["plain", 1],                                              # non-string item
])
def test_mechanism_table_bounded_registered_and_unique(table):
    with pytest.raises(ValueError):
        compile_connection(doc(mechanisms=table))


def test_mechanism_table_one_to_three_distinct_accepted():
    assert compile_connection(doc(mechanisms=["external"]))["mechanisms"] == ["external"]
    three = ["external", "plain", "scram-sha-256"]
    assert compile_connection(doc(mechanisms=three))["mechanisms"] == three


@pytest.mark.parametrize("value", [4095, 131073, True, "8192"])
def test_frame_max_out_of_bounds_voids_document(value):
    with pytest.raises(ValueError):
        compile_connection(doc(frame_max=value))


@pytest.mark.parametrize("value", [4096, 131072])
def test_frame_max_inclusive_bounds(value):
    assert compile_connection(doc(frame_max=value))["frame_max"] == value


@pytest.mark.parametrize("value", [0, 9, False])
def test_channel_max_out_of_bounds_voids_document(value):
    with pytest.raises(ValueError):
        compile_connection(doc(channel_max=value))


@pytest.mark.parametrize("value", [1, 8])
def test_channel_max_inclusive_bounds(value):
    assert compile_connection(doc(channel_max=value))["channel_max"] == value


@pytest.mark.parametrize("value", [-1, 301, True])
def test_heartbeat_out_of_bounds_voids_document(value):
    with pytest.raises(ValueError):
        compile_connection(doc(heartbeat=value))


@pytest.mark.parametrize("value", [0, 300])
def test_heartbeat_inclusive_bounds(value):
    assert compile_connection(doc(heartbeat=value))["heartbeat"] == value


def test_vhosts_count_case_and_uniqueness():
    assert compile_connection(doc(vhosts=["prod"]))["vhosts"] == ["prod"]
    assert compile_connection(doc(vhosts=["prod", "beta", "gamma"]))["vhosts"] == \
        ["prod", "beta", "gamma"]
    with pytest.raises(ValueError):
        compile_connection(doc(vhosts=["a", "b", "c", "d"]))
    with pytest.raises(ValueError):
        compile_connection(doc(vhosts=[]))
    with pytest.raises(ValueError):
        compile_connection(doc(vhosts=["prod", "prod"]))
    with pytest.raises(ValueError):
        compile_connection(doc(vhosts=["Prod"]))


def test_void_document_through_runner_is_stage_one_rejection_without_secrets():
    out = run_connection(doc(frame_max=1), "AMQP0-9-1", req(), frame(), 1000)
    assert out["state"] == "rejected"
    assert out["reason"] == "malformed_broker"
    assert out["stage"] == "config"
    assert out["stages"] == list(STAGES[:1])
    assert "handle" not in out and "digest" not in out


# ---------- header: exact character equality ----------

@pytest.mark.parametrize("bad", ["AMQP", "AMQP0", "AMQP0-9", "AMQP0-9-",
                                 "AMQPXYZ", "AMQP0-9-1X", "amqp0-9-1",
                                 "Amqp0-9-1", "AMQP0-9-1 ", " AMQP0-9-1",
                                 "AMQP0-9_1"])
def test_header_prefix_or_case_mismatch_is_protocol_skip(bad):
    out = check_header(compile_connection(doc()), bad)
    assert out["state"] == "skipped"
    assert out["reason"] == "protocol"
    assert out["stage"] == "header"
    assert out["stages"] == list(STAGES[:2])


def test_exact_header_advances():
    out = check_header(compile_connection(doc()), "AMQP0-9-1")
    assert out["state"] == "headed" and out["stages"] == list(STAGES[:2])


def test_header_runner_stop_and_no_secrets():
    out = run_connection(doc(), "AMQPXYZ", req(), frame(), 1000)
    assert out["state"] == "skipped" and out["reason"] == "protocol"
    assert out["stages"] == list(STAGES[:2])
    assert "handle" not in out and "digest" not in out


# ---------- sasl: broker-enabled mechanisms, identity, password ----------

def test_mechanism_must_be_enabled_by_this_broker():
    headed = check_header(compile_connection(doc(mechanisms=["external"])), "AMQP0-9-1")
    out = authenticate(headed, req(mechanism="plain"))  # plain is in the global registry
    assert out["state"] == "skipped" and out["reason"] == "mechanism"
    assert out["stages"] == list(STAGES[:3])

    headed_plain = check_header(compile_connection(doc(mechanisms=["plain"])), "AMQP0-9-1")
    out2 = authenticate(headed_plain, req(mechanism="scram-sha-256", password=PW))
    assert out2["state"] == "skipped" and out2["reason"] == "mechanism"


@pytest.mark.parametrize("mech,extra", [
    ("external", {"identity": IDENT}),
    ("plain", {"password": PW}),
    ("scram-sha-256", {"password": "pw_abcdef0123456789"}),
    ("scram-sha-512", {"password": "pw_0fedcba987654321"}),
])
def test_each_registered_mechanism_authenticates_when_enabled(mech, extra):
    headed = check_header(compile_connection(doc(mechanisms=[mech])), "AMQP0-9-1")
    out = authenticate(headed, req(mechanism=mech, **extra))
    assert out["state"] == "authed" and out["mechanism"] == mech


def test_external_requires_identity_and_matching_domain():
    headed = check_header(compile_connection(doc(mechanisms=["external"])), "AMQP0-9-1")
    missing = authenticate(headed, req(identity=None))
    assert missing["state"] == "skipped" and missing["reason"] == "identity"
    assert missing["stages"] == list(STAGES[:3])

    wrong_domain = authenticate(headed, req(identity="spiffe://other.example/workload-a"))
    assert wrong_domain["state"] == "skipped" and wrong_domain["reason"] == "domain"
    assert wrong_domain["stages"] == list(STAGES[:3])

    ok = authenticate(headed, req(identity="spiffe://mq.example/workload-b"))
    assert ok["state"] == "authed"


@pytest.mark.parametrize("bad_id", ["not-an-identity", "spiffe://mq.example/",
                                    "spiffe://mq.example", "spiffe://mq.example/Workload-A",
                                    "spiffe://MQ.EXAMPLE/workload-a",
                                    "spiffe://mq.example/workload-a/extra",
                                    "https://mq.example/workload-a", 123])
def test_malformed_identity_raises(bad_id):
    headed = check_header(compile_connection(doc(mechanisms=["external"])), "AMQP0-9-1")
    with pytest.raises(ValueError):
        authenticate(headed, req(identity=bad_id))


@pytest.mark.parametrize("good", ["pw_0000000000000000", "pw_ffffffffffffffff", PW])
def test_password_shape_accepted(good):
    headed = check_header(compile_connection(doc(mechanisms=["plain"])), "AMQP0-9-1")
    assert authenticate(headed, req(mechanism="plain", password=good))["state"] == "authed"


@pytest.mark.parametrize("bad", ["pw_0123456789ABCDEF", "pw_0123456789abcde",
                                 "pw_0123456789abcdef0", "px_0123456789abcdef",
                                 "0123456789abcdef", "pw_0123456789abcdeg",
                                 "pw_", "", None])
def test_password_must_be_prefix_plus_16_lower_hex(bad):
    headed = check_header(compile_connection(doc(mechanisms=["plain"])), "AMQP0-9-1")
    with pytest.raises(ValueError):
        authenticate(headed, req(mechanism="plain", password=bad))


# ---------- channel ceiling and frame rules ----------

@pytest.mark.parametrize("bad", [0, 9, -1, "1", True, None])
def test_channel_number_hard_domain_1_to_8(bad):
    _, _, authed, _, _, _ = drive()
    with pytest.raises(ValueError):
        open_channel(authed, req(channel=bad))


def test_channel_ceiling_is_inclusive():
    headed = check_header(compile_connection(doc(channel_max=2)), "AMQP0-9-1")
    authed = authenticate(headed, req())
    over = open_channel(authed, req(channel=3))
    assert over["state"] == "skipped" and over["reason"] == "ceiling"
    assert over["stages"] == list(STAGES[:4])
    edge = open_channel(authed, req(channel=2))
    assert edge["state"] == "channelled" and edge["channel"] == 2


@pytest.mark.parametrize("kind", [1, 2, 3, 8])
def test_frame_type_set_accepted(kind):
    _, _, _, channelled, _, _ = drive()
    assert check_frame(channelled, frame(type=kind))["state"] == "framed"


@pytest.mark.parametrize("kind", [4, 5, 6, 7])
def test_frame_type_outside_set_skipped(kind):
    _, _, _, channelled, _, _ = drive()
    out = check_frame(channelled, frame(type=kind))
    assert out["state"] == "skipped" and out["reason"] == "type"
    assert out["stages"] == list(STAGES[:5])


def test_frame_channel_must_match_opened_channel():
    _, _, _, channelled, _, _ = drive()  # opened channel 1
    mismatch = check_frame(channelled, frame(channel=2))
    assert mismatch["state"] == "skipped" and mismatch["reason"] == "channel"


def test_frame_length_ceiling_inclusive_only_above_rejected():
    _, _, _, channelled, _, _ = drive(document=doc(frame_max=8192))
    assert check_frame(channelled, frame(size=0))["state"] == "framed"
    edge = check_frame(channelled, frame(size=8192))
    assert edge["state"] == "framed" and edge["size"] == 8192
    over = check_frame(channelled, frame(size=8193))
    assert over["state"] == "skipped" and over["reason"] == "size"


# ---------- heartbeat: smaller side, client zero wins ----------

@pytest.mark.parametrize("broker_hb,client_hb,expected", [
    (60, 10, 10),
    (60, 120, 60),
    (60, 0, 0),
    (300, 300, 300),
    (0, 50, 0),
    (0, 0, 0),
    (300, 0, 0),
])
def test_heartbeat_negotiation_takes_minimum(broker_hb, client_hb, expected):
    _, _, _, _, framed, _ = drive(document=doc(heartbeat=broker_hb),
                                  request=req(heartbeat=client_hb))
    assert settle_heartbeat(framed, req(heartbeat=client_hb))["heartbeat"] == expected


# ---------- consume: vhost exact, queue shape, digest/handle contract ----------

def test_consume_digest_material_and_shape():
    *_, beating = drive()
    out = consume(beating, req(), 1000)
    assert out["state"] == "consumed"
    assert out["stages"] == list(STAGES)
    assert out["allowed"] is True
    assert out["handle"].startswith("amqp_")
    assert re.fullmatch(r"[0-9a-f]{20}", out["digest"])
    assert out["handle"] == "amqp_" + out["digest"]
    material = "|".join([BROKER, "svc_agent", "prod", "orders", "1"])
    assert out["digest"] == hashlib.sha256(material.encode("ascii")).hexdigest()[:20]
    assert out["started_at"] == 1000


@pytest.mark.parametrize("over", [
    {"user": "svc_agent2"},
    {"vhost": "beta"},
    {"queue": "orders2"},
    {"channel": 2},
])
def test_digest_changes_with_each_covered_field(over):
    base = consume(drive()[5], req(), 1000)["digest"]
    _, _, _, _, _, beating = drive(request=req(**over))
    changed = consume(beating, req(**over), 1000)["digest"]
    assert changed != base


def test_digest_changes_with_broker_but_identity_must_match():
    req_other = req(identity="spiffe://mq.other/workload-a")
    *_, beating = drive(document=doc(broker="mq.other"), request=req_other)
    other = consume(beating, req_other, 1000)["digest"]
    base = consume(drive()[5], req(), 1000)["digest"]
    assert other != base


@pytest.mark.parametrize("bad_vhost", ["Prod", "PROD", "PrOd", "gamma", "prod ", " prod"])
def test_vhost_match_is_character_exact_and_case_sensitive(bad_vhost):
    _, _, _, _, _, beating = drive(request=req(vhost=bad_vhost))
    out = consume(beating, req(vhost=bad_vhost), 1000)
    assert out["state"] == "skipped" and out["reason"] == "vhost"
    assert out["stages"] == list(STAGES)
    assert "handle" not in out and "digest" not in out


@pytest.mark.parametrize("good_queue", ["orders", "order-1", "a.b_c", "q" * 64])
def test_queue_lowercase_form_accepted(good_queue):
    _, _, _, _, _, beating = drive(request=req(queue=good_queue))
    out = consume(beating, req(queue=good_queue), 1000)
    assert out["state"] == "consumed" and out["queue"] == good_queue


@pytest.mark.parametrize("bad_queue", ["Orders", "ORDERS", "1orders", "orders!",
                                       "o", "orders/1", "orders queue", "q" * 65, "", None])
def test_queue_must_match_lowercase_form(bad_queue):
    *_, beating = drive()
    with pytest.raises(ValueError):
        consume(beating, req(queue=bad_queue), 1000)


def test_repeated_execution_is_deterministic():
    first = run_connection(doc(), "AMQP0-9-1", req(), frame(), 1000)
    second = run_connection(doc(), "AMQP0-9-1", req(), frame(), 1000)
    assert first == second
    assert first["handle"] == second["handle"] and first["digest"] == second["digest"]


def test_rejected_and_skipped_results_never_carry_handle_or_digest():
    stops = [
        run_connection(doc(), "AMQPXYZ", req(), frame(), 1000),
        run_connection(doc(mechanisms=["external"]), "AMQP0-9-1", req(mechanism="plain"),
                       frame(), 1000),
        run_connection(doc(mechanisms=["external"]), "AMQP0-9-1", req(identity=None),
                       frame(), 1000),
        run_connection(doc(channel_max=2), "AMQP0-9-1", req(channel=3), frame(), 1000),
        run_connection(doc(), "AMQP0-9-1", req(), frame(type=4), 1000),
        run_connection(doc(), "AMQP0-9-1", req(), frame(channel=2), 1000),
        run_connection(doc(frame_max=8192), "AMQP0-9-1", req(), frame(size=8193), 1000),
        run_connection(doc(), "AMQP0-9-1", req(vhost="Nope"), frame(), 1000),
        run_connection(doc(), "AMQP0-9-1", req(queue="BadQueue"), frame(), 1000),
    ]
    for out in stops:
        assert out["state"] in ("skipped", "rejected")
        assert "handle" not in out and "digest" not in out
        assert out["stage"] in STAGES
        assert out["stages"] == list(STAGES[:STAGES.index(out["stage"]) + 1])


def test_happy_run_headline_contract():
    out = run_connection(doc(), "AMQP0-9-1", req(), frame(), 1000)
    assert out["state"] == "consumed"
    assert out["stages"] == list(STAGES)
    assert out["started_at"] == 1000
    assert out["handle"].startswith("amqp_") and len(out["digest"]) == 20
