"""Public acceptance tests for AMQP 0-9-1 admission over TLS."""

from __future__ import annotations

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
        "password": "pw_0123456789abcdef",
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


def configured(**over):
    return compile_connection(doc(**over))


def headed(header="AMQP0-9-1", **over):
    return check_header(configured(**over), header)


def authed(**over):
    return authenticate(headed(), req(**over))


def channelled(**over):
    return open_channel(authed(), req(**over))


def framed(frame_over=None, **over):
    return check_frame(channelled(), frame(**(frame_over or {})))


def beating(**over):
    return settle_heartbeat(framed(), req(**over))


def test_connection_table_and_mechanism_bounds():
    front = profile()
    assert front["stages"] == list(STAGES) and len(front["stages"]) == 6
    assert front["header"] == "AMQP0-9-1" and front["frame"] == [4096, 131072]
    assert compile_connection(doc())["state"] == "configured"

    with pytest.raises(ValueError):
        compile_connection(doc(mechanisms=["external", "plain", "scram-sha-256", "scram-sha-512"]))
    with pytest.raises(ValueError):
        compile_connection(doc(mechanisms=["plain", "plain"]))


def test_header_must_be_the_exact_protocol_header():
    state = headed(header="AMQPXYZ")
    assert state["state"] == "skipped" and state["reason"] == "protocol"
    assert state["stages"] == list(STAGES[:2])
    assert headed()["state"] == "headed"


def test_mechanism_must_be_enabled_by_the_broker():
    state = authenticate(headed(mechanisms=["external"]), req(mechanism="plain"))
    assert state["state"] == "skipped" and state["reason"] == "mechanism"

    peer = authenticate(headed(mechanisms=["external"]), req(identity=None))
    assert peer["state"] == "skipped" and peer["reason"] == "identity"
    assert peer["stages"] == list(STAGES[:3])


def test_channel_stays_inside_the_broker_ceiling():
    state = open_channel(authenticate(headed(channel_max=2), req()), req(channel=3))
    assert state["state"] == "skipped" and state["reason"] == "ceiling"

    ok = open_channel(authenticate(headed(channel_max=2), req()), req(channel=2))
    assert ok["state"] == "channelled" and ok["channel"] == 2

    with pytest.raises(ValueError):
        open_channel(authed(), req(channel=0))
    with pytest.raises(ValueError):
        open_channel(authed(), req(channel=9))


def test_frame_ceiling_and_heartbeat_are_inclusive_and_minimal():
    edge = check_frame(channelled(), frame(size=8192))
    assert edge["state"] == "framed" and edge["size"] == 8192

    over = check_frame(channelled(), frame(size=8193))
    assert over["state"] == "skipped" and over["reason"] == "size"

    assert settle_heartbeat(framed(), req(heartbeat=10))["heartbeat"] == 10
    assert settle_heartbeat(framed(), req(heartbeat=120))["heartbeat"] == 60

    done = consume(beating(), req(), 1000)
    assert done["state"] == "consumed" and done["stages"] == list(STAGES)
    assert done["handle"].startswith("amqp_") and len(done["digest"]) == 20
    whole = run_connection(doc(), "AMQP0-9-1", req(), frame(), 1000)
    assert whole["state"] == "consumed" and whole["started_at"] == 1000