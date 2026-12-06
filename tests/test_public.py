"""Public smoke tests for the ACME order finalisation exercise."""

from __future__ import annotations

import hashlib

import pytest

from acmefin import (
    MAX_LIFETIME,
    STAGES,
    download,
    finalize,
    issue,
    load_authorizations,
    parse_order,
    profile,
    run_finalize,
)

NOW = 1_700_000_000
ORDER_NB = NOW - 3600
ORDER_NA = NOW + 16_000_000
NAME = "app.example.com"
THUMB = hashlib.sha256(b"account-key").hexdigest()
KEY = hashlib.sha256(b"certificate-key").hexdigest()
NINETY = 7_776_000


def order(identifier=NAME, not_before=ORDER_NB, not_after=ORDER_NA, thumbprint=THUMB):
    return {
        "identifier": identifier,
        "not_before": not_before,
        "not_after": not_after,
        "thumbprint": thumbprint,
    }


def authz(identifier=NAME, status="valid", expires=NOW + 1_000_000):
    return {"identifier": identifier, "status": status, "expires": expires}


def request(key=KEY, not_before=NOW, not_after=NOW + NINETY):
    return {"key": key, "not_before": not_before, "not_after": not_after}


def ready():
    return load_authorizations(parse_order(order()), [authz()], NOW)


def serial_of(name=NAME, key=KEY, not_after=NOW + NINETY):
    material = "|".join((name, key, str(not_after)))
    return hashlib.sha256(material.encode("ascii")).hexdigest()[:40]


def test_order_folding_and_window():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["statuses"][0] == "valid" and prof["max_reuse"] == 3
    assert prof["min_lifetime"] == 86400 and prof["max_lifetime"] == MAX_LIFETIME["strict"]
    parsed = parse_order(order(identifier="*.Wild.Example.COM"))
    assert parsed["name"] == "wild.example.com" and parsed["wildcard"] is True
    plain = parse_order(order())
    assert plain["state"] == "order" and plain["stages"] == list(STAGES[:1])
    with pytest.raises(ValueError):
        parse_order(order(not_after=ORDER_NB))
    with pytest.raises(ValueError):
        parse_order(order(thumbprint=THUMB.upper()))
    with pytest.raises(ValueError):
        parse_order(dict(order(), extra=1))
    with pytest.raises(ValueError):
        parse_order(order(identifier="*.example"))
    with pytest.raises(ValueError):
        profile("loose")


def test_authorization_state_and_clock():
    parsed = parse_order(order())
    bound = load_authorizations(parsed, [authz()], NOW)
    assert bound["state"] == "ready" and bound["stages"] == list(STAGES[:2])
    with pytest.raises(ValueError):
        load_authorizations(parsed, [authz(status="pending")], NOW)
    with pytest.raises(ValueError):
        load_authorizations(parsed, [authz(status="invalid")], NOW)
    with pytest.raises(ValueError):
        load_authorizations(parsed, [authz(expires=NOW)], NOW)
    with pytest.raises(ValueError):
        load_authorizations(parsed, [authz(), authz()], NOW)
    with pytest.raises(ValueError):
        load_authorizations(parsed, [authz(identifier="other.example.com")], NOW)
    with pytest.raises(ValueError):
        load_authorizations(parsed, [authz(identifier="*." + NAME)], NOW)
    with pytest.raises(ValueError):
        load_authorizations(parsed, [authz()] * 9, NOW)


def test_finalize_binding_and_lifetime():
    state = ready()
    done = finalize(state, request(), NOW)
    assert done["state"] == "finalized" and done["stages"] == list(STAGES[:3])
    assert done["key"] == KEY
    with pytest.raises(ValueError):
        finalize(state, request(key=THUMB), NOW)
    with pytest.raises(ValueError):
        finalize(state, request(not_before=ORDER_NB - 1), NOW)
    with pytest.raises(ValueError):
        finalize(state, request(not_after=ORDER_NA + 1), NOW)
    edge = finalize(state, request(not_after=NOW + NINETY), NOW)
    assert edge["cert_not_after"] == NOW + NINETY
    with pytest.raises(ValueError):
        finalize(state, request(not_after=NOW + NINETY + 1), NOW)
    with pytest.raises(ValueError):
        finalize(state, request(not_after=NOW + 86399), NOW)
    assert finalize(state, request(not_after=NOW + 86400), NOW)["state"] == "finalized"


def test_issuance_serial_and_download_window():
    state = finalize(ready(), request(), NOW)
    issued = issue(state, NOW)
    assert issued["serial"] == serial_of()
    assert issued["issued_at"] == NOW and issued["stages"] == list(STAGES[:4])
    assert len(issued["serial"]) == 40
    served = download(issued, NOW)
    assert served["state"] == "downloaded" and served["downloaded"] is True
    assert served["stages"] == list(STAGES)
    with pytest.raises(ValueError):
        download(issued, NOW + NINETY)
    assert download(issued, NOW + NINETY - 1)["state"] == "downloaded"
    with pytest.raises(ValueError):
        download(issued, NOW - 1)
    assert download(issued, NOW) == served


def test_run_finalize_stages_and_ledger_rollback():
    ledger = {}
    out = run_finalize(order(), [authz()], request(), NOW, ledger=ledger)
    assert out["state"] == "downloaded" and out["stages"] == list(STAGES)
    assert out["serial"] == serial_of() and out["name"] == NAME
    assert ledger == {NAME: 1}

    late = request(not_before=NOW + 1000, not_after=NOW + 1000 + 86400)
    out2 = run_finalize(order(), [authz()], late, NOW, ledger=ledger)
    assert out2["state"] == "rejected" and out2["stage"] == "download"
    assert ledger == {NAME: 1}

    assert run_finalize(order(identifier="bad_name"), [authz()], request(), NOW)[
        "stage"
    ] == "order"
    assert run_finalize(order(), [authz(status="invalid")], request(), NOW)[
        "stage"
    ] == "authorization"
    assert run_finalize(order(), [authz()], request(key=THUMB), NOW)["stage"] == "finalize"
    spent = {NAME: 3}
    assert run_finalize(order(), [authz()], request(), NOW, ledger=spent)[
        "stage"
    ] == "authorization"
    assert spent == {NAME: 3}
    assert run_finalize(order(), [authz()], request(), NOW, policy="relaxed")[
        "state"
    ] == "downloaded"
    with pytest.raises(ValueError):
        run_finalize(order(), [authz()], request(), NOW, policy="loose")