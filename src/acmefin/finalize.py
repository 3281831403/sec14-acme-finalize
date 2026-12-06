"""ACME order finalisation: authorisation reuse, CSR binding and issuance."""

from __future__ import annotations

import hashlib

ERROR = "invalid acme finalize"
STAGES = ("order", "authorization", "finalize", "issuance", "download")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
STATUSES = ("valid", "pending", "invalid", "deactivated")
LABELS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")
HEX = frozenset("0123456789abcdef")
MAX_NAME = 253
MAX_LABEL = 63
MAX_AUTHZ = 8
MAX_REUSE = 3
MIN_LIFETIME = 86400
MAX_LIFETIME = {"strict": 7776000, "relaxed": 15552000}


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not low <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _hex(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def _domain(value):
    if not isinstance(value, str) or not value.isascii() or not value:
        raise ValueError(ERROR)
    text = value.lower()
    if text.endswith("."):
        text = text[:-1]
    if not text or len(text) > MAX_NAME or "." not in text:
        raise ValueError(ERROR)
    for label in text.split("."):
        if not 1 <= len(label) <= MAX_LABEL:
            raise ValueError(ERROR)
        if label[0] == "-" or label[-1] == "-":
            raise ValueError(ERROR)
        if any(char not in LABELS for char in label):
            raise ValueError(ERROR)
    return text


def profile(policy=DEFAULT_POLICY):
    """Report the policy vocabulary, the stages and the lifetime budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "stages": list(STAGES),
        "statuses": list(STATUSES),
        "max_authz": MAX_AUTHZ,
        "max_reuse": MAX_REUSE,
        "min_lifetime": MIN_LIFETIME,
        "max_lifetime": MAX_LIFETIME[policy],
    }


def parse_order(document):
    """Validate one order document and freeze its identifier and window."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"identifier", "not_before", "not_after", "thumbprint"}:
        raise ValueError(ERROR)
    wildcard = False
    identifier = document["identifier"]
    if not isinstance(identifier, str) or not identifier.isascii():
        raise ValueError(ERROR)
    text = identifier.lower()
    if text.startswith("*."):
        text = text[2:]
        wildcard = True
    name = _domain(text)
    not_before = _count(document["not_before"], 1, 10**10)
    not_after = _count(document["not_after"], 1, 10**10)
    if not_after <= not_before:
        raise ValueError(ERROR)
    thumbprint = _hex(document["thumbprint"], 64)
    return {
        "state": "order",
        "stage": "order",
        "stages": list(STAGES[:1]),
        "name": name,
        "wildcard": wildcard,
        "not_before": not_before,
        "not_after": not_after,
        "thumbprint": thumbprint,
        "authz": [],
        "key": "",
        "cert_not_before": 0,
        "cert_not_after": 0,
        "serial": "",
        "downloaded": False,
    }


def load_authorizations(state, items, now):
    """Bind the reusable authorisations to the order and check their clocks."""
    if state.get("state") != "order":
        return state
    now = _count(now, 0, 10**10)
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_AUTHZ:
        raise ValueError(ERROR)
    seen = []
    kept = []
    for item in items:
        if not isinstance(item, dict) or set(item) != {"identifier", "status", "expires"}:
            raise ValueError(ERROR)
        name = _domain(item["identifier"])
        if name != state["name"]:
            raise ValueError(ERROR)
        if name in seen:
            raise ValueError(ERROR)
        seen.append(name)
        if item["status"] != "valid":
            raise ValueError(ERROR)
        expires = _count(item["expires"], 0, 10**10)
        if expires <= now or expires <= state["not_before"]:
            raise ValueError(ERROR)
        kept.append({"identifier": name, "status": item["status"], "expires": expires})
    out = dict(state)
    out["state"] = "ready"
    out["stage"] = "authorization"
    out["stages"] = list(STAGES[:2])
    out["authz"] = kept
    return out


def finalize(state, request, now, policy=DEFAULT_POLICY):
    """Check the CSR binding and the requested certificate lifetime."""
    if state.get("state") != "ready":
        return state
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(request, dict) or set(request) != {"key", "not_before", "not_after"}:
        raise ValueError(ERROR)
    key = _hex(request["key"], 64)
    if key == state["thumbprint"]:
        raise ValueError(ERROR)
    not_before = _count(request["not_before"], 0, 10**10)
    not_after = _count(request["not_after"], 0, 10**10)
    if not_before < state["not_before"] or not_after > state["not_after"]:
        raise ValueError(ERROR)
    span = not_after - not_before
    if not MIN_LIFETIME <= span <= MAX_LIFETIME[policy]:
        raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "finalized"
    out["stage"] = "finalize"
    out["stages"] = list(STAGES[:3])
    out["key"] = key
    out["cert_not_before"] = not_before
    out["cert_not_after"] = not_after
    return out


def issue(state, now):
    """Derive the certificate serial and stamp the issuance instant."""
    if state.get("state") != "finalized":
        return state
    now = _count(now, 0, 10**10)
    material = "|".join((state["name"], state["key"], str(state["cert_not_after"])))
    serial = hashlib.sha256(material.encode("ascii")).hexdigest()[:40]
    out = dict(state)
    out["state"] = "issued"
    out["stage"] = "issuance"
    out["stages"] = list(STAGES[:4])
    out["serial"] = serial
    out["issued_at"] = now
    return out


def download(state, now):
    """Serve the certificate while its validity window is open."""
    if state.get("state") != "issued":
        return state
    now = _count(now, 0, 10**10)
    if not state["cert_not_before"] <= now < state["cert_not_after"]:
        raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "downloaded"
    out["stage"] = "download"
    out["stages"] = list(STAGES)
    out["downloaded"] = True
    return out


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "name": "",
        "wildcard": False,
        "serial": "",
        "cert_not_before": 0,
        "cert_not_after": 0,
        "downloaded": False,
    }


def run_finalize(document, items, request, now, policy=DEFAULT_POLICY, ledger=None):
    """Walk order, authorization, finalize, issuance and download."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        parsed = parse_order(document)
    except (ValueError, TypeError):
        return _reject("order", "order_document")
    try:
        ready = load_authorizations(parsed, items, now)
    except (ValueError, TypeError):
        return _reject("authorization", "authorization_set")
    try:
        if ledger is not None:
            if not isinstance(ledger, dict):
                raise ValueError(ERROR)
            if ledger.get(ready["name"], 0) >= MAX_REUSE:
                raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("authorization", "authorization_reuse")
    try:
        done = finalize(ready, request, now, policy)
    except (ValueError, TypeError):
        return _reject("finalize", "finalize_request")
    try:
        issued = issue(done, now)
    except (ValueError, TypeError):
        return _reject("issuance", "issuance")
    try:
        served = download(issued, now)
    except (ValueError, TypeError):
        return _reject("download", "download_window")
    if ledger is not None:
        ledger[served["name"]] = ledger.get(served["name"], 0) + 1
    return {
        "state": "downloaded",
        "stage": "download",
        "reason": "",
        "stages": list(STAGES),
        "name": served["name"],
        "wildcard": served["wildcard"],
        "serial": served["serial"],
        "cert_not_before": served["cert_not_before"],
        "cert_not_after": served["cert_not_after"],
        "downloaded": True,
        "policy": policy,
    }