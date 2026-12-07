"""Public acceptance tests for canonical form checks."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from c14nguard import (
    STAGES,
    bind_reference,
    canonicalize,
    compile_policy,
    issue_claim,
    profile,
    resolve_scope,
    run_verify,
    verify_digest,
)

ISSUER = "urn:issuer"
NS = "urn:saml"
OTHER = "urn:other"
AID = "assertion-1"
DOC = {"policy": {"issuer": ISSUER, "assertion_ns": NS, "skew": 5, "max_age": 300}}


def key():
    return hashlib.sha256(ISSUER.encode("ascii")).digest()


def canon(scope, tag, attrs, text, comments=()):
    prefix, local = tag.split(":", 1)
    used = {scope[prefix]}
    triples = []
    for name, value in attrs:
        if ":" in name:
            head, tail = name.split(":", 1)
            uri = scope[head]
            used.add(uri)
        else:
            tail = name
            uri = ""
        triples.append((uri, tail, value))
    triples.sort(key=lambda entry: (entry[0], entry[1]))
    parts = ["E:%s:%s" % (scope[prefix], local)]
    for uri in sorted(used):
        parts.append("N:%s" % uri)
    for uri, local_name, value in triples:
        parts.append("A:%s:%s=%s" % (uri, local_name, value))
    parts.append("T:" + " ".join(text.split()))
    parts.append("C:")
    return "|".join(parts)


def envelope(scope=None, attrs=None, text=" alice ", comments=(), reference=AID, digest=None, value=None):
    head = scope if scope is not None else {"s": NS}
    body = attrs if attrs is not None else [["ID", AID], ["IssueInstant", "950"]]
    tag = list(head)[0] + ":Assertion"
    material = canon(head, tag, body, text, comments)
    if digest is None:
        digest = hashlib.sha256(material.encode("ascii")).hexdigest()
    if value is None:
        value = hmac.new(key(), material.encode("ascii"), hashlib.sha256).hexdigest()
    element = {"tag": tag, "attrs": body, "text": text}
    if comments:
        element["comments"] = list(comments)
    return {"scope": head, "assertion": element, "signature": {"reference": reference, "digest": digest, "value": value}}


def parsed():
    return compile_policy(DOC)


def scoped(env=None):
    return resolve_scope(parsed(), env if env is not None else envelope())


def bound(env=None):
    return bind_reference(scoped(env), env if env is not None else envelope())


def canonical(env=None):
    return canonicalize(bound(env), env if env is not None else envelope())


def test_policy_and_scope_resolution():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert compile_policy(DOC)["assertion_ns"] == NS
    assert scoped()["state"] == "scoped" and scoped()["tag_uri"] == NS

    wide = {"s": OTHER}
    state = resolve_scope(parsed(), envelope(scope=wide))
    assert state["state"] == "skipped" and state["reason"] == "namespace"

    with pytest.raises(ValueError):
        resolve_scope(parsed(), {"scope": {"q": NS}, "assertion": {"tag": "s:Assertion", "attrs": [["ID", AID]]}, "signature": {}})


def test_reference_is_case_sensitive():
    assert bound()["state"] == "bound"

    upper = bind_reference(scoped(), envelope(reference=AID.upper()))
    assert upper["state"] == "skipped" and upper["reason"] == "reference"

    missing = bind_reference(scoped(), envelope(reference="assertion-9"))
    assert missing["reason"] == "reference"


def test_canonical_form_ignores_order_and_whitespace():
    state = canonical()
    assert state["state"] == "canonical" and state["stages"] == ["parse", "scope", "reference", "canonical"]
    assert state["canonical"] == canon({"s": NS}, "s:Assertion", [["ID", AID], ["IssueInstant", "950"]], " alice ")

    swapped = canonical(envelope(attrs=[["IssueInstant", "950"], ["ID", AID]]))
    assert swapped["canonical"] == state["canonical"]

    padded = canonical(envelope(text="   alice   "))
    assert padded["canonical"] == state["canonical"]


def test_comments_are_dropped_and_duplicate_attributes_are_refused():
    plain = canonical()
    noted = canonical(envelope(comments=["signed by ops", "reviewed"]))
    assert noted["state"] == "canonical" and noted["canonical"] == plain["canonical"]

    twice = [["ID", AID], ["ID", "assertion-2"]]
    with pytest.raises(ValueError):
        canonical(envelope(attrs=twice))


def test_digest_and_signature_cover_the_canonical_form():
    assert verify_digest(canonical(), envelope())["state"] == "verified"

    stale = envelope(digest="f" * 64)
    assert verify_digest(canonical(stale), stale)["reason"] == "digest"

    shallow = envelope(value=hmac.new(key(), AID.encode("ascii"), hashlib.sha256).hexdigest())
    assert verify_digest(canonical(shallow), shallow)["reason"] == "signature"

    done = run_verify(DOC, envelope(), {"name": "alice", "roles": ["reader"]})
    assert done["state"] == "issued" and done["stages"] == list(STAGES)
    assert issue_claim(verify_digest(canonical(), envelope()), {"name": "alice", "roles": ["writer", "reader"]})["roles"] == ["reader", "writer"]