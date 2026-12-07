"""Canonical form of a signed assertion before its digest is checked.

Ordered stages: policy parse, namespace scope, reference binding, canonical
form, digest and signature value, claim issue.  The canonical form is the
only byte string a signature may cover, so prefix spelling, attribute order,
insignificant whitespace and comments must not change it.
"""

from __future__ import annotations

import hashlib
import hmac
import re

ERROR = "invalid canonical form"
STAGES = ("parse", "scope", "reference", "canonical", "digest", "issue")
MAX_NS = 4
MAX_ATTRS = 8
MAX_COMMENTS = 4
MAX_COMMENT_LEN = 64
MAX_ATTR_VALUE = 64
MAX_SKEW = 120
MAX_AGE_LOW = 60
MAX_AGE_HIGH = 3600
PREFIX = re.compile(r"^[a-z][a-z0-9]{0,7}$")
URI_RE = re.compile(r"^urn:[a-z][a-z0-9.-]{2,31}$")
LOCAL = re.compile(r"^[A-Za-z_][A-Za-z0-9._-]{0,31}$")
IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9._-]{7,63}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
ROLES = ("admin", "reader", "writer")
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _object(value, required, optional=()):
    if not isinstance(value, dict):
        _fail()
    if not set(required) <= set(value) <= set(required) | set(optional):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _split(name):
    if ":" in name:
        prefix, local = name.split(":", 1)
    else:
        prefix, local = "", name
    if not LOCAL.match(local):
        _fail()
    return prefix, local


def _normalize(text):
    return " ".join(text.split())


def profile():
    """Report the vocabulary and numeric windows of the canonicaliser."""
    return {
        "stages": list(STAGES),
        "roles": list(ROLES),
        "scopes": [1, MAX_NS],
        "attributes": [0, MAX_ATTRS],
        "skew": [0, MAX_SKEW],
        "max_age": [MAX_AGE_LOW, MAX_AGE_HIGH],
    }


def compile_policy(document):
    """Validate the federation policy that fixes the assertion namespace."""
    if not isinstance(document, dict) or set(document) != {"policy"}:
        _fail()
    raw = _exact(document["policy"], ("issuer", "assertion_ns", "skew", "max_age"))
    issuer = _text(raw["issuer"], 64)
    namespace = _text(raw["assertion_ns"], 64)
    for item in (issuer, namespace):
        if URI_RE.match(item) is None:
            _fail()
    skew = _int(raw["skew"], 0, MAX_SKEW)
    age = _int(raw["max_age"], MAX_AGE_LOW, MAX_AGE_HIGH)
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "issuer": issuer,
        "assertion_ns": namespace,
        "skew": skew,
        "max_age": age,
        "key": hashlib.sha256(issuer.encode("ascii")).digest(),
    }


def resolve_scope(parsed, envelope):
    """Resolve the assertion prefix against the declarations in scope."""
    if parsed.get("state") != "parsed":
        return parsed
    env = _object(envelope, ("scope", "assertion", "signature"))
    scope = env["scope"]
    if not isinstance(scope, dict) or not 1 <= len(scope) <= MAX_NS:
        _fail()
    for prefix, uri in scope.items():
        if not isinstance(prefix, str) or not PREFIX.match(prefix):
            _fail()
        if not isinstance(uri, str) or URI_RE.match(uri) is None:
            _fail()
    element = _object(env["assertion"], ("tag", "attrs"), ("text", "comments"))
    tag = _text(element["tag"], 64, 3)
    prefix, local = _split(tag)
    # The prefix is only a spelling for the declared address: it must name a
    # declaration in the document scope, and the declared address (never the
    # prefix letter itself) must equal the policy assertion namespace.
    if prefix not in scope:
        _fail()
    uri = scope[prefix]
    if uri != parsed["assertion_ns"]:
        return _skip("scope", "namespace")
    state = dict(parsed)
    state.update(
        {
            "state": "scoped",
            "stage": "scope",
            "stages": list(STAGES[:2]),
            "scope": scope,
            "tag_uri": uri,
            "local": local,
        }
    )
    return state


def bind_reference(scoped, envelope):
    """Bind the signature reference to the identifier of the signed element."""
    if scoped.get("state") != "scoped":
        return scoped
    sig = _exact(envelope["signature"], ("reference", "digest", "value"))
    reference = _text(sig["reference"], 64, 8)
    if IDENT.match(reference) is None:
        _fail()
    identifiers = []
    for item in _items(envelope["assertion"]["attrs"], 0, MAX_ATTRS):
        pair = _items(item, 2, 2)
        name = _text(pair[0], 64)
        value = _text(pair[1], 64, 0)
        if name == "ID":
            identifiers.append(value)
    if len(identifiers) != 1:
        _fail()
    # The reference must equal the element identifier byte for byte, including
    # case; case folding would bind a different identifier.
    if reference != identifiers[0]:
        return _skip("reference", "reference")
    state = dict(scoped)
    state.update(
        {
            "state": "bound",
            "stage": "reference",
            "stages": list(STAGES[:3]),
            "reference": reference,
            "declared": {
                "digest": _text(sig["digest"], 64, 64),
                "value": _text(sig["value"], 64, 64),
            },
        }
    )
    return state


def canonicalize(bound, envelope):
    """Emit the canonical form: namespaces by uri, attributes by name tuple.

    The form is semantic, not lexical: prefix spelling never appears in it,
    namespace declarations are included only when actually used and sorted by
    address (duplicate addresses fold), attributes sort by
    ``(namespace uri, local name)`` and duplicate tuples are illegal, body
    whitespace is trimmed and folded, and comments never enter the form
    (their count and length are still bounded).
    """
    if bound.get("state") != "bound":
        return bound
    element = _object(envelope["assertion"], ("tag", "attrs"), ("text", "comments"))
    scope = bound["scope"]

    comments = element.get("comments", [])
    for comment in _items(comments, 0, MAX_COMMENTS):
        _text(comment, MAX_COMMENT_LEN, 0)

    used_uris = {bound["tag_uri"]}
    triples = []
    seen_keys = set()
    for item in _items(element["attrs"], 0, MAX_ATTRS):
        pair = _items(item, 2, 2)
        name = _text(pair[0], 64)
        value = _text(pair[1], MAX_ATTR_VALUE, 0)
        prefix, local = _split(name)
        if prefix:
            if prefix not in scope:
                _fail()
            uri = scope[prefix]
            used_uris.add(uri)
        else:
            uri = ""
        key = (uri, local)
        if key in seen_keys:
            # Same namespace address and local name twice is an ambiguous
            # document regardless of the prefix spellings used.
            _fail()
        seen_keys.add(key)
        triples.append((uri, local, value))
    triples.sort(key=lambda entry: (entry[0], entry[1]))

    text = element.get("text", "")
    if not isinstance(text, str) or not text.isascii():
        _fail()
    normalized_text = _normalize(text)

    parts = ["E:%s:%s" % (bound["tag_uri"], bound["local"])]
    for uri in sorted(used_uris):
        parts.append("N:%s" % uri)
    for uri, local_name, value in triples:
        parts.append("A:%s:%s=%s" % (uri, local_name, value))
    parts.append("T:" + normalized_text)
    # Comments are validated above but never contribute to the signed form.
    parts.append("C:")
    state = dict(bound)
    state.update(
        {
            "state": "canonical",
            "stage": "canonical",
            "stages": list(STAGES[:4]),
            "canonical": "|".join(parts),
        }
    )
    return state


def verify_digest(canonical_state, envelope):
    """Compare the declared digest and the signature over the canonical form.

    Both comparisons cover the complete declared value via constant-time
    comparison; a prefix or length check alone never constitutes a match.
    """
    if canonical_state.get("state") != "canonical":
        return canonical_state
    declared = canonical_state["declared"]
    if HEX64.match(declared["digest"]) is None or HEX64.match(declared["value"]) is None:
        _fail()
    canonical = canonical_state["canonical"]
    digest = hashlib.sha256(canonical.encode("ascii")).hexdigest()
    if not hmac.compare_digest(digest, declared["digest"]):
        return _skip("digest", "digest")
    expect = hmac.new(
        canonical_state["key"],
        canonical.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expect, declared["value"]):
        return _skip("digest", "signature")
    state = dict(canonical_state)
    state.update(
        {
            "state": "verified",
            "stage": "digest",
            "stages": list(STAGES[:5]),
            "digest": digest,
        }
    )
    return state


def issue_claim(verified, subject):
    """Issue a local claim for an allowlisted subject and role set."""
    if verified.get("state") != "verified":
        return verified
    who = _exact(subject, ("name", "roles"))
    name = _text(who["name"], 64, 3)
    if NAME.match(name) is None:
        _fail()
    roles = []
    for item in _items(who["roles"], 1, len(ROLES)):
        if item not in ROLES or item in roles:
            _fail()
        roles.append(item)
    material = "{}:{}:{}".format(verified["issuer"], name, verified["reference"])
    return {
        "state": "issued",
        "stage": "issue",
        "stages": list(STAGES),
        "allowed": True,
        "claim_id": "clm_" + hashlib.sha256(material.encode("ascii")).hexdigest()[:24],
        "name": name,
        "roles": sorted(roles),
        "issuer": verified["issuer"],
        "expires_at": verified["max_age"],
    }


def run_verify(document, envelope, subject):
    """Drive parse, scope, reference, canonical, digest and issue in order."""
    try:
        parsed = compile_policy(document)
    except (ValueError, TypeError):
        return _rejected("parse", "malformed_policy")
    try:
        scoped = resolve_scope(parsed, envelope)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("scope", "malformed_envelope")
    if scoped["state"] != "scoped":
        return scoped
    try:
        bound = bind_reference(scoped, envelope)
    except (ValueError, TypeError, KeyError):
        return _rejected("reference", "malformed_signature")
    if bound["state"] != "bound":
        return bound
    try:
        canonical_state = canonicalize(bound, envelope)
    except (ValueError, TypeError, KeyError):
        return _rejected("canonical", "malformed_element")
    if canonical_state["state"] != "canonical":
        return canonical_state
    try:
        verified = verify_digest(canonical_state, envelope)
    except (ValueError, TypeError):
        return _rejected("digest", "malformed_digest")
    if verified["state"] != "verified":
        return verified
    try:
        return issue_claim(verified, subject)
    except (ValueError, TypeError, KeyError):
        return _rejected("issue", "malformed_subject")