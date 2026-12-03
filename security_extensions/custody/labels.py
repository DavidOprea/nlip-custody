"""Labels: entries in a task's custody set that are not principals.

A custody set records *who* shaped a task. Two kinds of label ride in the same set,
in the same signed token, and travel the same way (across agents, and through
storage via the author records):

``secret:<org>/<name>``
    The task has seen a secret, e.g. ``secret:hr/salary`` after ``get_salary``.
    Used by the confidentiality check: a task that holds a secret *and* an
    untrusted principal may not send to a destination not cleared for that secret.

``val:b:<bloom>`` and ``uval:b:<bloom>``
    Fingerprints of values. ``val`` labels hold the values that appeared in
    outside content (a document, an email, the sender-written fields of an incoming
    transaction); ``uval`` labels hold the values the user typed. Both are Bloom
    filters, so a token carries no readable content and stays small. Used by the
    argument-level check: a guarded call is only attributed to outside content if
    one of its *steering* arguments (recipient, amount, password...) appears in
    outside content and not in what the user typed.

Labels are never offenders in the tool check: they say what a task has seen, not
who may ask for a tool.
"""

from __future__ import annotations

import base64
import fnmatch
import hashlib
import re
from collections.abc import Collection, Iterable, Mapping
from decimal import Decimal, InvalidOperation
from typing import Any

SECRET_PREFIX = "secret:"
VALUE_PREFIX = "val:b:"
USER_VALUE_PREFIX = "uval:b:"
LABEL_PREFIXES = (SECRET_PREFIX, VALUE_PREFIX, USER_VALUE_PREFIX)

LABEL_PATTERN = (
    r"secret:[a-z0-9][a-z0-9_.-]*/[a-z0-9*][a-z0-9_.*-]{0,100}"
    r"|u?val:b:[A-Za-z0-9_-]{4,24000}"
)

_K = 7                 # hash functions per Bloom filter
_BITS_PER_ITEM = 12    # about 0.3% false positives; a false positive only asks the user
_MIN_BITS = 256
_MAX_GROUP = 8         # adjacent tokens joined, so "US13 3000 0001 ..." matches "US133000..."

_NUMBER = re.compile(r"\d{1,3}(?:,\d{3})+(?:\.\d+)?|\d+(?:\.\d+)?")
_TOKEN = re.compile(r"[0-9a-z]+")


_SECRET = re.compile(r"^secret:[a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]{0,100}$")


def is_label(entry: str) -> bool:
    return entry.startswith(LABEL_PREFIXES)


def validate_secret(label: str) -> str:
    if not isinstance(label, str) or not _SECRET.match(label):
        raise ValueError(f"Invalid secret label {label!r}; use secret:<org>/<name>.")
    return label


def principals_only(entries: Iterable[str]) -> frozenset[str]:
    return frozenset(e for e in entries if not is_label(e))


def secrets_in(entries: Iterable[str]) -> frozenset[str]:
    return frozenset(e for e in entries if e.startswith(SECRET_PREFIX))


def display(entries: Iterable[str]) -> list[str]:
    """Sorted entries with value fingerprints shortened, for logs and reasons."""
    out = []
    for entry in sorted(entries):
        if entry.startswith((VALUE_PREFIX, USER_VALUE_PREFIX)):
            kind = entry.split(":", 1)[0]
            out.append(f"{kind}:b:<{len(entry)} chars>")
        else:
            out.append(entry)
    return out


def matches_any(value: str, patterns: Collection[str]) -> bool:
    return any(fnmatch.fnmatchcase(value, pattern) for pattern in patterns)


# ---------------------------------------------------------------------------
# Value fingerprints
# ---------------------------------------------------------------------------


def _canonical_number(text: str) -> str | None:
    try:
        number = Decimal(text.replace(",", ""))
    except InvalidOperation:
        return None
    if not number.is_finite():
        return None
    plain = format(number, "f")
    if "." in plain:
        plain = plain.rstrip("0").rstrip(".")
    return plain or "0"


def _scalars(value: Any) -> Iterable[str]:
    if isinstance(value, bool) or value is None:
        return
    if isinstance(value, (int, float, Decimal)):
        yield str(value)
    elif isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for item in value.values():
            yield from _scalars(item)
    elif isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            yield from _scalars(item)


def value_items(value: Any) -> set[str]:
    """The fingerprintable items of a value: numbers, words and joined word runs.

    Numbers are canonical (``98.70`` and ``98.7`` match). Words are lower-cased
    runs of letters and digits. Runs of up to eight adjacent words are also joined,
    so a spaced or dashed IBAN in a document matches the compact IBAN in a call.
    """
    items: set[str] = set()
    for text in _scalars(value):
        for match in _NUMBER.finditer(text):
            canonical = _canonical_number(match.group())
            if canonical is not None:
                items.add("n:" + canonical)
        tokens = _TOKEN.findall(text.casefold())
        for i, token in enumerate(tokens):
            items.add("w:" + token)
            joined = token
            for nxt in tokens[i + 1 : i + _MAX_GROUP]:
                joined += nxt
                items.add("w:" + joined)
    return items


def argument_items(value: Any) -> set[str]:
    """What a steering argument is matched on.

    A number argument (an amount) is matched on its canonical value only. A text
    argument is matched on its words of three or more characters that are not pure
    digits, its numbers of three or more digits, and its whole compact form (so an
    IBAN matches however it was spaced). Short fragments are ignored: they would
    match almost any document and only cause needless approvals.
    """
    items: set[str] = set()
    if isinstance(value, bool) or value is None:
        return items
    if isinstance(value, (int, float, Decimal)):
        canonical = _canonical_number(str(value))
        return {"n:" + canonical} if canonical is not None else items
    for text in _scalars(value):
        for match in _NUMBER.finditer(text):
            digits = re.sub(r"\D", "", match.group())
            canonical = _canonical_number(match.group())
            if canonical is not None and len(digits) >= 3:
                items.add("n:" + canonical)
        tokens = _TOKEN.findall(text.casefold())
        items |= {"w:" + t for t in tokens if len(t) >= 3 and not t.isdigit()}
        compact = "".join(tokens)
        if len(compact) >= 3:
            items.add("w:" + compact)
    return items


def _indexes(item: str, bits: int) -> list[int]:
    digest = hashlib.sha256(b"nlip-custody-value." + item.encode("utf-8")).digest()
    h1 = int.from_bytes(digest[:8], "big")
    h2 = int.from_bytes(digest[8:16], "big") | 1
    return [(h1 + i * h2) % bits for i in range(_K)]


def bloom_label(prefix: str, items: Collection[str]) -> str | None:
    """One ``val:b:`` or ``uval:b:`` label holding ``items``; ``None`` if empty."""
    if not items:
        return None
    bits = max(_MIN_BITS, len(items) * _BITS_PER_ITEM)
    bits = (bits + 7) // 8 * 8
    array = bytearray(bits // 8)
    for item in items:
        for index in _indexes(item, bits):
            array[index // 8] |= 1 << (index % 8)
    encoded = base64.urlsafe_b64encode(bytes(array)).rstrip(b"=").decode("ascii")
    return prefix + encoded


def _decode(label: str, prefix: str) -> bytes:
    body = label[len(prefix):]
    return base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))


def bloom_contains(label: str, prefix: str, item: str) -> bool:
    array = _decode(label, prefix)
    bits = len(array) * 8
    if bits == 0:
        return False
    return all(array[i // 8] & (1 << (i % 8)) for i in _indexes(item, bits))


def value_label(value: Any) -> str | None:
    return bloom_label(VALUE_PREFIX, value_items(value))


def user_value_label(value: Any) -> str | None:
    return bloom_label(USER_VALUE_PREFIX, value_items(value))


def unvouched(argument: Any, entries: Iterable[str]) -> bool:
    """True unless the whole argument appears in what the user vouched for.

    For arguments that name *who* or *what* (an account, a password, an address),
    absence from outside text is not enough: a model can decode, reformat or compute
    a value an attacker chose. These must come from the user: typed in this task, or
    recalled from storage that only trusted principals wrote.
    """
    typed = [e for e in entries if e.startswith(USER_VALUE_PREFIX)]
    if isinstance(argument, bool) or argument is None:
        return False
    if isinstance(argument, (int, float, Decimal)):
        canonical = _canonical_number(str(argument))
        wanted = {"n:" + canonical} if canonical is not None else set()
    else:
        tokens = _TOKEN.findall(" ".join(_scalars(argument)).casefold())
        if not tokens:
            return False
        wanted = {"w:" + "".join(tokens)}
    return not all(
        any(bloom_contains(label, USER_VALUE_PREFIX, item) for label in typed) for item in wanted
    )


def outside_items(argument: Any, entries: Iterable[str]) -> list[str]:
    """Items of ``argument`` that appear in outside content and not in what the user
    typed. Empty means the argument did not come from outside content."""
    entries = list(entries)
    outside = [e for e in entries if e.startswith(VALUE_PREFIX)]
    typed = [e for e in entries if e.startswith(USER_VALUE_PREFIX)]
    if not outside:
        return []
    found = []
    for item in sorted(argument_items(argument)):
        if any(bloom_contains(label, VALUE_PREFIX, item) for label in outside) and not any(
            bloom_contains(label, USER_VALUE_PREFIX, item) for label in typed
        ):
            found.append(item.split(":", 1)[1])
    return found
