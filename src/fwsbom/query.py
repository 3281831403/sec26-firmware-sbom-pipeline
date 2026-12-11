"""Condition checks and answer assembly.

A condition names a component, a grade floor, an absolute span and a size.
Every part is checked before any work starts: a non-dict condition, a field
that does not belong, a field that is missing, a non-string component, an
unknown grade, a span that is not an ordered pair of plain integers and a size
outside ``[1, LIMIT_MAX]`` are all refused.  A refused condition returns
``{"ok": False, ...}`` and moves no counter, cache entry or meter unit.

Answers come from the posting list of the named component, which is already in
answer order at build time, so one walk over the candidates is enough and the
walk stops once the requested size is met.  The cache key covers every field of
the condition, so two conditions that share ``(key, limit)`` but differ in
grade floor or span never alias.  The assembled answer is kept as a tuple of
``(score, id)`` pairs so the store never holds a caller-visible object; each
read builds fresh hit dictionaries.

Unit accounting: one unit is charged for every posting candidate examined on a
cache miss; a cached answer costs no walk.
"""

from __future__ import annotations

import re

from . import Meter
from . import index as index_mod

GRADES = ('low', 'moderate', 'important', 'critical')
_RANK = {name: position for position, name in enumerate(GRADES)}
LIMIT_MAX = 32
SPAN_MAX = 2_000_000_000

_KEY = re.compile('[a-z][a-z0-9._-]{2,24}')

FIELDS = ("key", "min_grade", "since", "until", "limit")
_FIELD_SET = frozenset(FIELDS)


def _plain_int(value):
    """A genuine int: bool is an int subclass but is not a plain integer."""
    return isinstance(value, int) and not isinstance(value, bool)


def validate(spec):
    """Return ``(ok, reason)`` for a condition.

    The contract is strict: exactly the five documented fields, each with the
    documented type and range.
    """
    if not isinstance(spec, dict):
        return False, "bad_spec"
    if set(spec.keys()) != _FIELD_SET:
        # Missing fields and unlisted ("extra") fields are both refused.
        return False, "bad_fields"
    key = spec["key"]
    if not isinstance(key, str) or not _KEY.fullmatch(key):
        return False, "bad_key"
    min_grade = spec["min_grade"]
    if not isinstance(min_grade, str) or min_grade not in _RANK:
        return False, "bad_grade"
    since = spec["since"]
    until = spec["until"]
    if not _plain_int(since) or not _plain_int(until):
        return False, "bad_span"
    if since > until or since < 0 or until > SPAN_MAX:
        return False, "bad_span"
    limit = spec["limit"]
    if not _plain_int(limit) or limit < 1 or limit > LIMIT_MAX:
        return False, "bad_limit"
    return True, ""


def cache_key(spec):
    """Hashable, value-only key covering the whole condition."""
    return (
        spec["key"],
        spec["min_grade"],
        spec["since"],
        spec["until"],
        spec["limit"],
    )


def _hit(index, score_value, record_id):
    record = index["records"][record_id]
    return {
        "id": record_id,
        "ts": record["ts"],
        "key": record["key"],
        "label": record["label"],
        "grade": record["grade"],
        "weight": record["weight"],
        "score": score_value,
    }


def run(index, cache, spec, meter=None):
    """Answer one validated condition.

    Returns a fresh list of hit dictionaries.  Callers must have passed
    :func:`validate` first; :func:`pipeline.search` is the guarded entry point.
    """
    meter = meter if meter is not None else Meter()
    ident = cache_key(spec)
    answer = cache.get(ident)
    if answer is None:
        floor = _RANK[spec["min_grade"]]
        since = spec["since"]
        until = spec["until"]
        size = spec["limit"]
        picked = []
        for record_id in index["postings"].get(spec["key"], ()):
            meter.charge(1)
            record = index["records"][record_id]
            if _RANK[record["grade"]] < floor:
                continue
            if not since <= record["ts"] <= until:
                continue
            picked.append((index_mod.score(record), record_id))
            if len(picked) >= size:
                break
        answer = tuple(picked)
        cache.put(ident, answer)
    return [_hit(index, score_value, record_id) for score_value, record_id in answer]
