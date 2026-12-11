"""Posting lists over admitted records.

A record is filed under its component; each posting list is put into answer
order at build time so a lookup never sorts.  Answer order is by score
(grade rank, then exposure weight, then recency) and then intake id, and the
same order drives the score kept on a hit.

Serialisation writes one compact, deterministic columnar JSON body wrapped in
an integrity envelope: identical indexes always produce identical bytes, the
body carries a CRC32 so any damaged byte is refused on restore, and
:func:`deserialize` rebuilds a query-ready index with its posting lists in the
same answer order.  The note text is not written: no answer reads it, and
dropping it keeps a busy export small.
"""

from __future__ import annotations

import json
import zlib

from . import Meter

GRADES = ('low', 'moderate', 'important', 'critical')

_RANK = {name: position for position, name in enumerate(GRADES)}

_MAGIC = "FWS2"
_CRC_MOD = 0xFFFFFFFF

SCALE_GRADE = 10 ** 12
SCALE_WEIGHT = 10 ** 9

# Guard rails for the encoded columns (the intake contract is narrower).
_TS_LIMIT = 2_000_000_000
_WEIGHT_LIMIT = 999


def grade_rank(name):
    """Numeric rank for a canonical grade name; unknown names rank lowest."""
    return _RANK.get(name, 0)


def score(record):
    """Answer score: grade first, then weight, then recency."""
    return (
        grade_rank(record["grade"]) * SCALE_GRADE
        + record["weight"] * SCALE_WEIGHT
        + record["ts"]
    )


def _answer_key(record):
    return (-score(record), record["id"])


def build(records, meter=None):
    """File every record under its key and order each posting by answer order.

    One unit is charged per record filed.
    """
    meter = meter if meter is not None else Meter()
    records = list(records)
    postings = {}
    ranks = []
    for record in records:
        meter.charge(1)
        postings.setdefault(record["key"], []).append(record["id"])
        ranks.append(grade_rank(record["grade"]))
    for name, ids in postings.items():
        ids.sort(key=lambda record_id: _answer_key(records[record_id]))
    newest = 0
    for record in records:
        if record["ts"] > newest:
            newest = record["ts"]
    return {
        "records": records,
        "postings": postings,
        "vocab": sorted(postings),
        "ranks": ranks,
        "newest": newest,
    }


# --------------------------------------------------------------------------- #
# compact export / restore
# --------------------------------------------------------------------------- #
def _canonical_body(body):
    """Deterministic compact JSON bytes for an export body."""
    return json.dumps(
        body, separators=(",", ":"), sort_keys=True, ensure_ascii=False
    ).encode("utf-8")


def serialize(index):
    """Write the index out as compact, checksum-protected bytes.

    The encoding interns component keys and version labels and stores each
    record as five plain integers ``[ts, key_idx, label_idx, grade_idx,
    weight]`` in intake/id order.  No wall clock or other varying value is
    written, so exporting the same index twice yields byte-identical output.
    """
    records = index["records"]
    keys = sorted({record["key"] for record in records})
    labels = sorted({record["label"] for record in records})
    key_index = {name: position for position, name in enumerate(keys)}
    label_index = {name: position for position, name in enumerate(labels)}
    grade_index = {name: position for position, name in enumerate(GRADES)}

    columns = [
        [
            int(record["ts"]),
            key_index[record["key"]],
            label_index[record["label"]],
            grade_index[record["grade"]],
            int(record["weight"]),
        ]
        for record in records
    ]
    body = {"f": _MAGIC, "k": keys, "l": labels, "r": columns}
    raw = _canonical_body(body)
    envelope = {"c": zlib.crc32(raw) & _CRC_MOD, "d": body}
    return json.dumps(
        envelope, separators=(",", ":"), sort_keys=True, ensure_ascii=False
    ).encode("utf-8")


def _reject(message):
    raise ValueError("corrupt firmware export: %s" % message)


def deserialize(data):
    """Rebuild a query-ready index from :func:`serialize` output.

    Any malformed structure, out-of-range column or checksum mismatch raises
    :class:`ValueError`; damaged bytes are never silently accepted.
    """
    if isinstance(data, (bytes, bytearray)):
        try:
            text = bytes(data).decode("utf-8")
        except UnicodeDecodeError as exc:
            _reject("invalid utf-8")
    elif isinstance(data, str):
        text = data
    else:
        _reject("unsupported payload type")

    try:
        envelope = json.loads(text)
    except (ValueError, TypeError) as exc:
        _reject("invalid json")

    if not isinstance(envelope, dict) or set(envelope.keys()) != {"c", "d"}:
        _reject("bad envelope")
    crc = envelope["c"]
    body = envelope["d"]
    if not isinstance(crc, int) or isinstance(crc, bool):
        _reject("bad checksum field")
    if not isinstance(body, dict):
        _reject("missing body")
    if body.get("f") != _MAGIC:
        _reject("bad magic")

    try:
        raw = _canonical_body(body)
    except (TypeError, ValueError) as exc:
        _reject("unserializable body")
    if (zlib.crc32(raw) & _CRC_MOD) != crc:
        _reject("checksum mismatch")

    keys = body.get("k")
    labels = body.get("l")
    columns = body.get("r")
    if not isinstance(keys, list) or not all(isinstance(k, str) for k in keys):
        _reject("bad key vocabulary")
    if not isinstance(labels, list) or not all(isinstance(l, str) for l in labels):
        _reject("bad label vocabulary")
    if not isinstance(columns, list):
        _reject("bad record columns")

    records = []
    for position, column in enumerate(columns):
        if not isinstance(column, list) or len(column) != 5:
            _reject("bad record column %d" % position)
        ts, key_id, label_id, grade_id, weight = column
        if not all(isinstance(value, int) and not isinstance(value, bool)
                   for value in (ts, key_id, label_id, grade_id, weight)):
            _reject("non-integer column %d" % position)
        if not 0 <= ts <= _TS_LIMIT:
            _reject("ts out of range %d" % position)
        if not 0 <= key_id < len(keys):
            _reject("key index out of range %d" % position)
        if not 0 <= label_id < len(labels):
            _reject("label index out of range %d" % position)
        if not 0 <= grade_id < len(GRADES):
            _reject("grade index out of range %d" % position)
        if not 0 <= weight <= _WEIGHT_LIMIT:
            _reject("weight out of range %d" % position)
        records.append(
            {
                "id": position,
                "ts": ts,
                "key": keys[key_id],
                "label": labels[label_id],
                "grade": GRADES[grade_id],
                "weight": weight,
            }
        )

    postings = {}
    for record in records:
        postings.setdefault(record["key"], []).append(record["id"])
    for name, ids in postings.items():
        ids.sort(key=lambda record_id: _answer_key(records[record_id]))
    newest = max((record["ts"] for record in records), default=0)
    return {
        "records": records,
        "postings": postings,
        "vocab": sorted(postings),
        "ranks": [grade_rank(record["grade"]) for record in records],
        "newest": newest,
    }
