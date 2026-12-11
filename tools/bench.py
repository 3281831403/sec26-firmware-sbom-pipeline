"""Probe the Firmware component trail pipeline against the published limits.

Run from the repository root::

    python tools/bench.py

Each row prints the measured value, the limit a delivery has to stay inside and
the verdict, so a gap can be read off without opening the suites.
"""

from __future__ import annotations

import json
import random
import re
import sys
from pathlib import Path

NAME = "sec26-firmware-sbom-pipeline"
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from fwsbom import Meter, cache, index, pipeline, query  # noqa: E402
KEYS = ('openssl', 'busybox', 'dropbear', 'libcurl', 'zlib', 'openssh', 'dnsmasq', 'sqlite', 'wolfssl', 'libxml2', 'nginx', 'uhttpd', 'mbedtls', 'libupnp', 'pppd', 'iptables')
LABELS = ('1.1.1k', '2.31.0', '2020.81', '7.74.0', '1.2.11', '8.4p1', '2.80', '3.34.1')
GRADES = ('low', 'moderate', 'important', 'critical')
ALIASES = {'minor': 'low', 'med': 'moderate', 'high': 'important', 'crit': 'critical', 'severe': 'critical'}
SEP = '::'
RANK = {name: position for position, name in enumerate(GRADES)}
KEY_WEIGHTS = (0.18, 0.15, 0.09, 0.11, 0.1, 0.07, 0.05, 0.06, 0.04, 0.04, 0.03, 0.02, 0.02, 0.01, 0.01, 0.02)
WEIGHT_WEIGHTS = (0.1, 0.09, 0.11, 0.12, 0.11, 0.1, 0.09, 0.08, 0.07, 0.06, 0.04, 0.03)
GRADE_WEIGHTS = (0.4, 0.3, 0.2, 0.1)
WEIGHTS = (0, 7, 30, 90, 180, 240, 300, 365, 420, 540, 700, 900)
VERBS = ('listed', 'matched', 'flagged', 'pinned', 'noted')
OBJECTS = ('component', 'package', 'layer', 'image', 'blob')
TAILS = ('by feed', 'at build', 'from image', 'in batch', 'on import')

TS_MIN, TS_MAX = 1600000000, 1900000000
WEIGHT_MIN, WEIGHT_MAX = 0, 999
NOTE_MAX = 92
LIMIT_MAX = 32
TS_OK = 1700000000
HIT_FIELDS = {"id", "ts", "key", "label", "grade", "weight", "score"}

EXPECTED_FIELDS = {
    "accepted",
    "rejected",
    "reject_reasons",
    "records",
    "keys",
    "grades",
    "requests",
    "hits",
    "cache_hits",
    "cache_misses",
    "top_keys",
    "newest_ts",
    "version",
}

REASON_CODES = (
    "bad_shape",
    "bad_ts",
    "bad_key",
    "bad_label",
    "bad_grade",
    "bad_weight",
    "bad_note",
)

_TS_RE = re.compile(r"[0-9]{10}\Z")
_KEY_RE = re.compile('[a-z][a-z0-9._-]{2,24}')
_LABEL_RE = re.compile('[0-9]+\\.[0-9]+(?:\\.[0-9]+)?[a-z0-9]*')
_NOTE_RE = re.compile('[a-z0-9 .,-]+')
_WEIGHT_RE = re.compile(r"[0-9]{1,4}\Z")


# --------------------------------------------------------------------------- #
# batch construction
# --------------------------------------------------------------------------- #
def row(ts, key, label, grade, weight, note):
    return SEP.join((str(ts), key, label, grade, str(weight), note))


def make_lines(seed, n):
    """Deterministic batch of well formed segments."""
    rng = random.Random(seed)
    stamp = 1699990000
    lines = []
    for _ in range(n):
        stamp += rng.randint(5, 45)
        key = rng.choices(KEYS, weights=KEY_WEIGHTS)[0]
        label = rng.choice(LABELS)
        grade = rng.choices(GRADES, weights=GRADE_WEIGHTS)[0]
        if rng.random() < 0.18:
            grade = grade.upper()
        elif rng.random() < 0.16:
            spellings = [alias for alias, target in ALIASES.items() if target == grade]
            if spellings:
                grade = spellings[rng.randrange(len(spellings))]
        weight = rng.choices(WEIGHTS, weights=WEIGHT_WEIGHTS)[0]
        note = "%s %s %s" % (rng.choice(VERBS), rng.choice(OBJECTS), rng.choice(TAILS))
        lines.append(row(stamp, key, label, grade, weight, note))
    return lines


def malformed_rows():
    """Twenty one malformed segments, exactly three per reason code."""
    good = row(TS_OK, KEYS[0], LABELS[0], GRADES[0], WEIGHTS[0], "clean note text")
    six = good.split(SEP)
    short = SEP.join(six[:5])
    long = good + SEP + "extra"
    return [
        # bad_shape
        "not-a-segment",
        short,
        long,
        # bad_ts
        row(170000000, KEYS[0], LABELS[0], GRADES[0], WEIGHTS[0], "clean note text"),
        row(TS_MIN - 1, KEYS[0], LABELS[0], GRADES[0], WEIGHTS[0], "clean note text"),
        row(TS_MAX + 1, KEYS[0], LABELS[0], GRADES[0], WEIGHTS[0], "clean note text"),
        # bad_key
        row(TS_OK, "", LABELS[0], GRADES[0], WEIGHTS[0], "clean note text"),
        row(TS_OK, KEYS[0] + " ", LABELS[0], GRADES[0], WEIGHTS[0], "clean note text"),
        row(TS_OK, "KEY_WITH_CAPS", LABELS[0], GRADES[0], WEIGHTS[0], "clean note text"),
        # bad_label
        row(TS_OK, KEYS[0], "", GRADES[0], WEIGHTS[0], "clean note text"),
        row(TS_OK, KEYS[0], LABELS[0] + "!", GRADES[0], WEIGHTS[0], "clean note text"),
        row(TS_OK, KEYS[0], "z", GRADES[0], WEIGHTS[0], "clean note text"),
        # bad_grade
        row(TS_OK, KEYS[0], LABELS[0], "fatal", WEIGHTS[0], "clean note text"),
        row(TS_OK, KEYS[0], LABELS[0], "", WEIGHTS[0], "clean note text"),
        row(TS_OK, KEYS[0], LABELS[0], "GRADE2", WEIGHTS[0], "clean note text"),
        # bad_weight
        row(TS_OK, KEYS[0], LABELS[0], GRADES[0], WEIGHT_MAX + 1, "clean note text"),
        row(TS_OK, KEYS[0], LABELS[0], GRADES[0], "abc", "clean note text"),
        row(TS_OK, KEYS[0], LABELS[0], GRADES[0], "-1", "clean note text"),
        # bad_note
        row(TS_OK, KEYS[0], LABELS[0], GRADES[0], WEIGHTS[0], ""),
        row(TS_OK, KEYS[0], LABELS[0], GRADES[0], WEIGHTS[0], "   "),
        row(TS_OK, KEYS[0], LABELS[0], GRADES[0], WEIGHTS[0], "x" * (NOTE_MAX + 1)),
    ]


def batch_with_rejects(seed, total, bad):
    """A batch of ``total`` segments that carries ``bad`` malformed ones."""
    good = make_lines(seed, total - bad)
    pool = malformed_rows()
    noisy = (pool * ((bad + len(pool) - 1) // len(pool)))[:bad]
    half = len(good) // 2
    return good[:half] + noisy + good[half:]


# --------------------------------------------------------------------------- #
# ground truth
# --------------------------------------------------------------------------- #
def canonical_grade(text):
    if not isinstance(text, str):
        return ""
    name = text.strip().lower()
    return ALIASES.get(name, name)


def parse_reference(lines):
    """Independent reading of a batch, used as ground truth."""
    records = []
    for line in lines:
        if not isinstance(line, str):
            continue
        parts = line.split(SEP)
        if len(parts) != 6:
            continue
        ts_text, key, label, raw_grade, weight_text, note = parts
        if not _TS_RE.match(ts_text):
            continue
        stamp = int(ts_text)
        if not TS_MIN <= stamp <= TS_MAX:
            continue
        if not _KEY_RE.fullmatch(key) or not _LABEL_RE.fullmatch(label):
            continue
        grade = canonical_grade(raw_grade)
        if grade not in RANK:
            continue
        if not _WEIGHT_RE.fullmatch(weight_text):
            continue
        weight = int(weight_text)
        if not WEIGHT_MIN <= weight <= WEIGHT_MAX:
            continue
        note = " ".join(note.split())
        if not note or len(note) > NOTE_MAX or not _NOTE_RE.fullmatch(note):
            continue
        records.append(
            {
                "id": len(records),
                "ts": stamp,
                "key": key,
                "label": label,
                "grade": grade,
                "weight": weight,
            }
        )
    return records


def score_of(record):
    return RANK[record["grade"]] * 10 ** 12 + record["weight"] * 10 ** 9 + record["ts"]


def reference_hits(records, spec):
    floor = RANK[spec["min_grade"]]
    pairs = [
        (score_of(record), record["id"])
        for record in records
        if record["key"] == spec["key"]
        and RANK[record["grade"]] >= floor
        and spec["since"] <= record["ts"] <= spec["until"]
    ]
    pairs.sort(key=lambda pair: (-pair[0], pair[1]))
    answer = []
    for score_value, record_id in pairs[: spec["limit"]]:
        record = records[record_id]
        answer.append(
            {
                "id": record["id"],
                "ts": record["ts"],
                "key": record["key"],
                "label": record["label"],
                "grade": record["grade"],
                "weight": record["weight"],
                "score": score_value,
            }
        )
    return answer


def make_specs(seed, n, newest, limit=5):
    rng = random.Random(seed)
    specs = []
    for _ in range(n):
        span = rng.choice((120, 3600, 86400))
        specs.append(
            {
                "key": rng.choices(KEYS, weights=KEY_WEIGHTS)[0],
                "min_grade": rng.choice(GRADES),
                "since": newest - span,
                "until": newest + 60,
                "limit": limit,
            }
        )
    return specs


def newest_of(records):
    return max(record["ts"] for record in records)


def busiest_key(records):
    counts = {}
    for record in records:
        counts[record["key"]] = counts.get(record["key"], 0) + 1
    return max(sorted(counts), key=lambda name: counts[name])


def f1(got, want):
    got_ids = {hit["id"] for hit in got}
    want_ids = {hit["id"] for hit in want}
    if not want_ids:
        return 1.0 if not got_ids else 0.0
    if not got_ids:
        return 0.0
    common = len(got_ids & want_ids)
    if not common:
        return 0.0
    precision = common / len(got_ids)
    recall = common / len(want_ids)
    return 2 * precision * recall / (precision + recall)


def ids(hits):
    return [hit["id"] for hit in hits]


def snapshot(state):
    return (
        pipeline.summarize(state),
        pipeline.text(state),
        index.serialize(state["index"]),
        state["cache"].stats(),
        dict(state["stats"]),
    )

CORPUS = 400
BAD = 20
QUERIES = 40
CAPACITY = 8
TEN_CORPUS = 4000
TEN_BAD = 200
TEN_QUERIES = 400

ACC_MIN = 0.97
QUERY_OPS_MAX = 989
QUERY_ONE_MAX = 550
BYTES_MAX = 10251
BUILD_OPS_MAX = 1617
TEN_QUERY_OPS_MAX = 89863
TEN_BUILD_OPS_MAX = 16170


def report_row(name, value, limit, lower_is_better=True):
    if lower_is_better:
        good = value <= limit
    else:
        good = value >= limit
    print("%-32s %14s %14s   %s" % (name, value, limit, "ok" if good else "OVER"))
    return good


def main():
    lines = batch_with_rejects(21, CORPUS, BAD)
    reference = parse_reference(lines)
    newest = newest_of(reference)
    meter = Meter()
    state = pipeline.build(lines, capacity=CAPACITY, meter=meter)
    build_units = meter.ops

    scores = []
    for spec in make_specs(31, QUERIES, newest):
        scores.append(f1(pipeline.search(state, spec)["hits"], reference_hits(reference, spec)))
    mean_f1 = sum(scores) / len(scores)
    query_units = state["meter"].ops

    one = pipeline.build(lines, capacity=CAPACITY)
    for spec in make_specs(32, QUERIES, newest, limit=1):
        pipeline.search(one, spec)
    query_one_units = one["meter"].ops

    warm = pipeline.build(lines, capacity=CAPACITY)
    specs = [
        {"key": KEYS[position % 6], "min_grade": GRADES[position % len(GRADES)],
         "since": newest - 3600, "until": newest + 60, "limit": 5}
        for position in range(6)
    ]
    before = warm["meter"].ops
    for spec in specs:
        pipeline.search(warm, spec)
    first_cost = warm["meter"].ops - before
    before = warm["meter"].ops
    for spec in specs:
        pipeline.search(warm, spec)
    warm_ratio = (warm["meter"].ops - before) / max(1, first_cost)

    data = index.serialize(state["index"])

    big = batch_with_rejects(71, TEN_CORPUS, TEN_BAD)
    big_reference = parse_reference(big)
    big_meter = Meter()
    big_state = pipeline.build(big, capacity=CAPACITY, meter=big_meter)
    big_build_units = big_meter.ops
    for spec in make_specs(201, TEN_QUERIES, newest_of(big_reference)):
        pipeline.search(big_state, spec)
    big_query_units = big_state["meter"].ops

    print("sec26-firmware-sbom-pipeline")
    print("%-32s %14s %14s   %s" % ("measure", "value", "limit", "verdict"))
    ok = True
    ok = report_row("mean f1", round(mean_f1, 3), ACC_MIN, lower_is_better=False) and ok
    ok = report_row("query units (base)", query_units, QUERY_OPS_MAX) and ok
    ok = report_row("query units (size 1)", query_one_units, QUERY_ONE_MAX) and ok
    ok = report_row("warm round ratio", round(warm_ratio, 3), 0.05) and ok
    ok = report_row("payload bytes", len(data), BYTES_MAX) and ok
    ok = report_row("intake units (base)", build_units, BUILD_OPS_MAX) and ok
    ok = report_row("query units (ten times)", big_query_units, TEN_QUERY_OPS_MAX) and ok
    ok = report_row("intake units (ten times)", big_build_units, TEN_BUILD_OPS_MAX) and ok
    print("verdict: %s" % ("all inside the limits" if ok else "at least one limit is missed"))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
