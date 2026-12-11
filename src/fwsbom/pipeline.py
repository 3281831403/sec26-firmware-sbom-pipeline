"""End to end wiring.

``build`` turns one collector batch into the state every later call works
against, ``search`` answers one condition and ``summarize``/``text`` expose the
run summary.  The batch is materialised once so a replayed hour costs one pass
and no later call has to walk the source again.

Counters are the intake truth: ``accepted`` is the number of admitted
records, ``rejected`` the number of refused lines, and the seven reason
counters sum to ``rejected``; ``accepted + rejected`` is always the number of
lines handed to ``build``.

Unit meters are staged by phase: the meter the caller passes to ``build`` is
charged by intake and indexing (the intake budget), while the state keeps its
own meter for query work so a query budget never includes build cost.
"""

from __future__ import annotations

from . import Meter
from . import cache as cache_mod
from . import index as index_mod
from . import ingest as ingest_mod
from . import query as query_mod
from . import report as report_mod

DEFAULT_CAPACITY = 8


def build(lines, capacity=DEFAULT_CAPACITY, meter=None):
    """Build the state for one collector batch."""
    meter = meter if meter is not None else Meter()
    batch = list(lines)
    records, reasons = ingest_mod.parse(batch, meter=meter)
    index_obj = index_mod.build(records, meter=meter)
    rejected = sum(reasons.values())
    return {
        "capacity": int(capacity),
        "records": records,
        "index": index_obj,
        "cache": cache_mod.Cache(capacity),
        "meter": Meter(),
        "stats": {
            "accepted": len(records),
            "rejected": rejected,
            "reject_reasons": reasons,
            "requests": 0,
            "hits": 0,
        },
    }


def search(state, spec):
    """Answer one condition; ``{"ok": True, "hits": [...]}`` or a refusal.

    Malformed conditions are rejected before any work starts: they neither
    touch the index/cache/meter nor move the request or hit counters, so the
    summary, exported bytes and counts stay byte-for-byte unchanged.
    """
    ok, _reason = query_mod.validate(spec)
    if not ok:
        return {"ok": False, "error": _reason, "hits": []}
    hits = query_mod.run(
        state["index"], state["cache"], spec, meter=state["meter"]
    )
    state["stats"]["requests"] += 1
    state["stats"]["hits"] += len(hits)
    return {"ok": True, "hits": hits}


def summarize(state):
    """Return the run summary for a state."""
    return report_mod.build(state)


def text(state):
    """Return the rendered run summary for a state."""
    return report_mod.render(report_mod.build(state))
