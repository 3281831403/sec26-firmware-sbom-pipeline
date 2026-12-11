"""Bounded store for assembled answers.

The store is keyed by the full condition tuple and holds at most the resident
count it was built with.  When a new key arrives at a full store the oldest
resident is dropped (FIFO), which keeps a burst of distinct conditions from
growing the store without bound while staying deterministic.

A stored answer is an immutable tuple of ``(score, id)`` pairs; every read
assembles fresh caller-visible dictionaries, so handing the same answer to many
callers can never leak a caller's edit back into the store or into a later
call.
"""

from __future__ import annotations


class Cache:
    """A small key/value store with a bounded resident count."""

    def __init__(self, capacity=8):
        self.capacity = int(capacity)
        self._data = {}
        self._order = []
        self.hits = 0
        self.misses = 0

    def get(self, key):
        if key in self._data:
            self.hits += 1
            return self._data[key]
        self.misses += 1
        return None

    def put(self, key, value):
        if self.capacity <= 0:
            return
        if key not in self._data:
            # Inserting a new resident at capacity evicts the oldest one so the
            # store never holds more than ``capacity`` entries.
            if len(self._data) >= self.capacity:
                oldest = self._order.pop(0)
                self._data.pop(oldest, None)
            self._order.append(key)
        self._data[key] = value

    def stats(self):
        return {"hits": self.hits, "misses": self.misses, "size": len(self._data)}

    def keys(self):
        return sorted(self._data)
