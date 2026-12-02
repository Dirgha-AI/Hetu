"""Conformance kit for IR v0 adapters.

A vector is a static JSON file::

    {
      "vector_id": "hetu/valid-native-witness",
      "format": "hetu",
      "description": "...",
      "input": { ... foreign document ... },
      "expected": {"status": "accept", "digest": "<64 hex>"}
    }

or ``{"status": "refuse", "reason_contains": "..."}``. The harness feeds
``input`` to :func:`ir.ingest.parse` with the named adapter, compares against
``expected`` and reports one row per vector. A third party can add vectors and
score their own implementation with the same table and exit codes.
"""

from __future__ import annotations

from .run import CaseResult, Result, main, run_suite

__all__ = ["CaseResult", "Result", "main", "run_suite"]
