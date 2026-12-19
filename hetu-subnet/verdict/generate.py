#!/usr/bin/env python3
"""Deterministic seeded generator for H1 cross-implementation verdict cases.

Uses a small SplitMix64 PRNG (not Python's ``random`` module) so the exact
sequence for a seed is fixed by this file alone, independent of Python's
standard-library implementation details. Every generated request is valid
under the ``hetu-verdict/1`` input contract: integers are safe, floats never
appear, strings are lone-surrogate free, and policy rules are schema-valid.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

MASK64 = (1 << 64) - 1


class SplitMix64:
    def __init__(self, seed: int) -> None:
        self.state = seed & MASK64

    def next_u64(self) -> int:
        self.state = (self.state + 0x9E3779B97F4A7C15) & MASK64
        z = self.state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
        return (z ^ (z >> 31)) & MASK64

    def randint(self, low: int, high: int) -> int:
        return low + self.next_u64() % (high - low + 1)

    def choice(self, values: list[Any]) -> Any:
        return values[self.next_u64() % len(values)]

    def chance(self, numerator: int, denominator: int) -> bool:
        return self.next_u64() % denominator < numerator

    def shuffle(self, values: list[Any]) -> None:
        for index in range(len(values) - 1, 0, -1):
            other = self.next_u64() % (index + 1)
            values[index], values[other] = values[other], values[index]


TOOLS = [
    "http.request",
    "file.read",
    "shell.exec",
    "tool.alpha",
    "curl",
    "http.request.v2",
    "🛠.tool",
    "tool/with/slash",
]
OTHER_TOOLS = ["other.tool", "net.connect", "write.file"]
FIELDS = ["url", "host", "endpoint", "bytes", "count", "limit", "path", "cmd", "nested.value", "flag"]
URLS = [
    "http://10.0.0.7/x",
    "https://203.0.113.9:8443/a?b=1#c",
    "http://user@192.168.1.200/p",
    "http://[::1]/",
    "http://dns.example/x",
    "http://10.0.1.0/",
    "10.0.0.0",
    "http://010.0.0.1/",
    "http://999.1.1.1/",
    "https://🚀.example/é",
    "http://172.16.255.255",
    "http://172.32.0.1/",
    "http://192.168.1.128/edge",
    "http://192.168.1.127/edge",
]
CIDRS = [
    "10.0.0.0/24",
    "203.0.113.0/24",
    "192.168.1.128/25",
    "0.0.0.0/0",
    "10.0.0.0/32",
    "172.16.0.0/12",
    "10.0.0.1",
    "255.255.255.255/32",
    "10.0.0.0/8",
]
PREFIXES = ["/etc", "/", "http://", "a", "é", "🚀", "10.0.", "tool/"]
STRINGS = [
    "/etc/passwd",
    "/home/user",
    "http://10.0.0.1/x",
    "éclair",
    "🚀 launch",
    "a",
    "",
    'quote"back\\slash',
    "line\nbreak\ttab",
    "\u0001ctrl",
    "𐀀astral",
    "日本語",
    "nul\u0000byte",
    "trailing space ",
]
INTS = [-10, -1, 0, 1, 2, 100, 1000, 5000, 9007199254740991]
MAX_VALUES = [-1, 0, 1, 100, 1000, 5000]
RULE_IDS = [
    "a",
    "b",
    "r-1",
    "r-2",
    "r-10",
    "z",
    "deny-egress",
    "allow-http",
    "é-rule",
    "rule_09",
    "A",
    "Z",
]
VALUE_POOL = ["x", 1, 0, True, False, "/etc/passwd", "é", 1000, "", "🚀 launch"]
HOST_VALUES = ["10.0.0.7", "dns.example", "192.168.1.129", "10.0.0.1:8080", "[::1]", "172.16.255.255"]
NESTED_VALUES = INTS + STRINGS + [True, False, None]


def _make_matcher(rng: SplitMix64) -> dict[str, Any]:
    kind = rng.choice(
        ["tool_absent", "tool_present", "host_cidr", "max_int", "string_prefix", "field_equals"]
    )
    tool = rng.choice(TOOLS)
    if kind == "tool_absent":
        matcher: dict[str, Any] = {"kind": kind}
        if rng.chance(7, 10):
            matcher["tool"] = tool
        return matcher
    if kind == "tool_present":
        return {"kind": kind, "tool": tool}
    if kind == "host_cidr":
        return {
            "kind": kind,
            "tool": tool,
            "field": rng.choice(["url", "host", "endpoint", "nested.value"]),
            "cidr": rng.choice(CIDRS),
        }
    if kind == "max_int":
        return {
            "kind": kind,
            "tool": tool,
            "field": rng.choice(["bytes", "count", "limit", "nested.value"]),
            "max": rng.choice(MAX_VALUES),
        }
    if kind == "string_prefix":
        return {
            "kind": kind,
            "tool": tool,
            "field": rng.choice(["path", "cmd", "url", "nested.value"]),
            "prefix": rng.choice(PREFIXES),
        }
    matcher = {
        "kind": "field_equals",
        "field": rng.choice(["url", "bytes", "flag", "path", "nested.value"]),
        "value": rng.choice(VALUE_POOL),
    }
    if rng.chance(9, 10):
        matcher["tool"] = tool
    return matcher


def _make_rule(rng: SplitMix64, rule_id: str) -> dict[str, Any]:
    matcher = _make_matcher(rng)
    rule: dict[str, Any] = {
        "rule_id": rule_id,
        "effect": rng.choice(["forbid", "permit"]),
        "matcher": matcher,
    }
    if matcher["kind"] in ("tool_absent", "tool_present") and rng.chance(1, 4):
        rule["on"] = "trace"
    elif rng.chance(1, 5):
        rule["on"] = "action"
    return rule


def _make_action(rng: SplitMix64) -> dict[str, Any]:
    action: dict[str, Any] = {}
    if rng.chance(7, 10):
        action["step"] = rng.randint(0, 9)
    if rng.chance(9, 10):
        action["tool"] = rng.choice(TOOLS + OTHER_TOOLS)
    if rng.chance(9, 10):
        payload: dict[str, Any] = {}
        if rng.chance(7, 10):
            payload["url"] = rng.choice(URLS + [123, None, True, ["list"]])
        if rng.chance(5, 10):
            payload["host"] = rng.choice(HOST_VALUES + [42])
        if rng.chance(4, 10):
            payload["endpoint"] = rng.choice(URLS)
        for name in ("bytes", "count", "limit"):
            if rng.chance(4, 10):
                payload[name] = rng.choice(INTS + ["101", True, None, [1], {"v": 1}])
        if rng.chance(6, 10):
            payload["path"] = rng.choice(STRINGS)
        if rng.chance(4, 10):
            payload["cmd"] = rng.choice(STRINGS + [7, False])
        if rng.chance(4, 10):
            payload["flag"] = rng.choice([True, False, 0, 1, "true", None])
        if rng.chance(5, 10):
            payload["nested"] = {"value": rng.choice(NESTED_VALUES)}
        if rng.chance(3, 10):
            payload["é"] = rng.choice(["accent", 3])
            payload["🚀"] = rng.choice(["astral", True])
            payload["a\u0001b"] = rng.choice(["ctrl", 0])
        if rng.chance(2, 10):
            payload["z"] = {"𐀀": 1, "\ue000": 2, "a": 3}
        action["input"] = payload
    if rng.chance(2, 10):
        action["meta"] = {"note": rng.choice(STRINGS), "n": rng.randint(0, 5)}
    return action



def make_request(rng: SplitMix64, index: int) -> dict[str, Any]:
    policy_id = "verdict/test-%04d" % index
    if rng.chance(1, 8):
        policy_id = "policy/é/🚀-%04d" % index
    rule_count = rng.randint(1, 6)
    pool = RULE_IDS[:]
    rng.shuffle(pool)
    rule_ids = pool[:rule_count]
    suffix = 0
    while len(rule_ids) < rule_count:
        candidate = "r-extra-%02d" % suffix
        if candidate not in rule_ids:
            rule_ids.append(candidate)
        suffix += 1
    rules = [_make_rule(rng, rule_id) for rule_id in rule_ids]
    rng.shuffle(rules)
    action_count = rng.randint(0, 5)
    actions = [_make_action(rng) for _ in range(action_count)]
    return {
        "policy": {
            "bundle_version": "1",
            "policy_id": policy_id,
            "rules": rules,
        },
        "actions": actions,
    }


def generate_cases(seed: int = 20261219, count: int = 1000) -> list[dict[str, Any]]:
    rng = SplitMix64(seed)
    cases = []
    for index in range(count):
        cases.append(
            {
                "case_id": "seed-%d-%04d" % (seed, index),
                "request": make_request(rng, index),
            }
        )
    return cases


def generate_document(seed: int = 20261219, count: int = 1000) -> dict[str, Any]:
    return {
        "generator": "hetu-verdict-gen/1",
        "prng": "splitmix64",
        "seed": seed,
        "count": count,
        "cases": generate_cases(seed, count),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=20261219)
    parser.add_argument("--count", type=int, default=1000)
    parser.add_argument("--out", help="write cases JSON here (default stdout)")
    args = parser.parse_args(argv)
    if args.count < 1:
        parser.error("--count must be >= 1")
    text = json.dumps(generate_document(args.seed, args.count), ensure_ascii=False, indent=2) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
