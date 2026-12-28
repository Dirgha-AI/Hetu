"""Spine demo target: a tiny payment helper the scan stage inspects."""

AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"


def charge(amount_minor: int) -> int:
    return amount_minor * 100
