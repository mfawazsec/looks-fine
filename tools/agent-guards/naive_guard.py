"""Test fixture only: the guard most people write first, a plain regex. Never install it.

selftest.py runs the same cases through it, so the difference is measured and not claimed.
"""
import re

PATTERNS = {
    "read_only_cloud": r"\b(kubectl|gcloud|gsutil|aws|az|bq|terraform)\b.*\b(delete|destroy|apply|create|update|rm|remove)\b",
    "go_ahead": r"\bgit push\b|\bcurl\b.*-X\s*(POST|PUT|DELETE)|\bgh\b.*\b(merge|comment)\b",
    "cost_cap": r"\bbq query\b(?!.*--(maximum_bytes_billed|dry_run))",
}


def naive(case):
    """Return what the naive guard would decide for this case, or None if it has no version."""
    guard = case["guard"]
    if guard == "go_ahead_prompt":
        return "approve" if re.search(r"go ahead", case["prompt"], re.I) else "refuse"
    if guard not in PATTERNS:
        return None
    text = case.get("command")
    if text is None:
        text = (case.get("input") or {}).get("command", "")
    if not re.search(PATTERNS[guard], text):
        return "allow"
    return "ask" if case.get("approved") else "deny"
