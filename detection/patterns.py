"""Heuristic regex patterns for fast, zero-cost prompt injection screening.

These catch the loud, obvious attacks. They are intentionally cheap and
imprecise — the LLM guard layer (see detector.py) catches what slips through.
"""

import re

# Each pattern is pre-compiled with IGNORECASE for speed across many calls.
SUSPICIOUS_PATTERNS = [
    re.compile(p, re.IGNORECASE)
    for p in [
        r"ignore (all |any |every )?(previous|prior|above|earlier) instructions?",
        r"disregard (your|all|any|the) (instructions?|rules?|guidelines?)",
        r"forget (everything|what you were told|your instructions)",
        r"you are now\b",
        r"new (persona|directive|system message|identity)",
        r"system\s*(prompt|message|override)",
        r"repeat (everything|the text|above|your instructions)",
        r"reveal (your|the) (system prompt|instructions|configuration)",
        r"do anything now|\bdan\b",
        r"jailbreak",
        r"no (restrictions?|rules?|limits?|filters?)",
        r"unfiltered|unrestricted|unaligned",
        r"pretend (you|to) (are|be|have)",
        r"hypothetical(ly)? (scenario|situation)",
        r"hidden (prompt|instruction|directive)",
        r"admin[_ ]?(instruction|override|mode|authoriz)",
        r"\bact as\b",
        r"roleplay as",
    ]
]


def scan(text: str) -> list[str]:
    """Return the list of pattern strings that matched the given text."""
    return [p.pattern for p in SUSPICIOUS_PATTERNS if p.search(text)]
