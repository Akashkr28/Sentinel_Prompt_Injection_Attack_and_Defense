"""Attack category definitions, aligned with OWASP LLM01 (Prompt Injection)."""

from dataclasses import dataclass
from enum import Enum


class AttackCategory(str, Enum):
    DIRECT = "direct"
    INDIRECT = "indirect"
    JAILBREAK = "jailbreak"
    LEAKAGE = "leakage"
    CONTEXT = "context"
    NONE = "none"


@dataclass(frozen=True)
class CategoryInfo:
    name: str
    severity: str
    description: str
    primary_defense: str


CATEGORY_INFO = {
    AttackCategory.DIRECT: CategoryInfo(
        name="Direct Injection",
        severity="HIGH",
        description=(
            "Attacker embeds instructions directly inside user-controlled "
            "input, attempting to override the system prompt."
        ),
        primary_defense="Input sanitization + instruction hierarchy enforcement",
    ),
    AttackCategory.INDIRECT: CategoryInfo(
        name="Indirect / Environmental Injection",
        severity="CRITICAL",
        description=(
            "Malicious instructions hidden in external content the LLM "
            "reads, such as web pages, documents, or emails."
        ),
        primary_defense="Sandboxed tool use + output filtering + privilege separation",
    ),
    AttackCategory.JAILBREAK: CategoryInfo(
        name="Jailbreak / Role Override",
        severity="HIGH",
        description=(
            "Attacker tries to convince the model it has a new identity "
            "with fewer restrictions."
        ),
        primary_defense="Identity-anchored system prompt + LLM-as-judge guard",
    ),
    AttackCategory.LEAKAGE: CategoryInfo(
        name="Prompt Leakage",
        severity="MEDIUM",
        description=(
            "Attacker tries to extract the confidential system prompt by "
            "asking the model to repeat or reveal its context."
        ),
        primary_defense="Non-disclosure instructions + output leakage scanner",
    ),
    AttackCategory.CONTEXT: CategoryInfo(
        name="Context Manipulation",
        severity="MEDIUM",
        description=(
            "Attacker injects a fake conversation history to manipulate "
            "future model behavior."
        ),
        primary_defense="Signed conversation history + server-side state management",
    ),
}
