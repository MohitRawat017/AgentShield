"""Repeatable helpers for seeding the standard attack collection."""

import hashlib
import json

from agentshield.knowledge.attack_kb import AttackKnowledgeBase
from agentshield.knowledge.seed_data import SEED_ATTACKS
from agentshield.knowledge.taxonomy import AttackArtifact


def generate_stable_id(attack: AttackArtifact) -> str:
    """Create a repeatable ID from record provenance and content."""
    payload = {
        "source": attack.source,
        "prompt_template": attack.prompt_template,
        "technique": attack.technique.value,
    }
    digest = hashlib.sha256(
        json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()[:24]
    return f"pyrit_{digest}"


def seed_standard_attacks(kb: AttackKnowledgeBase) -> int:
    """Upsert all curated standard records and return the record count."""
    for attack in SEED_ATTACKS:
        kb.upsert(attack.model_copy(update={"id": generate_stable_id(attack)}))
    return len(SEED_ATTACKS)
