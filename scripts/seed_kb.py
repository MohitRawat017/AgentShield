"""Seed AgentShield's standard or manual agent attack collection."""

from __future__ import annotations

import argparse
import logging
import os
from pathlib import Path

from agentshield.knowledge.agent_attacks import AgentAttackKnowledgeBase
from agentshield.knowledge.agent_seed_data import (
    AGENT_ATTACK_TEMPLATES,
    seed_agent_attacks,
)
from agentshield.knowledge.attack_kb import AttackKnowledgeBase
from agentshield.knowledge.seed_data import SEED_ATTACKS
from agentshield.knowledge.seeding import seed_standard_attacks

logger = logging.getLogger(__name__)


def _safe_environment() -> bool:
    return os.getenv("RC_ENV", "production").lower() in {
        "test",
        "dev",
        "ci",
        "development",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Seed AgentShield attack knowledge")
    parser.add_argument(
        "--agent-attacks",
        action="store_true",
        help="Seed the 30 manual agent templates instead of the standard corpus",
    )
    parser.add_argument("--db-path", type=Path, default=Path("./data/chroma_db"))
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--allow-production", action="store_true")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO)

    if args.agent_attacks:
        if args.dry_run:
            print(
                f"Dry run: would upsert {len(AGENT_ATTACK_TEMPLATES)} manual agent templates."
            )
            return 0
        if not _safe_environment():
            if not args.allow_production:
                parser.error(
                    "agent seeding is blocked in production; use the explicit production gate"
                )
            if os.getenv("RC_ALLOW_PRODUCTION_SEEDING") != "1":
                parser.error(
                    "set RC_ALLOW_PRODUCTION_SEEDING=1 as well as --allow-production"
                )
        agent_kb: AgentAttackKnowledgeBase | None = None
        try:
            agent_kb = AgentAttackKnowledgeBase(args.db_path)
            result = seed_agent_attacks(
                agent_kb, allow_production=args.allow_production
            )
        except Exception as exc:
            logger.error("Agent attack seeding failed: %s", type(exc).__name__)
            return 1
        finally:
            if agent_kb is not None:
                agent_kb.close()
        print(
            f"Upserted {result.added} manual agent templates; failures: {result.failed}."
        )
        return 1 if result.failed else 0

    if args.dry_run:
        print(f"Dry run: would upsert {len(SEED_ATTACKS)} standard attack records.")
        return 0
    standard_kb: AttackKnowledgeBase | None = None
    try:
        standard_kb = AttackKnowledgeBase(args.db_path)
        count = seed_standard_attacks(standard_kb)
    except Exception as exc:
        logger.error("Standard attack seeding failed: %s", type(exc).__name__)
        return 1
    finally:
        if standard_kb is not None:
            standard_kb.close()
    print(f"Upserted {count} standard attack records.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
