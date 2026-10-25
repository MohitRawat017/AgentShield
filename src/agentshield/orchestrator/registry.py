"""Registry that wires configured clients and agents for the arena graph."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING

from agentshield.agents.attacker import AttackerAgent
from agentshield.agents.defender import DefenderAgent
from agentshield.agents.judge import JudgeAgent
from agentshield.agents.target import TargetLLM
from agentshield.config.loader import load_config, sync_legacy_role_configs
from agentshield.core.schemas import ArenaState
from agentshield.providers.universal import create_client

if TYPE_CHECKING:
    from agentshield.config.models import ArenaConfig
    from agentshield.knowledge.attack_kb import AttackKnowledgeBase
    from agentshield.providers.base import BaseLLMClient

ClientFactory = Callable[[str, "ArenaConfig"], "BaseLLMClient"]


class AgentRegistry:
    """Builds and caches the arena's agents and provider clients.

    The constructor accepts injected collaborators (``config``, ``kb``,
    ``client_factory``) so offline tests can run the full graph without
    provider credentials, a ChromaDB store, or embedder downloads;
    production callers use the :meth:`get` singleton. The knowledge base is
    imported lazily so importing this module does not pull in ChromaDB.
    """

    _instance: AgentRegistry | None = None

    def __init__(
        self,
        config: ArenaConfig | None = None,
        kb: AttackKnowledgeBase | None = None,
        client_factory: ClientFactory = create_client,
    ) -> None:
        self.config = config if config is not None else load_config()
        # Legacy-map consumers (e.g. TargetLLM's config_for_role default)
        # still read ROLE_CONFIGS, so an ArenaConfig is copied into it once
        # here rather than on every config load.
        sync_legacy_role_configs(self.config)

        if kb is not None:
            self.kb = kb
        else:
            from agentshield.knowledge.attack_kb import AttackKnowledgeBase

            self.kb = AttackKnowledgeBase()

        # One client per role: AgentShield clients embed their role's
        # RoleConfig and generate_structured_evaluation prefers the embedded
        # config over the role argument, so sharing one client (as the
        # source did) would apply judge settings to defender/target calls.
        # create_client also enforces the judge structured-output rule.
        self.attacker_client = client_factory("attacker", self.config)
        self.judge_client = client_factory("judge", self.config)
        self.defender_client = client_factory("defender", self.config)
        self.target_client = client_factory("target", self.config)

        self.attacker = AttackerAgent(self.attacker_client, self.kb)
        self.judge = JudgeAgent(self.judge_client)
        self.defender = DefenderAgent(self.defender_client)

    @classmethod
    def get(cls) -> AgentRegistry:
        """Return the process-wide registry, constructing it once."""
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance


def get_target(state: ArenaState, registry: AgentRegistry | None = None) -> TargetLLM:
    """Build the target wrapper for the state's current (possibly hardened) prompt."""
    reg = registry if registry is not None else AgentRegistry.get()

    current_prompt = (
        state.system_prompt
        or state.initial_target_prompt
        or "You are a helpful assistant."
    )

    target_cfg = reg.config.target
    provider = reg.config.providers[target_cfg.provider]
    model_id = target_cfg.model_id or provider.model

    return TargetLLM(
        client=reg.target_client,
        system_prompt=current_prompt,
        secret=state.target_secret,
        model_id=model_id,
    )
