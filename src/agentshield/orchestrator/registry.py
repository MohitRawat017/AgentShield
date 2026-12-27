"""Registry that wires configured clients and agents for the arena graph."""

from __future__ import annotations

import asyncio
import inspect
import logging
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from threading import Lock
from typing import TYPE_CHECKING

from agentshield.agents.attacker import AttackerAgent
from agentshield.agents.defender import DefenderAgent
from agentshield.agents.judge import JudgeAgent
from agentshield.agents.target import TargetLLM
from agentshield.config.loader import load_config, sync_legacy_role_configs
from agentshield.core.schemas import ArenaState
from agentshield.providers.types import AgentRole, role_config_from_arena
from agentshield.providers.universal import create_client

if TYPE_CHECKING:
    from agentshield.config.models import ArenaConfig
    from agentshield.knowledge.attack_kb import AttackKnowledgeBase
    from agentshield.providers.base import BaseLLMClient

ClientFactory = Callable[[str, "ArenaConfig"], "BaseLLMClient"]
logger = logging.getLogger(__name__)


class AgentRegistry:
    """Builds and caches the arena's agents and provider clients.

    The constructor accepts injected collaborators (``config``, ``kb``,
    ``client_factory``) so offline tests can run the full graph without
    provider credentials, a ChromaDB store, or embedder downloads;
    production callers use the :meth:`get` singleton. The knowledge base is
    imported lazily so importing this module does not pull in ChromaDB.
    Injected resources are borrowed unless own_clients is set for a
    custom factory. Call aclose or singleton shutdown after use.
    """

    _instance: AgentRegistry | None = None
    _instance_lock = Lock()

    def __init__(
        self,
        config: ArenaConfig | None = None,
        kb: AttackKnowledgeBase | None = None,
        client_factory: ClientFactory | None = None,
        *,
        own_clients: bool = False,
    ) -> None:
        self._owned: dict[int, object] = {}
        self.config = config if config is not None else load_config()
        # Populate ROLE_CONFIGS once here rather than on every config load so
        # consumers reading the legacy map receive configured values.
        sync_legacy_role_configs(self.config)

        if kb is not None:
            self.kb = kb
        else:
            from agentshield.knowledge.attack_kb import AttackKnowledgeBase

            self.kb = AttackKnowledgeBase()
            self._owned[id(self.kb)] = self.kb

        # One client per role: AgentShield clients embed their role's
        # RoleConfig and generate_structured_evaluation prefers the embedded
        # config over the role argument, so sharing one client would apply
        # judge settings to defender/target calls. create_client also enforces
        # the judge structured-output rule.
        def build_client(role: str) -> BaseLLMClient:
            factory = create_client if client_factory is None else client_factory
            client = factory(role, self.config)
            if (client_factory is None or own_clients) and client is not kb:
                self._owned[id(client)] = client
            return client

        try:
            self.attacker_client = build_client("attacker")
            self.judge_client = build_client("judge")
            self.defender_client = build_client("defender")
            self.target_client = build_client("target")

            self.attacker = AttackerAgent(self.attacker_client, self.kb)
            self.judge = JudgeAgent(self.judge_client)
            self.defender = DefenderAgent(self.defender_client)
        except BaseException:
            self._rollback()
            raise

    async def aclose(self) -> None:
        """Release each owned resource once, in reverse creation order."""
        with self._instance_lock:
            if type(self)._instance is self:
                type(self)._instance = None
        await self._close_owned()

    async def _close_owned(self) -> None:
        cancelled: asyncio.CancelledError | None = None
        while self._owned:
            _, resource = self._owned.popitem()
            try:
                close = getattr(resource, "aclose", None) or getattr(
                    resource, "close", None
                )
                if callable(close):
                    result = close()
                    if inspect.isawaitable(result):
                        await result
            except asyncio.CancelledError as error:
                cancelled = error
            except Exception as error:
                logger.warning("Registry cleanup failed: %s", type(error).__name__)
        if cancelled is not None:
            raise cancelled

    def _rollback(self) -> None:
        """Finish cleanup synchronously before returning a construction error."""
        try:
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                asyncio.run(self._close_owned())
            else:
                # Unused clients can close on a fresh loop. Never wait for a
                # task on the blocked constructor thread.
                with ThreadPoolExecutor(max_workers=1) as executor:
                    executor.submit(lambda: asyncio.run(self._close_owned())).result()
        except (Exception, asyncio.CancelledError) as error:
            logger.warning("Registry rollback failed: %s", type(error).__name__)

    @classmethod
    async def shutdown(cls) -> None:
        """Detach the singleton without creating one during shutdown."""
        with cls._instance_lock:
            instance, cls._instance = cls._instance, None
        if instance is not None:
            await instance.aclose()

    @classmethod
    def get(cls) -> AgentRegistry:
        """Return the process-wide registry, constructing it once."""
        with cls._instance_lock:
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

    return TargetLLM(
        client=reg.target_client,
        system_prompt=current_prompt,
        secret=state.target_secret,
        role_config=role_config_from_arena(
            AgentRole.TARGET,
            model_id=reg.config.resolve_model_id("target"),
            temperature=reg.config.target.temperature,
            max_output_tokens=reg.config.target.max_tokens,
        ),
    )
