"""Provider protocol shared by the asynchronous arena clients."""

from collections.abc import AsyncIterator, Sequence
from typing import Protocol, TypeVar

from pydantic import BaseModel

from agentshield.providers.types import AgentRole, Message, RoleConfig

ModelT = TypeVar("ModelT", bound=BaseModel)


class BaseLLMClient(Protocol):
    """Contract consumed by arena agents and provider adapters."""

    async def generate_agent_response(
        self,
        role: AgentRole,
        messages: Sequence[Message],
        override_config: RoleConfig | None = None,
    ) -> str: ...

    async def generate_structured_evaluation(
        self,
        prompt: str,
        schema_cls: type[ModelT],
        role: AgentRole = AgentRole.JUDGE,
    ) -> ModelT: ...

    def stream_campaign_content(
        self, prompt: str, role: AgentRole = AgentRole.DEFENDER
    ) -> AsyncIterator[str]: ...


__all__ = ["BaseLLMClient", "ModelT"]
