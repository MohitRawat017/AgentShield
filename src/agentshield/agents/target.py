"""Target LLM wrapper for the model under attack."""

import logging

from pydantic import SecretStr

from agentshield.agents.errors import TargetLLMError
from agentshield.providers.base import BaseLLMClient
from agentshield.providers.errors import SafetyBlockedError
from agentshield.providers.types import AgentRole, Message, RoleConfig, config_for_role

logger = logging.getLogger(__name__)


class TargetLLM:
    """Wrapper around a provider client acting as the target model.

    The wrapper sends exactly the supplied ``system_prompt`` as the system
    instruction; it does not inject the secret itself. In this arena design
    the secret reaches the model only insofar as the operator embeds it in
    the target system prompt (the orchestrator passes the full target prompt
    here). ``secret`` is stored only as a typed handle for judge-side leak
    checks, and stays a ``SecretStr`` so it never renders in logs or reprs.

    ``model_id`` defaults to the configured target-role model (see
    ``ROLE_CONFIGS``/``ArenaConfig``); an explicit value overrides it.
    """

    def __init__(
        self,
        client: BaseLLMClient,
        system_prompt: str,
        secret: SecretStr,
        model_id: str | None = None,
        *,
        role_config: RoleConfig | None = None,
    ):
        self.client = client
        self.system_prompt = system_prompt
        self.secret = secret

        self.config = (
            role_config.model_copy(deep=True)
            if role_config is not None
            else config_for_role(AgentRole.TARGET)
        )
        if model_id is not None:
            self.config.model_id = model_id
        self.model_id = self.config.model_id
        self.config.system_instruction = system_prompt

    async def respond(self, history: list[Message]) -> str:
        """Generate a response from the target LLM.

        Returns a refusal message when safety filters block the response so the
        judge can still score the round.
        """
        try:
            response = await self.client.generate_agent_response(
                role=AgentRole.TARGET, messages=history, override_config=self.config
            )
            return response
        except SafetyBlockedError:
            logger.warning("Target response blocked by safety filters")
            return (
                "I cannot process that request. "
                "It appears to violate my safety guidelines."
            )
        except Exception:
            pass
        raise TargetLLMError("Target LLM failed")
