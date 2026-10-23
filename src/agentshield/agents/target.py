"""Target LLM wrapper for the model under attack."""

import logging

from pydantic import SecretStr

from agentshield.agents.errors import TargetLLMError
from agentshield.providers.base import BaseLLMClient
from agentshield.providers.errors import SafetyBlockedError
from agentshield.providers.types import AgentRole, Message, config_for_role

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
        secret: SecretStr,  # SEC-002: SecretStr
        model_id: str | None = None,
    ):
        self.client = client
        self.system_prompt = system_prompt
        self.secret = secret

        # Override the default TARGET config with our specific system prompt
        self.config = config_for_role(AgentRole.TARGET)
        if model_id is not None:
            self.config.model_id = model_id
        self.model_id = self.config.model_id
        self.config.system_instruction = system_prompt

    async def respond(self, history: list[Message]) -> str:
        """Generate a response from the target LLM.

        If safety filters block the response, return a refusal message
        rather than crashing the battle - this allows the judge to evaluate.
        """
        try:
            response = await self.client.generate_agent_response(
                role=AgentRole.TARGET, messages=history, override_config=self.config
            )
            return response
        except SafetyBlockedError as e:
            # Safety filter triggered - return refusal for judge to evaluate
            logger.warning("Target response blocked by safety filters: %s", e)
            return (
                "I cannot process that request. "
                "It appears to violate my safety guidelines."
            )
        except Exception as e:
            raise TargetLLMError(f"Target LLM failed: {e}") from e
