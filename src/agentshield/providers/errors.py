"""Provider-independent error types and Gemini compatibility subclasses."""


class ProviderError(Exception):
    """Base class for provider, transport, and configuration failures."""


class ProviderClientError(ProviderError):
    """Compatibility error for OpenAI-compatible provider clients."""


class GeminiClientError(ProviderError):
    """Compatibility name for errors from the Gemini adapter."""


class SafetyBlockedError(GeminiClientError):
    """Raised when a provider blocks a request or response for safety."""


class ToolValidationError(GeminiClientError):
    """Raised when provider tool/function output fails validation."""


class RateLimitError(GeminiClientError):
    """Raised when a provider reports quota exhaustion or rate limiting.

    It remains a ``GeminiClientError`` for compatibility with consumers that
    historically caught all Gemini provider failures through that base type.
    """


class ConfigurationError(GeminiClientError):
    """Raised when a provider or its credentials are misconfigured."""


__all__ = [
    "ConfigurationError",
    "GeminiClientError",
    "ProviderError",
    "ProviderClientError",
    "RateLimitError",
    "SafetyBlockedError",
    "ToolValidationError",
]
