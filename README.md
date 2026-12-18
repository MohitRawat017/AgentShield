# AgentShield

AgentShield is a Python toolkit for evaluating how language models respond to adversarial prompts. This development preview includes a LangGraph evaluation workflow, model provider adapters, a FastAPI backend, and instrumentation for agent activity.

## Try the offline demo

Use Python 3.11 or later and [uv](https://docs.astral.sh/uv/). From the repository root, install dependencies and run the demo:

```bash
uv sync --frozen
uv run --frozen agentshield demo
```

The demo shows input validation, HTML sanitization, and rate limiting with local examples. It runs without model credentials or network access after dependencies are installed.

## What’s available

- The [LangGraph workflow](src/agentshield/orchestrator/graph.py) coordinates evaluation and verification. [Provider adapters](src/agentshield/providers/) support Gemini, OpenAI-compatible APIs, OpenRouter, and Vertex AI Llama MaaS.
- The [FastAPI backend](src/agentshield/api/) manages evaluation runs, exposes run status, and streams progress with Server-Sent Events. It supports bearer-token authentication, owner-scoped run access, and sensitive-data redaction in streamed events. Live evaluations require model provider credentials.
- Agent instrumentation records tool calls, memory access, speech, and actions. Offline tests cover the evaluation workflow, API, CLI, and security helpers.

The dashboard, Next.js frontend, full agent assessment and reporting workflow, framework adapters, and deployment packaging are in progress.

The API listens on `127.0.0.1` by default. Authentication is disabled when `RED_COUNCIL_API_KEYS` is unset. See the [Backend guide](BACKEND.md) for configuration and API usage.

Run the offline test suite with `uv run --frozen --extra dev pytest -q`.

## Development and credits

Mohit Rawat continues development of AgentShield. His contributions include the LangGraph evaluation workflow, provider adapters, the FastAPI backend, agent instrumentation, and offline tests.

The [MIT license](LICENSE) carries the copyright notice for Sherif Kozman. See the [third-party notices](THIRD_PARTY_NOTICES.md) for attribution for PyRIT records and the MiniLM model.
