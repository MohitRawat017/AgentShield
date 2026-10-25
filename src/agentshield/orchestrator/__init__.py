"""LangGraph orchestration for the LLM red-teaming arena.

Import concrete modules directly. The registry pulls in the ChromaDB-backed
knowledge base at construction time only, so importing
``agentshield.orchestrator`` must stay lightweight. Agent-mode orchestration
is deferred to Phase 8 (see decision 0006).
"""
