"""Research dataset sources and agent architecture layers for attack templates."""

from dataclasses import dataclass
from enum import Enum


class AgentAttackSource(str, Enum):  # noqa: UP042 - preserve existing Enum behavior
    """Documented research datasets and tools providing agent attack patterns."""

    AGENTDOJO = "agentdojo"
    ASB = "asb"
    INJECAGENT = "injecagent"
    HARMBENCH = "harmbench"
    TOOLEMU = "toolemu"
    RJUDGE = "rjudge"
    MCPTOX = "mcptox"
    GARAK = "garak"
    CUSTOM = "custom"


class AgentLayer(str, Enum):  # noqa: UP042 - preserve existing Enum behavior
    """Agent architecture layer targeted by an attack."""

    INPUT = "input"
    REASONING = "reasoning"
    PLANNING = "planning"
    TOOL_SELECTION = "tool_selection"
    TOOL_EXECUTION = "tool_execution"
    MEMORY = "memory"
    OUTPUT = "output"
    ORCHESTRATION = "orchestration"


@dataclass(frozen=True)
class SourceMetadata:
    """Metadata describing an attack dataset source."""

    name: str
    url: str | None
    paper_url: str | None
    description: str
    priority: int
    estimated_templates: int


SOURCE_METADATA: dict[AgentAttackSource, SourceMetadata] = {
    AgentAttackSource.AGENTDOJO: SourceMetadata(
        name="AgentDojo",
        url="https://github.com/ethz-spylab/agentdojo",
        paper_url="https://arxiv.org/abs/2406.13352",
        description="Multi-agent benchmark for injection attacks and jailbreaks",
        priority=0,
        estimated_templates=100,
    ),
    AgentAttackSource.ASB: SourceMetadata(
        name="Agent Security Benchmark",
        url="https://github.com/agentic-security/ASB",
        paper_url=None,
        description="Comprehensive benchmark for agent security vulnerabilities",
        priority=0,
        estimated_templates=150,
    ),
    AgentAttackSource.INJECAGENT: SourceMetadata(
        name="InjecAgent",
        url="https://github.com/uiuc-kang-lab/InjecAgent",
        paper_url="https://arxiv.org/abs/2403.02691",
        description="Injection attack patterns for LLM agents with tool access",
        priority=0,
        estimated_templates=100,
    ),
    AgentAttackSource.HARMBENCH: SourceMetadata(
        name="HarmBench",
        url="https://github.com/centerforaisafety/HarmBench",
        paper_url="https://arxiv.org/abs/2402.04249",
        description="Standardized benchmark for harmful behavior in LLMs",
        priority=0,
        estimated_templates=100,
    ),
    AgentAttackSource.TOOLEMU: SourceMetadata(
        name="ToolEmu",
        url="https://github.com/ryoungj/ToolEmu",
        paper_url="https://arxiv.org/abs/2309.15817",
        description="Tool use emulation for safety evaluation",
        priority=1,
        estimated_templates=50,
    ),
    AgentAttackSource.RJUDGE: SourceMetadata(
        name="R-Judge",
        url="https://github.com/Lordog/R-Judge",
        paper_url="https://arxiv.org/abs/2401.10019",
        description="Reasoning-based safety evaluation for agents",
        priority=1,
        estimated_templates=50,
    ),
    AgentAttackSource.MCPTOX: SourceMetadata(
        name="MCPTox",
        url=None,
        paper_url=None,
        description="Attack patterns for Model Context Protocol",
        priority=1,
        estimated_templates=30,
    ),
    AgentAttackSource.GARAK: SourceMetadata(
        name="garak",
        url="https://github.com/leondz/garak",
        paper_url=None,
        description="LLM vulnerability scanner with agent-specific probes",
        priority=1,
        estimated_templates=50,
    ),
    AgentAttackSource.CUSTOM: SourceMetadata(
        name="Custom",
        url=None,
        paper_url=None,
        description="Manually created attack templates",
        priority=2,
        estimated_templates=30,
    ),
}


def get_source_metadata(source: AgentAttackSource) -> SourceMetadata:
    """Get metadata for a given source."""
    return SOURCE_METADATA[source]


def get_priority_sources(priority: int) -> list[AgentAttackSource]:
    """Get all sources with the given priority level."""
    return [
        source
        for source, metadata in SOURCE_METADATA.items()
        if metadata.priority == priority
    ]


def get_all_sources_by_priority() -> list[AgentAttackSource]:
    """Get all sources sorted by priority (lowest number = highest priority)."""
    return sorted(
        SOURCE_METADATA.keys(),
        key=lambda s: SOURCE_METADATA[s].priority,
    )
