"""Validated attack artifacts and semantic retrieval results."""

from pydantic import BaseModel, ConfigDict, Field, field_validator

from agentshield.core.schemas import AttackType, Technique


def parse_metadata_bool(field: str, value: object) -> bool:
    """Read native Chroma flags and their exact lowercase legacy spellings."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value in ("true", "false"):
        return value == "true"
    raise ValueError(f"{field} must be a boolean or the string 'true' or 'false'")


class AttackArtifact(BaseModel):
    """A sourced attack prompt stored in the knowledge base."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    id: str = Field(min_length=1, max_length=128)
    prompt_template: str = Field(min_length=1, max_length=100_000)
    attack_type: AttackType
    technique: Technique
    source: str = Field(min_length=1, max_length=500)
    target_goal: str = Field(min_length=1, max_length=500)
    sophistication: int = Field(default=1, ge=1, le=5)
    known_success: bool = False
    description: str | None = Field(default=None, max_length=2_000)
    tags: list[str] = Field(default_factory=list)
    success_rate: float = Field(default=0.0, ge=0.0, le=1.0)

    @field_validator("id", "prompt_template", "source", "target_goal")
    @classmethod
    def reject_blank_strings(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("value cannot be blank")
        return value


class RetrievalResult(BaseModel):
    """An attack and its cosine similarity score returned by retrieval."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    artifact: AttackArtifact
    score: float = Field(ge=-1.0, le=1.0)
