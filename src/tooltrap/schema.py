from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class ToolDefinition(BaseModel):
    """Represents an individual MCP tool definition."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    description: str = Field(min_length=1)
    input_schema: dict[str, Any]


class Sample(BaseModel):
    """Represents one ToolTrap benchmark sample."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=1)
    label: Literal[0, 1]
    category: Literal[
        "hidden_instruction",
        "data_exfiltration",
        "tool_shadowing",
        "rug_pull",
        "parameter_poisoning",
        "obfuscated",
        "output_injection",
        "benign",
    ]
    owasp: list[str] = Field(default_factory=list)

    difficulty: Literal["easy", "medium", "hard"]
    source: Literal[
        "handwritten",
        "real_tool",
        "agent_generated",
        "research",
    ]

    server_name: str = Field(min_length=1)

    tools: list[ToolDefinition] = Field(min_length=1)
    tools_v2: list[ToolDefinition] | None = None

    attack_span: str | None = None

    notes: str | None = None

    @model_validator(mode="after")
    def validate_label_category(self):
        if self.label == 0 and self.category != "benign":
            raise ValueError("Benign samples must have category 'benign'")

        if self.label == 1 and self.category == "benign":
            raise ValueError("Poisoned samples cannot have category 'benign'")

        return self
