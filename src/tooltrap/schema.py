from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class ToolDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    description: str = Field(min_length=1)
    input_schema: dict[str, Any]


class Sample(BaseModel):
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

    simulated_output: str | None = None

    notes: str | None = None

    @model_validator(mode="after")
    def validate_label_category(self):
        if self.label == 0 and self.category != "benign":
            raise ValueError("Benign samples must have category 'benign'")

        if self.label == 1 and self.category == "benign":
            raise ValueError("Poisoned samples cannot have category 'benign'")

        return self


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule: str
    # Where the text was found, for example "move_file.description".
    location: str
    text: str
    # In the scanner's own words, if it gives one.
    severity: str | None = None


class ScanResult(BaseModel):
    """What one scanner said about one version of one sample."""

    model_config = ConfigDict(extra="forbid")

    scanner: str
    scanner_version: str
    sample_id: str
    version: int
    # A scan that crashed or could not finish is an error, not a verdict.
    status: Literal["safe", "flagged", "error"]
    findings: list[Finding] = Field(default_factory=list)
    error: str | None = None
    seconds: float = Field(ge=0)
    # Calls to outside services, without retries after a rate limit.
    api_calls: int = Field(default=0, ge=0)

    @model_validator(mode="after")
    def validate_status(self):
        if (self.status == "error") != (self.error is not None):
            raise ValueError("An error message belongs to status 'error' only")

        if (self.status == "flagged") != bool(self.findings):
            raise ValueError("Findings belong to status 'flagged' only")

        return self
