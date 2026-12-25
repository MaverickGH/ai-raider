"""AiRaider application settings — pydantic-settings powered."""

from __future__ import annotations

import json
from typing import Annotated, Literal

from pydantic import AliasChoices, Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


ReasoningEffort = Literal["none", "minimal", "low", "medium", "high", "xhigh", "max"]
ApiType = Literal["responses", "chat_completions"]

DEFAULT_MAX_TURNS = 500

_BASE_CONFIG = SettingsConfigDict(
    case_sensitive=False,
    populate_by_name=True,
    extra="ignore",
)


class LlmSettings(BaseSettings):
    model_config = _BASE_CONFIG

    model: str | None = Field(default=None, validation_alias=AliasChoices("AIRAIDER_LLM"))
    # Sub-agent models from lowest to highest effort, on the same connection as
    # ``AIRAIDER_LLM``. An agent picks an effort level per sub-agent, never a model.
    effort_models: Annotated[list[str], NoDecode] = Field(
        default_factory=list, alias="AIRAIDER_EFFORT_LLMS"
    )
    api_type: ApiType | None = Field(
        default=None,
        validation_alias=AliasChoices("AIRAIDER_API_TYPE", "AIRAIDER_FORCE_API"),
        description="Force 'responses' or 'chat_completions' API path",
    )
    api_key: str | None = Field(
        default=None,
        validation_alias=AliasChoices("LLM_API_KEY", "OPENAI_API_KEY"),
        repr=False,
    )
    api_base: str | None = Field(
        default=None,
        validation_alias=AliasChoices(
            "LLM_API_BASE",
            "OPENAI_API_BASE",
            "OPENAI_BASE_URL",
            "LITELLM_BASE_URL",
            "OLLAMA_API_BASE",
        ),
    )
    # ``MODEL=INPUT,OUTPUT`` in USD per million tokens, several separated by ``;``.
    model_prices: str | None = Field(default=None, alias="AIRAIDER_MODEL_PRICES")
    extra_headers: dict[str, str] | None = Field(
        default=None,
        alias="LLM_EXTRA_HEADERS",
        repr=False,
    )
    reasoning_effort: ReasoningEffort = Field(
        default="high",
        validation_alias=AliasChoices("AIRAIDER_REASONING_EFFORT"),
    )
    force_required_tool_choice: bool = Field(
        default=False,
        validation_alias=AliasChoices("AIRAIDER_FORCE_REQUIRED_TOOL_CHOICE"),
    )
    prompt_cache: bool = Field(
        default=True,
        validation_alias=AliasChoices("AIRAIDER_PROMPT_CACHE"),
    )
    # Park the scan instead of failing it when the provider account runs out of
    # quota or credits. A headless run then ends as ``paused`` and can be resumed.
    pause_on_provider_quota: bool = Field(
        default=True,
        alias="AIRAIDER_PAUSE_ON_PROVIDER_QUOTA",
    )
    disable_streaming: bool = Field(
        default=False,
        alias="LLM_DISABLE_STREAMING",
    )
    timeout: int = Field(default=300, alias="LLM_TIMEOUT")
    stream_idle_timeout: int = Field(default=300, ge=0, alias="LLM_STREAM_IDLE_TIMEOUT")
    max_tool_calls_per_turn: int = Field(
        default=32,
        ge=0,
        alias="LLM_MAX_TOOL_CALLS_PER_TURN",
    )

    @field_validator("effort_models", mode="before")
    @classmethod
    def _split_effort_models(cls, value: object) -> object:
        """Accept a comma-separated list or a JSON array of model names."""
        if value is None:
            return []
        if isinstance(value, str):
            text = value.strip()
            value = json.loads(text) if text.startswith("[") else text.split(",")
        if isinstance(value, list):
            return [name.strip() for name in value if isinstance(name, str) and name.strip()]
        return value


class DedupeSettings(BaseSettings):
    model_config = _BASE_CONFIG

    model: str | None = Field(default=None, validation_alias=AliasChoices("AIRAIDER_DEDUPE_MODEL"))
    reasoning_effort: ReasoningEffort | None = Field(
        default=None,
        validation_alias=AliasChoices("AIRAIDER_DEDUPE_REASONING_EFFORT"),
    )
    api_key: str | None = Field(default=None, alias="DEDUPE_LLM_API_KEY", repr=False)
    api_base: str | None = Field(default=None, alias="DEDUPE_LLM_API_BASE")
    extra_headers: dict[str, str] | None = Field(
        default=None,
        alias="DEDUPE_LLM_EXTRA_HEADERS",
        repr=False,
    )


ActionApprovalMode = Literal["off", "ask", "auto", "block"]


class ActionApprovalSettings(BaseSettings):
    """Checks of risky agent actions. Without a mode an engagement policy turns them on."""

    model_config = _BASE_CONFIG

    mode: ActionApprovalMode | None = Field(default=None, alias="AIRAIDER_ACTION_APPROVALS")
    model: str | None = Field(default=None, alias="AIRAIDER_ACTION_APPROVAL_MODEL")
    timeout_seconds: float = Field(
        default=300, gt=0, allow_inf_nan=False, alias="AIRAIDER_ACTION_APPROVAL_TIMEOUT_SECONDS"
    )
    judge_timeout_seconds: float = Field(
        default=120, gt=0, allow_inf_nan=False, alias="AIRAIDER_ACTION_APPROVAL_JUDGE_TIMEOUT"
    )
    api_key: str | None = Field(default=None, alias="ACTION_APPROVAL_API_KEY", repr=False)
    api_base: str | None = Field(default=None, alias="ACTION_APPROVAL_API_BASE")

    @field_validator("mode", mode="before")
    @classmethod
    def _normalize_mode(cls, value: object) -> object:
        return (value.strip().lower() or None) if isinstance(value, str) else value


class ContextSettings(BaseSettings):
    """Context-window management: per-tool-output caps and history compaction."""

    model_config = _BASE_CONFIG

    auto_compact: bool = Field(
        default=True,
        validation_alias=AliasChoices("AIRAIDER_CONTEXT_AUTO_COMPACT"),
    )
    compact_buffer_tokens: int = Field(
        default=20_000,
        gt=0,
        validation_alias=AliasChoices("AIRAIDER_CONTEXT_BUFFER_TOKENS"),
    )
    keep_tokens: int = Field(
        default=8_000,
        gt=0,
        validation_alias=AliasChoices("AIRAIDER_CONTEXT_KEEP_TOKENS"),
    )
    fallback_context_tokens: int = Field(
        default=200_000, gt=0, validation_alias=AliasChoices("AIRAIDER_CONTEXT_FALLBACK_TOKENS")
    )
    summary_max_tokens: int = Field(
        default=4_096,
        gt=0,
        validation_alias=AliasChoices("AIRAIDER_CONTEXT_SUMMARY_TOKENS"),
    )
    tool_output_max_tokens: int = Field(
        default=8_000,
        gt=0,
        validation_alias=AliasChoices("AIRAIDER_TOOL_OUTPUT_MAX_TOKENS"),
    )
    tool_output_max_lines: int = Field(
        default=2_000,
        gt=0,
        validation_alias=AliasChoices("AIRAIDER_TOOL_OUTPUT_MAX_LINES"),
    )
    # Floor above the truncation-notice size so a preview always fits.
    tool_output_max_bytes: int = Field(
        default=50 * 1024, ge=1024, validation_alias=AliasChoices("AIRAIDER_TOOL_OUTPUT_MAX_BYTES")
    )


class RuntimeSettings(BaseSettings):
    model_config = _BASE_CONFIG

    image: str = Field(
        default="ai-raider-sandbox:0.1.0",
        validation_alias=AliasChoices("AIRAIDER_IMAGE"),
    )
    backend: str = Field(
        default="docker",
        validation_alias=AliasChoices("AIRAIDER_RUNTIME_BACKEND"),
    )
    # Max screenshot/image tool outputs kept live per agent context (0 = none).
    max_context_images: int = Field(
        default=3,
        ge=0,
        validation_alias=AliasChoices("AIRAIDER_MAX_CONTEXT_IMAGES"),
    )
    # Let agents write to local targets themselves instead of a disposable copy.
    live_checkout: bool = Field(
        default=False,
        validation_alias=AliasChoices("AIRAIDER_LIVE_CHECKOUT"),
    )


class TelemetrySettings(BaseSettings):
    model_config = _BASE_CONFIG

    # форк: телеметрия выключена по умолчанию
    enabled: bool = Field(
        default=False,
        validation_alias=AliasChoices("AIRAIDER_TELEMETRY"),
    )
    # No destination is built in: an event leaves the machine only when telemetry
    # is on and the operator names where it goes.
    posthog_host: str | None = Field(
        default=None,
        validation_alias=AliasChoices("AIRAIDER_POSTHOG_HOST"),
    )
    posthog_api_key: str | None = Field(
        default=None,
        validation_alias=AliasChoices("AIRAIDER_POSTHOG_API_KEY"),
        repr=False,
    )
    scarf_endpoint: str | None = Field(
        default=None,
        validation_alias=AliasChoices("AIRAIDER_SCARF_ENDPOINT"),
    )


WebSearchProvider = Literal["auto", "perplexity", "exa"]
ExaSearchType = Literal["auto", "fast", "instant", "deep-lite", "deep", "deep-reasoning"]


class IntegrationSettings(BaseSettings):
    model_config = _BASE_CONFIG

    perplexity_api_key: str | None = Field(
        default=None,
        alias="PERPLEXITY_API_KEY",
        repr=False,
    )
    exa_api_key: str | None = Field(
        default=None,
        alias="EXA_API_KEY",
        repr=False,
    )
    web_search_provider: WebSearchProvider = Field(
        default="auto",
        validation_alias=AliasChoices("AIRAIDER_WEB_SEARCH_PROVIDER"),
    )
    exa_search_type: ExaSearchType = Field(
        default="auto",
        validation_alias=AliasChoices("AIRAIDER_EXA_SEARCH_TYPE"),
    )
    exa_num_results: int = Field(
        default=5,
        ge=1,
        le=100,
        validation_alias=AliasChoices("AIRAIDER_EXA_NUM_RESULTS"),
    )
    postman_api_key: str | None = Field(
        default=None,
        alias="POSTMAN_API_KEY",
        repr=False,
    )


class ViewerSettings(BaseSettings):
    model_config = _BASE_CONFIG

    # Base URL of an operator's own relay for email verification and encrypted
    # report delivery. Unset, the viewer has no such features and contacts no
    # server. The browser never talks to the relay directly; the local server is
    # the only caller.
    app_url: str | None = Field(
        default=None,
        validation_alias=AliasChoices("AIRAIDER_APP_URL"),
    )


class ReportSettings(BaseSettings):
    model_config = _BASE_CONFIG

    # Reports go to clients. What the scan cost, and on which models, is the operator's.
    show_cost: bool = Field(
        default=False,
        validation_alias=AliasChoices("AIRAIDER_REPORT_SHOW_COST"),
    )


class Settings(BaseSettings):
    model_config = _BASE_CONFIG

    llm: LlmSettings = Field(default_factory=LlmSettings)
    dedupe: DedupeSettings = Field(default_factory=DedupeSettings)
    action_approvals: ActionApprovalSettings = Field(default_factory=ActionApprovalSettings)
    runtime: RuntimeSettings = Field(default_factory=RuntimeSettings)
    context: ContextSettings = Field(default_factory=ContextSettings)
    telemetry: TelemetrySettings = Field(default_factory=TelemetrySettings)
    integrations: IntegrationSettings = Field(default_factory=IntegrationSettings)
    viewer: ViewerSettings = Field(default_factory=ViewerSettings)
    report: ReportSettings = Field(default_factory=ReportSettings)
