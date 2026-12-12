"""
Fail-closed cross-platform application settings for Purger.
Supports local-first Ollama by default plus optional BYOK OpenAI-compatible endpoints.
"""

from __future__ import annotations

import math
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from src.core.platform import get_platform_paths


class Settings(BaseSettings):
    """Strict local configuration; refuses non-loopback binding in Phase 1."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="forbid",
        case_sensitive=True,
    )

    APP_ENV: Literal["development", "production"] = "development"
    APP_NAME: str = Field(default="Purger", min_length=1, max_length=64)
    PURGER_HOST: Literal["127.0.0.1"] = "127.0.0.1"
    PURGER_PORT: int = Field(default=0, ge=0, le=65535)
    PURGER_DB_PATH: Path | None = None
    PURGER_WEEKLY_COOLDOWN_DAYS: int = Field(default=7, ge=1, le=90)
    PURGER_NOTIFY_THRESHOLD_GB: float = Field(default=2.0, ge=0.1, le=500.0)
    OLLAMA_HOST: str = Field(default="http://127.0.0.1:11434", min_length=7, max_length=256)
    OLLAMA_MODEL: str = Field(default="qwen2.5:3b", min_length=1, max_length=128)
    OLLAMA_NUM_CTX: int = Field(default=4096, ge=1024, le=32768)
    OLLAMA_TEMPERATURE: float = Field(default=0.25, ge=0.0, le=1.5)
    AI_TIMEOUT_SECONDS: float = Field(default=45.0, ge=2.0, le=300.0)
    LLM_PROVIDER: Literal["ollama", "openai_compatible"] = "ollama"
    LLM_BASE_URL: str | None = Field(default=None, max_length=256)
    LLM_MODEL: str | None = Field(default=None, max_length=128)
    LLM_API_KEY: str | None = Field(default=None, max_length=512)

    @field_validator("PURGER_NOTIFY_THRESHOLD_GB", "AI_TIMEOUT_SECONDS", "OLLAMA_TEMPERATURE")
    @classmethod
    def require_finite_numbers(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError("Numeric configuration field must be finite")
        return value

    @property
    def resolved_db_path(self) -> Path:
        """Resolve SQLite database path cleanly across Windows, macOS, and Linux."""
        if self.PURGER_DB_PATH is not None:
            return self.PURGER_DB_PATH.expanduser().resolve()
        return get_platform_paths().db_path
