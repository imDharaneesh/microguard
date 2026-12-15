"""Runtime settings, read from environment variables (see .env.example)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


@dataclass
class Settings:
    data_dir: Path = field(default_factory=lambda: Path(_env("MG_DATA_DIR", "./data")).resolve())
    database_url: str = field(default_factory=lambda: _env("DATABASE_URL"))
    redis_url: str = field(default_factory=lambda: _env("REDIS_URL"))

    llm_mode: str = field(default_factory=lambda: _env("MG_LLM_MODE", "offline"))
    litellm_base_url: str = field(default_factory=lambda: _env("LITELLM_BASE_URL", "http://localhost:4000"))
    litellm_api_key: str = field(default_factory=lambda: _env("LITELLM_API_KEY", "sk-microguard-local"))
    detector_model: str = field(default_factory=lambda: _env("MG_DETECTOR_MODEL", "detector"))
    embedding_model: str = field(default_factory=lambda: _env("MG_EMBEDDING_MODEL", "embedder"))

    sandbox_mode: str = field(default_factory=lambda: _env("MG_SANDBOX", "local"))
    sandbox_image: str = field(default_factory=lambda: _env("MG_SANDBOX_IMAGE", "microguard-sandbox:latest"))
    sandbox_timeout: int = field(default_factory=lambda: int(_env("MG_SANDBOX_TIMEOUT", "90")))

    opa_url: str = field(default_factory=lambda: _env("OPA_URL"))
    offline_feeds: bool = field(default_factory=lambda: _env("MG_OFFLINE_FEEDS", "0") == "1")

    signer: str = field(default_factory=lambda: _env("MG_SIGNER", "ed25519"))

    github_app_id: str = field(default_factory=lambda: _env("GITHUB_APP_ID"))
    github_private_key_path: str = field(default_factory=lambda: _env("GITHUB_PRIVATE_KEY_PATH"))
    github_private_key: str = field(default_factory=lambda: _env("GITHUB_PRIVATE_KEY").replace("\\n", "\n"))
    github_webhook_secret: str = field(default_factory=lambda: _env("GITHUB_WEBHOOK_SECRET"))
    github_token: str = field(default_factory=lambda: _env("GITHUB_TOKEN"))
    public_url: str = field(default_factory=lambda: _env("MG_PUBLIC_URL", "http://localhost:8000"))
    api_keys: list[str] = field(default_factory=lambda: [k for k in _env("MG_API_KEYS").split(",") if k])

    max_fix_attempts: int = 3

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        (self.data_dir / "keys").mkdir(exist_ok=True)
        (self.data_dir / "cache").mkdir(exist_ok=True)

    @property
    def db_url(self) -> str:
        if self.database_url:
            url = self.database_url
            for prefix in ("postgres://", "postgresql://"):
                if url.startswith(prefix):
                    return "postgresql+psycopg://" + url[len(prefix):]
            return url
        return f"sqlite:///{self.data_dir / 'microguard.db'}"


_settings: Settings | None = None


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = Settings()
        _settings.ensure_dirs()
    return _settings


def reset_settings() -> None:
    global _settings
    _settings = None
