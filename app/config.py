from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _bool_env(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "y", "on"}


@dataclass(frozen=True)
class Settings:
    app_name: str = "LeakGuard AI"
    data_dir: Path = Path(os.getenv("LEAKGUARD_DATA_DIR", "./data"))
    policy_path: Path = Path(os.getenv("LEAKGUARD_POLICY_PATH", "./config/policy.json"))
    max_upload_mb: int = int(os.getenv("LEAKGUARD_MAX_UPLOAD_MB", "5"))
    max_archive_members: int = int(os.getenv("LEAKGUARD_MAX_ARCHIVE_MEMBERS", "200"))
    llm_enabled: bool = _bool_env("LEAKGUARD_LLM_ENABLED", False)
    gemma_endpoint: str = os.getenv("LEAKGUARD_GEMMA_ENDPOINT", "http://127.0.0.1:11434")
    gemma_model: str = os.getenv("LEAKGUARD_GEMMA_MODEL", "gemma3:4b")
    gemma_timeout_seconds: int = int(os.getenv("LEAKGUARD_GEMMA_TIMEOUT_SECONDS", "20"))

    @property
    def db_path(self) -> Path:
        return self.data_dir / "leakguard.sqlite3"

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024


settings = Settings()
