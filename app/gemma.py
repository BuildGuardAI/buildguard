from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from .config import Settings


@dataclass
class LlmAssessment:
    risk_level: str
    summary: str
    evidence: list[str]


class LocalGemmaClient:
    """Small Ollama-compatible client for offline Gemma deployments."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def status(self, timeout_seconds: int = 2) -> dict[str, Any]:
        url = self.settings.gemma_endpoint.rstrip("/") + "/api/tags"
        status: dict[str, Any] = {
            "enabled": self.settings.llm_enabled,
            "endpoint": self.settings.gemma_endpoint,
            "model": self.settings.gemma_model,
            "reachable": False,
            "model_available": False,
            "models": [],
        }
        try:
            req = urllib.request.Request(url, method="GET")
            with urllib.request.urlopen(req, timeout=timeout_seconds) as res:
                data = json.loads(res.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
            return status

        models = data.get("models", [])
        names = []
        if isinstance(models, list):
            for item in models:
                if isinstance(item, dict) and item.get("name"):
                    names.append(str(item["name"]))
        status["reachable"] = True
        status["models"] = names
        status["model_available"] = any(name == self.settings.gemma_model for name in names)
        return status

    def assess(self, text: str) -> LlmAssessment | None:
        if not self.settings.llm_enabled:
            return None

        prompt = self._build_prompt(text[:6000])
        payload = {
            "model": self.settings.gemma_model,
            "prompt": prompt,
            "stream": False,
            "options": {"temperature": 0.1},
        }
        url = self.settings.gemma_endpoint.rstrip("/") + "/api/generate"

        try:
            body = json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(
                url,
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=self.settings.gemma_timeout_seconds) as res:
                data = json.loads(res.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
            return None

        response = str(data.get("response", "")).strip()
        parsed = self._parse_json(response)
        if not parsed:
            return None

        risk = str(parsed.get("risk_level", "medium")).lower()
        if risk not in {"low", "medium", "high"}:
            risk = "medium"

        evidence = parsed.get("evidence", [])
        if not isinstance(evidence, list):
            evidence = []

        return LlmAssessment(
            risk_level=risk,
            summary=str(parsed.get("summary", "LLM assessment completed."))[:500],
            evidence=[str(item)[:200] for item in evidence[:5]],
        )

    @staticmethod
    def _build_prompt(text: str) -> str:
        return (
            "You are LeakGuard AI, an offline security reviewer for code and technical documents.\n"
            "Classify whether the text is risky to share externally.\n"
            "Focus on internal algorithms, customer names, contract terms, credentials, architecture, "
            "network details, unreleased product designs, and operational runbooks.\n"
            "Return only JSON with keys: risk_level(low|medium|high), summary, evidence(array).\n\n"
            f"TEXT:\n{text}"
        )

    @staticmethod
    def _parse_json(response: str) -> dict | None:
        if not response:
            return None
        start = response.find("{")
        end = response.rfind("}")
        if start == -1 or end == -1 or end <= start:
            return None
        try:
            value = json.loads(response[start : end + 1])
        except json.JSONDecodeError:
            return None
        return value if isinstance(value, dict) else None
