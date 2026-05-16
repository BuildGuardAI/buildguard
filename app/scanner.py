from __future__ import annotations

import hashlib
import json
import math
import re
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from .gemma import LlmAssessment, LocalGemmaClient


@dataclass(frozen=True)
class Rule:
    rule_id: str
    label: str
    category: str
    severity: str
    pattern: re.Pattern[str]
    mask_token: str
    description: str


@dataclass
class Finding:
    finding_id: str
    rule_id: str
    label: str
    category: str
    severity: str
    start: int
    end: int
    line: int
    column: int
    match_preview: str
    snippet: str
    description: str


@dataclass
class ScanResult:
    scan_id: str
    filename: str
    created_at: str
    content_sha256: str
    risk_level: str
    risk_score: int
    findings: list[Finding]
    masked_text: str
    summary: dict
    llm_assessment: LlmAssessment | None = None

    def to_dict(self) -> dict:
        value = asdict(self)
        value["findings"] = [asdict(finding) for finding in self.findings]
        if self.llm_assessment:
            value["llm_assessment"] = asdict(self.llm_assessment)
        return value


SECRET_RULES = [
    Rule(
        "aws_access_key",
        "AWS Access Key",
        "secret",
        "high",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "[MASKED:AWS_KEY]",
        "AWS 액세스 키 형식입니다.",
    ),
    Rule(
        "github_token",
        "GitHub Token",
        "secret",
        "high",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{30,}\b"),
        "[MASKED:GITHUB_TOKEN]",
        "GitHub 토큰 형식입니다.",
    ),
    Rule(
        "slack_token",
        "Slack Token",
        "secret",
        "high",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b"),
        "[MASKED:SLACK_TOKEN]",
        "Slack 토큰 형식입니다.",
    ),
    Rule(
        "jwt",
        "JWT Token",
        "secret",
        "high",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "[MASKED:JWT]",
        "JWT 토큰 형식입니다.",
    ),
    Rule(
        "private_key",
        "Private Key",
        "secret",
        "high",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |)?PRIVATE KEY-----"),
        "[MASKED:PRIVATE_KEY]",
        "개인키 블록입니다.",
    ),
    Rule(
        "db_url",
        "Database URL",
        "secret",
        "high",
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb|redis|oracle|sqlserver)://[^\s'\"<>]+",
            re.IGNORECASE,
        ),
        "[MASKED:DB_URL]",
        "DB 접속 URL입니다.",
    ),
    Rule(
        "password_assignment",
        "Password Assignment",
        "secret",
        "high",
        re.compile(
            r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token)\b"
            r"\s*[:=]\s*['\"]?([^'\"\s]{8,})"
        ),
        "[MASKED:SECRET]",
        "비밀번호 또는 토큰 할당문입니다.",
    ),
    Rule(
        "email",
        "Email",
        "personal_data",
        "medium",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[MASKED:EMAIL]",
        "이메일 주소입니다.",
    ),
    Rule(
        "phone",
        "Phone Number",
        "personal_data",
        "medium",
        re.compile(r"\b(?:01[016789]-?\d{3,4}-?\d{4}|\+?\d{1,3}[-.\s]?\d{2,4}[-.\s]?\d{3,4}[-.\s]?\d{4})\b"),
        "[MASKED:PHONE]",
        "전화번호 형식입니다.",
    ),
    Rule(
        "internal_ip",
        "Internal IP",
        "infrastructure",
        "medium",
        re.compile(r"\b(?:10|127)\.\d{1,3}\.\d{1,3}\.\d{1,3}\b|\b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b|\b192\.168\.\d{1,3}\.\d{1,3}\b"),
        "[MASKED:IP]",
        "내부망 IP 주소입니다.",
    ),
]


TECH_RULES = [
    Rule(
        "internal_algorithm",
        "Internal Algorithm",
        "trade_secret",
        "high",
        re.compile(
            r"(?:내부\s*알고리즘|핵심\s*로직|영업비밀|trade\s*secret|proprietary\s+algorithm|ranking\s+formula)",
            re.IGNORECASE,
        ),
        "[MASKED:TECH_SECRET]",
        "내부 알고리즘 또는 영업비밀 후보입니다.",
    ),
    Rule(
        "customer_reference",
        "Customer Reference",
        "business_secret",
        "medium",
        re.compile(r"(?:고객사|발주처|거래처|납품처|customer|client)\s*[:=]?\s*[A-Za-z0-9가-힣()._-]{2,}", re.IGNORECASE),
        "[MASKED:CUSTOMER]",
        "고객사 또는 거래처 정보 후보입니다.",
    ),
    Rule(
        "contract_terms",
        "Contract Terms",
        "business_secret",
        "medium",
        re.compile(r"(?:계약금액|단가|견적|마진율|SLA|위약금|납기|contract\s+price|margin)", re.IGNORECASE),
        "[MASKED:CONTRACT]",
        "계약 조건 또는 상업 조건 후보입니다.",
    ),
    Rule(
        "architecture_detail",
        "Architecture Detail",
        "technical_secret",
        "medium",
        re.compile(r"(?:아키텍처|망\s*구성|방화벽|VPN|운영계|개발계|DB\s*스키마|배포\s*토폴로지|architecture|topology)", re.IGNORECASE),
        "[MASKED:ARCHITECTURE]",
        "시스템 구조 또는 운영 정보 후보입니다.",
    ),
    Rule(
        "unreleased_product",
        "Unreleased Product",
        "technical_secret",
        "medium",
        re.compile(r"(?:미출시|출시\s*전|로드맵|제품\s*설계|시제품|prototype|roadmap|unreleased)", re.IGNORECASE),
        "[MASKED:PRODUCT_INFO]",
        "미공개 제품 또는 설계 정보 후보입니다.",
    ),
]


ALL_RULES = SECRET_RULES + TECH_RULES


HIGH_ENTROPY_RULE = Rule(
    "high_entropy_token",
    "High Entropy Token",
    "secret",
    "medium",
    re.compile(r"\b[A-Za-z0-9_\-+/=]{24,}\b"),
    "[MASKED:TOKEN]",
    "랜덤성이 높은 토큰 후보입니다.",
)


class LeakScanner:
    def __init__(
        self,
        llm_client: LocalGemmaClient | None = None,
        custom_rules: list[Rule] | None = None,
    ) -> None:
        self.llm_client = llm_client
        self.custom_rules = custom_rules or []
        self.rules = ALL_RULES + self.custom_rules

    def scan(self, content: str, filename: str = "pasted-text", use_llm: bool = False) -> ScanResult:
        findings = self._find_rules(content)
        findings.extend(self._find_high_entropy(content))
        findings = self._deduplicate(findings)

        llm_assessment = None
        if use_llm and self.llm_client:
            llm_assessment = self.llm_client.assess(content)

        risk_score = self._score(findings, llm_assessment)
        risk_level = self._risk_level(risk_score)
        masked_text = self._mask(content, findings)
        summary = self._summarize(findings, risk_score, risk_level)

        return ScanResult(
            scan_id=str(uuid.uuid4()),
            filename=filename,
            created_at=datetime.now(timezone.utc).isoformat(),
            content_sha256=hashlib.sha256(content.encode("utf-8", errors="ignore")).hexdigest(),
            risk_level=risk_level,
            risk_score=risk_score,
            findings=findings,
            masked_text=masked_text,
            summary=summary,
            llm_assessment=llm_assessment,
        )

    def _find_rules(self, content: str) -> list[Finding]:
        findings: list[Finding] = []
        for rule in self.rules:
            for match in rule.pattern.finditer(content):
                start, end = self._secret_value_span(rule, match)
                findings.append(self._finding_from_span(rule, content, start, end))
        return findings

    def _find_high_entropy(self, content: str) -> list[Finding]:
        findings: list[Finding] = []
        pattern = HIGH_ENTROPY_RULE.pattern
        for match in pattern.finditer(content):
            token = match.group(0)
            if self._entropy(token) >= 4.2 and not token.lower().startswith(("http", "https")):
                findings.append(self._finding_from_span(HIGH_ENTROPY_RULE, content, match.start(), match.end()))
        return findings

    @staticmethod
    def _secret_value_span(rule: Rule, match: re.Match[str]) -> tuple[int, int]:
        if rule.rule_id == "password_assignment" and match.lastindex:
            return match.start(1), match.end(1)
        return match.start(), match.end()

    def _finding_from_span(self, rule: Rule, content: str, start: int, end: int) -> Finding:
        line, column = self._line_column(content, start)
        return Finding(
            finding_id=str(uuid.uuid4()),
            rule_id=rule.rule_id,
            label=rule.label,
            category=rule.category,
            severity=rule.severity,
            start=start,
            end=end,
            line=line,
            column=column,
            match_preview=self._preview(content[start:end]),
            snippet=self._snippet(content, start, end),
            description=rule.description,
        )

    @staticmethod
    def _line_column(content: str, offset: int) -> tuple[int, int]:
        line = content.count("\n", 0, offset) + 1
        last_newline = content.rfind("\n", 0, offset)
        column = offset + 1 if last_newline == -1 else offset - last_newline
        return line, column

    @staticmethod
    def _preview(value: str) -> str:
        if len(value) <= 10:
            return value
        return value[:4] + "..." + value[-4:]

    @staticmethod
    def _snippet(content: str, start: int, end: int) -> str:
        left = max(0, start - 48)
        right = min(len(content), end + 48)
        snippet = content[left:right].replace("\n", "\\n")
        if left > 0:
            snippet = "..." + snippet
        if right < len(content):
            snippet += "..."
        return snippet

    @staticmethod
    def _entropy(value: str) -> float:
        if not value:
            return 0.0
        entropy = 0.0
        for char in set(value):
            p = value.count(char) / len(value)
            entropy -= p * math.log2(p)
        return entropy

    @staticmethod
    def _deduplicate(findings: list[Finding]) -> list[Finding]:
        severity_rank = {"low": 1, "medium": 2, "high": 3}
        ordered = sorted(findings, key=lambda f: (f.start, -(f.end - f.start), -severity_rank.get(f.severity, 1)))
        selected: list[Finding] = []
        for finding in ordered:
            overlaps = [item for item in selected if not (finding.end <= item.start or finding.start >= item.end)]
            if not overlaps:
                selected.append(finding)
                continue
            best = max(overlaps + [finding], key=lambda f: (severity_rank.get(f.severity, 1), f.end - f.start))
            for item in overlaps:
                if item is not best and item in selected:
                    selected.remove(item)
            if best is finding and finding not in selected:
                selected.append(finding)
        return sorted(selected, key=lambda f: (f.start, f.end))

    @staticmethod
    def _score(findings: list[Finding], llm_assessment: LlmAssessment | None) -> int:
        points = {"high": 35, "medium": 18, "low": 8}
        score = sum(points.get(finding.severity, 8) for finding in findings)
        if any(finding.category == "secret" and finding.severity == "high" for finding in findings):
            score += 25
        if llm_assessment:
            score += {"high": 30, "medium": 15, "low": 0}.get(llm_assessment.risk_level, 0)
        return min(100, score)

    @staticmethod
    def _risk_level(score: int) -> str:
        if score >= 70:
            return "high"
        if score >= 35:
            return "medium"
        return "low"

    def _mask(self, content: str, findings: list[Finding]) -> str:
        if not findings:
            return content
        token_by_rule = {rule.rule_id: rule.mask_token for rule in self.rules}
        token_by_rule[HIGH_ENTROPY_RULE.rule_id] = HIGH_ENTROPY_RULE.mask_token
        masked = content
        for finding in sorted(findings, key=lambda item: item.start, reverse=True):
            token = token_by_rule.get(finding.rule_id, "[MASKED]")
            masked = masked[: finding.start] + token + masked[finding.end :]
        return masked

    @staticmethod
    def _summarize(findings: list[Finding], risk_score: int, risk_level: str) -> dict:
        by_category: dict[str, int] = {}
        by_severity: dict[str, int] = {}
        for finding in findings:
            by_category[finding.category] = by_category.get(finding.category, 0) + 1
            by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
        return {
            "risk_level": risk_level,
            "risk_score": risk_score,
            "finding_count": len(findings),
            "by_category": by_category,
            "by_severity": by_severity,
        }


def load_custom_rules(policy_path: Path) -> list[Rule]:
    if not policy_path.is_file():
        return []

    try:
        payload = json.loads(policy_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []

    rules: list[Rule] = []
    for item in payload.get("rules", []):
        rule = _rule_from_payload(item)
        if rule:
            rules.append(rule)

    for item in payload.get("keyword_sets", []):
        rule = _keyword_rule_from_payload(item)
        if rule:
            rules.append(rule)

    return rules


def _rule_from_payload(item: object) -> Rule | None:
    if not isinstance(item, dict):
        return None
    try:
        return Rule(
            rule_id=_safe_id(str(item["rule_id"])),
            label=str(item.get("label") or item["rule_id"]),
            category=str(item.get("category") or "custom"),
            severity=_severity(str(item.get("severity", "medium"))),
            pattern=re.compile(str(item["pattern"]), re.IGNORECASE),
            mask_token=str(item.get("mask_token") or "[MASKED:CUSTOM]"),
            description=str(item.get("description") or "Custom policy rule."),
        )
    except (KeyError, re.error, TypeError, ValueError):
        return None


def _keyword_rule_from_payload(item: object) -> Rule | None:
    if not isinstance(item, dict):
        return None
    keywords = item.get("keywords", [])
    if not isinstance(keywords, list):
        return None
    values = [str(keyword).strip() for keyword in keywords if str(keyword).strip()]
    if not values:
        return None
    pattern = r"(?:" + "|".join(re.escape(value) for value in values) + r")"
    return _rule_from_payload({**item, "pattern": pattern})


def _severity(value: str) -> str:
    normalized = value.strip().lower()
    if normalized not in {"low", "medium", "high"}:
        return "medium"
    return normalized


def _safe_id(value: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9_-]+", "_", value.strip())
    return safe or "custom_rule"
