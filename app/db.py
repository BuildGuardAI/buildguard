from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from .scanner import ScanResult


class ScanRepository:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    filename TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    summary_json TEXT NOT NULL,
                    masked_text TEXT NOT NULL,
                    llm_json TEXT
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS findings (
                    finding_id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    label TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    line INTEGER NOT NULL,
                    column INTEGER NOT NULL,
                    match_preview TEXT NOT NULL,
                    snippet TEXT NOT NULL,
                    description TEXT NOT NULL,
                    FOREIGN KEY(scan_id) REFERENCES scans(scan_id)
                )
                """
            )

    def save(self, result: ScanResult) -> None:
        llm_json = None
        if result.llm_assessment:
            llm_json = json.dumps(result.llm_assessment.__dict__, ensure_ascii=False)

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO scans (
                    scan_id, filename, created_at, content_sha256, risk_level,
                    risk_score, summary_json, masked_text, llm_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    result.scan_id,
                    result.filename,
                    result.created_at,
                    result.content_sha256,
                    result.risk_level,
                    result.risk_score,
                    json.dumps(result.summary, ensure_ascii=False),
                    result.masked_text,
                    llm_json,
                ),
            )
            conn.executemany(
                """
                INSERT INTO findings (
                    finding_id, scan_id, rule_id, label, category, severity,
                    line, column, match_preview, snippet, description
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        finding.finding_id,
                        result.scan_id,
                        finding.rule_id,
                        finding.label,
                        finding.category,
                        finding.severity,
                        finding.line,
                        finding.column,
                        finding.match_preview,
                        finding.snippet,
                        finding.description,
                    )
                    for finding in result.findings
                ],
            )

    def history(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT scan_id, filename, created_at, risk_level, risk_score, summary_json
                FROM scans
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [self._scan_row_to_dict(row, include_masked=False) for row in rows]

    def report(self, scan_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            scan = conn.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
            if not scan:
                return None
            findings = conn.execute(
                """
                SELECT finding_id, rule_id, label, category, severity, line, column,
                       match_preview, snippet, description
                FROM findings
                WHERE scan_id = ?
                ORDER BY line, column
                """,
                (scan_id,),
            ).fetchall()

        data = self._scan_row_to_dict(scan, include_masked=True)
        data["findings"] = [dict(row) for row in findings]
        return data

    def stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) AS c FROM scans").fetchone()["c"]
            by_risk = conn.execute(
                "SELECT risk_level, COUNT(*) AS c FROM scans GROUP BY risk_level"
            ).fetchall()
            by_category = conn.execute(
                "SELECT category, COUNT(*) AS c FROM findings GROUP BY category"
            ).fetchall()
            recent_high = conn.execute(
                "SELECT COUNT(*) AS c FROM scans WHERE risk_level = 'high'"
            ).fetchone()["c"]

        return {
            "total_scans": total,
            "high_risk_scans": recent_high,
            "by_risk": {row["risk_level"]: row["c"] for row in by_risk},
            "by_category": {row["category"]: row["c"] for row in by_category},
        }

    @staticmethod
    def _scan_row_to_dict(row: sqlite3.Row, include_masked: bool) -> dict[str, Any]:
        data = dict(row)
        data["summary"] = json.loads(data.pop("summary_json"))
        llm_json = data.pop("llm_json", None)
        data["llm_assessment"] = json.loads(llm_json) if llm_json else None
        if not include_masked:
            data.pop("masked_text", None)
        return data
