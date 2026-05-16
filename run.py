from __future__ import annotations

import argparse
import base64
import json
import mimetypes
import re
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

from app.config import settings
from app.db import ScanRepository
from app.extractors import extract_document
from app.gemma import LocalGemmaClient
from app.scanner import LeakScanner, load_custom_rules


ROOT = Path(__file__).parent.resolve()
STATIC_ROOT = ROOT / "app" / "static"


class LeakGuardHandler(BaseHTTPRequestHandler):
    repo = ScanRepository(settings.db_path)
    custom_rules = load_custom_rules(settings.policy_path)
    llm_client = LocalGemmaClient(settings)
    scanner = LeakScanner(llm_client, custom_rules=custom_rules)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/":
            self._send_file(STATIC_ROOT / "index.html")
            return

        if path.startswith("/static/"):
            rel = unquote(path.removeprefix("/static/"))
            self._send_static(rel)
            return

        if path == "/health":
            self._send_json(
                {
                    "status": "ok",
                    "app": settings.app_name,
                    "llm_enabled": settings.llm_enabled,
                    "server": "stdlib",
                    "custom_rule_count": len(self.custom_rules),
                    "gemma": self.llm_client.status(),
                }
            )
            return

        if path == "/api/history":
            params = parse_qs(parsed.query)
            limit = self._int_param(params.get("limit", ["50"])[0], default=50, minimum=1, maximum=200)
            self._send_json({"items": self.repo.history(limit=limit)})
            return

        if path == "/api/stats":
            self._send_json(self.repo.stats())
            return

        if path.startswith("/api/reports/"):
            parts = path.removeprefix("/api/reports/").split("/")
            scan_id = parts[0]
            output = parts[1] if len(parts) > 1 else ""
            report = self.repo.report(scan_id)
            if not report:
                self._send_json({"detail": "scan not found"}, status=HTTPStatus.NOT_FOUND)
                return
            if output == "masked":
                filename = self._safe_filename(report.get("filename", "masked")) + ".masked.txt"
                self._send_bytes(
                    str(report.get("masked_text", "")).encode("utf-8"),
                    "text/plain; charset=utf-8",
                    filename=filename,
                )
                return
            if output == "json":
                filename = self._safe_filename(report.get("filename", "report")) + ".report.json"
                self._send_bytes(
                    json.dumps(report, ensure_ascii=False, indent=2).encode("utf-8"),
                    "application/json; charset=utf-8",
                    filename=filename,
                )
                return
            self._send_json(report)
            return

        self._send_json({"detail": "not found"}, status=HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        try:
            payload = self._read_json()
            if parsed.path == "/api/scan-text":
                self._handle_scan_text(payload)
                return
            if parsed.path == "/api/scan-upload":
                self._handle_scan_upload(payload)
                return
            self._send_json({"detail": "not found"}, status=HTTPStatus.NOT_FOUND)
        except json.JSONDecodeError:
            self._send_json({"detail": "invalid json"}, status=HTTPStatus.BAD_REQUEST)
        except ValueError as exc:
            self._send_json({"detail": str(exc)}, status=HTTPStatus.BAD_REQUEST)

    def _handle_scan_text(self, payload: dict) -> None:
        content = str(payload.get("content", ""))
        if not content:
            self._send_json({"detail": "content is required"}, status=HTTPStatus.BAD_REQUEST)
            return
        if len(content.encode("utf-8", errors="ignore")) > settings.max_upload_bytes:
            self._send_json(
                {"detail": f"File size must be {settings.max_upload_mb}MB or less."},
                status=HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
            )
            return

        result = self.scanner.scan(
            content=content,
            filename=str(payload.get("filename") or "pasted-text"),
            use_llm=bool(payload.get("use_llm", False)),
        )
        self.repo.save(result)
        self._send_json(result.to_dict())

    def _handle_scan_upload(self, payload: dict) -> None:
        filename = str(payload.get("filename") or "uploaded-file")
        encoded = str(payload.get("content_base64") or "")
        if not encoded:
            self._send_json({"detail": "content_base64 is required"}, status=HTTPStatus.BAD_REQUEST)
            return
        try:
            raw = base64.b64decode(encoded, validate=True)
        except ValueError as exc:
            raise ValueError("invalid base64 upload") from exc

        if len(raw) > settings.max_upload_bytes:
            self._send_json(
                {"detail": f"File size must be {settings.max_upload_mb}MB or less."},
                status=HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
            )
            return

        document = extract_document(filename, raw, max_archive_members=settings.max_archive_members)
        if not document.text.strip():
            self._send_json({"detail": "extractable text not found"}, status=HTTPStatus.BAD_REQUEST)
            return

        result = self.scanner.scan(
            content=document.text,
            filename=filename,
            use_llm=bool(payload.get("use_llm", False)),
        )
        result.summary["extraction"] = {
            "file_count": document.file_count,
            "extracted_files": document.extracted_files[:50],
            "warnings": document.warnings,
        }
        self.repo.save(result)
        self._send_json(result.to_dict())

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def _send_static(self, relative_path: str) -> None:
        target = (STATIC_ROOT / relative_path).resolve()
        if not str(target).startswith(str(STATIC_ROOT.resolve())) or not target.is_file():
            self._send_json({"detail": "not found"}, status=HTTPStatus.NOT_FOUND)
            return
        self._send_file(target)

    def _send_file(self, path: Path) -> None:
        if not path.is_file():
            self._send_json({"detail": "not found"}, status=HTTPStatus.NOT_FOUND)
            return
        content_type = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
        if content_type.startswith("text/") or content_type in {"application/javascript", "application/json"}:
            content_type += "; charset=utf-8"
        body = path.read_bytes()
        self._send_bytes(body, content_type)

    def _send_bytes(self, body: bytes, content_type: str, filename: str | None = None) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, payload: dict, status: HTTPStatus = HTTPStatus.OK) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    @staticmethod
    def _int_param(value: str, default: int, minimum: int, maximum: int) -> int:
        try:
            parsed = int(value)
        except ValueError:
            return default
        return max(minimum, min(maximum, parsed))

    @staticmethod
    def _safe_filename(value: object) -> str:
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", str(value))
        return safe.strip("._") or "leakguard"

    def log_message(self, fmt: str, *args: object) -> None:
        print(f"{self.address_string()} - {fmt % args}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run LeakGuard AI without external dependencies.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()

    server = ThreadingHTTPServer((args.host, args.port), LeakGuardHandler)
    print(f"LeakGuard AI running at http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
