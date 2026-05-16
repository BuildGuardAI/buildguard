from __future__ import annotations

import base64
import json
import re
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .config import settings
from .db import ScanRepository
from .extractors import extract_document
from .gemma import LocalGemmaClient
from .scanner import LeakScanner, load_custom_rules


class TextScanRequest(BaseModel):
    content: str = Field(min_length=1, max_length=1_000_000)
    filename: str = "pasted-text"
    use_llm: bool = False


class UploadScanRequest(BaseModel):
    filename: str = "uploaded-file"
    content_base64: str = Field(min_length=1)
    use_llm: bool = False


app = FastAPI(title=settings.app_name)
repo = ScanRepository(settings.db_path)
custom_rules = load_custom_rules(settings.policy_path)
llm_client = LocalGemmaClient(settings)
scanner = LeakScanner(llm_client, custom_rules=custom_rules)

static_dir = Path(__file__).parent / "static"
app.mount("/static", StaticFiles(directory=static_dir), name="static")


@app.get("/")
def index() -> FileResponse:
    return FileResponse(static_dir / "index.html")


@app.get("/health")
def health() -> dict:
    return {
        "status": "ok",
        "app": settings.app_name,
        "llm_enabled": settings.llm_enabled,
        "custom_rule_count": len(custom_rules),
        "gemma": llm_client.status(),
    }


@app.post("/api/scan-text")
def scan_text(request: TextScanRequest) -> dict:
    result = scanner.scan(
        content=request.content,
        filename=request.filename or "pasted-text",
        use_llm=request.use_llm,
    )
    repo.save(result)
    return result.to_dict()


@app.post("/api/scan-file")
async def scan_file(
    file: UploadFile = File(...),
    use_llm: bool = Form(False),
) -> dict:
    raw = await file.read()
    if len(raw) > settings.max_upload_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"파일 크기는 {settings.max_upload_mb}MB 이하만 허용됩니다.",
        )

    document = extract_document(
        file.filename or "uploaded-file",
        raw,
        max_archive_members=settings.max_archive_members,
    )
    if not document.text.strip():
        raise HTTPException(status_code=400, detail="extractable text not found")

    result = scanner.scan(
        content=document.text,
        filename=file.filename or "uploaded-file",
        use_llm=use_llm,
    )
    result.summary["extraction"] = {
        "file_count": document.file_count,
        "extracted_files": document.extracted_files[:50],
        "warnings": document.warnings,
    }
    repo.save(result)
    return result.to_dict()


@app.post("/api/scan-upload")
def scan_upload(request: UploadScanRequest) -> dict:
    try:
        raw = base64.b64decode(request.content_base64, validate=True)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="invalid base64 upload") from exc

    if len(raw) > settings.max_upload_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"파일 크기는 {settings.max_upload_mb}MB 이하만 허용됩니다.",
        )

    document = extract_document(
        request.filename,
        raw,
        max_archive_members=settings.max_archive_members,
    )
    if not document.text.strip():
        raise HTTPException(status_code=400, detail="extractable text not found")

    result = scanner.scan(
        content=document.text,
        filename=request.filename,
        use_llm=request.use_llm,
    )
    result.summary["extraction"] = {
        "file_count": document.file_count,
        "extracted_files": document.extracted_files[:50],
        "warnings": document.warnings,
    }
    repo.save(result)
    return result.to_dict()


@app.get("/api/history")
def history(limit: int = 50) -> dict:
    return {"items": repo.history(limit=min(max(limit, 1), 200))}


@app.get("/api/stats")
def stats() -> dict:
    return repo.stats()


@app.get("/api/reports/{scan_id}")
def report(scan_id: str) -> dict:
    data = repo.report(scan_id)
    if not data:
        raise HTTPException(status_code=404, detail="scan not found")
    return data


@app.get("/api/reports/{scan_id}/masked")
def report_masked(scan_id: str) -> Response:
    data = repo.report(scan_id)
    if not data:
        raise HTTPException(status_code=404, detail="scan not found")
    filename = _safe_filename(data.get("filename", "masked")) + ".masked.txt"
    return Response(
        content=str(data.get("masked_text", "")),
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/api/reports/{scan_id}/json")
def report_json(scan_id: str) -> Response:
    data = repo.report(scan_id)
    if not data:
        raise HTTPException(status_code=404, detail="scan not found")
    filename = _safe_filename(data.get("filename", "report")) + ".report.json"
    return Response(
        content=json.dumps(data, ensure_ascii=False, indent=2),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _safe_filename(value: object) -> str:
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", str(value))
    return safe.strip("._") or "leakguard"
