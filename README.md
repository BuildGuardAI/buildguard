# LeakGuard AI

폐쇄망에서 동작하는 개발 산출물 외부 공유 전 보안 검수 및 마스킹 MVP입니다.

## 목표

- 소스코드, 로그, 기술문서 텍스트 검사
- ZIP, DOCX, XLSX, PPTX, HWPX 문서 텍스트 추출
- API Key, 비밀번호, 토큰, DB URL, 이메일, 전화번호 등 민감정보 탐지
- 내부 알고리즘, 고객사명, 계약조건, 제품 설계 정보 등 기술기밀 후보 탐지
- 회사별 정책 룰 JSON 설정
- 위험도 자동 분류
- `[MASKED:유형]` 형태의 안전 공유본 생성
- 검사 이력, 통계, 상세 리포트 저장
- 마스킹본/JSON 리포트 다운로드
- 선택적 로컬 Gemma 연동

## 구조

```text
leakguard-ai/
  app/
    main.py          FastAPI 진입점 및 API
    scanner.py       탐지 규칙, 위험도 산정, 마스킹
    extractors.py    문서/압축 파일 텍스트 추출
    db.py            SQLite 저장소
    gemma.py         로컬 Gemma/Ollama 연동
    config.py        환경설정
    static/          웹 UI
  config/
    policy.json      현장별 탐지 정책
  tests/
    test_scanner.py
  requirements.txt
  .env.example
```

## 실행

외부 패키지 설치가 어려운 폐쇄망에서는 표준 라이브러리 서버로 바로 실행할 수 있습니다.

```powershell
cd leakguard-ai
python run.py --host 127.0.0.1 --port 8000
```

브라우저에서 `http://127.0.0.1:8000` 접속.

FastAPI 운영 형태로 띄우려면 의존성을 내부 wheelhouse 등으로 설치한 뒤 실행합니다.

```powershell
cd leakguard-ai
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

## 로컬 Gemma 연동

Ollama 등 내부망 추론 서버가 있을 때만 켭니다.

```powershell
ollama serve
ollama pull gemma3:4b

$env:LEAKGUARD_LLM_ENABLED="true"
$env:LEAKGUARD_GEMMA_ENDPOINT="http://127.0.0.1:11434"
$env:LEAKGUARD_GEMMA_MODEL="gemma3:4b"
python run.py --host 127.0.0.1 --port 8000
```

기본값은 LLM 비활성화입니다. LLM 서버가 없어도 규칙 탐지, 문서 추출, 마스킹은 동작합니다.

## API

- `GET /health`
- `POST /api/scan-text`
- `POST /api/scan-file`
- `POST /api/scan-upload`
- `GET /api/history`
- `GET /api/stats`
- `GET /api/reports/{scan_id}`
- `GET /api/reports/{scan_id}/masked`
- `GET /api/reports/{scan_id}/json`

## 정책 룰

현장별 키워드와 정규식을 [config/policy.json](config/policy.json)에 추가합니다.

```json
{
  "keyword_sets": [
    {
      "rule_id": "customer_names",
      "label": "Customer Name",
      "category": "business_secret",
      "severity": "medium",
      "keywords": ["ExampleCustomer"],
      "mask_token": "[MASKED:CUSTOMER]",
      "description": "Customer keyword from local policy."
    }
  ]
}
```

## 현재 범위

이 버전은 폐쇄망 MVP입니다. 외부 패키지 없이 실행할 수 있도록 표준 라이브러리 기반 문서 추출을 우선 제공합니다. PDF는 fallback 추출만 제공하므로 운영 품질이 필요하면 내부 wheelhouse로 `pypdf` 또는 `pdfminer.six`를 추가하는 것을 권장합니다.
