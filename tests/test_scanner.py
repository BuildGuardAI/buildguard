import io
import zipfile

from app.extractors import extract_document
from app.scanner import LeakScanner, load_custom_rules


def test_secret_detection_and_masking():
    scanner = LeakScanner()
    content = "password = 'superSecret123!'\nemail: dev@example.com\n"

    result = scanner.scan(content, filename="sample.py")

    assert result.risk_level in {"medium", "high"}
    assert len(result.findings) >= 2
    assert "superSecret123!" not in result.masked_text
    assert "dev@example.com" not in result.masked_text
    assert "[MASKED:SECRET]" in result.masked_text


def test_trade_secret_detection():
    scanner = LeakScanner()
    content = "고객사: 테스트전자\n내부 알고리즘 ranking formula 상세 설명"

    result = scanner.scan(content, filename="design.md")

    labels = {finding.label for finding in result.findings}
    assert "Customer Reference" in labels
    assert "Internal Algorithm" in labels
    assert result.risk_score >= 35


def test_zip_text_extraction():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("src/app.py", "api_key = 'abcdef1234567890'\n")

    document = extract_document("sample.zip", buffer.getvalue())

    assert "api_key" in document.text
    assert "src/app.py" in document.extracted_files


def test_custom_policy_rules(tmp_path):
    policy = tmp_path / "policy.json"
    policy.write_text(
        """
        {
          "keyword_sets": [
            {
              "rule_id": "customer_alpha",
              "label": "Customer Alpha",
              "category": "business_secret",
              "severity": "medium",
              "keywords": ["AlphaCustomer"],
              "mask_token": "[MASKED:CUSTOMER]",
              "description": "Configured customer keyword."
            }
          ]
        }
        """,
        encoding="utf-8",
    )
    scanner = LeakScanner(custom_rules=load_custom_rules(policy))

    result = scanner.scan("AlphaCustomer architecture memo")

    assert any(finding.rule_id == "customer_alpha" for finding in result.findings)
    assert "AlphaCustomer" not in result.masked_text
