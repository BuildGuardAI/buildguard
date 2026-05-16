const MAX_BATCH_FILES = 40;
const MAX_FILE_BYTES = 5 * 1024 * 1024;

const SAMPLE_CASES = {
  secretCode: {
    filename: "sample-secret-code.py",
    content: `import os

DATABASE_URL = "postgresql://demo_user:demo_password@10.10.12.34:5432/prod"
ACCESS_TOKEN = "demo_token_value_for_scan_only"
SERVICE_API_KEY = "demo_api_key_value_for_scan_only"

def publish_report():
    password = "demoPasswordForScannerOnly"
    return f"deploy with {password} and {SERVICE_API_KEY}"
`,
  },
  opsLog: {
    filename: "sample-ops-log.log",
    content: `2026-05-16 10:21:44 INFO user=devops@example.com action=export
2026-05-16 10:21:45 WARN vpn endpoint vpn-gateway.internal.local accessed from 192.168.10.25
2026-05-16 10:21:46 ERROR redis://cacheUser:cachePass2026@10.0.4.8:6379/0 connection retry
2026-05-16 10:21:47 INFO phone=010-2345-6789 owner=release-manager
2026-05-16 10:21:48 DEBUG local_path=C:\\build\\release\\customer-alpha\\artifact.zip
`,
  },
  techDoc: {
    filename: "sample-tech-doc.md",
    content: `# 외부 공유 검토 문서

고객사: AlphaCustomer
프로젝트: confidential PoC

본 문서는 내부 알고리즘 ranking formula를 설명한다.
핵심 로직은 고객 행동 점수, 계약 단가, SLA 위험도를 가중 평균해 산출한다.

아키텍처:
- 운영계 API는 prod-api.internal.local 을 통해 접근한다.
- DB 스키마와 배포 토폴로지는 방화벽 정책과 직접 연결되어 있다.
- 출시 전 제품 설계와 roadmap 일부가 포함되어 있다.
`,
  },
  safeDoc: {
    filename: "sample-safe-doc.md",
    content: `# 공개 공유용 개발 가이드

이 문서는 외부 파트너에게 공유 가능한 일반 개발 절차를 정리한다.

- 저장소 브랜치명은 feature 또는 fix 접두어를 사용한다.
- 코드 리뷰는 최소 1명 이상이 확인한다.
- 예시 값은 실제 계정, 실제 서버, 실제 고객 정보를 사용하지 않는다.
- 배포 전 테스트 결과를 문서에 첨부한다.
`,
  },
};

const state = {
  selectedFile: null,
  lastMaskedText: "",
  lastScanId: "",
  userChangedLlm: false,
};

const el = {
  fileInput: document.getElementById("fileInput"),
  folderInput: document.getElementById("folderInput"),
  sampleSelect: document.getElementById("sampleSelect"),
  sourceText: document.getElementById("sourceText"),
  llmToggle: document.getElementById("llmToggle"),
  scanButton: document.getElementById("scanButton"),
  copyMaskedButton: document.getElementById("copyMaskedButton"),
  downloadMaskedButton: document.getElementById("downloadMaskedButton"),
  downloadReportButton: document.getElementById("downloadReportButton"),
  dropZone: document.getElementById("dropZone"),
  chatStream: document.getElementById("chatStream"),
  healthStatus: document.getElementById("healthStatus"),
  resultCard: document.querySelector(".result-card"),
  totalScans: document.getElementById("totalScans"),
  highRiskScans: document.getElementById("highRiskScans"),
  riskLevel: document.getElementById("riskLevel"),
  scoreBar: document.getElementById("scoreBar"),
  findingSummary: document.getElementById("findingSummary"),
  extractionSummary: document.getElementById("extractionSummary"),
  llmSummary: document.getElementById("llmSummary"),
  findingsBody: document.getElementById("findingsBody"),
  maskedText: document.getElementById("maskedText"),
  historyList: document.getElementById("historyList"),
};

el.fileInput.addEventListener("change", async () => {
  const file = el.fileInput.files[0];
  state.selectedFile = file || null;
  el.sampleSelect.value = "";
  if (!file) return;
  await previewFile(file);
  addChatMessage("user", "파일 선택", file.name, ["검사 대기"]);
});

el.folderInput.addEventListener("change", async () => {
  const files = Array.from(el.folderInput.files || []).map((file) => ({
    file,
    path: file.webkitRelativePath || file.name,
  }));
  await scanBatchFiles(files, "폴더 선택");
});

el.dropZone.addEventListener("dragenter", (event) => {
  event.preventDefault();
  el.dropZone.classList.add("drag-active");
});

el.dropZone.addEventListener("dragover", (event) => {
  event.preventDefault();
  el.dropZone.classList.add("drag-active");
});

el.dropZone.addEventListener("dragleave", (event) => {
  if (!el.dropZone.contains(event.relatedTarget)) {
    el.dropZone.classList.remove("drag-active");
  }
});

el.dropZone.addEventListener("drop", async (event) => {
  event.preventDefault();
  el.dropZone.classList.remove("drag-active");
  const files = await collectDroppedFiles(event.dataTransfer);
  if (!files.length) {
    addChatMessage("assistant", "드롭 결과", "검사 가능한 파일을 찾지 못했습니다.", ["확인 필요"]);
    return;
  }
  await scanBatchFiles(files, "드래그 입력");
});

el.sampleSelect.addEventListener("change", async () => {
  const sample = SAMPLE_CASES[el.sampleSelect.value];
  if (!sample) return;
  const content = sample.content;
  state.selectedFile = null;
  el.fileInput.value = "";
  el.folderInput.value = "";
  addUserSubmissionMessage("예시 검사", content, [sample.filename, "자동 실행"]);
  el.sourceText.value = "";
  await runScan({ filename: sample.filename, content });
  el.sampleSelect.value = "";
});

el.llmToggle.addEventListener("change", () => {
  state.userChangedLlm = true;
});

el.scanButton.addEventListener("click", async () => {
  const rawContent = el.sourceText.value;
  if (!rawContent.trim() && !state.selectedFile) {
    alert("검사할 내용을 입력하거나 파일을 선택하세요.");
    return;
  }

  if (state.selectedFile) {
    const file = state.selectedFile;
    addUserSubmissionMessage("파일 검사", `${file.name}\n${formatBytes(file.size)}`, ["파일", "전송됨"]);
    el.sourceText.value = "";
    await runScan({ filename: file.name, content: "" });
    return;
  }

  addUserSubmissionMessage("내가 보낸 내용", rawContent.trimEnd(), ["전송됨"]);
  el.sourceText.value = "";
  await runScan({ filename: "pasted-text", content: rawContent });
});

el.copyMaskedButton?.addEventListener("click", async () => {
  if (!state.lastMaskedText) return;
  await navigator.clipboard.writeText(state.lastMaskedText);
  el.copyMaskedButton.textContent = "복사 완료";
  setTimeout(() => {
    el.copyMaskedButton.textContent = "마스킹본 복사";
  }, 1200);
});

el.downloadMaskedButton?.addEventListener("click", () => {
  if (!state.lastScanId) return;
  window.location.href = `/api/reports/${state.lastScanId}/masked`;
});

el.downloadReportButton?.addEventListener("click", () => {
  if (!state.lastScanId) return;
  window.location.href = `/api/reports/${state.lastScanId}/json`;
});

el.chatStream.addEventListener("click", async (event) => {
  const action = event.target?.dataset?.action;
  if (!action) return;
  if (action === "copy") {
    if (!state.lastMaskedText) return;
    await navigator.clipboard.writeText(state.lastMaskedText);
    event.target.textContent = "복사됨";
    setTimeout(() => {
      event.target.textContent = "마스킹본 복사";
    }, 1100);
  }
  if (action === "masked" && state.lastScanId) {
    window.location.href = `/api/reports/${state.lastScanId}/masked`;
  }
  if (action === "report" && state.lastScanId) {
    window.location.href = `/api/reports/${state.lastScanId}/json`;
  }
});

async function runScan({ filename, content }) {
  const fileToScan = state.selectedFile;
  setBusy(true);
  try {
    const result = fileToScan
      ? await scanFileObject({ file: fileToScan, path: fileToScan.name })
      : await scanText(content, filename);
    renderResult(result);
    addResultMessage(result);
    await refreshStats();
    await refreshHistory();
  } catch (error) {
    addChatMessage("assistant", "검사 오류", error.message || "검사 중 오류가 발생했습니다.", ["오류"]);
  } finally {
    if (fileToScan) {
      state.selectedFile = null;
      el.fileInput.value = "";
    }
    setBusy(false);
  }
}

async function scanBatchFiles(fileItems, sourceLabel) {
  const filtered = fileItems
    .filter(({ file }) => file && file.size > 0 && file.size <= MAX_FILE_BYTES)
    .slice(0, MAX_BATCH_FILES);

  if (!filtered.length) {
    addChatMessage("assistant", sourceLabel, "검사 가능한 파일이 없습니다.", ["0개"]);
    return;
  }

  state.selectedFile = null;
  el.fileInput.value = "";
  el.sampleSelect.value = "";
  setBusy(true);
  addChatMessage("user", sourceLabel, `${filtered.length}개 파일을 검사합니다.`, [
    el.llmToggle.checked ? "Gemma 사용" : "규칙 기반",
  ]);

  const results = [];
  const progressMessage = addChatMessage("assistant", "검사 진행", "0개 완료", ["진행 중"]);
  try {
    for (let index = 0; index < filtered.length; index += 1) {
      const item = filtered[index];
      updateChatMessage(progressMessage, `${index + 1}/${filtered.length} · ${item.path}`);
      const result = await scanFileObject(item);
      results.push({ ...result, source_path: item.path });
    }
    const aggregate = aggregateResults(results);
    renderResult(aggregate);
    addBatchMessage(results, aggregate);
    await refreshStats();
    await refreshHistory();
  } catch (error) {
    addChatMessage("assistant", "폴더 검사 오류", error.message || "검사 중 오류가 발생했습니다.", ["오류"]);
  } finally {
    updateChatMessage(progressMessage, `${results.length}/${filtered.length}개 완료`);
    setBusy(false);
  }
}

async function scanText(content, filename = "pasted-text") {
  const res = await fetch("/api/scan-text", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      filename,
      content,
      use_llm: el.llmToggle.checked,
    }),
  });
  return readJson(res);
}

async function scanFileObject({ file, path }) {
  const contentBase64 = await fileToBase64(file);
  const res = await fetch("/api/scan-upload", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      filename: path || file.name || "uploaded-file",
      content_base64: contentBase64,
      use_llm: el.llmToggle.checked,
    }),
  });
  return readJson(res);
}

async function readJson(res) {
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.detail || `HTTP ${res.status}`);
  }
  return data;
}

function renderResult(result) {
  state.lastScanId = result.scan_id || state.lastScanId || "";
  state.lastMaskedText = result.masked_text || "";
}

function aggregateResults(results) {
  const riskRank = { low: 1, medium: 2, high: 3 };
  const highest = results.reduce((best, result) => {
    return riskRank[result.risk_level] > riskRank[best] ? result.risk_level : best;
  }, "low");
  const score = Math.max(...results.map((result) => result.risk_score || 0), 0);
  const findings = results.flatMap((result) =>
    (result.findings || []).map((finding) => ({
      ...finding,
      source_path: result.source_path || result.filename,
    })),
  );
  const maskedText = results
    .map((result) => `--- ${result.source_path || result.filename} ---\n${result.masked_text || ""}`)
    .join("\n\n");
  const lastScan = [...results].reverse().find((result) => result.scan_id);
  return {
    scan_id: lastScan?.scan_id || "",
    filename: "folder-batch",
    risk_level: highest,
    risk_score: score,
    findings,
    masked_text: maskedText,
    summary: { finding_count: findings.length },
    batch_count: results.length,
  };
}

function addResultMessage(result) {
  const llm = result.llm_assessment ? `Gemma ${result.llm_assessment.risk_level}` : "규칙 검사";
  const risk = riskMeta(result.risk_level);
  const message = addChatMessage("assistant", result.filename || "검사 결과", `${risk.label} · ${result.findings?.length || 0}개 항목 · ${result.risk_score}/100`, [
    risk.label,
    llm,
  ]);
  message.classList.add(`risk-message-${risk.level}`);
  appendResultDetails(message, result);
}

function addBatchMessage(results, aggregate) {
  const highCount = results.filter((result) => result.risk_level === "high").length;
  const mediumCount = results.filter((result) => result.risk_level === "medium").length;
  const message = addChatMessage(
    "assistant",
    "폴더 검사 완료",
    `${riskMeta(aggregate.risk_level).label} · ${results.length}개 파일 중 고위험 ${highCount}개, 보통 ${mediumCount}개, 전체 탐지 ${aggregate.findings.length}개`,
    [riskMeta(aggregate.risk_level).label, `${aggregate.risk_score}/100`],
  );
  message.classList.add(`risk-message-${riskMeta(aggregate.risk_level).level}`);
  appendResultDetails(message, aggregate);
}

function addChatMessage(role, title, body, tags = []) {
  const message = document.createElement("article");
  message.className = `chat-message ${role}`;
  const tagMarkup = tags.map((tag) => `<span>${escapeHtml(tag)}</span>`).join("");
  message.innerHTML = `
    <div class="avatar">${role === "user" ? "U" : "L"}</div>
    <div class="bubble">
      <strong>${escapeHtml(title)}</strong>
      <p>${escapeHtml(body)}</p>
      ${tagMarkup ? `<div class="message-tags">${tagMarkup}</div>` : ""}
    </div>
  `;
  el.chatStream.appendChild(message);
  el.chatStream.scrollTop = el.chatStream.scrollHeight;
  return message;
}

function addUserSubmissionMessage(title, content, tags = ["전송됨"]) {
  const preview =
    content.length > 1200 ? `${content.slice(0, 1200).trimEnd()}\n...` : content;
  const message = addChatMessage("user", title, "", tags);
  message.classList.add("submitted-message");

  const bubble = message.querySelector(".bubble");
  const paragraph = bubble?.querySelector("p");
  const tagList = bubble?.querySelector(".message-tags");
  if (!bubble) return message;
  if (paragraph) paragraph.remove();

  const previewBlock = document.createElement("pre");
  previewBlock.className = "user-preview";
  previewBlock.textContent = preview;
  bubble.insertBefore(previewBlock, tagList || null);
  el.chatStream.scrollTop = el.chatStream.scrollHeight;
  return message;
}

function appendResultDetails(message, result) {
  const bubble = message.querySelector(".bubble");
  if (!bubble) return;

  const findings = result.findings || [];
  const list = document.createElement("ul");
  list.className = "mini-findings";
  const visibleFindings = findings.slice(0, 5);
  for (const finding of visibleFindings) {
    const location = finding.source_path
      ? `${finding.source_path}:${finding.line}`
      : `${finding.line}:${finding.column}`;
    const item = document.createElement("li");
    item.textContent = `${location} · ${finding.label} · ${finding.match_preview}`;
    list.appendChild(item);
  }
  if (findings.length > visibleFindings.length) {
    const more = document.createElement("li");
    more.textContent = `외 ${findings.length - visibleFindings.length}개 더 탐지됨`;
    list.appendChild(more);
  }
  if (findings.length) bubble.appendChild(list);

  if (result.llm_assessment?.summary) {
    const llm = document.createElement("p");
    llm.className = "llm-note";
    llm.textContent = `Gemma 판단: ${result.llm_assessment.summary}`;
    bubble.appendChild(llm);
  }

  const actions = document.createElement("div");
  actions.className = "message-actions";
  actions.innerHTML = `
    <button type="button" data-action="copy">마스킹본 복사</button>
    ${state.lastScanId ? '<button type="button" data-action="masked">마스킹본 저장</button>' : ""}
    ${state.lastScanId ? '<button type="button" data-action="report">리포트 저장</button>' : ""}
  `;
  bubble.appendChild(actions);
}

function updateChatMessage(message, body) {
  const paragraph = message?.querySelector("p");
  if (paragraph) paragraph.textContent = body;
  el.chatStream.scrollTop = el.chatStream.scrollHeight;
}

async function previewFile(file) {
  if (isPreviewableText(file.name)) {
    el.sourceText.value = await file.text();
  } else {
    el.sourceText.value = `선택된 파일: ${file.name}\n\n검사 실행 시 서버에서 문서 텍스트를 추출합니다.`;
  }
}

async function collectDroppedFiles(dataTransfer) {
  const items = Array.from(dataTransfer.items || []);
  if (!items.length) {
    return Array.from(dataTransfer.files || []).map((file) => ({ file, path: file.name }));
  }

  const files = [];
  for (const item of items) {
    const entry = item.webkitGetAsEntry?.();
    if (entry) {
      files.push(...(await collectEntryFiles(entry)));
    } else if (item.kind === "file") {
      const file = item.getAsFile();
      if (file) files.push({ file, path: file.name });
    }
  }
  return files;
}

async function collectEntryFiles(entry, prefix = "") {
  if (entry.isFile) {
    const file = await fileFromEntry(entry);
    return [{ file, path: `${prefix}${entry.name}` }];
  }

  if (!entry.isDirectory) return [];

  const entries = await readAllDirectoryEntries(entry);
  const nested = [];
  for (const child of entries) {
    nested.push(...(await collectEntryFiles(child, `${prefix}${entry.name}/`)));
  }
  return nested;
}

function fileFromEntry(entry) {
  return new Promise((resolve, reject) => {
    entry.file(resolve, reject);
  });
}

function readAllDirectoryEntries(directoryEntry) {
  const reader = directoryEntry.createReader();
  const entries = [];
  return new Promise((resolve, reject) => {
    const readBatch = () => {
      reader.readEntries((batch) => {
        if (!batch.length) {
          resolve(entries);
          return;
        }
        entries.push(...batch);
        readBatch();
      }, reject);
    };
    readBatch();
  });
}

async function refreshHealth() {
  const health = await fetch("/health").then((res) => res.json());
  const ruleText = health.custom_rule_count ? ` · 정책 ${health.custom_rule_count}` : "";
  const gemma = health.gemma || {};
  if (health.llm_enabled && gemma.reachable && gemma.model_available) {
    el.healthStatus.textContent = `Gemma 활성${ruleText}`;
    if (!state.userChangedLlm) el.llmToggle.checked = true;
  } else if (gemma.reachable) {
    el.healthStatus.textContent = `Gemma 서버 감지${ruleText}`;
  } else {
    el.healthStatus.textContent = `규칙 기반 모드${ruleText}`;
  }
}

async function refreshStats() {
  if (!el.totalScans || !el.highRiskScans) return;
  const stats = await fetch("/api/stats").then((res) => res.json());
  el.totalScans.textContent = stats.total_scans || 0;
  el.highRiskScans.textContent = stats.high_risk_scans || 0;
}

async function refreshHistory() {
  if (!el.historyList) return;
  const data = await fetch("/api/history?limit=8").then((res) => res.json());
  const items = data.items || [];
  el.historyList.innerHTML = "";
  for (const item of items) {
    const li = document.createElement("li");
    li.innerHTML = `
      <strong>${escapeHtml(item.filename)}</strong>
      <span class="risk-${escapeHtml(item.risk_level)}">${escapeHtml(item.risk_level)} · ${item.risk_score}/100</span>
    `;
    el.historyList.appendChild(li);
  }
  if (!items.length) {
    el.historyList.innerHTML = "<li>검사 이력이 없습니다.</li>";
  }
}

function setBusy(isBusy) {
  el.scanButton.disabled = isBusy;
  el.sampleSelect.disabled = isBusy;
  el.folderInput.disabled = isBusy;
  el.scanButton.classList.toggle("is-busy", isBusy);
  el.scanButton.textContent = isBusy ? "검사 중" : "검사 실행";
}

function pulseResultCard() {
  if (!el.resultCard) return;
  el.resultCard.classList.remove("result-pulse");
  void el.resultCard.offsetWidth;
  el.resultCard.classList.add("result-pulse");
}

function isPreviewableText(filename) {
  return /\.(bat|cfg|conf|cs|css|csv|env|go|gradle|ini|java|js|json|kt|log|md|php|properties|ps1|py|rb|rs|sh|sql|ts|txt|xml|ya?ml)$/i.test(
    filename,
  );
}

async function fileToBase64(file) {
  const bytes = new Uint8Array(await file.arrayBuffer());
  let binary = "";
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    const chunk = bytes.subarray(offset, offset + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

function riskColor(risk) {
  if (risk === "high") return "#ba2d2d";
  if (risk === "medium") return "#aa6a16";
  return "#18794e";
}

function riskMeta(risk) {
  if (risk === "high") return { level: "high", label: "위험" };
  if (risk === "medium") return { level: "medium", label: "주의" };
  return { level: "low", label: "안전" };
}

function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  const index = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const value = bytes / 1024 ** index;
  return `${value.toFixed(value >= 10 || index === 0 ? 0 : 1)} ${units[index]}`;
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

addChatMessage("assistant", "LeakGuard AI", "텍스트, 파일, 폴더를 검사할 준비가 됐습니다.", ["Gemma"]);
refreshHealth().catch(() => {
  el.healthStatus.textContent = "상태 확인 실패";
});
refreshStats();
refreshHistory();
