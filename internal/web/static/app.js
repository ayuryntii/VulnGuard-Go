const state = {
  scans: [],
  activeScan: null,
};

const els = {
  navItems: document.querySelectorAll(".nav-item"),
  views: document.querySelectorAll(".view"),
  pageTitle: document.getElementById("page-title"),
  pageSubtitle: document.getElementById("page-subtitle"),
  scanSelector: document.getElementById("scan-selector"),
  btnExportSarif: document.getElementById("btn-export-sarif"),
  btnExportJson: document.getElementById("btn-export-json"),
  btnDemoScan: document.getElementById("btn-demo-scan"),
  toast: document.getElementById("toast-banner"),
};

const viewMeta = {
  overview: ["[01] SECURITY POSTURE OVERVIEW", "> Real-time SAST, CVE Dependency, Web DAST & JWT Security Governance", "./secscan --hud --posture=live"],
  scanner: ["[02] NEW SECURITY AUDIT", "> Run concurrent static, dependency, web posture, or JWT scans", "./secscan scan --workers=auto --mode=hybrid"],
  findings: ["[03] VULNERABILITY MATRIX & SARIF", "> Inspect detected vulnerabilities, evidence, and remediation guidance", "./secscan dump --format=sarif-2.1.0 --filter=all"],
  integrations: ["[04] CIREBON-CYBERGOV & NEXCORE-SOC BRIDGE", "> HMAC-SHA256 signed webhooks and ingestion payload inspector", "./secscan bridge --target=cirebon-cybergov --hmac=sha256"],
};

function switchView(name) {
  els.navItems.forEach((b) => b.classList.toggle("active", b.dataset.view === name));
  els.views.forEach((v) => v.classList.toggle("active", v.id === `view-${name}`));
  const [title, sub, cmd] = viewMeta[name] || viewMeta.overview;
  els.pageTitle.textContent = title;
  els.pageSubtitle.textContent = sub;
  const cmdEl = document.getElementById("cmd-prompt-line");
  if (cmdEl) cmdEl.textContent = cmd;
}

els.navItems.forEach((btn) => {
  btn.addEventListener("click", () => switchView(btn.dataset.view));
});

function showToast(msg, isError = false) {
  els.toast.textContent = msg;
  els.toast.classList.remove("hidden", "error");
  if (isError) els.toast.classList.add("error");
  setTimeout(() => els.toast.classList.add("hidden"), 5000);
}

async function fetchScans() {
  const res = await fetch("/api/scans");
  const data = await res.json();
  state.scans = data.scans || [];
  renderScanSelector();
  renderHistoryTable();
  if (!state.activeScan && state.scans.length > 0) {
    setActiveScan(state.scans[0]);
  } else if (state.activeScan) {
    const updated = state.scans.find((s) => s.scan_id === state.activeScan.scan_id);
    if (updated) setActiveScan(updated);
  }
}

function renderScanSelector() {
  els.scanSelector.innerHTML = "";
  if (state.scans.length === 0) {
    els.scanSelector.innerHTML = `<option value="">No scans yet</option>`;
    return;
  }
  state.scans.forEach((s) => {
    const opt = document.createElement("option");
    opt.value = s.scan_id;
    opt.textContent = `${s.scan_id} — ${s.project_name} (${s.summary.grade})`;
    if (state.activeScan && s.scan_id === state.activeScan.scan_id) opt.selected = true;
    els.scanSelector.appendChild(opt);
  });
}

els.scanSelector.addEventListener("change", (e) => {
  const found = state.scans.find((s) => s.scan_id === e.target.value);
  if (found) setActiveScan(found);
});

function setActiveScan(scan) {
  state.activeScan = scan;
  els.btnExportSarif.disabled = !scan;
  els.btnExportJson.disabled = !scan;
  renderScanSelector();
  renderOverview(scan);
  renderFindings();
}

function renderOverview(scan) {
  if (!scan) return;
  const s = scan.summary;
  const sev = s.by_severity || {};

  const gradeEl = document.getElementById("kpi-grade");
  gradeEl.textContent = s.grade;
  gradeEl.className = `grade-badge grade-${s.grade}`;

  document.getElementById("kpi-risk-score").textContent = `${s.risk_score} / 100`;
  document.getElementById("kpi-crit-high").textContent = (sev.CRITICAL || 0) + (sev.HIGH || 0);
  document.getElementById("kpi-crit-detail").textContent = `${sev.CRITICAL || 0} Critical • ${sev.HIGH || 0} High`;
  document.getElementById("kpi-med-low").textContent = (sev.MEDIUM || 0) + (sev.LOW || 0);
  document.getElementById("kpi-med-detail").textContent = `${sev.MEDIUM || 0} Medium • ${sev.LOW || 0} Low`;
  document.getElementById("kpi-checks").textContent = `${s.checks_run} Checks`;
  document.getElementById("kpi-files-time").textContent = `${s.files_scanned} files • ${s.duration_ms} ms`;
  document.getElementById("active-scan-id").textContent = `${scan.scan_id} (${scan.mode.toUpperCase()})`;

  const total = Math.max(s.total_findings, 1);
  const sevOrder = [
    ["CRITICAL", "#ff2a55"],
    ["HIGH", "#ff7a00"],
    ["MEDIUM", "#ffd000"],
    ["LOW", "#00e5ff"],
    ["INFO", "#68a883"],
  ];
  document.getElementById("severity-bars").innerHTML = sevOrder
    .map(([name, color]) => {
      const count = sev[name] || 0;
      const pct = Math.round((count / total) * 100);
      return `
        <div class="bar-row">
          <span>${name}</span>
          <div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${color}"></div></div>
          <span class="mono">${count}</span>
        </div>`;
    })
    .join("");

  const mods = s.by_module || {};
  const modList = [
    ["sast", "SAST & Secrets"],
    ["deps", "CVE Dependencies"],
    ["dast", "Web Posture"],
    ["jwt", "JWT Audit"],
  ];
  document.getElementById("module-breakdown").innerHTML = modList
    .map(
      ([k, label]) => `
      <div class="mod-tile">
        <div class="mod-name">${label}</div>
        <div class="mod-count">${mods[k] || 0}</div>
      </div>`
    )
    .join("");
}

function renderHistoryTable() {
  const tbody = document.getElementById("history-tbody");
  if (state.scans.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">No scans recorded yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = state.scans
    .map(
      (s) => `
      <tr data-id="${escapeHtml(s.scan_id)}">
        <td class="mono">${escapeHtml(s.scan_id)}</td>
        <td>${escapeHtml(s.project_name)}</td>
        <td><span class="badge-pill">${escapeHtml(s.mode.toUpperCase())}</span></td>
        <td><strong class="grade-${s.summary.grade}" style="padding:2px 8px;border-radius:4px;">${escapeHtml(s.summary.grade)}</strong></td>
        <td class="mono">${s.summary.risk_score}/100</td>
        <td class="mono">${s.summary.total_findings}</td>
        <td class="mono">${s.summary.duration_ms} ms</td>
      </tr>`
    )
    .join("");

  tbody.querySelectorAll("tr[data-id]").forEach((row) => {
    row.addEventListener("click", () => {
      const found = state.scans.find((x) => x.scan_id === row.dataset.id);
      if (found) {
        setActiveScan(found);
        switchView("findings");
      }
    });
  });
}

function renderFindings() {
  const tbody = document.getElementById("findings-tbody");
  if (!state.activeScan) {
    tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">Select or run a scan to view findings.</td></tr>`;
    return;
  }

  const q = document.getElementById("filter-search").value.toLowerCase();
  const sev = document.getElementById("filter-severity").value;
  const mod = document.getElementById("filter-module").value;

  const filtered = (state.activeScan.findings || []).filter((f) => {
    if (sev !== "ALL" && f.severity !== sev) return false;
    if (mod !== "ALL" && f.module !== mod) return false;
    if (q) {
      const hay = `${f.rule_id} ${f.title} ${f.file || ""} ${f.cwe || ""} ${f.cve || ""} ${f.owasp || ""}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  if (filtered.length === 0) {
    tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">No findings match the current filter.</td></tr>`;
    return;
  }

  tbody.innerHTML = filtered
    .map((f) => {
      const loc = f.file ? `${f.file}${f.line ? ":" + f.line : ""}` : f.target;
      return `
        <tr data-fid="${escapeHtml(f.id)}">
          <td><span class="sev-pill sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span></td>
          <td class="mono">${escapeHtml(f.cve || f.rule_id)}</td>
          <td><span class="badge-pill">${escapeHtml(f.module.toUpperCase())}</span></td>
          <td>${escapeHtml(f.title)}</td>
          <td class="mono">${escapeHtml(loc)}</td>
          <td class="small muted">${escapeHtml(f.cwe || "-")}</td>
        </tr>`;
    })
    .join("");

  tbody.querySelectorAll("tr[data-fid]").forEach((row) => {
    row.addEventListener("click", () => {
      const f = filtered.find((item) => item.id === row.dataset.fid);
      if (f) showFindingDetail(f);
    });
  });
}

function showFindingDetail(f) {
  const card = document.getElementById("finding-detail");
  card.classList.remove("hidden");
  document.getElementById("detail-title").textContent = `[${f.severity}] ${f.title}`;
  document.getElementById("detail-body").innerHTML = `
    <div class="detail-box"><div class="detail-label">Rule / Identifier</div><div class="mono">${escapeHtml(f.rule_id)} ${f.cve ? "• " + escapeHtml(f.cve) : ""}</div></div>
    <div class="detail-box"><div class="detail-label">OWASP / CWE Mapping</div><div>${escapeHtml(f.owasp || "-")} (${escapeHtml(f.cwe || "-")})</div></div>
    <div class="detail-box full"><div class="detail-label">Description</div><div>${escapeHtml(f.description)}</div></div>
    <div class="detail-box full"><div class="detail-label">Evidence</div><code class="mono">${escapeHtml(f.evidence || "-")}</code></div>
    <div class="detail-box full"><div class="detail-label">Recommended Remediation</div><div>${escapeHtml(f.remediation)}</div></div>
  `;
  card.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

document.getElementById("btn-close-detail").addEventListener("click", () => {
  document.getElementById("finding-detail").classList.add("hidden");
});

["filter-search", "filter-severity", "filter-module"].forEach((id) => {
  document.getElementById(id).addEventListener("input", renderFindings);
  document.getElementById(id).addEventListener("change", renderFindings);
});

// Dynamic form visibility by scan mode
document.getElementById("scan_mode").addEventListener("change", (e) => {
  const m = e.target.value;
  document.getElementById("group-repo").classList.toggle("hidden", m !== "repo" && m !== "full");
  document.getElementById("group-url").classList.toggle("hidden", m !== "web" && m !== "full");
  document.getElementById("group-jwt").classList.toggle("hidden", m !== "jwt" && m !== "full");
});

document.getElementById("scan-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = document.getElementById("btn-start-scan");
  btn.disabled = true;
  btn.textContent = "Scanning...";
  try {
    const payload = {
      project_name: document.getElementById("project_name").value,
      mode: document.getElementById("scan_mode").value,
      repo_path: document.getElementById("repo_path").value,
      target_url: document.getElementById("target_url").value,
      jwt_token: document.getElementById("jwt_token").value,
      online_cve: document.getElementById("online_cve").checked,
      webhook_url: document.getElementById("webhook_url").value,
      webhook_type: document.getElementById("webhook_type").value,
      webhook_secret: document.getElementById("webhook_secret").value,
    };
    const res = await fetch("/api/scans", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Scan failed");

    await fetchScans();
    setActiveScan(data.report);
    await fetchDeliveries();
    showToast(`Scan ${data.report.scan_id} finished: ${data.report.summary.total_findings} findings (Grade ${data.report.summary.grade}).`);
    switchView("overview");
  } catch (err) {
    showToast(err.message, true);
  } finally {
    btn.disabled = false;
    btn.textContent = "Execute Security Scan";
  }
});

els.btnDemoScan.addEventListener("click", async () => {
  els.btnDemoScan.disabled = true;
  els.btnDemoScan.textContent = "Running Demo...";
  try {
    const res = await fetch("/api/demo-scan", { method: "POST" });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Demo scan failed");
    await fetchScans();
    setActiveScan(data.report);
    await fetchDeliveries();
    showToast(`Demo scan complete (${data.report.summary.total_findings} findings) & synced to mock Cirebon-CyberGov receiver.`);
    switchView("overview");
  } catch (err) {
    showToast(err.message, true);
  } finally {
    els.btnDemoScan.disabled = false;
    els.btnDemoScan.textContent = "> EXEC_DEMO_AUDIT";
  }
});

els.btnExportSarif.addEventListener("click", () => {
  if (!state.activeScan) return;
  window.location.href = `/api/scans/${state.activeScan.scan_id}/export?format=sarif`;
});
els.btnExportJson.addEventListener("click", () => {
  if (!state.activeScan) return;
  window.location.href = `/api/scans/${state.activeScan.scan_id}/export?format=json`;
});

document.getElementById("btn-refresh-scans").addEventListener("click", fetchScans);
document.getElementById("btn-refresh-wh").addEventListener("click", fetchDeliveries);

document.getElementById("webhook-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!state.activeScan) {
    showToast("Run or select a scan first before dispatching a webhook.", true);
    return;
  }
  let url = document.getElementById("wh-url").value.trim();
  if (url.startsWith("/")) {
    url = window.location.origin + url;
  }
  try {
    const res = await fetch("/api/webhooks/dispatch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        scan_id: state.activeScan.scan_id,
        url,
        type: document.getElementById("wh-target-type").value,
        secret: document.getElementById("wh-secret").value,
      }),
    });
    const d = await res.json();
    await fetchDeliveries();
    if (!d.success) throw new Error(d.error || "Webhook failed");
    showToast(`Webhook ${d.id} delivered (HTTP ${d.status_code}).`);
  } catch (err) {
    showToast(err.message, true);
  }
});

async function fetchDeliveries() {
  const res = await fetch("/api/webhooks/deliveries");
  const data = await res.json();
  const listEl = document.getElementById("wh-deliveries-list");
  const deliveries = data.deliveries || [];
  if (deliveries.length === 0) {
    listEl.innerHTML = `<div class="empty-state">No webhook deliveries yet.</div>`;
  } else {
    listEl.innerHTML = deliveries
      .map(
        (d) => `
        <div class="wh-item">
          <div><strong>${escapeHtml(d.target_type)}</strong> • <span class="mono">${escapeHtml(d.scan_id)}</span>
          <span class="sev-pill ${d.success ? "sev-LOW" : "sev-CRITICAL"}" style="float:right">${d.success ? "HTTP " + d.status_code : "FAILED"}</span></div>
          <div class="small muted mono" style="margin-top:4px;">${escapeHtml(d.url)}</div>
          ${d.error ? `<div class="small text-danger">${escapeHtml(d.error)}</div>` : ""}
        </div>`
      )
      .join("");
  }
  const received = data.received || [];
  const preview = document.getElementById("wh-payload-preview");
  preview.textContent = received.length > 0 ? JSON.stringify(received[0], null, 2) : "No payload received yet.";
}

function escapeHtml(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

// Matrix Digital Rain Background Effect
function initMatrixRain() {
  const canvas = document.getElementById("matrix-bg");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  const chars = "01アイウエオカキクケコサシスセソタチツテトナニヌネノABCDEF#$%&*";
  const fontSize = 14;
  let columns = 0;
  let drops = [];

  function resize() {
    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;
    columns = Math.floor(canvas.width / fontSize);
    drops = Array(columns).fill(1);
  }
  resize();
  window.addEventListener("resize", resize);

  setInterval(() => {
    ctx.fillStyle = "rgba(2, 6, 4, 0.08)";
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = "#00ff41";
    ctx.font = `${fontSize}px monospace`;
    for (let i = 0; i < drops.length; i++) {
      const ch = chars[Math.floor(Math.random() * chars.length)];
      ctx.fillText(ch, i * fontSize, drops[i] * fontSize);
      if (drops[i] * fontSize > canvas.height && Math.random() > 0.975) {
        drops[i] = 0;
      }
      drops[i]++;
    }
  }, 55);
}

// Initial bootstrap
initMatrixRain();
fetchScans();
fetchDeliveries();
