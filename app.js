let latestScanId = null;

function toast(message) {
  const el = document.getElementById("toast");
  el.textContent = message;
  el.classList.add("show");
  setTimeout(() => el.classList.remove("show"), 3200);
}
function setBusy(button, busy, label) {
  button.disabled = busy;
  if (busy) { button.dataset.original = button.innerHTML; button.textContent = label || "Scanning…"; }
  else if (button.dataset.original) button.innerHTML = button.dataset.original;
}
function riskClass(risk) {
  return ({HIGH:"high", REVIEW:"review", LOW:"low", UNKNOWN:"unknown"})[risk] || "unknown";
}
function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}
function renderResults(data) {
  latestScanId = data.id;
  const section = document.getElementById("results");
  section.classList.remove("hidden");
  document.getElementById("resultSubtitle").textContent = `${data.type} scan · ${data.target} · ${data.created_at}`;
  const details = (data.details || []).map(item => `
    <div class="detail-row">
      <div class="detail-name">${escapeHtml(item.name)}</div>
      <div class="detail-status">${escapeHtml(item.status)}</div>
      <div class="detail-copy">${escapeHtml(item.detail || "")}</div>
    </div>`).join("");
  document.getElementById("resultPanel").innerHTML = `
    <div class="result-summary">
      <div class="risk-large risk-${riskClass(data.risk)}">${escapeHtml(data.risk)}</div>
      <div><h3>${escapeHtml(data.summary)}</h3><p>${escapeHtml(data.notice || "")}</p></div>
    </div>${details}`;
  section.scrollIntoView({behavior:"smooth", block:"start"});
  loadHistory();
}
async function runSystemScan() {
  const btn = document.getElementById("systemBtn"); setBusy(btn, true, "Checking Windows…");
  try {
    const res = await fetch("/api/system-scan", {method:"POST"});
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "System scan failed.");
    renderResults(data);
  } catch (e) { toast(e.message); }
  finally { setBusy(btn, false); }
}
document.getElementById("fileInput").addEventListener("change", e => {
  const file = e.target.files[0];
  document.getElementById("fileLabel").textContent = file ? `${file.name} · ${(file.size/1024).toFixed(1)} KB` : "Choose a file to inspect";
});
document.getElementById("fileForm").addEventListener("submit", async e => {
  e.preventDefault();
  const file = document.getElementById("fileInput").files[0];
  if (!file) return toast("Choose a file first.");
  const btn = document.getElementById("fileBtn"); setBusy(btn, true, "Generating hash…");
  const body = new FormData(); body.append("file", file);
  try {
    const res = await fetch("/api/file-scan", {method:"POST", body});
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "File scan failed.");
    renderResults(data);
  } catch (e) { toast(e.message); }
  finally { setBusy(btn, false); }
});
document.getElementById("urlForm").addEventListener("submit", async e => {
  e.preventDefault();
  const btn = document.getElementById("urlBtn"); setBusy(btn, true, "Checking reputation…");
  try {
    const body = new FormData(e.target);
    const res = await fetch("/api/url-scan", {method:"POST", body});
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Website scan failed.");
    renderResults(data);
  } catch (e) { toast(e.message); }
  finally { setBusy(btn, false); }
});
document.getElementById("reportBtn").addEventListener("click", () => {
  if (latestScanId) window.location.href = `/report/${latestScanId}`;
});
async function loadHistory() {
  try {
    const res = await fetch("/api/history"); const rows = await res.json();
    const body = document.getElementById("historyBody");
    if (!rows.length) {
      body.innerHTML = '<tr><td colspan="4" class="empty-state">No scans yet. Run one of the three scanners to begin.</td></tr>';
      return;
    }
    body.innerHTML = rows.slice(0,12).map(row => `
      <tr><td><span class="type-dot"></span>${escapeHtml(row.scan_type)}</td>
      <td class="target-cell" title="${escapeHtml(row.target)}">${escapeHtml(row.target)}</td>
      <td><span class="risk-badge risk-${riskClass(row.risk)}">${escapeHtml(row.risk)}</span></td>
      <td>${escapeHtml(row.created_at)}</td></tr>`).join("");
  } catch (_) { /* Existing page content remains visible if history refresh fails. */ }
}
