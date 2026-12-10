const $ = id => document.getElementById(id);
async function api(path, data, method = "POST") {
  const res = await fetch(path, { method, headers: { "Content-Type": "application/json" },
    body: data ? JSON.stringify(data) : undefined });
  return res.json();
}
document.querySelectorAll(".tab").forEach(t => t.onclick = () => {
  document.querySelectorAll(".tab").forEach(x => x.classList.remove("active"));
  document.querySelectorAll(".panel").forEach(p => p.classList.remove("show"));
  t.classList.add("active"); $(t.dataset.tab).classList.add("show");
});
function togglePw() { $("pwInput").type = $("pwInput").type === "password" ? "text" : "password"; }
async function checkPassword() {
  const pw = $("pwInput").value;
  if (!pw) return $("pwResult").innerHTML = "Type a password to check it.";
  const r = await api("/api/password", { password: pw });
  const color = { Weak: "var(--danger)", Medium: "var(--warn)", Strong: "var(--safe)" }[r.strength];
  $("pwResult").innerHTML = `<span class="badge ${r.strength}">${r.strength}</span>
    <div class="bar"><div style="width:${r.score / r.max * 100}%;background:${color}"></div></div>
    <ul>${Object.entries(r.checks).map(([k, v]) => `<li>${v ? "✅" : "❌"} ${k}</li>`).join("")}</ul>`;
  loadLogs();
}
async function checkUrl() {
  const url = $("urlInput").value;
  if (!url) return $("urlResult").innerHTML = "Paste a link to scan it.";
  const r = await api("/api/url", { url });
  $("urlResult").innerHTML = `<span class="badge ${r.verdict}">${r.verdict}</span>
    <ul>${r.flags.length ? r.flags.map(f => `<li>⚠️ ${f}</li>`).join("") : "<li>✅ No warning signs found</li>"}</ul>`;
  loadLogs();
}
async function doLogin() {
  const r = await api("/api/login", { username: $("user").value, password: $("pass").value });
  $("loginResult").innerHTML = `<span class="badge ${r.ok ? "ok" : "fail"}">${r.message}</span>`;
  loadLogs();
}
async function makeHash() {
  const text = $("hashInput").value;
  if (!text) return $("hashResult").innerHTML = "Type some text to hash it.";
  const r = await api("/api/hash", { text });
  $("hashResult").innerHTML = `<b>MD5</b><code>${r.md5}</code><b>SHA-256</b><code>${r.sha256}</code>`;
  loadLogs();
}
async function loadLogs() {
  const logs = await api("/api/logs", null, "GET");
  $("logList").innerHTML = logs.length
    ? logs.map(l => `<li class="${l.level}">[${l.time}] ${l.event}</li>`).join("")
    : `<li class="empty">No events yet. Use a tool to record one.</li>`;
}
async function clearLogs() { await api("/api/logs", null, "DELETE"); loadLogs(); }
loadLogs();
