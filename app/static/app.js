/* CVE 漏洞知识图谱 · GraphRAG 智能分析系统 —— 前端逻辑（原生 JS，无依赖） */
const S = { token: localStorage.getItem("cve_token") || "", user: localStorage.getItem("cve_user") || "",
            role: localStorage.getItem("cve_role") || "", caps: [], sessionId: null,
            lastAsk: null, view: "chat", users: [] };

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s === null || s === undefined ? "" : s)
  .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

async function api(path, opts = {}) {
  const o = Object.assign({ headers: {} }, opts);
  o.headers = Object.assign({ "Content-Type": "application/json" }, o.headers);
  if (S.token) o.headers["Authorization"] = "Bearer " + S.token;
  if (o.body && typeof o.body !== "string") o.body = JSON.stringify(o.body);
  const r = await fetch(path, o);
  const text = await r.text();
  let data; try { data = JSON.parse(text); } catch (e) { data = { detail: text }; }
  if (!r.ok) throw new Error(data.detail || ("HTTP " + r.status));
  return data;
}

/* ---------------- login ---------------- */
$("login-btn").onclick = async () => {
  $("login-error").textContent = "";
  try {
    const r = await api("/api/login", { method: "POST",
      body: { username: $("login-user").value.trim(), password: $("login-pass").value } });
    S.token = r.token; S.user = r.username; S.role = r.role; S.caps = r.caps || [];
    localStorage.setItem("cve_token", S.token);
    localStorage.setItem("cve_user", S.user);
    localStorage.setItem("cve_role", S.role);
    enterApp();
  } catch (e) { $("login-error").textContent = e.message; }
};
document.querySelectorAll(".chip").forEach(b => b.onclick = () => {
  $("login-user").value = b.dataset.u; $("login-pass").value = b.dataset.p;
});
$("login-pass").addEventListener("keydown", e => { if (e.key === "Enter") $("login-btn").click(); });

$("logout-btn").onclick = () => {
  localStorage.removeItem("cve_token"); localStorage.removeItem("cve_user"); localStorage.removeItem("cve_role");
  location.reload();
};

function enterApp() {
  $("login-view").classList.add("hidden");
  $("app").classList.remove("hidden");
  $("who-name").textContent = S.user;
  $("who-role").textContent = S.role;
  const has = c => S.caps.includes(c);
  $("nav-maintain").style.display = has("maintain") ? "" : "none";
  $("nav-admin").style.display = has("admin") ? "" : "none";
  $("role-hint").textContent = "角色权限：" + (S.caps.join(" / ") || "-");
  api("/api/meta").then(m => {
    $("model-line").textContent = "模型: " + m.llm_model;
    $("graph-pill").textContent = "图: " + m.graph;
    renderCaps(m.roles);
  }).catch(() => {});
  loadSessions();
  loadExamples();
  switchView("chat");
  loadStats();
}

/* ---------------- nav ---------------- */
document.querySelectorAll(".nav-item").forEach(a => a.onclick = () => switchView(a.dataset.view));
function switchView(v) {
  S.view = v;
  document.querySelectorAll(".nav-item").forEach(a => a.classList.toggle("active", a.dataset.view === v));
  ["chat", "search", "stats", "maintain", "admin"].forEach(x =>
    $("view-" + x).classList.toggle("hidden", x !== v));
  if (v === "stats") loadStats();
  if (v === "maintain") loadChangelog();
  if (v === "admin") loadUsers();
}
document.querySelectorAll(".ptab").forEach(b => b.onclick = () => {
  document.querySelectorAll(".ptab").forEach(x => x.classList.toggle("active", x === b));
  ["evidence", "graph", "process"].forEach(x =>
    $("ptab-" + x).classList.toggle("hidden", x !== b.dataset.ptab));
});

/* ---------------- examples ---------------- */
const EXAMPLES = ["CVE-2024-0193 的 CVSS 分数和严重等级？", "微软有多少个 CRITICAL 级别的漏洞？",
  "漏洞数量最多的前 10 个厂商是哪些？", "CWE-79 属于哪个父类 CWE？", "哪些产品受 CVE-2024-0193 影响？"];
function loadExamples() {
  $("chat-examples").innerHTML = EXAMPLES.map(e => `<span class="ex">${esc(e)}</span>`).join("");
  document.querySelectorAll("#chat-examples .ex").forEach(el => el.onclick = () => {
    $("question-input").value = el.textContent; askQuestion();
  });
}

/* ---------------- chat ---------------- */
$("new-session-btn").onclick = () => { S.sessionId = null; $("messages").innerHTML = ""; resetPanels(); loadSessions(); };
const qi = $("question-input");
qi.addEventListener("keydown", e => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); askQuestion(); } });
qi.addEventListener("input", () => { qi.style.height = "auto"; qi.style.height = Math.min(130, qi.scrollHeight) + "px"; });
$("ask-btn").onclick = askQuestion;

function bubbleUser(q) {
  const d = document.createElement("div"); d.className = "msg-user";
  d.innerHTML = `<div class="bubble">${esc(q)}</div>`;
  $("messages").appendChild(d); $("messages").scrollTop = 1e9;
}

function cite(s) {
  return esc(s).replace(/\[(CVE-\d{4}-\d+|CWE-\d+)\]/g, '<span class="cite">[$1]</span>');
}

/* 轻量 Markdown：加粗 **x**、表格、列表、标题、引用标注 */
function inlineFmt(s) {
  return s.replace(/\*\*(.+?)\*\*/g, "<b>$1</b>")
          .replace(/\[(CVE-\d{4}-\d+|CWE-\d+)\]/g, '<span class="cite">[$1]</span>');
}

function mdHtml(src) {
  const lines = esc(src || "").split("\n");
  let html = "", i = 0;
  while (i < lines.length) {
    const L = lines[i];
    if (/^\s*\|.+\|\s*$/.test(L)) {
      const buf = [];
      while (i < lines.length && /^\s*\|.+\|\s*$/.test(lines[i])) { buf.push(lines[i]); i++; }
      const rows = buf.filter(x => !/^\s*\|[\s:\-|]+\|\s*$/.test(x));
      let t = '<table class="table-mini" style="margin:6px 0">';
      rows.forEach((r, ri) => {
        const cells = r.trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map(c => c.trim());
        t += "<tr>" + cells.map(c => ri === 0 ? `<th>${c}</th>` : `<td>${inlineFmt(c)}</td>`).join("") + "</tr>";
      });
      html += t + "</table>";
      continue;
    }
    if (/^\s*[-*]\s+/.test(L)) {
      html += "<ul style='margin:4px 0 4px 18px'>";
      while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) {
        html += "<li>" + inlineFmt(lines[i].replace(/^\s*[-*]\s+/, "")) + "</li>"; i++;
      }
      html += "</ul>"; continue;
    }
    if (/^#{1,4}\s/.test(L)) {
      html += "<div style='font-weight:700;margin:6px 0'>" + inlineFmt(L.replace(/^#{1,4}\s/, "")) + "</div>";
      i++; continue;
    }
    if (!L.trim()) { html += "<div style='height:6px'></div>"; i++; continue; }
    html += "<div>" + inlineFmt(L) + "</div>"; i++;
  }
  return html;
}

function renderAssistant(d) {
  const el = document.createElement("div"); el.className = "msg-bot";
  const r = d.result || {};
  const ok = r.ok !== false;
  let html = `<div class="role">🧠 GraphRAG 回答</div><div class="answer">${mdHtml(d.answer || "")}</div>`;
  if (d.cypher) html += `<div class="cypher">${esc(d.cypher)}</div>`;
  html += `<div class="meta">
    <span class="badge ${ok ? "ok" : "err"}">${ok ? "图谱命中 " + (r.count || 0) + " 行" : "检索失败"}</span>
    <span class="badge">证据 ${(d.evidence || []).length} 条</span>
    <span class="badge">${d.elapsed_ms || 0} ms</span>
    ${(d.steps || []).map(s => `<span class="badge">${esc(s.name)}</span>`).join("")}
  </div>`;
  if (ok && r.columns && r.columns.length && r.rows && r.rows.length) {
    html += `<div class="table-wrap" style="margin-top:8px"><table class="table-mini"><thead><tr>` +
      r.columns.map(c => `<th>${esc(c)}</th>`).join("") + `</tr></thead><tbody>` +
      r.rows.slice(0, 8).map(row => "<tr>" + r.columns.map(c =>
        `<td>${esc(String(row[c] === null || row[c] === undefined ? "" : row[c]).slice(0, 120))}</td>`).join("") + "</tr>").join("") +
      `</tbody></table></div>`;
  }
  el.innerHTML = html;
  $("messages").appendChild(el); $("messages").scrollTop = 1e9;
}

function resetPanels() {
  S.lastAsk = null;
  $("ptab-evidence").innerHTML = '<div class="empty">提问后这里会显示可溯源的证据（CVE 原文 / 参考链接）。</div>';
  $("ptab-graph").innerHTML = '<div class="empty">提问后这里会显示关联子图。</div>';
  $("ptab-process").innerHTML = '<div class="empty">提问后这里会显示检索过程。</div>';
}

async function askQuestion() {
  const q = $("question-input").value.trim(); if (!q) return;
  $("question-input").value = ""; $("question-input").style.height = "auto";
  bubbleUser(q);
  const btn = $("ask-btn"); btn.disabled = true; btn.textContent = "…";
  try {
    const d = await api("/api/ask", { method: "POST", body: { question: q, session_id: S.sessionId } });
    S.sessionId = d.session_id; S.lastAsk = d;
    renderAssistant(d);
    renderEvidence(d); renderProcess(d); renderGraph(d);
    loadSessions();
  } catch (e) {
    const el = document.createElement("div"); el.className = "msg-bot";
    el.innerHTML = `<div class="role">错误</div><div class="answer">${esc(e.message)}</div>`;
    $("messages").appendChild(el);
  } finally { btn.disabled = false; btn.textContent = "发送"; }
}

function renderEvidence(d) {
  const ev = d.evidence || [];
  if (!ev.length) { $("ptab-evidence").innerHTML = '<div class="empty">本次检索未产生 CVE / CWE 证据。</div>'; return; }
  $("ptab-evidence").innerHTML = ev.map(e => `
    <div class="ev-card" onclick="window.open('${esc(e.url)}','_blank')">
      <div class="ev-head"><span>${esc(e.id)}</span>
        <span class="ev-kind ${e.kind === "cwe" ? "cwe" : ""}">${e.kind === "cwe" ? "CWE" : "CVE"}</span></div>
      <div class="ev-text">${esc(e.snippet || "")}</div>
      <div class="ev-url">${esc(e.url || "")}</div>
    </div>`).join("");
}

function renderProcess(d) {
  const st = d.steps || [];
  let html = st.map(s => `<div class="step"><b>${esc(s.name)}</b> <span style="color:#9aa4b3">· ${s.ms || 0}ms</span>
      <div class="detail">${esc(s.detail || "")}</div></div>`).join("");
  html += `<div class="step"><b>Cypher（生成的查询）</b><div class="detail">${esc(d.cypher || "")}</div></div>`;
  if (d.result && d.result.ok === false) html += `<div class="step" style="border-color:#e6a">错误：${esc(d.result.error || "")}</div>`;
  $("ptab-process").innerHTML = html;
}

/* ---------------- graph (force layout) ---------------- */
const GCOLOR = { Vulnerability: "#d64545", Weakness: "#7a4bd6", Product: "#0e8b8b",
                 Vendor: "#1f55d6", Reference: "#8894a6" };

function renderGraph(d) {
  const sg = d.subgraph || { nodes: [], links: [] };
  if (!sg.nodes.length) { $("ptab-graph").innerHTML = '<div class="empty">本次检索没有可展示的关联子图。</div>'; return; }
  const W = 320, H = 300;
  const nodes = sg.nodes.map((n, i) => ({ ...n, x: W / 2 + 90 * Math.cos(i * 2.4), y: H / 2 + 90 * Math.sin(i * 2.4), vx: 0, vy: 0 }));
  const idx = {}; nodes.forEach((n, i) => idx[n.id] = i);
  const links = sg.links.filter(l => idx[l.source] !== undefined && idx[l.target] !== undefined).map(l => ({ ...l, s: idx[l.source], t: idx[l.target] }));
  for (let it = 0; it < 260; it++) {
    for (let i = 0; i < nodes.length; i++) for (let j = i + 1; j < nodes.length; j++) {
      let a = nodes[i], b = nodes[j]; let dx = a.x - b.x, dy = a.y - b.y; let d = Math.hypot(dx, dy) || 0.01;
      let f = 1400 / (d * d); a.vx += dx / d * f; a.vy += dy / d * f; b.vx -= dx / d * f; b.vy -= dy / d * f;
    }
    links.forEach(l => {
      let a = nodes[l.s], b = nodes[l.t]; let dx = b.x - a.x, dy = b.y - a.y; let d = Math.hypot(dx, dy) || 0.01;
      let f = (d - 70) * 0.01; a.vx += dx / d * f; a.vy += dy / d * f; b.vx -= dx / d * f; b.vy -= dy / d * f;
    });
    nodes.forEach(n => { n.vx += (W / 2 - n.x) * 0.002; n.vy += (H / 2 - n.y) * 0.002;
      n.x += n.vx * 0.5; n.y += n.vy * 0.5; n.vx *= 0.6; n.vy *= 0.6; });
  }
  const short = s => s.length > 18 ? s.slice(0, 16) + "…" : s;
  let svg = `<svg class="graph-svg" viewBox="0 0 ${W} ${H}" xmlns="http://www.w3.org/2000/svg">`;
  links.forEach(l => { const a = nodes[l.s], b = nodes[l.t];
    svg += `<line x1="${a.x.toFixed(1)}" y1="${a.y.toFixed(1)}" x2="${b.x.toFixed(1)}" y2="${b.y.toFixed(1)}" stroke="#c7d2e6" stroke-width="1"/>`; });
  nodes.forEach(n => { const col = GCOLOR[n.label] || "#8894a6";
    svg += `<circle class="gnode" cx="${n.x.toFixed(1)}" cy="${n.y.toFixed(1)}" r="7" fill="${col}" opacity="0.9"><title>${esc(n.id)}</title></circle>`;
    svg += `<text x="${n.x.toFixed(1)}" y="${(n.y + 17).toFixed(1)}" font-size="8" text-anchor="middle" fill="#4a5a7a">${esc(short(n.id))}</text>`; });
  svg += `</svg>`;
  const legend = `<div class="graph-legend">` +
    Object.entries(GCOLOR).map(([k, v]) => `<span><i class="dot" style="background:${v}"></i>${k}</span>`).join("") +
    `</div><div style="font-size:11px;color:#9aa4b3;margin-top:4px">共 ${nodes.length} 个节点、${links.length} 条边（1-2 跳邻域）</div>`;
  $("ptab-graph").innerHTML = svg + legend;
}

/* ---------------- sessions ---------------- */
async function loadSessions() {
  try {
    const r = await api("/api/sessions");
    const list = r.sessions || [];
    $("session-list").innerHTML = list.map(s =>
      `<div class="session-item ${s.id === S.sessionId ? "active" : ""}" data-id="${s.id}">${esc(s.title || "新会话")}</div>`).join("")
      || '<div class="empty">还没有会话</div>';
    document.querySelectorAll(".session-item").forEach(el => el.onclick = () => openSession(el.dataset.id));
  } catch (e) { /* ignore */ }
}

async function openSession(sid) {
  S.sessionId = sid; loadSessions();
  const r = await api(`/api/sessions/${sid}/messages`);
  $("messages").innerHTML = ""; resetPanels();
  let last = null;
  (r.messages || []).forEach(m => {
    if (m.role === "user") bubbleUser(m.content);
    else if (m.role === "assistant") {
      const meta = m.meta || {};
      const d = { answer: m.content, cypher: meta.cypher, result: meta.result || {}, evidence: meta.evidence || [],
                  subgraph: meta.subgraph || { nodes: [], links: [] }, steps: meta.steps || [], elapsed_ms: 0 };
      renderAssistant(d); last = d;
    }
  });
  if (last) { renderEvidence(last); renderProcess(last); renderGraph(last); }
}

/* ---------------- stats ---------------- */
const SEVCOLOR = { CRITICAL: "#b02929", HIGH: "#e06c2b", MEDIUM: "#d9a400", LOW: "#4c9a5b", NONE: "#9aa4b3" };
async function loadStats() {
  try {
    const [ov, sev, ven, cwe] = await Promise.all([
      api("/api/stats/overview"), api("/api/stats/severity"),
      api("/api/stats/top-vendors"), api("/api/stats/top-cwes")]);
    const cards = [["漏洞 CVE", ov.vulnerabilities], ["厂商", ov.vendors], ["产品", ov.products],
      ["CWE 弱点", ov.weaknesses], ["参考链接", ov.references]];
    $("stat-cards").innerHTML = cards.map(c =>
      `<div class="stat-card"><div class="num">${Number(c[1] || 0).toLocaleString()}</div><div class="lbl">${c[0]}</div></div>`).join("");
    const sr = sev.rows || []; const max = Math.max(...sr.map(x => x.c), 1);
    $("sev-bars").innerHTML = sr.map(x => `<div class="bar-row"><div class="bar-lbl">${esc(x.severity || "?")}</div>
      <div class="bar-track"><div class="bar-fill" style="width:${(x.c / max * 100).toFixed(1)}%;background:${SEVCOLOR[x.severity] || "#8894a6"}"></div></div>
      <div class="bar-val">${Number(x.c).toLocaleString()}</div></div>`).join("")
      + `<div style="font-size:11px;color:#9aa4b3;margin-top:8px">关系边：AFFECTS ${ov.affects} · HAS_WEAKNESS ${ov.has_weakness} · HAS_REFERENCE ${ov.has_reference} · BELONGS_TO ${ov.belongs_to} · CHILD_OF ${ov.child_of}</div>`;
    $("top-vendors").innerHTML = (ven.rows || []).map((x, i) =>
      `<div class="list-row"><span class="rk">${i + 1}</span><span class="nm">${esc(x.vendor)}</span><span class="vv">${Number(x.cve_count).toLocaleString()}</span></div>`).join("");
    $("top-cwes").innerHTML = (cwe.rows || []).map((x, i) =>
      `<div class="list-row"><span class="rk">${i + 1}</span><span class="nm">${esc(x.cwe)} · ${esc((x.name || "").slice(0, 46))}</span><span class="vv">${Number(x.cve_count).toLocaleString()}</span></div>`).join("");
  } catch (e) { $("stat-cards").innerHTML = `<div class="msg err">${esc(e.message)}</div>`; }
}

/* ---------------- search ---------------- */
$("search-btn").onclick = doSearch;
$("search-input").addEventListener("keydown", e => { if (e.key === "Enter") doSearch(); });
async function doSearch() {
  const q = $("search-input").value.trim(); if (!q) return;
  $("search-results").innerHTML = ""; $("vuln-detail").innerHTML = "";
  try {
    const r = await api("/api/search?q=" + encodeURIComponent(q));
    const rows = r.results || [];
    if (!rows.length) { $("search-results").innerHTML = '<div class="empty">没有结果</div>'; return; }
    $("search-results").innerHTML = rows.map(x => {
      if (x.description !== undefined) return `<div class="sr-item" data-cve="${esc(x.id)}">${esc(x.id)} · <b>${esc(x.severity || "")}</b> ${esc(x.score || "")} · ${esc((x.description || "").slice(0, 90))}</div>`;
      if (x.name !== undefined && x.vendor === undefined) return `<div class="sr-item">${esc(x.id)} · ${esc(x.name)}</div>`;
      return `<div class="sr-item">${esc(x.id)} · ${esc(x.name || "")}</div>`;
    }).join("");
    document.querySelectorAll(".sr-item").forEach(el => el.onclick = () => { if (el.dataset.cve) loadVuln(el.dataset.cve); });
    if (rows[0].description !== undefined) loadVuln(rows[0].id);
  } catch (e) { $("search-results").innerHTML = `<div class="msg err">${esc(e.message)}</div>`; }
}

async function loadVuln(cid) {
  try {
    const d = await api("/api/vuln/" + encodeURIComponent(cid));
    const v = d.vulnerability;
    $("vuln-detail").innerHTML = `
      <div class="vd-title">${esc(v.id)} <span class="badge ${v.cvss_severity === "CRITICAL" ? "err" : ""}">${esc(v.cvss_severity || "")}</span></div>
      <div class="vd-desc">${esc(v.description || "")}</div>
      <div class="kv"><span>CVSS ${esc(v.cvss_score)}</span><span>${esc(v.cvss_vector || "")}</span>
        <span>发布 ${esc(v.published || "")}</span><span>状态 ${esc(v.vuln_status || "")}</span>
        <span>攻击向量 ${esc(v.attack_vector || "")}</span></div>
      <h4 style="font-size:13px;margin:10px 0 4px">CWE 弱点</h4>
      <div class="taglist">${(d.weaknesses || []).map(w => `<span class="badge">${esc(w.id)} ${esc(w.name || "")}</span>`).join("") || "无"}</div>
      <h4 style="font-size:13px;margin:10px 0 4px">受影响产品（前 12）</h4>
      <div class="taglist">${(d.products || []).map(p => `<span class="badge">${esc(p.product)}</span>`).join("") || "无"}</div>
      <h4 style="font-size:13px;margin:10px 0 4px">参考链接</h4>
      <div class="taglist">${(d.references || []).map(r => `<a href="${esc(r.url)}" target="_blank" rel="noreferrer">${esc(r.host || "link")}</a>`).join("") || "无"}</div>`;
  } catch (e) { $("vuln-detail").innerHTML = `<div class="msg err">${esc(e.message)}</div>`; }
}

/* ---------------- maintain ---------------- */
const DEMO_PAYLOAD = {
  id: "CVE-2025-99999", description: "Demo: a high severity vulnerability ingested via the knowledge maintenance API.",
  cvss_score: 9.1, cvss_severity: "CRITICAL", published: "2025-01-01", last_modified: "2025-01-01",
  vuln_status: "Analyzed", attack_vector: "NETWORK", cwes: ["CWE-79"],
  products: [{ vendor: "demo_vendor", product: "demo_product", version: "*" }]
};
$("maint-fill-demo").onclick = () => { $("maint-json").value = JSON.stringify(DEMO_PAYLOAD, null, 2); };
$("maint-submit").onclick = async () => {
  $("maint-msg").textContent = ""; $("maint-msg").className = "msg";
  try {
    const payload = JSON.parse($("maint-json").value);
    const r = await api("/api/maintain/cve", { method: "POST", body: { payload } });
    $("maint-msg").textContent = `✔ ${r.action} ${r.id} 成功`;
    $("maint-msg").className = "msg ok";
    loadChangelog();
  } catch (e) { $("maint-msg").textContent = "✘ " + e.message; $("maint-msg").className = "msg err"; }
};
$("maint-delete").onclick = async () => {
  try {
    const payload = JSON.parse($("maint-json").value);
    if (!confirm("确定删除 " + payload.id + " ?")) return;
    const r = await api("/api/maintain/delete", { method: "POST", body: { id: payload.id } });
    $("maint-msg").textContent = `✔ DELETE ${r.id} 成功`; $("maint-msg").className = "msg ok";
    loadChangelog();
  } catch (e) { $("maint-msg").textContent = "✘ " + e.message; $("maint-msg").className = "msg err"; }
};

async function loadChangelog() {
  try {
    const r = await api("/api/changelog");
    $("changelog").innerHTML = (r.changelog || []).map(c =>
      `<div class="cl-row"><b>${esc(c.action)}</b> ${esc(c.target)} · <span style="color:#9aa4b3">${esc(c.operator)} · ${esc(c.ts)}</span>
       <div style="color:#6b7787">${esc(c.detail || "")}</div></div>`).join("") || '<div class="empty">暂无变更记录</div>';
  } catch (e) { $("changelog").innerHTML = `<div class="msg err">${esc(e.message)}</div>`; }
}

/* ---------------- admin ---------------- */
async function loadUsers() {
  try {
    const r = await api("/api/admin/users");
    S.users = r.users;
    $("user-table").innerHTML = `<table><tr><th>ID</th><th>用户名</th><th>角色</th><th>创建时间</th><th></th></tr>` +
      r.users.map(u => `<tr><td>${u.id}</td><td>${esc(u.username)}</td><td><span class="badge">${esc(u.role)}</span></td>
        <td>${esc(u.created_at)}</td><td><button class="btn ghost small" onclick="delUser('${esc(u.username)}')">删除</button></td></tr>`).join("") + `</table>`;
  } catch (e) { $("user-table").innerHTML = `<div class="msg err">${esc(e.message)}</div>`; }
}
window.delUser = async (name) => {
  if (!confirm("删除用户 " + name + " ?")) return;
  try { await api("/api/admin/users/" + encodeURIComponent(name), { method: "DELETE" }); loadUsers(); }
  catch (e) { $("admin-msg").textContent = e.message; }
};
$("nu-add").onclick = async () => {
  $("admin-msg").textContent = "";
  try {
    await api("/api/admin/users", { method: "POST", body: { username: $("nu-name").value.trim(),
      password: $("nu-pass").value, role: $("nu-role").value } });
    $("nu-name").value = ""; $("nu-pass").value = ""; $("admin-msg").textContent = "✔ 已添加"; loadUsers();
  } catch (e) { $("admin-msg").textContent = "✘ " + e.message; }
};
function renderCaps(roles) {
  if (!roles || !$("caps-table")) return;
  const caps = ["ask", "search", "stats", "cypher_read", "maintain", "changelog", "admin"];
  let h = `<table><tr><th>角色</th>` + caps.map(c => `<th>${c}</th>`).join("") + `</tr>`;
  for (const [r, cs] of Object.entries(roles)) {
    h += `<tr><td><b>${r}</b></td>` + caps.map(c => `<td>${cs.includes(c) ? "✅" : "—"}</td>`).join("") + `</tr>`;
  }
  $("caps-table").innerHTML = h + `</table>`;
}

/* ---------------- boot ---------------- */
(function boot() {
  if (S.token) {
    api("/api/me").then(() => enterApp()).catch(() => { localStorage.clear(); });
  }
})();
