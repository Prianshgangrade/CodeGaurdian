"use strict";
// CodeGuardian UI. Everything from the server (repository paths, code, finding text) is untrusted: it is only ever put on the
// page as text nodes (textContent / createTextNode), never parsed as markup. Keys live in sessionStorage (cleared when the tab closes).

const $ = (id) => document.getElementById(id);
const SEV_ORDER = { critical: 0, major: 1, minor: 2, info: 3 };
const state = { poll: null, open: null, zip: null };

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v);
  }
  for (const kid of kids.flat()) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
const pill = (text, cls) => h("span", { class: "pill " + (cls || text) }, text);
const keys = () => ({ api: sessionStorage.getItem("cg_api") || "", rev: sessionStorage.getItem("cg_rev") || "", user: sessionStorage.getItem("cg_user") || "reviewer" });

async function api(path, opts = {}, asReviewer = false) {
  const k = keys();
  const headers = { "X-API-Key": asReviewer ? k.rev : k.api, "X-User": k.user, ...(opts.headers || {}) };
  const res = await fetch(path, { ...opts, headers });
  if (!res.ok) {
    let msg = res.status + " " + res.statusText;
    try { const j = await res.json(); if (j.error) msg = j.error.code + ": " + j.error.message; } catch (_) { /* not json */ }
    throw new Error(msg);
  }
  return res;
}
const apiJson = async (path, opts, asReviewer) => (await api(path, opts, asReviewer)).json();

function say(text, cls) { const m = $("newMsg"); m.textContent = text; m.className = "msg " + (cls || ""); }
const when = (iso) => (iso ? new Date(iso).toLocaleString() : "");
const secs = (ms) => (ms == null ? "" : (ms / 1000).toFixed(0) + " s");
const counts = (c) => (c ? ["critical", "major", "minor", "info"].map((s) => c[s] + " " + s[0].toUpperCase()).join(" · ") : "");

// ---------------------------------------------------------------- connect
async function connect(ev) {
  if (ev) ev.preventDefault();
  sessionStorage.setItem("cg_api", $("apiKey").value.trim());
  sessionStorage.setItem("cg_rev", $("reviewerKey").value.trim());
  sessionStorage.setItem("cg_user", $("userName").value.trim() || "reviewer");
  try {
    await apiJson("/scans?limit=1");
    $("conn").textContent = "connected"; $("conn").className = "pill on";
    refresh(true);
    const m = /scan=([0-9a-f-]{36})/.exec(location.hash);  // deep link from a PR comment: #scan=<id>
    if (m) { showTab("runs"); openRun(m[1]); }
  } catch (e) {
    $("conn").textContent = "key rejected"; $("conn").className = "pill failed";
  }
}

// ---------------------------------------------------------------- tabs and lists
function showTab(name) {
  document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  for (const t of ["new", "runs", "prs"]) $("tab-" + t).classList.toggle("hidden", t !== name);
  if (name !== "new") refresh(true);
}

function runsTable(items, withPr) {
  if (!items.length) return h("p", { class: "hint" }, "Nothing here yet.");
  const head = ["Started", "Repository", withPr ? "PR" : "Mode", "Status", "Decision", "Findings", "Time"];
  const rows = items.map((r) =>
    h("tr", { class: "click", onclick: () => openRun(r.scan_id) },
      h("td", {}, when(r.created_at)),
      h("td", {}, r.repository),
      h("td", {}, withPr ? (r.pr_number ? "#" + r.pr_number : "") : r.mode),
      h("td", {}, pill(r.status)),
      h("td", {}, r.decision ? pill(r.decision) : ""),
      h("td", {}, counts(r.counts)),
      h("td", {}, secs(r.duration_ms))));
  return h("table", {}, h("thead", {}, h("tr", {}, head.map((t) => h("th", {}, t)))), h("tbody", {}, rows));
}

async function refresh(force) {
  const k = keys();
  if (!k.api) return;
  try {
    const all = (await apiJson("/scans?limit=100")).items;
    $("runsTable").replaceChildren(runsTable(all, false));
    $("prsTable").replaceChildren(runsTable(all.filter((r) => r.mode === "pr"), true));
    const busy = all.some((r) => r.status === "queued" || r.status === "running");
    if (state.open) await renderDetail(state.open, false);
    clearTimeout(state.poll);
    if (busy || force) state.poll = setTimeout(() => refresh(false), busy ? 4000 : 15000);
  } catch (e) { /* keep the last view; the connection pill shows auth problems */ }
}

// ---------------------------------------------------------------- new scans
async function startScan(repoUrl, ref, name) {
  const body = { repo_url: repoUrl, ref: ref || "main" };
  if (name) body.name = name;
  const r = await apiJson("/scans", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  say("Scan started (" + r.scan_id + "). It usually takes 3 to 6 minutes.", "ok");
  showTab("runs");
  openRun(r.scan_id);
}

async function onUrl(ev) {
  ev.preventDefault();
  try { await startScan($("repoUrl").value.trim(), $("repoRef").value.trim()); } catch (e) { say(e.message, "err"); }
}

async function onZip(ev) {
  ev.preventDefault();
  if (!state.zip) return say("Choose a .zip first.", "err");
  try {
    say("Uploading " + state.zip.name + " ...");
    const up = await apiJson("/uploads", { method: "POST", headers: { "Content-Type": "application/zip", "X-Filename": state.zip.name }, body: state.zip });
    say("Uploaded " + up.file_count + " files. Starting the scan ...");
    await startScan(up.repo_url, "upload", up.name);
  } catch (e) { say(e.message, "err"); }
}

async function onDemo() {
  try {
    say("Seeding the demo repository and starting the scan ...");
    const r = await apiJson("/scans/demo", { method: "POST" });
    say("Seeded demo scan started (" + r.scan_id + "). It usually takes 3 to 6 minutes.", "ok");
    showTab("runs");
    openRun(r.scan_id);
  } catch (e) { say(e.message, "err"); }
}

function pickZip(file) {
  state.zip = file || null;
  $("zipName").textContent = file ? file.name + " (" + (file.size / 1024).toFixed(0) + " KB)" : "";
}

// ---------------------------------------------------------------- run detail
async function openRun(id) { state.open = id; await renderDetail(id, true); refresh(true); }

async function renderDetail(id, scroll) {
  let v;
  try { v = await apiJson("/scans/" + id); } catch (e) { return; }
  $("detail").classList.remove("hidden");
  $("dTitle").textContent = v.repository + (v.mode === "pr" ? " (pull request)" : "");
  $("dMeta").replaceChildren(
    h("span", {}, "scan ", h("b", {}, v.scan_id)), h("span", {}, "status ", pill(v.status)),
    v.decision ? h("span", {}, "gate ", pill(v.decision), v.overridden ? " (overridden)" : "") : "",
    h("span", {}, "ref ", h("b", {}, v.ref || "")), v.commit ? h("span", {}, "commit ", h("b", {}, String(v.commit).slice(0, 12))) : "",
    h("span", {}, counts(v.counts)));
  $("dErrors").textContent = (v.errors || []).join("\n");
  $("dOverride").classList.toggle("hidden", v.status !== "awaiting_review");
  const acts = $("dActions");
  acts.replaceChildren();
  if (v.report_links) {
    acts.append(h("button", { class: "small", onclick: () => showHtml(id) }, "View report"),
      h("button", { class: "small ghost", onclick: () => download(id, "pdf") }, "Download PDF"),
      h("button", { class: "small ghost", onclick: () => download(id, "json") }, "Download JSON"));
    await renderFindings(id, v.repository);
  } else {
    $("dFindings").replaceChildren(h("p", { class: "hint" }, v.status === "failed" ? "No report was produced." : "Findings appear when the report is ready."));
    $("dReport").classList.add("hidden");
  }
  if (scroll) $("detail").scrollIntoView({ behavior: "smooth" });
}

async function renderFindings(id, repository) {
  let rep;
  try { rep = await (await api("/scans/" + id + "/report/json")).json(); } catch (e) { return; }
  const list = [...(rep.findings || [])].sort((a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9));
  if (!list.length) { $("dFindings").replaceChildren(h("p", { class: "hint" }, "No findings.")); return; }
  const rows = [];
  for (const f of list) {
    const det = h("div", { class: "fdetail hidden" },
      kv("Explanation", f.explanation), f.justification ? kv("Validator", f.justification) : "",
      h("div", { class: "k" }, "Evidence"), h("pre", {}, f.evidence || ""),
      kv("Suggested fix", f.suggested_fix), f.cwe || f.owasp ? kv("Classification", [f.cwe, f.owasp].filter(Boolean).join(" · ")) : "",
      f.citations && f.citations.length ? kv("Sources", f.citations.join("\n")) : "",
      h("div", { class: "actions" },
        f.fingerprint ? h("button", { class: "small ghost", onclick: (e) => markFp(e.target, repository, f.fingerprint) }, "Mark as false positive") : ""));
    rows.push(h("tr", { class: "click", onclick: () => det.classList.toggle("hidden") },
      h("td", {}, pill(f.severity)), h("td", {}, f.category), h("td", {}, f.title),
      h("td", {}, f.file_path + ":" + f.start_line), h("td", {}, f.status || ""), h("td", {}, f.confidence != null ? Number(f.confidence).toFixed(2) : "")));
    rows.push(h("tr", {}, h("td", { colspan: "6" }, det)));
  }
  $("dFindings").replaceChildren(h("table", {},
    h("thead", {}, h("tr", {}, ["Severity", "Category", "Title", "Location", "State", "Conf."].map((t) => h("th", {}, t)))), h("tbody", {}, rows)));
}
const kv = (k, v) => h("div", {}, h("div", { class: "k" }, k), h("div", {}, v || ""));

async function markFp(btn, repository, fingerprint) {
  try {
    await apiJson("/feedback", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ repository, fingerprint, decision: "false_positive", note: "marked in the UI" }) });
    btn.textContent = "Saved: hidden from the next scan"; btn.disabled = true;
  } catch (e) { btn.textContent = e.message; }
}

async function showHtml(id) {
  const blob = await (await api("/scans/" + id + "/report/html")).blob();
  $("reportFrame").src = URL.createObjectURL(blob);
  $("dReport").classList.remove("hidden");
  $("dReport").scrollIntoView({ behavior: "smooth" });
}
async function download(id, fmt) {
  const blob = await (await api("/scans/" + id + "/report/" + fmt)).blob();
  const a = h("a", { href: URL.createObjectURL(blob), download: "codeguardian-" + id.slice(0, 8) + "." + fmt });
  document.body.append(a); a.click(); a.remove();
}

async function onOverride(ev) {
  ev.preventDefault();
  try {
    await apiJson("/scans/" + state.open + "/override", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ decision: "approve", reason: $("overrideReason").value.trim() }) }, true);
    $("overrideReason").value = "";
    refresh(true);
  } catch (e) { $("dErrors").textContent = e.message + (keys().rev ? "" : " (enter the reviewer key at the top first)"); }
}

// ---------------------------------------------------------------- wiring
$("auth").addEventListener("submit", connect);
$("urlForm").addEventListener("submit", onUrl);
$("zipForm").addEventListener("submit", onZip);
$("overrideForm").addEventListener("submit", onOverride);
$("demoBtn").addEventListener("click", onDemo);
$("dClose").addEventListener("click", () => { state.open = null; $("detail").classList.add("hidden"); });
document.querySelectorAll(".tab").forEach((b) => b.addEventListener("click", () => showTab(b.dataset.tab)));
const drop = $("drop"), file = $("zipFile");
drop.addEventListener("click", () => file.click());
drop.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") file.click(); });
file.addEventListener("change", () => pickZip(file.files[0]));
["dragenter", "dragover"].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.add("over"); }));
["dragleave", "drop"].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
drop.addEventListener("drop", (e) => pickZip(e.dataTransfer.files[0]));

const k0 = keys();
$("userName").value = k0.user;
if (k0.api) { $("apiKey").value = k0.api; $("reviewerKey").value = k0.rev; connect(); }
