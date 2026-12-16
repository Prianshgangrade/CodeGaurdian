// Functional smoke test of the web UI in jsdom against a RUNNING stack. Not part of the pytest harness (needs node).
//   cd tests/ui && npm i jsdom --no-save && CG_URL=http://localhost:8000 CG_API_KEY=... CG_REVIEWER_KEY=... node ui_smoke.mjs
// Expects at least one completed upload/seeded_repo run (upload the seeded zip once first).
import { JSDOM } from "jsdom";
const BASE = process.env.CG_URL || "http://localhost:8000";
const keys = { api: process.env.CG_API_KEY, rev: process.env.CG_REVIEWER_KEY };  // never hard-code keys
const html = await (await fetch(BASE + "/")).text();
const js = await (await fetch(BASE + "/ui/app.js")).text();
const dom = new JSDOM(html, { url: BASE + "/", runScripts: "outside-only", pretendToBeVisual: true });
const w = dom.window;
w.fetch = (u, o) => fetch(new URL(u, BASE), o);
w.URL.createObjectURL = () => "blob:fake";
w.HTMLElement.prototype.scrollIntoView = () => {};
w.eval(js);
const $ = (id) => w.document.getElementById(id);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let fails = 0; const ok = (c, m) => { console.log((c ? "PASS " : "FAIL ") + m); if (!c) fails++; };

// wrong key
$("apiKey").value = "wrong-key"; $("auth").dispatchEvent(new w.Event("submit", { cancelable: true })); await sleep(800);
ok($("conn").textContent === "key rejected", "wrong key is rejected (" + $("conn").textContent + ")");
// right key
$("apiKey").value = keys.api; $("reviewerKey").value = keys.rev; $("auth").dispatchEvent(new w.Event("submit", { cancelable: true })); await sleep(1500);
ok($("conn").textContent === "connected", "connects with the API key");
w.document.querySelector('[data-tab="runs"]').click(); await sleep(1500);
const rows = w.document.querySelectorAll("#runsTable tbody tr");
ok(rows.length > 0, "runs table shows " + rows.length + " runs");
const completed = [...rows].find((r) => r.textContent.includes("upload/seeded_repo") && r.textContent.includes("completed"));
ok(!!completed, "the uploaded-zip run is listed as completed");
completed.click(); await sleep(2500);
ok(!$("detail").classList.contains("hidden"), "detail panel opens");
const frows = w.document.querySelectorAll("#dFindings tbody tr.click");
ok(frows.length > 10, "findings table shows " + frows.length + " findings");
frows[0].click();
ok(w.document.querySelector("#dFindings .fdetail:not(.hidden)") !== null, "clicking a finding expands evidence / fix");
ok($("dActions").textContent.includes("View report") && $("dActions").textContent.includes("Download PDF"), "report buttons present");
// XSS probe: untrusted text must stay text
const evil = '<img src=x onerror="window.__xss=1"><script>window.__xss=2</script>';
w.eval(`document.getElementById("dErrors").textContent = ${JSON.stringify(evil)}`);
ok(w.document.querySelector("#dErrors img") === null && w.__xss === undefined, "markup in server text is not interpreted");
// URL form & tabs
$("repoUrl").value = "https://github.com/o/r"; ok($("urlForm").checkValidity(), "URL form validates");
w.document.querySelector('[data-tab="prs"]').click(); await sleep(800);
ok(!$("tab-prs").classList.contains("hidden"), "PR tab opens");
console.log(fails ? "UI TEST FAILED" : "UI TEST PASSED"); process.exit(fails ? 1 : 0);
