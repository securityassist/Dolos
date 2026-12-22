// Dolos dashboard. Plain JavaScript, no libraries, nothing loaded from elsewhere.
//
// Every string shown here can come from a scanned host (service names, versions) or from a
// config file, so the page only ever sets textContent: never innerHTML.
"use strict";

const POLL_MS = 2000;
const $ = (id) => document.getElementById(id);

// --- the token: from the URL once, then from session storage --------------------------

function takeToken() {
  const url = new URL(window.location.href);
  const fromUrl = url.searchParams.get("token");
  if (fromUrl) {
    sessionStorage.setItem("dolos-token", fromUrl);
    url.searchParams.delete("token");
    history.replaceState(null, "", url.pathname);   // keep it out of history and screenshots
  }
  return sessionStorage.getItem("dolos-token");
}
const TOKEN = takeToken();

// --- tiny DOM helper -----------------------------------------------------------------

function el(tag, opts = {}, ...children) {
  const node = document.createElement(tag);
  if (opts.cls) node.className = opts.cls;
  if (opts.title) node.title = opts.title;
  for (const child of children) {
    if (child === null || child === undefined) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}
const badge = (text, kind) => el("span", { cls: `badge badge-${kind}` }, text);

function replaceRows(tbody, rows) {
  tbody.replaceChildren(...rows);
}

// --- API -----------------------------------------------------------------------------

async function api(path, body) {
  const init = { headers: { "X-Dolos-Token": TOKEN || "" } };
  if (body !== undefined) {
    init.method = "POST";
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  const res = await fetch(path, init);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

let bannerTimer = null;
function showBanner(text, kind = "error") {
  const b = $("banner");
  b.textContent = text;
  b.className = kind === "info" ? "banner info" : "banner";
  b.hidden = !text;
  clearTimeout(bannerTimer);
  if (text && kind === "info") bannerTimer = setTimeout(() => showBanner(""), 6000);
}

// --- rendering -----------------------------------------------------------------------

let last = null;        // last state from the server
let skipped = new Set(); // hosts the operator unticked while approval is pending

function renderStatus(view) {
  const s = view.state || {};
  const pill = $("status-pill");
  const status = s.status || "idle";
  const labels = {
    starting: ["starting", "running"], running: ["running", "running"],
    awaiting_approval: ["waiting for approval", "waiting"], reporting: ["writing report", "running"],
    finished: ["finished", "done"], stopped: ["stopped", "stopped"], crashed: ["crashed", "stopped"],
    idle: ["idle", "idle"],
  };
  const [label, kind] = labels[status] || [status, "idle"];
  pill.textContent = label;
  pill.className = `pill pill-${kind}`;
  $("stop-btn").hidden = !view.active;
}

function renderConfig(cfg, active) {
  $("config-path").textContent = cfg.path || "";
  const list = $("config-list");
  const items = [];
  const add = (k, v) => items.push(el("dt", {}, k), el("dd", {}, v));
  if (cfg.error) {
    add("Problem", cfg.error);
  } else {
    add("Scope", (cfg.scope || []).join(", "));
    add("Never touched", (cfg.exclude || []).join(", ") || "nothing excluded");
    add("After the scan", cfg.approve_followups ? "wait for approval" : "continue automatically");
    add("Who drives the run", cfg.planner === "llm"
      ? `local LLM agent ${cfg.llm_model} (on this host): it chooses every step`
      : "scripted planner (no AI): a test configuration");
    add("Pace", cfg.pace || "normal");
    add("Time limit", `${Math.round(cfg.max_duration_s / 60)} min`);
    const a = cfg.authorization;
    add("Authorized by", a ? `${a.by} on ${a.date}${a.note ? ` (${a.note})` : ""}` : "not recorded");
  }
  list.replaceChildren(...items);
  $("start-btn").disabled = active || !!cfg.error || !cfg.authorization;
}

const PHASE_ORDER = ["scan", "results", "followup", "report"];

function currentPhase(s) {
  if (s.status === "awaiting_approval") return "results";
  if (s.status === "reporting") return "report";
  if (s.phase === "done") return s.report ? "done" : "followup-done";
  return s.phase || null;
}

function renderPhases(s) {
  const phase = currentPhase(s);
  const idx = phase === "done" ? PHASE_ORDER.length
    : phase === "followup-done" ? PHASE_ORDER.indexOf("followup") + 1
    : PHASE_ORDER.indexOf(phase);
  const ended = s.status === "stopped" || s.status === "crashed"
    || (s.status === "finished" && phase !== "done" && phase !== "followup-done");
  for (const li of $("phases").children) {
    const i = PHASE_ORDER.indexOf(li.dataset.phase);
    if (i < idx) li.className = "done";
    else if (i === idx && ended) li.className = "stopped";
    else if (i === idx) li.className = s.status === "awaiting_approval" ? "waiting" : "current";
    else li.className = "";
  }
}

const PHASE_LABEL = {
  scan: "Discovery", results: "Results", followup: "Follow-ups", report: "Report",
  done: "Done", "followup-done": "Done",
};

function renderStats(s) {
  const phase = currentPhase(s);
  $("stat-phase").textContent = s.status === "awaiting_approval"
    ? "Awaiting approval" + (s.awaiting_since ? ` since ${s.awaiting_since.slice(11, 16)} UTC` : "")
    : (PHASE_LABEL[phase] || "–");
  $("stat-planner").textContent = s.planner === "llm" ? `AI agent · ${s.llm_model || "local"}`
    : s.planner ? "Scripted (no AI)" : "–";
  $("stat-hosts").textContent = String((s.hosts || []).length);
  $("stat-steps").textContent = String(s.step_count || 0);
}

function renderRun(view) {
  const s = view.state || {};
  renderPhases(s);
  renderStats(s);
  const meta = [];
  if (s.started) meta.push(`started ${s.started}`);
  if (s.planner) meta.push(s.planner === "llm" ? `local LLM agent ${s.llm_model}` : "scripted (no AI)");
  if (s.seed !== undefined) meta.push(`seed ${s.seed}`);
  if (s.step_count) meta.push(`${s.step_count} steps`);
  if (s.stopped) meta.push(`ended: ${s.stopped}`);
  $("run-meta").textContent = meta.join(" · ");

  const steps = s.steps || [];
  $("steps-empty").hidden = steps.length > 0;
  replaceRows($("steps-table").tBodies[0], steps.slice().reverse().map((st) => el("tr", {},
    el("td", {}, st.n),
    el("td", { cls: "mono" }, `${Number(st.t).toFixed(1)}s`),
    el("td", { cls: "nowrap" }, st.phase === "followup" ? "follow-up" : "scan"),
    el("td", { cls: "mono" }, st.action),
    el("td", { cls: "mono" }, st.host || ""),
    el("td", {}, ...(st.thought ? [st.thought, ...explainBits(st.explain)]
      : s.planner === "llm" ? [st.note, " ", badge("scripted", "muted")] : [st.note])),
    el("td", {}, st.allowed ? badge("allowed", "ok") : badge("denied", "bad")),
  )));
  if (s.status === "crashed") {
    showBanner("The run's process is gone (crashed or killed). See the run log below.");
  }
}

// --- the full report: a small markdown renderer -----------------------------------------
// Only what report.md uses: headings, paragraphs, lists, tables, quotes, **bold** and `code`.
// Every piece of text goes in as a text node: nothing in a report can become HTML or a link.

function inline(text) {
  const out = [];
  const re = /(\*\*[^*]+\*\*|`[^`]+`)/g;
  let last = 0;
  for (const m of text.matchAll(re)) {
    if (m.index > last) out.push(text.slice(last, m.index));
    const tok = m[0];
    out.push(tok.startsWith("**") ? el("strong", {}, tok.slice(2, -2))
      : el("code", {}, tok.slice(1, -1)));
    last = m.index + tok.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

function cells(line) {
  return line.trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map((c) => c.trim());
}

function renderMarkdown(md) {
  const nodes = [];
  const lines = md.split("\n");
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (!line.trim()) { i++; continue; }
    if (line.startsWith("```")) {
      const code = [];
      for (i++; i < lines.length && !lines[i].startsWith("```"); i++) code.push(lines[i]);
      nodes.push(el("pre", {}, code.join("\n")));
      i++;
      continue;
    }
    const h = line.match(/^(#{1,4})\s+(.*)$/);
    if (h) {
      nodes.push(el(`h${Math.min(h[1].length + 2, 6)}`, {}, ...inline(h[2])));
      i++;
      continue;
    }
    if (line.trim().startsWith("|") && i + 1 < lines.length && /^\s*\|[\s|:-]+\|\s*$/.test(lines[i + 1])) {
      const head = cells(line);
      const body = [];
      for (i += 2; i < lines.length && lines[i].trim().startsWith("|"); i++) body.push(cells(lines[i]));
      nodes.push(el("div", { cls: "table-wrap" }, el("table", {},
        el("thead", {}, el("tr", {}, ...head.map((c) => el("th", {}, ...inline(c))))),
        el("tbody", {}, ...body.map((r) => el("tr", {}, ...r.map((c) => el("td", {}, ...inline(c)))))))));
      continue;
    }
    const item = /^(\s*)([-*]|\d+\.)\s+(.*)$/;
    if (item.test(line)) {
      const ordered = /^\s*\d+\./.test(line);
      const items = [];
      for (; i < lines.length && item.test(lines[i]); i++) {
        const m = lines[i].match(item);
        const last = items[items.length - 1];
        if (m[1].length && last) {   // an indented item belongs under the one before it
          let sub = last.lastElementChild;
          if (!sub || sub.tagName !== "UL") { sub = el("ul", {}); last.append(sub); }
          sub.append(el("li", {}, ...inline(m[3])));
        } else {
          items.push(el("li", {}, ...inline(m[3])));
        }
      }
      nodes.push(el(ordered ? "ol" : "ul", {}, ...items));
      continue;
    }
    if (line.startsWith(">")) {
      const quote = [];
      for (; i < lines.length && lines[i].startsWith(">"); i++) quote.push(lines[i].replace(/^>\s?/, ""));
      nodes.push(el("blockquote", {}, ...inline(quote.join(" "))));
      continue;
    }
    const para = [];
    for (; i < lines.length && lines[i].trim() && !/^(#|\||>|```|\s*([-*]|\d+\.)\s)/.test(lines[i]); i++) {
      para.push(lines[i].trim());
    }
    if (!para.length) { para.push(line.trim()); i++; }
    nodes.push(el("p", {}, ...inline(para.join(" "))));
  }
  return nodes;
}

// The agent's structured reason: goal, the steps it builds on, what it expects. Text only.
function explainBits(e) {
  if (!e) return [];
  const bits = [];
  if (e.objective) bits.push(`goal ${e.objective}`);
  if (e.based_on && e.based_on.length) bits.push(`builds on step ${e.based_on.join(", ")}`);
  if (e.expect) bits.push(`expects: ${e.expect}`);
  return bits.length ? [el("div", { cls: "muted small" }, bits.join(" · "))] : [];
}

function renderResults(view) {
  const r = view.results || {};
  const card = $("results-card");
  card.hidden = !r.hosts;
  if (!r.hosts) return;
  const waiting = view.state && view.state.status === "awaiting_approval" && view.active;
  $("approval-box").hidden = !waiting;
  if (!waiting) skipped = new Set(r.skipped || []);
  const p = r.planner || {};
  const n = (r.followups || []).length;
  let by;
  if (p.kind === "llm" && !p.fallback) {
    by = `the model's next step: ${n ? "below" : "none, it is done"} (it chooses one step at a time)`;
  } else if (p.kind === "llm") {
    by = `the model chose steps 1 to ${p.fallback_at_step}, then the scripted planner (no AI) `
      + "took over (the reason is in the report)";
  } else {
    by = `${n} follow-up(s) planned by the scripted planner (no AI)`;
  }
  $("results-meta").textContent = `${r.hosts.length} live host(s) · ${by}`;

  const rows = [];
  for (const h of r.hosts) {
    const ports = h.ports.length ? h.ports : [null];
    ports.forEach((p, i) => {
      const isSkipped = skipped.has(h.ip);
      const tr = el("tr", { cls: isSkipped ? "skipped" : "" });
      const check = el("td", { cls: "col-check" });
      if (i === 0) {
        const box = document.createElement("input");
        box.type = "checkbox";
        box.checked = !isSkipped;
        box.disabled = !waiting;
        box.setAttribute("aria-label", `follow up ${h.ip}`);
        box.addEventListener("change", () => {
          if (box.checked) skipped.delete(h.ip); else skipped.add(h.ip);
          renderResults(last);
        });
        check.append(box);
      }
      tr.append(
        check,
        el("td", { cls: "mono" }, i === 0 ? h.ip : "",
          i === 0 && h.vendor ? el("div", { cls: "muted" }, h.vendor) : null),
        el("td", { cls: "mono" }, p ? p.port : ""),
        el("td", {}, p ? p.service
          : h.port_scanned === false ? "not port-scanned" : "no open ports found"),
        el("td", {}, p ? [p.product, p.version].filter(Boolean).join(" ") : ""),
      );
      rows.push(tr);
    });
  }
  replaceRows($("hosts-table").tBodies[0], rows);

  const items = (r.followups || []).map((f) => el("li", { cls: skipped.has(f.host) ? "muted" : "" },
    el("span", { cls: "mono" }, `${f.host}  ${f.action}`), " — ", f.note,
    skipped.has(f.host) ? " (skipped)" : null));
  $("followups").replaceChildren(...(items.length ? items : [el("li", { cls: "muted" }, "none")]));
}

const IMPACT = { high: "bad", medium: "warn", low: "muted" };

const VERDICT = {
  "detected": ["detected", "ok"],
  "blind spot": ["blind spot", "bad"],
  "no telemetry": ["no telemetry", "warn"],
  "no network trace": ["no network trace", "muted"],
};

let renderedReport = null;

function renderReport(view) {
  const rep = view.report;
  $("report-card").hidden = !rep;
  if (!rep) return;
  $("report-meta").textContent = rep.window ? `${rep.path} · telemetry ${rep.window[0]} → ${rep.window[1]}` : rep.path;
  const run = rep.run || null;
  $("full-report-box").hidden = !rep.markdown;
  $("full-report-path").textContent = rep.path || "out/report.md";
  if (rep.markdown && rep.markdown !== renderedReport) {
    renderedReport = rep.markdown;
    $("full-report").replaceChildren(...renderMarkdown(rep.markdown),
      ...(rep.markdown_cut ? [el("p", { cls: "muted" }, "(cut short: open the file for the rest)")] : []));
  }
  $("report-planner").textContent = run ? `Planner: ${run.label}` : "";
  const sum = (run && run.summary) || null;
  $("summary-box").hidden = !(sum && sum.lines && sum.lines.length);
  $("summary-note").textContent = sum && sum.by_model
    ? "Order and the sentence after each route by the local model; every fact from the fixed rules."
    : "By the fixed rules: the routes with the most impact. No model text.";
  $("summary").replaceChildren(...((sum && sum.lines) || []).map((l) =>
    el("li", {}, el("strong", {}, l.title), ` (${l.facts})`, l.reason ? `. Why first: ${l.reason}` : "")));
  const paths = (run && run.paths) || [];
  $("paths-box").hidden = !paths.length;
  $("paths").replaceChildren(...paths.map((p) => {
    const actions = (p.actions || []).map((a) =>
      el("li", {}, el("span", { cls: "mono" }, a.host), ": ", a.do));
    return el("li", {},
      badge((p.impact || "?"), IMPACT[p.impact] || "muted"), " ",
      el("strong", {}, p.title),
      actions.length ? el("ul", {}, ...actions) : el("div", { cls: "muted" }, p.close));
  }));
  const coverage = rep.coverage || [];
  const gaps = coverage.filter((c) => c.gap);
  $("gaps-box").hidden = !coverage.length;
  $("gaps-summary").textContent =
    `${coverage.filter((c) => c.verdict === "detected").length} of ${coverage.length} ` +
    "techniques detected. Not visible: collect a log source. Visible but no rule: write one. " +
    "Visible and a rule stayed silent: tune it.";
  replaceRows($("gaps-table").tBodies[0], gaps.map((c) => el("tr", {},
    el("td", { cls: "mono" }, c.technique),
    el("td", { cls: "mono" }, (c.seen_by || []).join(", ") || (c.visible === false ? "nothing" : "–")),
    el("td", {}, badge(c.gap, c.gap === "not visible" ? "bad" : "warn")),
    el("td", {}, c.todo || ""))));
  replaceRows($("coverage-table").tBodies[0], coverage.map((c) => {
    const verdict = c.verdict || (c.detected ? "detected" : "blind spot");
    const [label, kind] = VERDICT[verdict] || [verdict, "muted"];
    return el("tr", {},
      el("td", { cls: "mono" }, c.technique),
      el("td", { cls: "mono" }, (c.actions || []).join(", ")),
      el("td", { cls: "mono" }, (c.seen_by || []).join(", ") || "–"),
      el("td", { cls: "mono" }, (c.rules_fired || []).join(", ") || "–"),
      el("td", {}, badge(label, kind)));
  }));
  replaceRows($("rules-table").tBodies[0], (rep.rules || []).map((r) => {
    let result;
    if (r.error) result = badge("error", "bad");
    else if (r.fired) result = badge(`fires (${r.rows})`, "ok");
    else if (r.telemetry === false) result = badge("no telemetry", "warn");
    else result = badge("does not fire", "muted");
    return el("tr", { title: r.error || "" },
      el("td", {}, r.name),
      el("td", {}, r.severity),
      el("td", { cls: "mono" }, (r.techniques || []).join(", ")),
      el("td", {}, (r.sensor ? "sensor set: " : "") + (r.sentinel || "–")),
      el("td", {}, result));
  }));
}

function render(view) {
  last = view;
  renderStatus(view);
  renderConfig(view.config || {}, view.active);
  renderRun(view);
  renderResults(view);
  renderReport(view);
  const log = $("log");
  const atBottom = log.scrollTop + log.clientHeight >= log.scrollHeight - 5;
  log.textContent = (view.log || []).join("\n");
  if (atBottom) log.scrollTop = log.scrollHeight;
}

// --- actions -------------------------------------------------------------------------

async function act(path, body, okText) {
  try {
    await api(path, body);
    showBanner(okText, "info");
  } catch (err) {
    showBanner(err.message);
  }
  await refresh();
}

$("start-btn").addEventListener("click", () => {
  const cfg = (last && last.config) || {};
  const ok = window.confirm(
    `Start a run against ${(cfg.scope || []).join(", ")}?\n\n` +
    `Excluded: ${(cfg.exclude || []).join(", ") || "nothing"}\n` +
    `Planner: ${cfg.planner === "llm" ? `local LLM agent ${cfg.llm_model || ""}` : "scripted (no AI, test configuration)"}\n` +
    `Pace: ${$("pace-select").value || cfg.pace || "normal"}\n` +
    `Authorized by: ${cfg.authorization ? cfg.authorization.by : "?"}`);
  if (!ok) return;
  const raw = $("seed-input").value.trim();
  const pace = $("pace-select").value || null;
  act("/api/start", { seed: raw === "" ? null : Number(raw), pace },
    cfg.planner === "llm" ? "Run started; the local model chooses every step (on a CPU each "
      + "step takes a while)." : "Run started.");
});


$("approve-btn").addEventListener("click", () => {
  const skip = [...skipped];
  act("/api/approve", { skip_hosts: skip },
    skip.length ? `Approved; skipping ${skip.join(", ")}.` : "Approved.");
});

// An emergency stop does not ask "are you sure".
$("stop-btn").addEventListener("click", () => act("/api/stop", {}, "Stop sent."));

// --- polling -------------------------------------------------------------------------

async function refresh() {
  try {
    render(await api("/api/state"));
    if ($("banner").textContent.startsWith("Lost contact")) showBanner("");
  } catch (err) {
    showBanner(err.message.includes("token")
      ? "This link no longer works. Run `./dolos dashboard` for the current one."
      : `Lost contact with the dashboard server: ${err.message}`);
    $("status-pill").textContent = "offline";
    $("status-pill").className = "pill pill-idle";
  }
}

refresh();
setInterval(refresh, POLL_MS);
