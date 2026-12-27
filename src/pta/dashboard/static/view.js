// Run view: one run, arranged for the SOC and for IT. Data: report.json's "view" (built by
// pta.detections.runview from the audit log and the sensor), plus the run and the SIEM check.
//
// Text in here can come from a scanned host (makers, service names, what a step learned), so it
// only ever goes in as textContent. The page's policy blocks style attributes: colour comes from
// CSS classes, and the few computed sizes go through CSSOM (node.style.x = ...).
"use strict";

(() => {
  const NS = "http://www.w3.org/2000/svg";
  const byId = (id) => document.getElementById(id);

  function h(tag, opts = {}, ...kids) {
    const node = document.createElement(tag);
    if (opts.cls) node.className = opts.cls;
    if (opts.title) node.title = opts.title;
    if (opts.href) node.setAttribute("href", opts.href);
    if (opts.type) node.setAttribute("type", opts.type);
    if (opts.onclick) node.addEventListener("click", opts.onclick);
    for (const kid of kids) {
      if (kid === null || kid === undefined || kid === false) continue;
      node.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return node;
  }
  function sv(tag, attrs = {}, text) {
    const node = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  const date = (s) => new Date(s);
  const hhmm = (d) => d.toISOString().slice(11, 16);
  const hhmmss = (d) => d.toISOString().slice(11, 19);
  const local = (d) => d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  const mins = (s) => (s >= 90 ? `${Math.round(s / 60)} min` : `${Math.round(s)} s`);
  const short = (ip) => String(ip).replace(/^(\d+\.\d+\.\d+)\./, ".");
  const cut = (s, n) => (String(s).length > n ? `${String(s).slice(0, n - 1)}…` : String(s));
  const IP = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
  const ipsIn = (text) => String(text || "").match(IP) || [];
  const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;

  const STATUS = {
    logged: ["good", "✓", "logged"],
    "no trace": ["neutral", "○", "sends nothing"],
    refused: ["serious", "✕", "refused by the cage"],
    timeout: ["warn", "◷", "timed out"],
    "not logged": ["crit", "!", "not logged"],
  };
  const NETWORK = {
    seen: ["good", "✓", "seen"],
    "not seen": ["warn", "!", "not seen"],
    silent: ["neutral", "○", "nothing to detect"],
    "not measured": ["neutral", "?", "not measured"],
  };
  const SIEM = {
    seen: ["good", "✓", "seen"],
    missed: ["crit", "✕", "missed"],
    unchecked: ["warn", "?", "not checked yet"],
    silent: ["neutral", "○", "nothing to detect"],
  };
  const LEVEL = {
    critical: ["crit", "!", "fix now"],
    serious: ["serious", "▲", "do first"],
    warning: ["warn", "●", "check"],
    note: ["neutral", "○", "note"],
  };
  const SETUP = {
    device: "A small VM or decoy appliance on that address that answers on a few ports (a web "
      + "page, a file share). Reserve the address in DHCP so no real device gets it.",
    dns: "Add a name (such as backup-nas) and its reverse entry on that DNS server, which no "
      + "client uses; turn on query logging (dnsmasq: log-queries).",
    share: "Add a share with an attractive name and a decoy document; turn on access auditing "
      + "for that share.",
    web: "Add a path no page links to (such as /backup.zip) and alert on any request for it in "
      + "the access log.",
    account: "Create an account with an attractive name that nothing uses; alert on any lookup "
      + "or logon.",
  };
  const PORT_NAME = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 81: "HTTP", 88: "HTTP?",
    111: "RPC", 135: "RPC", 139: "SMB", 161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB",
    515: "LPD", 554: "RTSP", 631: "IPP", 1900: "UPnP", 2049: "NFS", 3389: "RDP", 5000: "UPnP",
    5900: "VNC", 5985: "WinRM", 8008: "Cast", 8009: "Cast", 8080: "HTTP", 8443: "HTTPS",
    9100: "Print", 49152: "UPnP",
  };
  // 49152 next to the Windows RPC mapper (135) is RPC, not UPnP.
  const isRpc = (p, all) => p === 49152 && all.includes(135);
  const PORT_CLASS = (p, all) => ([22, 23, 3389, 5900, 5985, 5986].includes(p) ? "admin"
    : [111, 139, 445, 2049].includes(p) ? "share"
      : [1900, 5000, 49152].includes(p) && !isRpc(p, all) ? "upnp" : p === 554 ? "video" : "other");

  const add = (node, ...kids) => node.append(...kids.filter((k) => k !== null && k !== undefined && k !== false));
  const badge = ([level, icon, label]) => h("span", { cls: `rv-badge rv-st-${level}` }, `${icon} ${label}`);

  // --- tooltip ---------------------------------------------------------------------
  let tip = null;
  function showTip(ev, title, rows) {
    if (!tip) { tip = h("div", { cls: "rv-tip" }); tip.hidden = true; document.body.append(tip); }
    tip.replaceChildren(h("div", { cls: "rv-tip-h" }, title),
      ...rows.filter(Boolean).map(([k, v]) => h("div", { cls: "rv-tip-row" }, `${k}: `, h("b", {}, v))));
    tip.hidden = false;
    tip.style.left = `${Math.max(6, Math.min(ev.clientX + 14, innerWidth - tip.offsetWidth - 10))}px`;
    tip.style.top = `${Math.max(6, Math.min(ev.clientY + 14, innerHeight - tip.offsetHeight - 10))}px`;
  }
  const hideTip = () => { if (tip) tip.hidden = true; };
  function hover(node, title, rows) {
    node.addEventListener("mousemove", (ev) => showTip(ev, title, typeof rows === "function" ? rows() : rows));
    node.addEventListener("mouseleave", hideTip);
  }

  // --- selection, shared by the map, the route, the timeline and the hunt table -------
  let listeners = [];
  let selected = null;   // {kind: "host"|"step", id}
  function select(sel) {
    selected = selected && sel && selected.kind === sel.kind && selected.id === sel.id ? null : sel;
    listeners.forEach((f) => f(selected));
  }

  let lastKey = null;

  function render(rep) {
    const V = rep && rep.view;
    for (const node of document.querySelectorAll(".rv-only")) node.hidden = !V;
    if (!V) { lastKey = null; return; }
    const run = rep.run || {};
    const key = [run.run_id, V.steps.length, JSON.stringify(rep.soc || null).length,
      (rep.kql || "").length, V.decoys.length].join("|");
    if (key === lastKey) return;   // polled every two seconds: build once per report
    lastKey = key;
    listeners = [];
    selected = null;
    hideTip();
    try {
      build(rep, V, run);
    } catch (err) {
      byId("rv-error").hidden = false;
      byId("rv-error").textContent = `The run view could not be drawn: ${err.message}. The `
        + "full report below has everything.";
      throw err;
    }
  }

  function build(rep, V, run) {
    byId("rv-error").hidden = true;
    const TECH = Object.fromEntries(V.techniques.map((t) => [t.id, t]));
    const steps = V.steps;
    const hosts = V.hosts;
    const byIp = Object.fromEntries(hosts.map((x) => [x.ip, x]));
    const T = V.time;
    const source = (V.source || []).join(", ") || "the Dolos host";
    const soc = rep.soc || null;
    const tacticOf = (s) => s.tactic || "none";
    const stepHits = (s, sel) => !sel || (sel.kind === "step" ? s.n === sel.id
      : s.targets.some((t) => t === sel.id || t.split(",").includes(sel.id)));
    const hostHits = (x, sel) => !sel || (sel.kind === "host" ? x.ip === sel.id
      : (steps.find((s) => s.n === sel.id) || { targets: [] }).targets.includes(x.ip));

    // ---- header line --------------------------------------------------------------
    const start = run.started ? date(run.started) : null;
    const end = run.ended ? date(run.ended) : null;
    byId("rv-meta").replaceChildren(
      h("span", {}, "Scope ", h("b", {}, (run.scope || []).join(", ") || "–")),
      h("span", {}, "Never touched ", h("b", {}, (run.exclude || []).map((x) => x.replace(/\/32$/, "")).join(", ") || "nothing")),
      start && end ? h("span", {}, "Run ", h("b", {}, `${hhmm(start)}–${hhmm(end)} UTC`),
        ` (${local(start)}–${local(end)} your time)`) : null,
      h("span", {}, "Ended by ", h("b", {}, run.stopped || "the planner")),
      h("span", {}, "Run id ", h("b", { cls: "mono" }, run.run_id || "–")));

    // ---- tiles ----------------------------------------------------------------------
    const exposed = hosts.filter((x) => x.ports.length).length;
    const ran = V.techniques.filter((t) => t.steps.length);
    const rows = V.soc_rows || [];
    const count = (state) => rows.filter((r) => r.siem === state).length;
    const onNet = rows.filter((r) => r.network === "seen").length;
    const kev = hosts.reduce((a, x) => a + x.vulns.length, 0);
    const refused = steps.filter((s) => s.status === "refused").length;
    const timeouts = steps.filter((s) => s.status === "timeout").length;
    const paths = run.paths || null;
    const checkable = rows.length - count("silent");
    const segs = V.segments.length || 1;
    const tiles = [
      ["Live hosts", hosts.length, `${exposed} with open ports, in ${plural(segs, "segment")}`, null],
      ["Routes to close", paths ? paths.length : "–", paths ? (paths.length ? "see Fix" : "none follows from this run") : "not worked out", paths && paths.length ? "serious" : null],
      ["Known exploited", kev, kev ? "update these first: see the fix list" : "no version matched the KEV list", kev ? "crit" : null],
      ["Your SOC", soc ? `${count("seen")} / ${checkable}` : "–", soc ? "techniques your SIEM saw" : "not checked yet: run the query", soc ? (count("missed") ? "crit" : "good") : "warn"],
      ["Techniques run", ran.length, `${onNet} seen on the network by Dolos's sensor`, null],
      ["Decoy places", V.decoys.length, "where this intruder came", null],
      ["Run time", mins(T.run_s), `tools ${mins(T.tools_s + T.timeout_s)}, quiet ${mins(T.idle_s)}`, null],
      ["Steps", steps.length, `${timeouts} timed out, ${refused} refused`, timeouts + refused ? "warn" : null],
    ];
    byId("rv-tiles").replaceChildren(...tiles.map(([k, v, s, level]) => h("div",
      { cls: `rv-tile${level ? ` rv-tile-${level}` : ""}` },
      h("div", { cls: "rv-tile-k" }, k), h("div", { cls: "rv-tile-v" }, String(v)),
      h("div", { cls: "rv-tile-s" }, s))));

    // ---- next steps ------------------------------------------------------------------
    const missed = soc ? (soc.techniques || []).filter((t) => t.verdict === "missed") : [];
    const socTodo = [
      soc ? null : ["Check what your SIEM saw: run the query from ", h("a", { href: "#rv-soc-sec" }, "SOC"),
        ", export the result, then ", h("span", { cls: "mono" }, "./dolos compare export.csv"), "."],
      missed.length ? [`Your SIEM missed ${missed.map((t) => t.technique).join(", ")}. Open its row under `,
        h("a", { href: "#rv-soc-sec" }, "SOC"), " for what to do, and the time and command to look for."] : null,
      steps.length ? [`Look for the rhythm: short bursts of scanning from `, h("span", { cls: "mono" }, source),
        ` with about ${mins(T.idle_s / Math.max(1, steps.length))} of silence between them. That is what an AI-driven intruder looks like.`] : null,
    ];
    byId("rv-todo-soc").replaceChildren(...socTodo.filter(Boolean).map((row) => h("li", {}, ...row)));
    byId("rv-todo-it").replaceChildren(
      ...V.fixes.slice(0, 3).map((f) => h("li", {}, badge(LEVEL[f.level] || LEVEL.note), " ", f.title)),
      h("li", {}, "See the full ", h("a", { href: "#rv-fixlist-sec" }, "fix list"), " and the ",
        h("a", { href: "#rv-decoys-sec" }, "decoy places"), "."));

    drawMap(V, run, hosts, byIp, steps, hostHits);
    drawRoute(steps, tacticOf, stepHits);
    drawTime(V, T, steps, tacticOf);
    drawGantt(V, steps, start, end, TECH, tacticOf, stepHits);
    drawSoc(rep, rows, count, checkable, soc, steps);
    drawNav(count("missed"), rows.length - count("silent"), soc, paths ? paths.length : 0);
    drawHunt(rep, V, steps, TECH, source, tacticOf, stepHits);
    drawDecoys(V, TECH);
    byId("rv-fix").replaceChildren(...(V.fixes.length ? V.fixes.map((f) => h("li", {},
      badge(LEVEL[f.level] || LEVEL.note), " ", h("b", {}, f.title), h("div", { cls: "rv-why" }, f.why)))
      : [h("li", { cls: "muted" }, "Nothing from this run's results.")]));
    byId("rv-quality").replaceChildren(...V.quality.map((q) => h("li", {}, q)));
  }

  // ---- network map ----------------------------------------------------------------------
  function drawMap(V, run, hosts, byIp, steps, hostHits) {
    const svg = byId("rv-map");
    svg.replaceChildren();
    const COLW = 188, CARDW = 174, X0 = 20;
    const source = (V.source || [])[0] || "";
    byId("rv-map-lead").textContent = `Seen from Dolos's position (${(V.source || []).join(", ") || "the Dolos host"}), `
      + `an intruder on this network without an account. ${V.segments.length > 1 ? `${V.segments.length} segments.` : "One segment: every device can reach every other one."} `
      + "Devices are grouped by what each most likely is, from its ports and maker: a guess. Click one to see its steps.";

    // Which segment each host is in (the run measured it); the rest in one band of their own.
    const bands = [];
    const placed = new Set();
    for (const seg of V.segments) {
      const members = hosts.filter((x) => (seg.hosts || []).includes(x.ip) && !placed.has(x.ip));
      members.forEach((x) => placed.add(x.ip));
      if (members.length) bands.push({ seg, hosts: members });
    }
    const rest = hosts.filter((x) => !placed.has(x.ip));
    if (rest.length) bands.push({ seg: { network: bands.length ? "other addresses" : (run.scope || []).join(", ") }, hosts: rest });

    const device = V.decoys.filter((d) => d.kind === "device");
    const decoyIp = (d) => ipsIn(d.where)[0] || "";
    const onHost = (x) => V.decoys.filter((d) => d.kind !== "device" && ipsIn(d.where).includes(x.ip));
    const groupsIn = (band) => V.groups.filter((g) => band.hosts.some((x) => x.group === g));
    const decoysIn = (band) => device.filter((d) => band === bands[0] || (band.seg.hosts || []).includes(decoyIp(d)));
    const cols = Math.max(1, ...bands.map((b) => groupsIn(b).length + (decoysIn(b).length ? 1 : 0)));
    const W = Math.max(1000, X0 * 2 + cols * COLW);
    const box = (x, y, w, hgt, title, lines, cls) => {
      const g = sv("g", { class: `rv-box ${cls || ""}` });
      g.append(sv("rect", { x, y, width: w, height: hgt, rx: 10 }));
      g.append(sv("text", { x: x + 12, y: y + 21, class: "rv-t-title" }, title));
      lines.forEach((line, i) => g.append(sv("text", { x: x + 12, y: y + 38 + i * 15, class: "rv-t-sub" }, line)));
      svg.append(g);
    };
    // The top: Dolos on the left, the internet and what was never touched in the middle.
    box(X0, 14, 220, 62, `Dolos ${source}`, ["the attacker's position:", "no account, inside the network"], "rv-box-dolos");
    const midX = Math.max(X0 + 480, W / 2);
    box(midX - 90, 14, 180, 40, "Internet", [], "");
    const excl = run.exclude || [];
    svg.append(sv("line", { x1: midX, y1: 54, x2: midX, y2: 70, class: "rv-wire" }));
    box(midX - 150, 70, 300, 46, "Never touched (excluded)", [cut(excl.map((x) => x.replace(/\/32$/, "")).join(", ") || "nothing", 44)], "rv-box-excluded");

    let y = 150;
    const cards = {};
    const dolosX = X0 + 110;
    let lastBus = 150;
    bands.forEach((band, bi) => {
      const BUS = y;
      lastBus = BUS;
      const seg = band.seg;
      svg.append(sv("line", { x1: dolosX, y1: BUS, x2: W - X0, y2: BUS, class: "rv-bus" }));
      if (bi === 0) svg.append(sv("line", { x1: midX, y1: 116, x2: midX, y2: BUS, class: "rv-wire" }));
      svg.append(sv("text", { x: dolosX + 10, y: BUS - 9, class: "rv-t-title" }, `Segment ${seg.network || ""}`));
      const info = [plural(band.hosts.length, "live host"),
        seg.hops === 0 ? "same segment as Dolos" : (seg.hops ? `${seg.hops} hops from Dolos` : null),
        seg.filtered ? `filtered ports on ${seg.filtered}` : null].filter(Boolean).join(" · ");
      svg.append(sv("text", { x: dolosX + 10 + 9 * (`Segment ${seg.network || ""}`.length) + 14, y: BUS - 9, class: "rv-t-sub" }, info));
      const TOP = BUS + 34;
      let maxY = TOP + 20;
      groupsIn(band).forEach((group, ci) => {
        const x = X0 + ci * COLW;
        const list = band.hosts.filter((hst) => hst.group === group).sort((a, b) => b.ports.length - a.ports.length);
        svg.append(sv("line", { x1: x + CARDW / 2, y1: BUS, x2: x + CARDW / 2, y2: TOP - 8, class: "rv-wire" }));
        svg.append(sv("text", { x, y: TOP + 6, class: "rv-t-group" }, `${group} (${list.length})`));
        let cy = TOP + 16;
        for (const hst of list.filter((v) => v.ports.length)) {
          const chips = hst.ports.map((p) => ({ p, cls: PORT_CLASS(p, hst.ports), name: isRpc(p, hst.ports) ? "RPC" : PORT_NAME[p] || "" }));
          const extra = onHost(hst);
          const hgt = 56 + Math.ceil(chips.length / 2) * 20 + extra.length * 22;
          const g = sv("g", { class: "rv-card" });
          g.append(sv("rect", { class: "rv-card-box", x, y: cy, width: CARDW, height: hgt, rx: 9 }));
          g.append(sv("text", { x: x + 10, y: cy + 18, class: "rv-t-ip mono" }, hst.ip));
          if (hst.steps.length) {
            g.append(sv("rect", { x: x + CARDW - 56, y: cy + 7, width: 48, height: 16, rx: 8, class: "rv-stepcount" }));
            g.append(sv("text", { x: x + CARDW - 32, y: cy + 19, class: "rv-t-count" }, plural(hst.steps.length, "step")));
          }
          g.append(sv("text", { x: x + 10, y: cy + 34, class: "rv-t-sub" }, cut(hst.kind, hst.skipped ? 18 : 28)));
          if (hst.skipped) g.append(sv("text", { x: x + CARDW - 10, y: cy + 34, class: "rv-t-warn rv-end" }, "⚠ fragile"));
          g.append(sv("text", { x: x + 10, y: cy + 48, class: "rv-t-faint" }, cut(hst.vendor || "maker unknown", 30)));
          chips.forEach((c, i) => {
            const px = x + 10 + (i % 2) * 80, py = cy + 56 + Math.floor(i / 2) * 20;
            const chip = sv("g", { class: `rv-pc rv-pc-${c.cls}` });
            chip.append(sv("rect", { x: px, y: py, width: 76, height: 16, rx: 4 }));
            chip.append(sv("text", { x: px + 38, y: py + 12, class: "mono" }, c.name ? `${c.p} ${c.name}` : String(c.p)));
            g.append(chip);
          });
          extra.forEach((d, i) => {
            const dy = cy + hgt - 22 * (extra.length - i);
            const tag = sv("g", { class: "rv-decoy-tag" });
            tag.append(sv("rect", { x: x + 8, y: dy, width: CARDW - 16, height: 17, rx: 4 }));
            tag.append(sv("text", { x: x + 14, y: dy + 12 }, `★ decoy #${d.rank}: ${d.kind === "dns" ? "DNS record" : d.kind}`));
            g.append(tag);
          });
          hover(g, `${hst.ip} · ${hst.kind}`, [["Maker", hst.vendor || "unknown"],
            ["Open", hst.ports.map((p) => `${p} ${hst.services[String(p)] || ""}`.trim()).join("; ")],
            ["Steps", hst.steps.map((n) => `#${n}`).join(" ") || "only the sweep"],
            hst.skipped ? ["Note", "fragile: left alone after the first scan"] : null,
            ...extra.map((d) => ["Decoy", d.what])]);
          g.addEventListener("click", () => select({ kind: "host", id: hst.ip }));
          svg.append(g);
          cards[hst.ip] = g;
          cy += hgt + 10;
        }
        const quiet = list.filter((v) => !v.ports.length);
        if (quiet.length) {
          svg.append(sv("text", { x, y: cy + 12, class: "rv-t-sub" }, `no open ports (${quiet.length}):`));
          cy += 20;
          quiet.forEach((hst, i) => {
            const qx = x + (i % 2) * 90, qy = cy + Math.floor(i / 2) * 36;
            const g = sv("g", { class: "rv-card" });
            g.append(sv("rect", { class: "rv-card-box", x: qx, y: qy, width: 84, height: 30, rx: 7 }));
            g.append(sv("text", { x: qx + 8, y: qy + 13, class: "rv-t-small mono" }, short(hst.ip)));
            g.append(sv("text", { x: qx + 8, y: qy + 25, class: "rv-t-tiny" }, cut((hst.vendor || "unknown").split(" ")[0], 13)));
            hover(g, `${hst.ip} · ${hst.kind}`, [["Maker", hst.vendor || "unknown"], ["Open", "nothing (answered the sweep)"],
              ["Steps", hst.steps.map((n) => `#${n}`).join(" ") || "only the sweep"]]);
            g.addEventListener("click", () => select({ kind: "host", id: hst.ip }));
            svg.append(g);
            cards[hst.ip] = g;
          });
          cy += Math.ceil(quiet.length / 2) * 36;
        }
        maxY = Math.max(maxY, cy);
      });
      decoysIn(band).forEach((d, di) => {
        const x = X0 + groupsIn(band).length * COLW;
        const top = TOP + 16 + di * 100;
        if (di === 0) {
          svg.append(sv("line", { x1: x + CARDW / 2, y1: BUS, x2: x + CARDW / 2, y2: TOP - 8, class: "rv-wire-decoy" }));
          svg.append(sv("text", { x, y: TOP + 6, class: "rv-t-decoy" }, "Proposed decoy"));
        }
        const g = sv("g", { class: "rv-decoy-card" });
        g.append(sv("rect", { x, y: top, width: CARDW, height: 88, rx: 9 }));
        g.append(sv("text", { x: x + 10, y: top + 18, class: "rv-t-decoy mono" }, `★ ${decoyIp(d) || d.where}`));
        g.append(sv("text", { x: x + 10, y: top + 35, class: "rv-t-sub" }, "free address: a decoy host"));
        g.append(sv("text", { x: x + 10, y: top + 51, class: "rv-t-sub" }, `hit at step ${d.step}`));
        g.append(sv("text", { x: x + 10, y: top + 67, class: "rv-t-faint" }, "reserve it in DHCP"));
        hover(g, `Decoy #${d.rank}: ${decoyIp(d) || d.where}`, [["What", d.what], ["Catches", d.catches.join(", ")], ["Alerts on", d.alert]]);
        svg.append(g);
        maxY = Math.max(maxY, top + 88);
      });
      y = maxY + 60;
    });
    svg.append(sv("line", { x1: dolosX, y1: 76, x2: dolosX, y2: lastBus, class: "rv-wire-dolos" }));
    svg.setAttribute("viewBox", `0 0 ${W} ${y - 40}`);
    svg.setAttribute("width", "100%");
    byId("rv-map-legend").replaceChildren(...[["admin", "remote login open"], ["share", "file sharing open"],
      ["upnp", "UPnP or video open"], ["other", "other ports"], ["decoy", "proposed decoy (dashed)"]]
      .map(([cls, label]) => h("span", {}, h("i", { cls: `rv-key rv-key-${cls}` }), label)));
    listeners.push((sel) => {
      for (const [ip, g] of Object.entries(cards)) {
        g.classList.toggle("rv-dim", !!sel && !hostHits(byIp[ip], sel));
        g.classList.toggle("rv-sel", !!sel && sel.kind === "host" && sel.id === ip);
      }
    });
  }

  // ---- the attacker's route ----------------------------------------------------------
  function drawRoute(steps, tacticOf, stepHits) {
    const box = byId("rv-route");
    box.replaceChildren();
    steps.forEach((s, i) => {
      if (i) box.append(h("span", { cls: "rv-arrow" }, "→"));
      const tgt = s.targets.length ? s.targets.map((t) => (t.includes("/") ? "whole segment" : short(t))).join(", ") : "–";
      const hop = h("button", { cls: `rv-hop rv-ta-${tacticOf(s)}`, type: "button" }, h("small", {}, `#${s.n}`),
        `${String(s.action).replace(/_/g, " ")} `, h("b", {}, cut(tgt, 26)),
        s.status === "refused" ? " ✕" : s.status === "timeout" ? " ◷" : "");
      hop.addEventListener("click", () => select({ kind: "step", id: s.n }));
      hover(hop, `Step ${s.n}: ${s.action}`, [["Target", s.targets.join(", ") || "–"], ["Why", s.reasoning], ["Learned", s.learned]]);
      box.append(hop);
      listeners.push((sel) => hop.classList.toggle("rv-dim", !!sel && !stepHits(s, sel)));
    });
  }

  // ---- where the time went ------------------------------------------------------------
  function drawTime(V, T, steps, tacticOf) {
    const parts = [["tools", "Tools running", T.tools_s], ["timeout", "Timed out", T.timeout_s],
      ["idle", "Quiet: the agent thinking, pauses", T.idle_s]].filter((p) => p[2] > 0);
    byId("rv-timebar").replaceChildren(...parts.map(([cls, label, s]) => {
      const seg = h("div", { cls: `rv-seg rv-seg-${cls}`, title: `${label}: ${mins(s)}` },
        T.run_s && s / T.run_s > 0.14 ? `${label} · ${mins(s)}` : "");
      seg.style.flexGrow = String(s);
      return seg;
    }));
    byId("rv-timebar-legend").replaceChildren(...parts.map(([cls, label, s]) => h("span", {},
      h("i", { cls: `rv-key rv-key-seg-${cls}` }), `${label}: ${mins(s)} (${T.run_s ? Math.round(100 * s / T.run_s) : 0}%)`)));
    byId("rv-tl-legend").replaceChildren(
      ...Object.entries(V.tactics).filter(([ta]) => steps.some((s) => tacticOf(s) === ta))
        .map(([ta, name]) => h("span", {}, h("i", { cls: `rv-key rv-key-${ta}` }), `${name} (${ta})`)),
      h("span", {}, h("i", { cls: "rv-key rv-key-think" }), "agent thinking, nothing on the network"),
      h("span", {}, "✕ refused · ◷ timed out · ○ sends nothing"));
  }

  function drawGantt(V, steps, start, end, TECH, tacticOf, stepHits) {
    const svg = byId("rv-gantt");
    svg.replaceChildren();
    if (!start || !end || end <= start) return;
    const L = 290, RIGHT = 170, ROW = 24, TOPG = 30, W = 1160;
    const plotW = W - L - RIGHT, H = TOPG + steps.length * ROW + 12;
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    svg.setAttribute("width", W);
    svg.setAttribute("height", H);
    const x = (d) => L + ((d - start) / (end - start)) * plotW;
    const span = (end - start) / 1000;
    const every = (span <= 1200 ? 300 : span <= 3 * 3600 ? 600 : 1800) * 1000;
    for (let g = new Date(Math.ceil(start / every) * every); g <= end; g = new Date(+g + every)) {
      svg.append(sv("line", { x1: x(g), y1: TOPG - 6, x2: x(g), y2: H - 6, class: "rv-grid" }));
      svg.append(sv("text", { x: x(g), y: TOPG - 12, class: "rv-t-axis" }, hhmm(g)));
    }
    if (V.followups_at) {
      const px = x(date(V.followups_at));
      svg.append(sv("line", { x1: px, y1: TOPG - 6, x2: px, y2: H - 6, class: "rv-phase" }));
      svg.append(sv("text", { x: px + 4, y: H - 4, class: "rv-t-phase" }, "scan → follow-ups"));
    }
    const rows = [];
    steps.forEach((s, i) => {
      const y = TOPG + i * ROW;
      const g = sv("g", { class: "rv-row" });
      g.append(sv("rect", { x: 0, y, width: W, height: ROW, class: "rv-hit" }));
      g.append(sv("text", { x: 4, y: y + 16, class: "rv-t-sub mono" }, `#${String(s.n).padStart(2, "0")}`));
      const tg = s.targets.map((v) => (v.includes("/") ? "segment" : short(v))).join(",");
      g.append(sv("text", { x: 36, y: y + 16, class: "rv-t-label" }, `${s.action}${tg ? ` → ${cut(tg, 18)}` : ""}`));
      const st = STATUS[s.status] || STATUS["not logged"];
      if (s.start && s.end) {
        const b = date(s.start), e = date(s.end);
        const bx = x(b), ex = x(e), thinkX = x(new Date(+b - s.think_s * 1000));
        g.append(sv("line", { x1: Math.max(L, thinkX), y1: y + 12, x2: bx, y2: y + 12, class: "rv-think" }));
        const fill = s.status === "refused" ? "refused" : s.status === "timeout" ? "timeout" : tacticOf(s);
        g.append(sv("rect", { x: bx, y: y + 5, width: Math.max(5, ex - bx), height: 14, rx: 4, class: `rv-bar rv-fill-${fill}` }));
        const room = Math.max(bx + 5, ex) + 60 < W - RIGHT;
        g.append(sv("text", { x: room ? Math.max(bx + 5, ex) + 6 : Math.max(L, thinkX) - 6, y: y + 16,
          class: `rv-t-sub${room ? "" : " rv-end"}` }, `${s.took_s >= 1 ? mins(s.took_s) : "<1 s"}${s.status === "logged" ? "" : ` ${st[1]}`}`));
      }
      g.append(sv("text", { x: W - RIGHT + 10, y: y + 16, class: `rv-t-sub rv-t-${st[0]}` },
        s.status === "logged" ? `✓ ${cut(s.seen_by.join(", ").replace(/Zeek /g, ""), 22)}` : `${st[1]} ${st[2]}`));
      hover(g, `Step ${s.n}: ${s.action} (${s.mitre.map((m) => `${m} ${(TECH[m] || {}).name || ""}`).join("; ") || "no technique"})`, () => [
        s.start ? ["Ran", `${hhmmss(date(s.start))}–${hhmmss(date(s.end))} UTC (${s.took_s} s), after ${mins(s.think_s)} quiet`] : null,
        ["Command", s.argv.join(" ; ") || `none: ${s.reason || s.learned}`], ["Learned", s.learned],
        ["Logged", s.seen_by.length ? `${s.seen_by.join(", ")}: ${s.rows} rows, first after ${s.first_s} s` : st[2]]]);
      g.addEventListener("click", () => select({ kind: "step", id: s.n }));
      svg.append(g);
      rows.push([s, g]);
    });
    listeners.push((sel) => rows.forEach(([s, g]) => g.classList.toggle("rv-dim", !!sel && !stepHits(s, sel))));
  }

  // ---- what your SOC should have seen ----------------------------------------------------
  function drawSoc(rep, rows, count, checkable, soc, steps) {
    const box = byId("rv-soc-result");
    const parts = [["seen", "seen by your SOC"], ["missed", "missed"], ["unchecked", "not checked yet"],
      ["silent", "nothing to detect"]].filter(([state]) => count(state));
    const bar = h("div", { cls: "rv-meter", title: parts.map(([st, label]) => `${count(st)} ${label}`).join(", ") },
      ...parts.map(([state]) => {
        const seg = h("span", { cls: `rv-m-${state}` });
        seg.style.flexGrow = String(count(state));
        return seg;
      }));
    const legend = h("div", { cls: "rv-legend" }, ...parts.map(([state, label]) => h("span", {},
      h("i", { cls: `rv-key rv-m-${state}` }), h("b", {}, String(count(state))), ` ${label}`)));
    const dir = rep.query_dir || "out";
    const missed = count("missed");
    const head = soc
      ? [h("div", { cls: "rv-result-n" }, String(count("seen")), h("small", {}, ` / ${checkable}`)),
        h("div", {}, h("b", {}, missed ? `Your SOC missed ${plural(missed, "technique")}`
          : count("unchecked") ? "Your SOC missed nothing that was checked" : "Your SOC saw everything this run did"),
        h("p", { cls: "muted" }, missed ? "The missed ones are on top, each with what to do."
          : `${plural((soc.alerts || []).length, "alert")} on the Dolos host.`))]
      : [h("div", { cls: "rv-result-n" }, "?"),
        h("div", {}, h("b", {}, "Your SOC's detection has not been checked yet"),
          h("ol", { cls: "rv-steps" },
            h("li", {}, "Run the query of this run in your SIEM. ", rep.kql ? copyButton(rep.kql, "Copy Sentinel query") : null,
              h("div", { cls: "muted" }, "Splunk and Elastic: ", h("span", { cls: "mono" }, `${dir}/splunk_query.spl`), ", ",
                h("span", { cls: "mono" }, `${dir}/elastic_query.esql`))),
            h("li", {}, "Export the result as CSV or JSON."),
            h("li", {}, "Run ", h("span", { cls: "mono" }, "./dolos compare export.csv"), ". This list then shows what was missed.")))];
    box.className = `rv-result rv-result-${soc ? (missed ? "crit" : "good") : "warn"}`;
    box.replaceChildren(h("div", { cls: "rv-result-head" }, ...head), rows.length ? bar : "", rows.length ? legend : "");

    const warn = byId("rv-soc-warn");
    warn.hidden = !!rep.window;
    warn.textContent = "Dolos's own sensor recorded nothing during this run, so this list cannot say what was "
      + "visible on the network. Run ./dolos up, which checks the sensor.";

    const node = (label, [level, icon, text], detail) => h("span", { cls: `rv-node rv-node-${level}` },
      h("span", { cls: "rv-node-i" }, icon), h("span", {}, h("small", {}, label), h("b", {}, text),
        detail ? h("small", { cls: "rv-node-d", title: detail }, cut(detail, 44)) : null));
    byId("rv-soc").replaceChildren(...rows.map((r) => {
      const [level, icon] = SIEM[r.siem] || SIEM.unchecked;
      const one = r.targets.length === 1;
      const where = r.targets.length ? ` · ${one ? r.targets[0] : `${r.targets.length} targets`}` : "";
      const mine = steps.filter((s) => r.steps.includes(s.n));
      return h("details", { cls: `rv-sr rv-sr-${r.siem}` },
        h("summary", {},
          h("span", { cls: `rv-sr-i rv-st-${level}` }, icon),
          h("span", { cls: "rv-sr-what" }, h("b", {}, r.did),
            h("small", {}, h("span", { cls: "rv-tag mono", title: r.name }, r.id), ` ${plural(r.steps.length, "step")}${where}`)),
          h("span", { cls: "rv-flow" },
            node("On the network", NETWORK[r.network] || NETWORK["not measured"], r.seen_by.join(", ")),
            h("span", { cls: "rv-flow-a" }, "→"),
            node("Your SOC", SIEM[r.siem] || SIEM.unchecked, r.alerts.join(", "))),
          h("span", { cls: "rv-sr-todo" }, r.todo)),
        h("div", { cls: "rv-sr-body" }, ...mine.map((s) => h("div", { cls: "rv-sr-step" },
          h("span", { cls: "mono" }, `#${s.n}`),
          h("span", { cls: "mono rv-nowrap" }, s.start ? `${hhmmss(date(s.start))} UTC` : "–"),
          h("span", {}, h("div", { cls: "rv-cmd" }, s.argv.join("\n") || s.action),
            h("div", { cls: "muted small" }, `${s.targets.join(", ") || "no target"} · ${s.seen_by.length
              ? `${s.seen_by.join(", ")}: ${plural(s.rows, "log row")}` : (STATUS[s.status] || STATUS["not logged"])[2]}`)),
          s.argv.length ? copyButton(s.argv.join("\n")) : null))));
    }));
  }

  // ---- the bar with the sections -----------------------------------------------------------
  function drawNav(missed, open, soc, routes) {
    const put = (id, n, level, title) => {
      const el = byId(id);
      el.hidden = !n;
      el.textContent = String(n);
      el.title = title;
      el.className = `rv-count rv-count-${level}`;
    };
    if (soc) put("rv-nav-soc", missed, "crit", `${plural(missed, "technique")} your SOC missed`);
    else put("rv-nav-soc", open, "warn", `${plural(open, "technique")} not checked yet`);
    put("rv-nav-fix", routes, "serious", `${plural(routes, "route")} to close`);
    markSection();
  }

  // Light up the section the reader is in: the last one whose heading passed under the bar.
  function markSection() {
    const nav = byId("rv-nav");
    if (!nav || nav.hidden) return;
    const line = nav.getBoundingClientRect().bottom + 60;
    const links = [...nav.querySelectorAll("a")];
    let current = links[0];
    for (const a of links) {
      const target = byId(a.getAttribute("href").slice(1));
      if (target && target.getBoundingClientRect().top <= line) current = a;
    }
    // At the end of the page the last section may be too short to reach the bar.
    if (innerHeight + scrollY >= document.documentElement.scrollHeight - 4) current = links[links.length - 1];
    for (const a of links) {
      if (a === current) a.setAttribute("aria-current", "true");
      else a.removeAttribute("aria-current");
    }
  }
  let ticking = false;
  addEventListener("scroll", () => {
    if (ticking) return;
    ticking = true;
    requestAnimationFrame(() => { ticking = false; markSection(); });
  }, { passive: true });
  addEventListener("resize", markSection);

  // ---- SOC hunt ------------------------------------------------------------------------
  function copyButton(text, label = "copy") {
    const b = h("button", { cls: "rv-copy", type: "button" }, label);
    b.addEventListener("click", (ev) => {
      ev.preventDefault();
      ev.stopPropagation();
      if (!navigator.clipboard) return;
      navigator.clipboard.writeText(text).then(() => {
        b.textContent = "copied";
        setTimeout(() => { b.textContent = label; }, 1500);
      }, () => {});
    });
    return b;
  }

  function drawHunt(rep, V, steps, TECH, source, tacticOf, stepHits) {
    byId("rv-hunt-lead").textContent = "Every step with what your SIEM needs to find it: the time "
      + `window in UTC, the source (${source}), the exact command, the target and the ATT&CK technique. `
      + "\"Logged\" is what Dolos's own sensor recorded and how fast; your SIEM may differ. Click a "
      + "row to see the step on the map and the timeline.";
    const table = byId("rv-hunt");
    const tbody = h("tbody");
    table.replaceChildren(h("thead", {}, h("tr", {}, ...["#", "Time (UTC)", "Technique", "Command", "Target", "Logged by", "Status", ""].map((x) => h("th", {}, x)))), tbody);
    let tactic = null, text = "";
    const rows = steps.map((s) => {
      const tr = h("tr", {},
        h("td", { cls: "mono" }, String(s.n)),
        h("td", { cls: "mono rv-nowrap" }, s.start ? hhmmss(date(s.start)) : "–", h("br"), h("span", { cls: "muted" }, `+${s.took_s} s`)),
        h("td", {}, ...(s.mitre.length ? s.mitre.map((m) => h("div", {}, h("span", { cls: "mono" }, m), " ", h("span", { cls: "muted" }, (TECH[m] || {}).name || ""))) : [h("span", { cls: "muted" }, "–")])),
        h("td", {}, h("div", { cls: "rv-cmd" }, s.argv.join("\n") || `(none) ${s.reason || ""}`),
          s.reasoning ? h("div", { cls: "muted rv-clamp", title: s.reasoning }, `why: ${s.reasoning}`) : null),
        h("td", { cls: "mono", title: s.targets.join(", ") }, s.targets.length > 3
          ? `${s.targets.slice(0, 3).join(", ")} +${s.targets.length - 3} more` : s.targets.join(", ") || "–"),
        h("td", {}, s.seen_by.length ? `${s.seen_by.join(", ")} · ${s.rows} rows · first ${s.first_s} s` : "–"),
        h("td", {}, badge(STATUS[s.status] || STATUS["not logged"])),
        h("td", {}, s.argv.length ? copyButton(s.argv.join("\n")) : null));
      tr.addEventListener("click", () => select({ kind: "step", id: s.n }));
      tbody.append(tr);
      return [s, tr];
    });
    const apply = (sel) => {
      for (const [s, tr] of rows) {
        const hay = [s.action, s.argv.join(" "), s.targets.join(" "), s.mitre.join(" "), s.reasoning].join(" ").toLowerCase();
        tr.hidden = !((!tactic || tacticOf(s) === tactic) && (!text || hay.includes(text)));
        tr.classList.toggle("rv-hl", !!sel && stepHits(s, sel));
      }
    };
    listeners.push(apply);
    const chips = [];
    const chip = (label, ta) => {
      const c = h("button", { cls: `rv-chip${ta === null ? " rv-on" : ""}`, type: "button" }, label);
      c.addEventListener("click", () => { tactic = ta; chips.forEach((x) => x.classList.toggle("rv-on", x === c)); apply(selected); });
      chips.push(c);
      return c;
    };
    const search = h("input", { type: "search" });
    search.placeholder = "Filter: host, tool, technique…";
    search.addEventListener("input", () => { text = search.value.toLowerCase(); apply(selected); });
    byId("rv-filters").replaceChildren(chip("All", null),
      ...Object.entries(V.tactics).filter(([ta]) => steps.some((s) => tacticOf(s) === ta)).map(([ta, name]) => chip(name, ta)),
      search);
    apply(null);
    byId("rv-kql").textContent = rep.kql || "(no query file next to the report)";
    byId("rv-kql-copy").replaceChildren(rep.kql ? copyButton(rep.kql) : "");
  }

  // ---- decoys --------------------------------------------------------------------------
  function drawDecoys(V, TECH) {
    byId("rv-decoys").replaceChildren(...(V.decoys.length ? V.decoys.map((d) => h("div", { cls: "rv-decoy" },
      h("div", { cls: "rv-decoy-n" }, `DECOY #${d.rank}`), h("h5", {}, d.what),
      h("dl", {},
        h("dt", {}, "Where"), h("dd", { cls: "mono" }, d.where),
        h("dt", {}, "Why here"), h("dd", {}, `the intruder came here at step ${d.step}${d.missed.length ? `; your SIEM missed ${d.missed.join(", ")}` : ""}${d.on_route ? "; on a route to a target" : ""}`),
        h("dt", {}, "Catches"), h("dd", {}, d.catches.map((c) => `${c} ${(TECH[c] || {}).name || ""}`.trim()).join("; ")),
        h("dt", {}, "Alerts on"), h("dd", {}, d.alert),
        h("dt", {}, "Set it up"), h("dd", {}, SETUP[d.kind] || ""))))
      : [h("p", { cls: "muted" }, "This run gave no grounds for a decoy.")]));
  }

  window.DolosRunView = { render };
})();
