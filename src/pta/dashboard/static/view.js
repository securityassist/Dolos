// The report: one run, arranged for the SOC and for IT. Red is the intruder and what it found
// open, blue is the defence. Data: report.json's "view" (built by pta.detections.runview from the
// audit log and the sensor), plus the run and the SIEM check.
//
// Text in here can come from a scanned host (page titles, share names, what a step learned), so it
// only ever goes in as textContent. The page's policy blocks style attributes: colour comes from
// CSS classes, and the few computed sizes and places go through CSSOM (node.style.x = ...).
"use strict";

(() => {
  const NS = "http://www.w3.org/2000/svg";
  const byId = (id) => document.getElementById(id);

  function h(tag, opts = {}, ...kids) {
    const node = document.createElement(tag);
    if (opts.cls) node.className = opts.cls;
    if (opts.title) node.title = opts.title;
    if (opts.type) node.setAttribute("type", opts.type);
    for (const kid of kids) {
      if (kid === null || kid === undefined || kid === false) continue;
      node.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return node;
  }
  const px = (node, at) => {
    for (const [k, v] of Object.entries(at)) node.style[k] = typeof v === "number" ? `${v}px` : v;
    return node;
  };
  function star() {
    const s = document.createElementNS(NS, "svg");
    s.setAttribute("viewBox", "0 0 24 24");
    s.setAttribute("class", "star");
    s.setAttribute("aria-hidden", "true");
    const p = document.createElementNS(NS, "path");
    p.setAttribute("d", "M12 1.5l3.2 6.9 7.5.9-5.5 5.2 1.4 7.4L12 18.2l-6.6 3.7 1.4-7.4L1.3 9.3l7.5-.9z");
    s.append(p);
    return s;
  }

  const date = (s) => new Date(s);
  const hhmm = (d) => d.toISOString().slice(11, 16);
  const hhmmss = (d) => d.toISOString().slice(11, 19);
  const num = (n) => Number(n).toLocaleString("en-US");
  const plural = (n, word) => `${num(n)} ${word}${n === 1 ? "" : "s"}`;
  const cut = (s, n) => (String(s).length > n ? `${String(s).slice(0, n - 1)}…` : String(s));
  const cap = (s) => String(s).slice(0, 1).toUpperCase() + String(s).slice(1);
  const dot = (s) => (/[.!?]$/.test(String(s).trim()) ? String(s).trim() : `${String(s).trim()}.`);
  // What a step learned, as words: some results are a small JSON object.
  const plain = (s) => (String(s).startsWith("{") ? String(s).replace(/[{}"]/g, "") : String(s));
  const word = (n) => ["No", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine", "Ten"][n] || num(n);
  const list = (items) => (items.length < 2 ? items.join("") : `${items.slice(0, -1).join(", ")} and ${items[items.length - 1]}`);
  const ipsIn = (text) => String(text).match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [];
  const ipKey = (ip) => String(ip).split(".").reduce((n, x) => n * 256 + (Number(x) || 0), 0);
  // Addresses in running text in the fixed-width font.
  const mono = (text) => String(text).split(/(\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+|\/\d+)?\b)/)
    .map((part, i) => (i % 2 ? h("span", { cls: "m" }, part) : part));

  const STEP = {
    ping_sweep: "Sweep", port_scan: "Port scan", service_detect: "Version scan", vuln_scan: "Version scan",
    udp_scan: "UDP scan", cldap_ping: "LDAP ping", ldap_query: "LDAP query", nse_safe: "Service check",
    web_fingerprint: "Web fingerprint", http_probe: "Web paths", web_content_scan: "Web wordlist scan",
    dns_zone_transfer: "DNS zone transfer", dns_srv_lookup: "DNS service lookup",
    reverse_dns_sweep: "Reverse DNS sweep", smb_list_shares: "List file shares", smb_enum: "SMB enumeration",
    tls_cert_inspect: "TLS certificate", snmp_query: "SNMP query", passive_discovery: "Listening",
    rpc_endpoint_enum: "RPC endpoints", kerbrute_userenum: "Account name check",
    nfs_list_exports: "NFS exports", rsync_module_list: "Rsync modules", smtp_user_enum: "Mail address check",
    wordpress_enum: "WordPress check", domain_trust_enum: "Domain trusts", ipv6_discovery: "IPv6 discovery",
    password_policy_discovery: "Password policy",
  };
  const stepName = (s) => STEP[s.action] || cap(String(s.action).replace(/_/g, " "));
  const PORT = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 81: "HTTP", 88: "Kerb",
    110: "POP3", 111: "RPC", 135: "RPC", 139: "SMB", 143: "IMAP", 161: "SNMP", 389: "LDAP", 443: "HTTPS",
    445: "SMB", 464: "Kpwd", 515: "LPD", 554: "RTSP", 631: "IPP", 636: "LDAPS", 1433: "MSSQL",
    1900: "UPnP", 2049: "NFS", 3268: "GC", 3269: "GC", 3306: "MySQL", 3389: "RDP", 5000: "UPnP",
    5432: "PgSQL", 5900: "VNC", 5985: "WinRM", 8008: "Cast", 8009: "Cast", 8080: "HTTP", 8443: "HTTPS",
    9100: "Print",
  };
  const SENSOR = {
    conn: "connections", dns: "DNS", http: "HTTP", ldap: "LDAP", ldap_search: "LDAP", snmp: "SNMP",
    dce_rpc: "DCE/RPC", smb_files: "SMB", smb_mapping: "SMB", ssl: "TLS", x509: "TLS", kerberos: "Kerberos",
    ssh: "SSH", smtp: "SMTP", ntlm: "NTLM", rpc: "RPC",
  };
  const sensors = (names) => [...new Set(names.map((n) => {
    const m = /^Zeek (\S+)$/.exec(n);
    return m ? SENSOR[m[1]] || m[1] : n;
  }))].join(", ");
  const LEVEL = { critical: "Fix now", serious: "Do first", warning: "Check", note: "Note" };

  // --- the host the reader picked: the map, the list under it and the timeline follow -------
  let listeners = [];
  let picked = null;
  function pick(ip) {
    picked = picked === ip ? null : ip;
    listeners.forEach((f) => f(picked));
  }

  let lastKey = null;

  function render(rep) {
    const V = rep && rep.view;
    byId("view").hidden = !V;
    byId("nav").hidden = !V;
    const run = (rep && rep.run) || {};
    byId("run-label").replaceChildren(...(run.run_id ? ["Run ", h("span", { cls: "m" }, run.run_id),
      run.started ? `, ${date(run.started).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" })}` : ""] : []));
    if (!V) { lastKey = null; return; }
    const key = [run.run_id, V.steps.length, JSON.stringify(rep.soc || null).length,
      (rep.kql || "").length, V.decoys.length].join("|");
    if (key === lastKey) return;   // polled every two seconds: build once per report
    lastKey = key;
    listeners = [];
    picked = null;
    const error = byId("view-error");
    error.hidden = true;
    try {
      drawMap(V, run);
      drawPicked(V);
      drawFacts(rep, V, run);
      drawLogs(V, run);
      drawSeen(rep, V);
      drawRoutes(V, run);
      drawFixes(V, run);
      drawDecoys(V);
      drawRun(V, run);
    } catch (err) {
      error.hidden = false;
      error.textContent = `The report could not be drawn: ${err.message}. The full report as text has everything.`;
      throw err;
    }
  }

  // ---- network map ----------------------------------------------------------------------
  // Seven columns of cards per segment, under the line that is the segment's network.
  const LEFT = 64, STEPX = 180, CARD = 164, COLS = 7, GAP = 12, WIDE = 1312;
  const ORDER = ["Servers", "Storage", "Network", "Cameras", "Media", "Printers", "Smart home / IoT", "Unknown"];
  const GROUP = { Unknown: "Other hosts", "Smart home / IoT": "Smart home, IoT" };
  const FEW_QUIET = 4;       // more hosts without an open port than this: small cards of their own

  function legend(box, items) {
    box.replaceChildren(...items.map(([cls, text]) => h("span", {}, h("i", { cls }), text)));
  }

  function hostCard(x, decoys) {
    const ports = [...x.ports.map((p) => [p, p === 49152 && !x.ports.includes(135) ? "UPnP" : PORT[p]]),
      ...x.udp_ports.map((p) => [p, PORT[p] || "UDP"])];
    const shown = ports.length > 14 ? ports.slice(0, 13) : ports;
    const detail = x.skipped ? "Fragile, left alone" : x.domain || "";
    const badges = [...x.found, ...(x.vulns.length ? ["Known exploited"] : [])];
    const kind = { device: "host", web: "path", dns: "name", share: "share", account: "account" };
    const card = h("button", { cls: "card-host", type: "button",
      title: `${x.ip}, ${x.label}${x.vendor ? `, made by ${x.vendor}` : ""}` },
    h("span", { cls: "m ip" }, x.ip), h("span", { cls: "name" }, x.label),
    detail ? h("span", { cls: "detail" }, detail) : null,
    ports.length ? h("span", { cls: "ports" }, ...shown.map(([p, name]) => h("span", { cls: `m ${`${p}${name || ""}`.length > 8 ? "long" : ""}` }, name ? `${p} ${name}` : p)),
      ports.length > shown.length ? h("span", { cls: "m" }, `+${ports.length - shown.length}`) : null) : null,
    ...[...new Set(badges)].map((b) => h("span", { cls: "tag tag-red" }, b)),
    ...decoys.map((d) => h("span", { cls: "tag tag-blue" }, star(), `Decoy ${d.rank}: ${kind[d.kind] || d.kind}`)));
    card.setAttribute("aria-pressed", "false");
    card.addEventListener("click", () => pick(x.ip));
    listeners.push((ip) => card.setAttribute("aria-pressed", String(ip === x.ip)));
    const rows = Math.ceil((shown.length + (ports.length > shown.length ? 1 : 0)) / 2);
    return { node: card, tall: 62 + (detail ? 18 : 0) + (rows ? 6 + rows * 24 : 0)
      + 30 * (new Set(badges).size + decoys.length) };
  }
  const plainCard = (cls, tall, ip, name, detail) => ({ tall, node: h("div", { cls: `card-host ${cls}`, title: `${ip}, ${name}` },
    h("span", { cls: "m ip" }, ip), h("span", { cls: "name" }, ...[].concat(name)), h("span", { cls: "detail" }, detail)) });

  // Cards of one group, over as many columns as a column height allows.
  function split(cards, limit) {
    const cols = [];
    let col = null, tall = 0;
    for (const c of cards) {
      if (!col || tall + GAP + c.tall > limit) { col = []; cols.push(col); tall = -GAP; }
      col.push(c);
      tall += GAP + c.tall;
    }
    return cols;
  }
  const height = (col) => col.reduce((n, c) => n + c.tall + GAP, -GAP);

  // The lowest band in which everything fits next to each other. What is no host (a proposed
  // decoy, an address that was only named) may stand under a short column. Too many hosts for one
  // line: the rest goes on a next line.
  function columns(groups) {
    const tallest = Math.max(62, ...groups.flatMap((g) => g.cards.map((c) => c.tall)));
    const lay = (limit) => {
      const cols = groups.flatMap((g) => split(g.cards, limit).map((cards, i) => (
        { title: i ? "" : g.title, cls: g.cls, cards, under: [], tall: height(cards), whole: i === 0 && split(g.cards, limit).length === 1 })));
      for (const cls of ["mute", "blue"]) {
        while (cols.length > COLS) {
          const c = cols.find((x) => x.cls === cls && x.whole && !x.under.length);
          const under = c && cols.filter((x) => x !== c && x.tall + 58 + c.tall <= limit)
            .sort((a, b) => (b.cls === "blue") - (a.cls === "blue") || a.tall - b.tall)[0];
          if (!under) break;
          under.under.push(c);
          under.tall += 58 + c.tall;
          cols.splice(cols.indexOf(c), 1);
        }
      }
      return cols;
    };
    let best = lay(tallest);
    for (let limit = tallest; best.length > COLS && limit <= Math.max(560, tallest); limit += 8) {
      const cols = lay(limit);
      if (Math.ceil(cols.length / COLS) < Math.ceil(best.length / COLS)) best = cols;
    }
    return best;
  }

  function drawMap(V, run) {
    const map = byId("map");
    map.replaceChildren();
    const put = (node, at) => { map.append(px(node, at)); return node; };
    const line = (cls, left, top, width, tall) => put(h("i", { cls: `wire ${cls}` }), { left, top, width, height: tall });
    const domain = Object.fromEntries((run.findings || []).map((f) => [f.ip, f.domain]));
    const breach = !!run.breach;

    const spine = line("w-red", 22, 72, 3, 0);
    put(h("div", { cls: "place place-red" }, h("b", {}, "Dolos"), " ", h("span", { cls: "m" }, V.source.join(", ") || "this host"),
      h("small", {}, breach ? "One account, inside the network" : "No account, inside the network")), { left: 0, width: 264 });
    put(h("div", { cls: "place place-net" }, "Internet"), { left: 560, width: 180 });
    const never = (run.exclude || []).map((x) => x.replace(/\/32$/, ""));
    put(h("div", { cls: "place place-never", title: never.join(", ") }, h("b", {}, "Never touched"),
      h("small", {}, never.length ? cut(never.join(", "), 32) : "Nothing was excluded")), { left: 1064, width: 244 });

    // Which segment each host is in (the run measured it); the rest in a band of their own.
    const seen = new Set();
    const bands = V.segments.map((seg) => {
      const hosts = V.hosts.filter((x) => (seg.hosts || []).includes(x.ip) && !seen.has(x.ip));
      hosts.forEach((x) => seen.add(x.ip));
      return { seg, hosts, named: V.named.filter((n) => n.segment === seg.network) };
    });
    const rest = { seg: { network: bands.length ? "Other addresses" : (run.scope || []).join(", ") },
      hosts: V.hosts.filter((x) => !seen.has(x.ip)), named: V.named.filter((n) => !n.segment) };
    if (rest.hosts.length || rest.named.length) bands.push(rest);
    const shown = bands.filter((b) => b.hosts.length || b.named.length);
    const devices = V.decoys.filter((d) => d.kind === "device");

    let y = 160;
    shown.forEach((band, bi) => {
      const seg = band.seg;
      const info = [plural(band.hosts.length, "live host"), seg.hops === 0 ? "same segment as Dolos"
        : seg.filtered ? "behind a filter" : seg.hops ? `${plural(seg.hops, "hop")} away` : ""].filter(Boolean).join(", ");
      put(h("div", { cls: "seg" }, h("span", { cls: "m" }, seg.network || "Scope"), " ", h("small", {}, info)), { left: LEFT, top: y - 32 });
      if (bi === 0) line("w-ink", 649, 72, 2, 90);

      const quiet = band.hosts.filter((x) => !x.ports.length && !x.udp_ports.length && !x.skipped);
      const small = quiet.length > FEW_QUIET ? quiet : [];
      const groups = [];
      for (const name of ORDER) {
        const members = band.hosts.filter((x) => x.group === name && !small.includes(x));
        if (!members.length) continue;
        const cards = members.map((x) => ({ ip: x.ip, ...hostCard({ ...x, domain: x.group === "Servers" ? domain[x.ip] : "" },
          V.decoys.filter((d) => d.kind !== "device" && ipsIn(d.where).includes(x.ip))) }));
        cards.sort((a, b) => b.tall - a.tall || ipKey(a.ip) - ipKey(b.ip));
        groups.push({ title: GROUP[name] || name, cls: "", cards });
      }
      const deco = devices.filter((d) => (band.seg.hosts || []).length && d.where.includes(`in ${seg.network}`));
      if (deco.length) {
        groups.push({ title: "Proposed decoy", cls: "blue", cards: deco.map((d) => plainCard("is-decoy", 98,
          ipsIn(d.where)[0] || "", [star(), ` Decoy ${d.rank}: host`], `Free address. Step ${d.step} would have hit it.`)) });
      }
      for (const [tried, title] of [[false, "Named, not scanned"], [true, "Named, no answer"]]) {
        const cards = band.named.filter((n) => n.tried === tried)
          .map((n) => plainCard("is-named", 80, n.ip, n.label, n.source));
        if (cards.length) groups.push({ title, cls: "mute", cards });
      }

      const cols = columns(groups);
      for (let from = 0; from < Math.max(cols.length, 1); from += COLS) {
        const part = cols.slice(from, from + COLS);
        line("w-bus", 24, y + 2, WIDE - 28, 4);
        let low = y + 30;
        part.forEach((col, ci) => {
          const x = LEFT + ci * STEPX;
          const tone = col.cls === "blue" ? "w-blue" : col.cls === "mute" ? "w-mute" : "w-ink";
          line(tone, x + CARD / 2 - 1, y + 4, 2, col.title ? 20 : 50);
          const stack = (c, top) => {
            if (c.title) put(h("div", { cls: `col-t ${c.cls}` }, c.title), { left: x, top });
            let cy = top + 28;
            for (const card of c.cards) {
              put(card.node, { left: x, top: cy, height: card.tall });
              cy += card.tall + GAP;
            }
            return cy - GAP;
          };
          let end = stack(col, y + 30);
          for (const c of col.under) end = stack(c, end + 30);
          low = Math.max(low, end);
        });
        y = low + 48;
      }
      if (small.length) {
        put(h("div", { cls: "col-t" }, `No open ports (${small.length})`), { left: LEFT, top: y - 20 });
        small.sort((a, b) => ipKey(a.ip) - ipKey(b.ip)).forEach((x, i) => {
          const { node } = hostCard({ ...x, label: x.vendor || (x.label === "No open ports" ? "Unknown maker" : x.label) }, []);
          put(node, { left: LEFT + (i % COLS) * STEPX, top: y + 8 + Math.floor(i / COLS) * (62 + GAP), height: 62 });
        });
        y += 8 + Math.ceil(small.length / COLS) * (62 + GAP) + 36;
      }
      const lastBus = [...map.querySelectorAll(".w-bus")].pop();
      spine.style.height = `${parseInt(lastBus.style.top, 10) - 70}px`;
      y += 64;
    });
    map.style.height = `${Math.max(160, y - 108)}px`;
    legend(byId("map-legend"), [["k k-red", "Intruder, and what it found open"], ["k k-blue", "Proposed decoy"],
      ["k k-live", "Live host"], ["k k-named", "Named, no scan result"]]);
  }

  function drawPicked(V) {
    const box = byId("picked");
    const byIp = Object.fromEntries(V.hosts.map((x) => [x.ip, x]));
    const show = (ip) => {
      const x = byIp[ip];
      if (!x) {
        box.replaceChildren(h("p", { cls: "mute" }, "Pick a host to see what the intruder did there. The timeline below "
          + "follows along. What a host is, is a guess from its ports and its answers."));
        return;
      }
      const open = [...x.ports.map(String), ...x.udp_ports.map((p) => `${p}/udp`)];
      const mine = V.steps.filter((s) => s.targets.includes(ip));
      box.replaceChildren(h("h2", {}, "What happened on ", h("span", { cls: "m" }, ip)),
        ...mine.map((s) => h("div", { cls: "did" }, h("span", { cls: "m" }, s.start ? hhmmss(date(s.start)) : "–"),
          h("b", {}, stepName(s)), h("span", {}, s.status === "refused" ? "Refused by the cage: nothing was sent"
            : s.action === "port_scan" ? (open.length ? `Open: ${cut(open.join(", "), 120)}` : "Nothing open") : cut(plain(s.learned), 220)))),
        mine.length ? "" : h("p", { cls: "mute" }, "Only the sweep that found it."));
    };
    listeners.push(show);
    show(null);
  }

  // ---- the run in four facts ---------------------------------------------------------------
  function drawFacts(rep, V, run) {
    const open = V.hosts.filter((x) => x.ports.length || x.udp_ports.length).length;
    const refused = V.steps.filter((s) => s.status === "refused").length;
    const rows = V.soc_rows;
    const could = rows.filter((r) => r.siem !== "silent").length;
    const kev = V.hosts.reduce((n, x) => n + x.vulns.length, 0);
    const fact = (k, ...v) => h("div", {}, h("dt", {}, k), h("dd", {}, ...v));
    byId("facts").replaceChildren(
      fact(plural(V.hosts.length, "live host"), `${open} with open ports, in ${plural(Math.max(1, V.segments.length), "segment")}`),
      fact(plural(rows.length, "technique"), `${could} your SOC could have detected`),
      fact(plural(V.steps.length, "step"), refused ? `${refused} refused by the cage` : "None refused by the cage"),
      run.cve_list ? fact(kev ? plural(kev, "known exploit") : "Known exploits", kev ? "Update these first: see Fix" : "No version matched the list")
        : fact("Known exploits", "Not checked. Run ", h("code", {}, "./dolos update-cve")));
  }

  // ---- the timeline: how much each step left in the logs --------------------------------------
  const BANDS = [
    { id: "loud", name: "Loud", text: "Over 1,000 log rows", fits: (s) => s.rows > 1000, above: 0, tall: 62 },
    { id: "clear", name: "Noticeable", text: "100 to 1,000 log rows", fits: (s) => s.rows >= 100, above: 0, tall: 62 },
    { id: "quiet", name: "Quiet", text: "Under 100 log rows", fits: (s) => s.rows > 0, above: 40, tall: 104 },
    { id: "none", name: "No trace", text: "Not in Dolos's own sensor", fits: (s) => s.status !== "refused", above: 0, tall: 62 },
    { id: "blocked", name: "Blocked", text: "Nothing was sent", fits: () => true, above: 0, tall: 62 },
  ];

  function drawLogs(V, run) {
    const plot = byId("logs");
    plot.replaceChildren();
    const steps = V.steps.filter((s) => s.start);
    if (!steps.length) return;
    const found = Object.fromEntries(V.route_steps.map((r) => [r.n, r.what]));
    const bandOf = (s) => (s.status === "refused" ? BANDS[4] : BANDS.find((b) => b.fits(s)));
    const used = BANDS.filter((b) => steps.some((s) => bandOf(s) === b));
    const t0 = +date(run.started || steps[0].start), t1 = Math.max(+date(run.ended || steps[steps.length - 1].end), t0 + 60000);
    const at = (t) => 1 + 98 * (t - t0) / (t1 - t0);

    const middle = {};
    let y = 0;
    for (const b of used) { middle[b.id] = y + b.above + 30; y += b.tall; }
    const area = px(h("div", { cls: "plot" }), { height: y + 30 });
    const span = (t1 - t0) / 60000;
    const every = [1, 2, 5, 10, 20, 30, 60, 120, 240, 360, 720, 1440].find((m) => span / m <= 8) || 2880;
    for (let t = Math.ceil(t0 / (every * 60000)) * every * 60000; t <= t1; t += every * 60000) {
      area.append(px(h("i", { cls: "tick" }), { left: `${at(t)}%`, height: y }),
        px(h("span", { cls: "tick-t" }, hhmm(date(t))), { left: `${at(t)}%`, top: y + 6 }));
    }
    for (const b of used) {
      plot.append(px(h("div", { cls: "band-t" }, h("b", {}, b.name), h("small", {}, b.text)), { top: middle[b.id] - 21 }));
      area.append(px(h("i", { cls: "rail" }), { top: middle[b.id] - 1 }));
    }

    // Words only where they fit: the loud steps next to their dot, the open routes above it.
    const WIDTH = 1000;   // the plot is at least this wide, so what fits here fits
    const taken = steps.map((s) => {
      const x = at(+date(s.start)) / 100 * WIDTH;
      return { row: bandOf(s).id, from: x - 2, to: x + 2 };
    });
    const free = (row, from, to) => {
      if (from < 0 || to > WIDTH || taken.some((t) => t.row === row && from < t.to + 8 && to > t.from - 8)) return false;
      taken.push({ row, from, to });
      return true;
    };
    const say = (s, cls, title, wide) => {
      const b = bandOf(s), x = at(+date(s.start)) / 100 * WIDTH;
      const node = h("div", { cls: `say ${cls}` }, h("b", {}, title), h("small", {}, plural(s.rows, "row")));
      if (cls === "say-over") {
        if (!free(`${b.id}-over`, x - wide / 2, x + wide / 2)) return;
        px(node, { left: `${x / WIDTH * 100}%`, top: middle[b.id] - 54 });
      } else {
        const left = x + 12 + wide > WIDTH;
        if (!(left ? free(b.id, x - 12 - wide, x - 12) : free(b.id, x + 12, x + 12 + wide))) return;
        px(node, { left: `${x / WIDTH * 100}%`, top: middle[b.id] - 20 });
        if (left) node.classList.add("say-left");
      }
      area.append(node);
    };
    for (const s of steps.filter((v) => found[v.n])) say(s, bandOf(s).id === "quiet" ? "say-over" : "say-by", found[s.n], 134);
    for (const s of steps.filter((v) => !found[v.n] && ["loud", "clear"].includes(bandOf(v).id)).sort((a, b) => b.rows - a.rows)) {
      const what = s.targets.length > 1 ? ` of ${s.targets.length} hosts` : s.targets.length ? ` of ${s.targets[0]}` : "";
      say(s, "say-by", stepName(s) + what, 7.4 * (stepName(s) + what).length + 12);
    }
    for (const s of steps) {
      const b = bandOf(s);
      const text = `Step ${s.n}, ${stepName(s)}, ${hhmmss(date(s.start))} UTC, ${b.id === "blocked" ? "refused by the cage" : plural(s.rows, "log row")}`;
      const node = px(h("span", { cls: `dot ${b.id === "blocked" ? "dot-no" : found[s.n] ? "dot-red" : ""}`, title: text }),
        { left: `${at(+date(s.start))}%`, top: middle[b.id] - 8 });
      node.setAttribute("role", "img");
      node.setAttribute("aria-label", text);
      listeners.push((ip) => node.classList.toggle("dim", !!ip && !s.targets.includes(ip)));
      area.append(node);
    }
    plot.append(area);
    plot.setAttribute("aria-label", `Timeline of ${plural(steps.length, "step")} in UTC, sorted by how many rows each left in Dolos's own sensor`);
    plot.style.height = `${y + 30}px`;

    const total = steps.reduce((n, s) => n + s.rows, 0);
    const loud = steps.filter((s) => s.rows > 1000);
    const hits = steps.filter((s) => found[s.n]);
    const said = [];
    if (!total) said.push("Dolos's own sensor recorded nothing in this run, so this shows when each step ran, not how visible it was.");
    else if (loud.length) said.push(`${word(loud.length)} loud ${loud.length === 1 ? "step" : "steps"} made ${Math.round(100 * loud.reduce((n, s) => n + s.rows, 0) / total)}% of the log rows.`);
    if (total && hits.length) {
      const rows = hits.map((s) => num(s.rows));
      said.push(hits.length === 1 ? `The step that found an open route left ${plural(hits[0].rows, "row")}.`
        : `The ${word(hits.length).toLowerCase()} steps that found an open route left ${list(rows)} rows.`);
      if (hits.every((s) => s.rows < 100)) said.push("Those are the easy ones to miss.");
    }
    byId("logs-lead").textContent = said.join(" ");
    legend(byId("logs-legend"), [["k k-dot k-red", "Found an open route"], ["k k-dot k-mute", "Other step"], ["k k-dot k-no", "Refused by the cage"]]);
    const quiet = V.time.idle_s / Math.max(1, V.steps.length);
    const pause = quiet >= 90 ? `about ${plural(Math.round(quiet / 60), "minute")}` : `about ${plural(Math.max(1, Math.round(quiet)), "second")}`;
    const ai = (run.planner || {}).kind === "llm";
    byId("logs-note").replaceChildren(`Times in UTC. The gaps are ${ai ? "the agent thinking" : "pauses"}, ${pause} at a time, with nothing on the network. Look for that rhythm from `,
      ...mono(V.source.join(", ") || "the Dolos host"), ".");
  }

  // ---- seen or missed ------------------------------------------------------------------------
  function copyButton(text, label) {
    const b = h("button", { cls: "btn btn-primary", type: "button" }, label);
    b.addEventListener("click", () => {
      if (!navigator.clipboard) return;
      navigator.clipboard.writeText(text).then(() => {
        b.textContent = "Copied";
        setTimeout(() => { b.textContent = label; }, 1500);
      }, () => {});
    });
    return b;
  }

  function drawSeen(rep, V) {
    const VERDICT = { seen: "Seen", missed: "Missed", unchecked: "SIEM not checked", silent: "Nothing to detect" };
    const first = (r) => Math.min(...r.steps, 1e9);
    const rows = [...V.soc_rows].sort((a, b) => (b.siem === "missed") - (a.siem === "missed") || first(a) - first(b));
    const count = (v) => rows.filter((r) => r.siem === v).length;
    byId("seen-lead").textContent = `Left is what the intruder did. Right is what your SOC knows about it${count("missed") ? ", missed ones first" : ""}. `
      + "Open a row for the exact command and time to search for.";
    const warn = byId("seen-warn");
    warn.hidden = !!rep.window;
    warn.textContent = "Dolos's own sensor recorded nothing during this run, so this list cannot say what was visible "
      + "on the network. Run ./dolos up, which checks the sensor.";
    byId("seen-rows").replaceChildren(...rows.map((r, i) => {
      const mine = V.steps.filter((s) => r.steps.includes(s.n));
      const where = r.targets.length === 1 ? mono(r.targets[0]) : [r.targets.every((t) => !t.includes("/"))
        ? plural(r.targets.length, "host") : plural(r.targets.length, "target")];
      const wire = r.siem === "silent" ? r.todo.replace(/^Nothing: /, "")
        : r.network === "seen" ? `On the wire: ${sensors(r.seen_by)}`
          : r.network === "not seen" ? "Not recorded by Dolos's own sensor" : "Not measured: the sensor recorded nothing";
      const row = h("details", { cls: "led" }, h("summary", { cls: "two" },
        h("div", {}, h("div", { cls: "t", title: r.name }, r.did), h("small", {}, `${r.id}, ${plural(r.steps.length, "step")}`, r.targets.length ? ", " : "", ...(r.targets.length ? where : []))),
        h("div", { cls: "m" }, mine[0] && mine[0].start ? hhmm(date(mine[0].start)) : "–"),
        h("div", { cls: "soc" }, h("span", {}, cap(wire), r.siem === "missed" ? h("b", {}, r.todo) : null,
          r.alerts.length ? h("small", {}, `Alert: ${cut(r.alerts.join(", "), 90)}`) : null),
        h("span", { cls: `verdict v-${r.siem}` }, VERDICT[r.siem] || VERDICT.unchecked))),
      h("div", { cls: "cmds" }, ...mine.map((s) => h("div", {}, h("span", { cls: "m" }, s.start ? hhmmss(date(s.start)) : "–"),
        h("div", {}, ...(s.argv.length ? s.argv : [stepName(s)]).map((c) => h("code", {}, c)),
          h("small", {}, `${s.status === "no trace" ? "sends nothing" : plural(s.rows, "log row")}${s.status === "timeout" ? ", timed out" : ""}. ${cut(plain(s.learned), 160)}`))))));
      row.open = i === 0;
      return row;
    }));

    const box = byId("compare");
    const dir = rep.query_dir || "out";
    const button = rep.kql ? copyButton(rep.kql, "Copy Sentinel query") : null;
    if (rep.soc) {
      const all = rows.length - count("silent");
      box.replaceChildren(h("h3", {}, `Your SOC saw ${count("seen")} of ${plural(all, "technique")}`),
        h("p", {}, count("missed") ? `It missed ${count("missed")}. Each of those rows says what to do. ` : "It missed nothing that was checked. ",
          "After a change, export again and run ", h("code", {}, "./dolos compare export.csv"), "."), button || "");
    } else {
      box.replaceChildren(h("h3", {}, "Fill in the right-hand side"), h("ol", {},
        h("li", {}, "Run this run's query in your SIEM. Splunk and Elastic: ", h("code", {}, `${dir}/splunk_query.spl`), ", ", h("code", {}, `${dir}/elastic_query.esql`), "."),
        h("li", {}, "Export the result as CSV or JSON."),
        h("li", {}, "Run ", h("code", {}, "./dolos compare export.csv"), ". Each row then says seen or missed.")), button || "");
    }
  }

  // ---- routes to close --------------------------------------------------------------------------
  function drawRoutes(V, run) {
    const paths = run.paths;
    const some = !!(paths && paths.length);
    byId("routes-box").hidden = !some;
    byId("routes-title").textContent = some ? `${word(paths.length)} ${paths.length === 1 ? "route" : "routes"} to close` : "Routes to close";
    const lines = (run.summary && run.summary.lines) || [];
    byId("routes-lead").textContent = some ? "Most impact first. Dolos saw these openings and tested none of them."
      : paths ? "No route follows from what this run saw. That does not prove there is none." : "This run did not work out routes.";
    byId("routes-rows").replaceChildren(...(paths || []).map((p) => {
      const why = (lines.find((l) => l.id === p.id) || {}).reason;
      const next = p.steps.map((s) => `${s.what} (${s.technique})`);
      const hosts = p.hosts || [];
      return h("div", { cls: "two route" },
        h("div", {}, h("h3", {}, p.title),
          h("p", {}, h("b", {}, `${cap(p.impact)} impact. `), ...mono(dot(cut((p.evidence || []).slice(0, 3).join("; "), 320)))),
          h("p", { cls: "aside" }, next.length ? `Next an attacker could ${dot(list(next))} ` : "",
            (p.assumptions || []).length ? `Assumes ${dot(p.assumptions.join("; "))} ` : "",
            why ? `Why first, by the local model: ${dot(why)}` : "")),
        h("div", { cls: "m" }, ...hosts.slice(0, 6).map((ip) => h("div", {}, ip)), hosts.length > 6 ? h("div", {}, `+${hosts.length - 6}`) : null),
        h("div", {}, ...((p.actions || []).length ? p.actions.slice(0, 6).map((a) => h("p", { cls: "do" },
          ...(hosts.length > 1 ? [h("span", { cls: "m" }, a.host), ": ", a.do] : [dot(cap(a.do))]))) : [h("p", { cls: "do" }, p.close)]),
        p.detect ? h("p", { cls: "aside" }, h("b", {}, "Where it shows: "), p.detect) : null));
    }));
  }

  // ---- fix list, decoys, the run ------------------------------------------------------------------
  function drawFixes(V, run) {
    byId("fix-lead").textContent = `Exposures, not proven weaknesses. Dolos ${run.breach ? "logged on with the one account you gave it" : "logged in nowhere"} and exploited nothing.`;
    byId("fix-rows").replaceChildren(...(V.fixes.length ? V.fixes.map((f) => h("tr", { cls: `lv-${f.level}` },
      h("td", {}, LEVEL[f.level] || LEVEL.note), h("td", { cls: "m" }, f.host || "–"), h("td", {}, f.do || f.title), h("td", {}, f.why)))
      : [h("tr", {}, px(h("td", {}, "Nothing"), {}), h("td", {}), h("td", {}, "Nothing to fix"), h("td", {}, "from this run's results."))]));
  }

  function drawDecoys(V) {
    const ABOUT = {
      device: ["a decoy host", (d) => `${cap(d.what)} on a free address. Reserve it in DHCP so no real device gets it. This intruder would have hit it at step ${d.step}.`],
      web: ["a path nobody links to", (d) => `Such as /backup.zip or /.env, on the web server the intruder read at step ${d.step}.`],
      dns: ["a DNS name no client uses", (d) => `A name and its reverse entry. The intruder asked for DNS records at step ${d.step}.`],
      share: ["a decoy file share", (d) => `Such as Finance-Archive, with a decoy document in it. The intruder asked for shares at step ${d.step}.`],
      account: ["an account nothing uses", (d) => `With an attractive name. The intruder asked for account names at step ${d.step}.`],
    };
    byId("decoys-rows").replaceChildren(...(V.decoys.length ? V.decoys.map((d) => {
      const [name, text] = ABOUT[d.kind] || [d.what, () => d.what];
      return h("div", { cls: "decoy" }, h("h3", {}, `Decoy ${d.rank}: ${name}`), h("p", { cls: "m" }, ipsIn(d.where)[0] || d.where),
        h("p", {}, text(d), d.missed.length ? ` It also catches ${d.missed.join(", ")}, which your SIEM missed.` : ""),
        h("p", { cls: "aside" }, `Alert on ${dot(d.alert)}`));
    }) : [h("p", { cls: "mute" }, "This run gave no grounds for a decoy.")]));
  }

  function drawRun(V, run) {
    const p = run.planner || {};
    const wrong = V.quality.slice(1);     // the first line says how long the run took
    const col = (title, ...kids) => h("div", {}, h("h3", {}, title), ...kids);
    const never = (run.exclude || []).map((x) => x.replace(/\/32$/, ""));
    byId("run-cols").replaceChildren(
      col("Scope", ...(run.scope || []).map((n) => h("div", { cls: "m" }, n)),
        h("p", { cls: "mute" }, never.length ? `Never touched: ${never.join(", ")}.` : "Nothing was excluded.")),
      col("Who drove it", h("p", { cls: "mute" }, dot(cap(run.label || "the scripted planner")), " ",
        run.breach ? "In assumed-breach mode: it read Active Directory with one ordinary account you gave it. " : "",
        p.fallback ? `The script took over because: ${dot(cut(p.fallback, 160))}` : ""),
      V.quality.length ? h("p", { cls: "mute" }, V.quality[0]) : null),
      col("Worth knowing", ...(wrong.length ? wrong.map((q) => h("p", { cls: "mute" },
        q.replace(/\(invalid parameters:[ :]*(?:Value error, )?(.*)\)$/, "$1"))) : [h("p", { cls: "mute" }, "Nothing went wrong in this run.")])));
  }

  window.DolosRunView = { render };
})();
