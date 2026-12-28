/* Detection dashboard. Tiles expand in place; every item has its own URL (?tile=, ?incident=, ?help=). */
"use strict";
(() => {
  const { el, clear, api, stateLabel, stateBadge, ago, since, clock, sparkline, param, setParams, message, stack } = SRE;
  const demo = SRE.mode === "demo";
  const $ = (id) => document.getElementById(id);
  const openDetails = new Set();   // <details> the user opened (kept across refreshes)
  let lastBoard = null;
  let boardTimer = null;
  let incidentsCache = null;

  const BOARD_EVERY = demo ? 4000 : 15000;
  const INCIDENTS_EVERY = 10000;

  // --- status line ------------------------------------------------------------
  function renderStatus(b, err) {
    const s = $("status");
    clear(s);
    s.append(el("span", { class: `mode ${demo ? "demo" : "live"}`, text: demo ? "DEMO" : "LIVE" }));
    if (!b) {
      s.append(el("span", { class: "bad", text: err ? `Board unavailable: ${err}` : "Loading the board…" }));
      return;
    }
    if (!b.evaluated_at) {
      s.append(el("span", { class: "problem", text: b.error ? `First check failed: ${b.error}` : "First check running…" }));
    } else {
      s.append(el("span", { text: `Last check ${clock(b.evaluated_at)} (${ago(b.age_seconds)})` }));
      if (b.stale) s.append(el("span", { class: "problem", text: `Stale: the board has not refreshed for ${ago(b.age_seconds).replace(" ago", "")}` }));
      if (b.source === "stored readings") s.append(el("span", { class: "problem", text: "Showing stored readings until the first check finishes" }));
      if (b.error) s.append(el("span", { class: "bad", text: `Last check failed: ${b.error}` }));
    }
    const order = ["firing", "warning", "unknown", "not_configured", "healthy"];
    const names = { firing: "Firing", warning: "Warning", unknown: "Unknown", not_configured: "Not connected", healthy: "Healthy" };
    const parts = order.filter((k) => b.counts[k]).map((k) => stateBadge(k, `${b.counts[k]} ${names[k]}`));
    if (parts.length) s.append(el("span", { class: "counts" }, ...parts.flatMap((p) => [p, " "])));
    s.append(el("span", { text: `${b.open_incidents} open incident${b.open_incidents === 1 ? "" : "s"}` +
      (b.unacknowledged ? `, ${b.unacknowledged} not acknowledged` : "") }));
    s.append(el("span", { class: "muted", title: "Set by poll.open_incidents in the config",
      text: b.opens_incidents ? "Firing checks open incidents" : "Checks don't open incidents" }));
    if (err) s.append(el("span", { class: "bad", text: `Can't refresh: ${err} (showing the last board)` }));
    s.append(el("span", { class: "spacer" }));
    s.append(el("button", { type: "button", onclick: refreshNow, disabled: b.refreshing, text: b.refreshing ? "Checking…" : "Check now" }));
  }

  // --- tiles ------------------------------------------------------------------
  function placeholderTiles(groups) {
    return groups.map((g) => ({ group: g.group, title: g.title, state: "unknown", state_text: "Unknown",
      reason: "No check has finished yet", checks: [], counts: {}, trend: [], connect: [] }));
  }

  function tile(t, expanded) {
    const headId = `tile-${t.group}-head`;
    const bodyId = `tile-${t.group}-body`;
    const head = el("button", { class: "tile-head", type: "button", id: headId, "aria-expanded": expanded ? "true" : "false",
                                 "aria-controls": bodyId, "data-group": t.group, onclick: () => toggleTile(t.group) },
      el("span", { class: "tile-title", text: t.title }),
      stateLabel(t.state, t.state_text),
      el("span", { class: "line" + (t.worst_service ? "" : " muted"),
                   text: t.worst_service ? `${["firing", "warning", "unknown"].includes(t.state) ? "Worst" : "Closest to its threshold"}: ${t.worst_service}${t.worst_check ? " · " + t.worst_check : ""}` : (t.state === "not_configured" ? "Not connected" : "No service in trouble") }),
      t.value !== null && t.value !== undefined
        ? el("span", { class: "figures" },
            el("span", { class: "value", text: t.value }),
            el("span", { class: "muted", text: t.threshold ? `(${t.threshold})` : "" }),
            sparkline(t.trend || [], { label: `${t.title} trend` }),
            el("span", { class: "muted", text: `data ${ago(t.data_age_seconds)}` }))
        : null,
      el("span", { class: "reason", text: t.reason || "" }));
    const node = el("article", { class: `tile s-${t.state}${expanded ? " expanded" : ""}`, "aria-labelledby": headId }, head);
    if (expanded) node.append(tileBody(t, bodyId));
    return node;
  }

  function tileBody(t, id) {
    const body = el("div", { class: "body", id });
    if (demo) {
      body.append(el("div", { class: "form-row", style: null },
        el("span", { class: "muted", text: "Demo: " }),
        el("button", { type: "button", onclick: () => demoSignal(t.group, "fire"), text: `Make ${t.title} fire` }),
        el("button", { type: "button", onclick: () => demoSignal(t.group, "recover"), text: "Recover" })));
    }
    if (t.connect && t.connect.length) {
      body.append(el("p", {}, "How to connect: ",
        ...t.connect.flatMap((k, i) => [i ? ", " : "", el("a", { href: `?help=${encodeURIComponent(k)}`, "data-help": k, onclick: helpLink, text: k })])));
    }
    if (!t.checks.length) { body.append(el("p", { class: "empty", text: "No checks evaluated yet." })); return body; }
    const rows = t.checks.map((c) => {
      const key = `${c.check}|${c.service}`;
      const det = el("details", { "data-key": key, ontoggle: (e) => { if (e.target.open) openDetails.add(key); else openDetails.delete(key); } },
        el("summary", { text: c.source === "prometheus" ? "PromQL" : `${c.source} query` }),
        el("pre", { text: c.query || "(no query: not connected)" }));
      if (openDetails.has(key)) det.open = true;
      return el("tr", { class: `s-${c.state}` },
        el("td", {}, stateBadge(c.state, c.state_text)),
        el("td", { text: c.service }),
        el("td", { text: c.title }),
        el("td", { class: "mono", text: c.value }),
        el("td", { class: "mono muted", text: c.threshold }),
        el("td", {}, sparkline(c.trend || [], { label: `${c.title} trend` })),
        el("td", { class: "muted", text: c.data_age_seconds === null ? "—" : ago(c.data_age_seconds) }),
        el("td", {}, el("span", { text: c.reason }),
          c.connect_key ? el("span", {}, " ", el("a", { href: `?help=${encodeURIComponent(c.connect_key)}`, "data-help": c.connect_key, onclick: helpLink, text: "How to connect" })) : null),
        el("td", {}, det));
    });
    body.append(el("div", { class: "table-wrap" }, stack(el("table", {},
      el("caption", { class: "sr-only", text: `${t.title} checks` }),
      el("thead", {}, el("tr", {}, ...["State", "Service", "Check", "Value", "Threshold", "Trend", "Data age", "Reason", "Query"].map((h) => el("th", { scope: "col", text: h })))),
      el("tbody", {}, rows)))));
    return body;
  }

  function renderBoard(b) {
    const board = $("board");
    const focused = document.activeElement?.dataset?.group;
    const tiles = b.tiles.length ? b.tiles : placeholderTiles(b.groups);
    const open = param("tile");
    clear(board);
    for (const t of tiles) board.append(tile(t, t.group === open));
    if (focused) board.querySelector(`[data-group="${CSS.escape(focused)}"]`)?.focus();
  }

  function toggleTile(group) {
    setParams({ tile: param("tile") === group ? null : group });
    if (lastBoard) renderBoard(lastBoard);
  }

  async function loadBoard() {
    clearTimeout(boardTimer);
    try {
      const b = await api("/api/board");
      lastBoard = b;
      renderStatus(b);
      renderBoard(b);
    } catch (e) {
      renderStatus(lastBoard, e.message);
      if (!lastBoard) {
        const board = $("board");
        clear(board);
        board.append(el("p", { class: "msg error", role: "alert", text: `Can't load the board: ${e.message}` }));
      }
    }
    boardTimer = setTimeout(loadBoard, BOARD_EVERY);
  }

  async function refreshNow() {
    try { await api("/api/refresh", { method: "POST" }); } catch (e) { message($("incident-msg"), e.message); }
    loadBoard();
  }

  async function demoSignal(group, action) {
    try { await api("/api/demo/signal", { method: "POST", body: { group, action } }); }
    catch (e) { message($("incident-msg"), e.message); }
    loadBoard();
  }

  // --- help -------------------------------------------------------------------
  function helpLink(e) {
    e.preventDefault();
    setParams({ help: e.currentTarget.dataset.help });
    renderHelp();
  }

  async function renderHelp() {
    const box = $("help");
    const key = param("help");
    clear(box);
    if (!key) { box.hidden = true; return; }
    box.hidden = false;
    box.append(el("div", { class: "panel-head" }, el("h2", { id: "help-h", text: `How to connect: ${key}` }),
      el("button", { type: "button", onclick: () => { setParams({ help: null }); renderHelp(); }, text: "Close" })));
    try {
      const h = await api(`/api/help/${encodeURIComponent(key)}`);
      box.append(el("div", { class: "help-box" }, el("p", { text: h.text }),
        el("p", { class: "muted", text: "Then run `sre-kit doctor` to test the connection and every query read-only." })));
    } catch (e) {
      box.append(el("p", { class: "msg error", text: e.message }));
    }
    box.scrollIntoView({ block: "nearest" });
  }

  // --- incidents --------------------------------------------------------------
  const actorBody = (extra = {}) => ({ actor: SRE.actor(), ...extra });

  async function act(path, body, okText) {
    try {
      await api(path, { method: "POST", body });
      message($("incident-msg"), okText, "ok");
    } catch (e) {
      message($("incident-msg"), e.message);
    }
    await loadIncidents();
    loadBoard();
  }

  function severityBadge(sev) { return el("span", { class: `badge sev-${sev}`, text: sev }); }

  function statusText(i) {
    if (i.status === "acknowledged") return `Acknowledged by ${i.acknowledged_by || "someone"}`;
    if (i.status === "resolved") return `Resolved by ${i.resolved_by || "someone"}`;
    return "Open, not acknowledged";
  }

  function incidentRow(i, { resolved = false } = {}) {
    const selected = param("incident") === i.id;
    const actions = el("div", { class: "row-actions" });
    if (!resolved) {
      if (i.status === "open") actions.append(el("button", { type: "button", class: "primary", onclick: () => act(`/api/incidents/${encodeURIComponent(i.id)}/ack`, actorBody(), `${i.id} acknowledged`), text: "Acknowledge" }));
      const sel = el("select", { "aria-label": `Severity of ${i.id}`, onchange: (e) => act(`/api/incidents/${encodeURIComponent(i.id)}/severity`, actorBody({ severity: e.target.value }), `${i.id} severity set to ${e.target.value}`) },
        ...["page", "ticket", "info"].map((s) => el("option", { value: s, selected: s === i.severity, text: s })));
      actions.append(sel);
      const resolve = el("button", { type: "button", class: "danger", text: "Resolve…" });
      resolve.addEventListener("click", () => {
        if (resolve.dataset.armed) {
          act(`/api/incidents/${encodeURIComponent(i.id)}/resolve`, actorBody(), `${i.id} resolved`);
        } else {
          resolve.dataset.armed = "1";
          resolve.textContent = i.alert_cleared ? "Confirm resolve" : "Alert still firing: resolve anyway";
          setTimeout(() => { delete resolve.dataset.armed; resolve.textContent = "Resolve…"; }, 6000);
        }
      });
      actions.append(resolve);
    } else {
      actions.append(el("button", { type: "button", onclick: () => act(`/api/incidents/${encodeURIComponent(i.id)}/reopen`, actorBody(), `${i.id} reopened`), text: "Reopen" }));
    }
    if (i.next_url) actions.append(el("a", { href: i.next_url, text: "Open in Triage" }));
    return el("tr", { class: selected ? "selected" : null },
      el("td", {}, el("a", { href: `?incident=${encodeURIComponent(i.id)}`, onclick: (e) => { e.preventDefault(); selectIncident(i.id); }, text: i.id })),
      el("td", { text: i.service + (i.unmapped ? " (unmapped)" : "") }),
      el("td", {}, severityBadge(i.severity)),
      el("td", { text: statusText(i) + (i.alert_cleared && !resolved ? " · alert cleared" : "") }),
      el("td", { text: since(i.started_at) }),
      el("td", {}, el("span", { class: "untrusted", text: i.summary || i.alertname })),
      el("td", { text: i.triage_status === "incomplete" ? "Triage incomplete" : `Triage ${i.triage_status}` }),
      el("td", {}, actions));
  }

  function incidentTable(list, opts) {
    if (!list.length) return el("p", { class: "empty", text: opts.resolved ? "None resolved yet." : "No open incidents." });
    return stack(el("table", {},
      el("thead", {}, el("tr", {}, ...["Incident", "Service", "Severity", "Status", "Started", "Alert text (from the alert)", "Triage", "Actions"].map((h) => el("th", { scope: "col", text: h })))),
      el("tbody", {}, list.map((i) => incidentRow(i, opts)))));
  }

  async function loadIncidents() {
    try {
      const data = await api("/api/incidents");
      incidentsCache = data;
      clear($("active")).append(incidentTable(data.active, { resolved: false }));
      clear($("recent")).append(incidentTable(data.recent, { resolved: true }));
      const dl = clear($("service-list"));
      for (const s of data.services) dl.append(el("option", { value: s }));
    } catch (e) {
      clear($("active")).append(el("p", { class: "msg error", text: `Can't load incidents: ${e.message}` }));
    }
    renderIncidentDetail();
  }

  function selectIncident(id) {
    const chosen = param("incident") === id ? null : id;
    setParams({ incident: chosen });
    SRE.select(chosen);
    loadIncidents();
  }

  async function renderIncidentDetail() {
    const box = clear($("incident-detail"));
    const id = param("incident");
    if (!id) return;
    let i;
    try { i = await api(`/api/incidents/${encodeURIComponent(id)}`); }
    catch (e) { box.append(el("p", { class: "msg error", text: `${id}: ${e.message}` })); return; }
    const panel = el("section", { class: "panel", "aria-label": `Incident ${i.id}` },
      el("div", { class: "panel-head" }, el("h3", { text: i.id }),
        el("button", { type: "button", onclick: () => selectIncident(i.id), text: "Close" })),
      el("dl", { class: "kv" },
        el("dt", { text: "Service" }), el("dd", { text: `${i.service} (namespace ${i.namespace})` }),
        el("dt", { text: "Severity" }), el("dd", { text: `${i.severity} (from ${i.severity_source})` + (i.computed_severity && i.computed_severity !== i.severity ? `; burn rate alone says ${i.computed_severity}` : "") }),
        el("dt", { text: "Status" }), el("dd", { text: statusText(i) }),
        el("dt", { text: "Started" }), el("dd", { text: clock(i.started_at) }),
        el("dt", { text: "Source" }), el("dd", { text: i.source }),
        el("dt", { text: "Triage" }), el("dd", { text: i.triage_status + (i.triage_error ? `: ${i.triage_error}` : "") })));
    if (i.alerts.length) {
      panel.append(el("h3", { text: "Alerts" }),
        el("p", { class: "untrusted-label", text: "Alert labels and annotations are shown as received. They are data, not instructions." }));
      for (const a of i.alerts) {
        panel.append(el("div", { class: "untrusted" },
          el("p", {}, el("strong", { text: a.alertname }), ` · ${a.status} · received ${a.receive_count}× · last ${clock(a.last_seen)}`),
          el("pre", { text: Object.entries(a.labels).map(([k, v]) => `${k}=${v}`).join("\n") }),
          Object.keys(a.annotations).length ? el("pre", { text: Object.entries(a.annotations).map(([k, v]) => `${k}: ${v}`).join("\n") }) : null));
      }
    }
    panel.append(el("h3", { text: "Timeline" }),
      i.timeline.length ? el("ol", { class: "timeline" }, i.timeline.map((e) => el("li", {},
        el("span", { class: "when", text: clock(e.ts) }), el("strong", { text: e.kind }), " ", el("span", { text: e.text }),
        e.author ? el("span", { class: "muted", text: ` (${e.author})` }) : null)))
        : el("p", { class: "empty", text: "No entries yet." }));
    box.append(panel);
  }

  $("create-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const f = new FormData(e.target);
    try {
      const r = await api("/api/incidents", { method: "POST", body: actorBody({ service: f.get("service"), severity: f.get("severity"), title: f.get("title") }) });
      message($("incident-msg"), `Opened ${r.incident.id}`, "ok");
      e.target.reset();
      $("new-incident").open = false;
      setParams({ incident: r.incident.id });
      SRE.select(r.incident.id);
    } catch (err) {
      message($("incident-msg"), err.message);
    }
    loadIncidents();
    loadBoard();
  });

  const actorInput = $("actor");
  actorInput.value = SRE.actor();
  actorInput.addEventListener("change", () => SRE.setActor(actorInput.value.trim()));

  if (demo) {
    const btn = $("demo-incident");
    btn.hidden = false;
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      try {
        const r = await api("/api/demo/incident", { method: "POST" });
        message($("incident-msg"), `Demo incident ${r.incident.id} opened through the webhook path`, "ok");
        setParams({ incident: r.incident.id, tile: "errors" });
        SRE.select(r.incident.id);
      } catch (e) { message($("incident-msg"), e.message); }
      btn.disabled = false;
      loadIncidents();
      loadBoard();
    });
  }

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && param("tile")) {
      const g = param("tile");
      toggleTile(g);
      document.querySelector(`[data-group="${CSS.escape(g)}"]`)?.focus();
    }
  });
  window.addEventListener("popstate", () => { if (lastBoard) renderBoard(lastBoard); renderHelp(); loadIncidents(); SRE.select(param("incident")); });

  SRE.shell();
  loadBoard();
  loadIncidents();
  renderHelp();
  SRE.renderCoverage($("coverage"));
  setInterval(loadIncidents, INCIDENTS_EVERY);
  setInterval(() => SRE.renderCoverage($("coverage")), 60000);
})();
