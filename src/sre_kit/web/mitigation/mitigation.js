/* Mitigation dashboard. Eight tiles for the selected incident; each expands in place (?tile=).
   The ranking, safety checks and recovery verdict come from the server; this page lays them out
   and walks the flow: preview, dry run, type the service name, execute, record.
   External text (commands, change summaries, output, notes) is inserted with textContent only. */
"use strict";
(() => {
  const { el, clear, api, stateLabel, clock, since, param, setParams, message, stack } = SRE;
  const demo = SRE.mode === "demo";
  const $ = (id) => document.getElementById(id);
  let last = null;          // last /api/mitigation/<id> response
  let list = null;          // last /api/incidents response
  let listError = null;
  let timer = null;
  let prDraft = null;       // the draft just prepared (shown for confirmation)
  const CHECK = { pass: ["healthy", "Pass"], warn: ["warning", "Warning"], fail: ["firing", "Failed"],
    unknown: ["unknown", "Unknown"], "n/a": ["not_configured", "Not needed"] };
  const RISK = { low: "Low risk", medium: "Medium risk", high: "High risk" };
  const EFFECT = { likely: "Likely to help", possible: "Might help", unlikely: "Unlikely to help", none: "Changes nothing" };
  const MODE = { execute: "The kit can run it", draft_pr: "Draft pull request or copy", copy: "Copy only",
    watch: "Nothing to run", unavailable: "Not available" };

  const current = () => param("incident") || SRE.selected();
  const actorBody = (extra = {}) => ({ actor: SRE.actor(), ...extra });
  const enc = encodeURIComponent;
  const blocked = (o) => (o.blocked || []).join("; ");
  const opt = () => last?.options?.find((o) => o.id === (param("option") || last.selected_option)) || null;

  function badge(cls, text) {
    return el("span", { class: `badge s-${cls}` }, el("span", { "aria-hidden": "true", text: SRE.ICONS[cls] || "?" }), text);
  }
  const checkBadge = (s) => badge(...(CHECK[s] || ["unknown", s]));

  function table(caption, heads, rows) {
    if (!rows.length) return el("p", { class: "empty", text: `${caption}: none.` });
    return el("div", { class: "table-wrap" }, stack(el("table", {},
      el("caption", { class: "sr-only", text: caption }),
      el("thead", {}, el("tr", {}, heads.map((h) => el("th", { scope: "col", text: h })))),
      el("tbody", {}, rows))));
  }

  function copyBox(text, label = "Copy") {
    const pre = el("pre", { class: "mono", text });
    return el("div", { class: "cmd" }, pre, el("button", { type: "button", onclick: async (e) => {
      try { await navigator.clipboard.writeText(text); e.target.textContent = "Copied"; }
      catch (_) { e.target.textContent = "Select and copy"; }
    }, text: label }));
  }

  function checkList(checks) {
    if (!checks || !checks.length) return el("p", { class: "muted", text: "No cluster checks apply to this option." });
    return el("ul", { class: "checks" }, checks.map((c) => el("li", {}, checkBadge(c.state), ` ${c.title}: `,
      el("span", { class: "untrusted", text: c.detail }))));
  }

  // --- status line ------------------------------------------------------------
  function renderStatus(err) {
    const s = clear($("status"));
    s.append(el("span", { class: `mode ${demo ? "demo" : "live"}`, text: demo ? "DEMO" : "LIVE" }));
    const id = current();
    const options = (list?.active || []).concat(list?.recent || []);
    if (id && !options.some((i) => i.id === id)) options.unshift({ id, service: "?", status: "?" });
    const sel = el("select", { "aria-label": "Incident to mitigate", onchange: (e) => selectIncident(e.target.value || null) },
      el("option", { value: "", text: options.length ? "Choose an incident…" : "No incidents yet" }),
      options.map((i) => el("option", { value: i.id, selected: i.id === id,
        text: `${i.id} · ${i.service}${i.status === "resolved" ? " (resolved)" : ""}` })));
    s.append(el("label", { class: "inline" }, el("span", { class: "sr-only", text: "Incident" }), sel));
    if (listError) s.append(el("span", { class: "bad", text: `Incident list unavailable: ${listError}` }));
    if (!id) {
      s.append(el("span", { class: "muted", text: "Pick an incident. Triage it first so the options rest on evidence." }));
    } else if (last && last.incident.id === id) {
      const ex = last.execution;
      if (ex.demo) s.append(el("span", { class: "problem", text: "Demo: execution is only simulated" }));
      else if (ex.enabled) s.append(el("span", { text: `Execution on · context ${ex.kube_context || "not set"}` }));
      else s.append(el("span", { class: "muted", text: "Execution off (copy and record only)" }));
      if (last.evidence) s.append(el("span", { text: `Evidence from ${clock(last.evidence.generated_at)} (${since(last.evidence.generated_at)})` }));
      if (last.error) s.append(el("span", { class: "bad", text: last.error }));
    }
    if (err) s.append(el("span", { class: "bad", text: `Can't refresh: ${err}${last ? " (showing the last result)" : ""}` }));
    s.append(el("span", { class: "spacer" }));
    if (last?.incident?.triage_url && !last.evidence) s.append(el("a", { class: "button", href: SRE.withIncident(last.incident.triage_url), text: "Back: 2 Triage" }));
    if (last?.incident?.next_url && last.watches?.length) s.append(el("a", { class: "button", href: SRE.withIncident(last.incident.next_url), text: "Next: 4 Learning" }));
  }

  // --- tiles ------------------------------------------------------------------
  const TILE_NAMES = [["options", "Options"], ["safety", "Safety checks"], ["preview", "Preview"], ["approval", "Approval"],
    ["execution", "Execution"], ["recovery", "Recovery"], ["handoff", "Hand-off"], ["audit", "Audit log"]];

  function emptyTiles() {
    return TILE_NAMES.map(([key, title]) => ({ key, title, state: "ready", state_text: "Ready",
      line: current() ? "Loading…" : "Pick an incident to mitigate", reason: "" }));
  }

  function tile(t, expanded) {
    const headId = `tile-${t.key}-head`, bodyId = `tile-${t.key}-body`;
    const head = el("button", { class: "tile-head", type: "button", id: headId, "aria-expanded": expanded ? "true" : "false",
      "aria-controls": bodyId, "data-key": t.key, onclick: () => toggleTile(t.key) },
      el("span", { class: "tile-title", text: t.title }),
      stateLabel(t.state, t.state_text),
      el("span", { class: "line", text: t.line }),
      el("span", { class: "reason", text: t.reason || "" }));
    const node = el("article", { class: `tile s-${t.state}${expanded ? " expanded" : ""}`, "aria-labelledby": headId }, head);
    if (expanded) {
      const body = el("div", { class: "body", id: bodyId });
      try {
        if (!last) body.append(el("p", { class: "empty", text: t.reason || "Pick an incident first." }));
        else BODIES[t.key](body);
      } catch (e) {
        body.append(el("p", { class: "msg error", text: `Couldn't show this tile: ${e.message}` }));
      }
      node.append(body);
    }
    return node;
  }

  const BODIES = {
    options(body) {
      if (!last.options.length) { body.append(el("p", { class: "empty", text: last.error || "No options." })); return; }
      body.append(el("p", { class: "muted", text: "Ranked safest first: usable before blocked, then by risk and expected effect. The recommendation is the first usable option expected to help." }));
      body.append(table("Options", ["#", "Option", "Why", "Risk", "Expected effect", "How", ""], last.options.map((o) => el("tr", { class: o.id === opt()?.id ? "selected" : null },
        el("td", { text: String(o.rank) }),
        el("td", {}, el("strong", { text: o.title }), o.recommended ? el("div", { class: "rec", text: "Recommended" }) : null,
          o.change_id ? el("div", { class: "mono muted", text: o.change_id }) : null),
        el("td", {}, el("span", { class: "untrusted", text: o.reason }), o.recommend_reason ? el("div", { class: "muted", text: o.recommend_reason }) : null,
          blocked(o) ? el("div", { class: "bad", text: `Blocked: ${blocked(o)}` }) : null),
        el("td", {}, el("div", { text: RISK[o.risk] || o.risk }), el("div", { class: "muted", text: o.risk_reason })),
        el("td", {}, el("div", { text: EFFECT[o.effect] || o.effect }), el("div", { class: "muted", text: o.expected_effect })),
        el("td", { text: MODE[o.mode] || o.mode }),
        el("td", {}, el("button", { type: "button", onclick: () => pickOption(o.id), text: o.id === opt()?.id ? "Chosen" : "Choose" }))))));
      const ev = last.evidence;
      if (ev?.changes?.length) {
        const sel = el("select", { "aria-label": "Change to mitigate", onchange: (e) => { setParams({ change: e.target.value || null, option: null }); load(); } },
          el("option", { value: "", text: `Triage's likely change (${ev.likely_change_id || "none"})` }),
          ev.changes.map((c) => el("option", { value: c.id, selected: param("change") === c.id,
            text: `${c.id} · ${c.kind} on ${c.service}${c.later ? " (after onset)" : ""}` })));
        body.append(el("label", {}, "Build the options for a different change", sel));
      }
    },
    safety(body) {
      const o = opt();
      if (!o) { body.append(el("p", { class: "empty", text: "Choose an option." })); return; }
      body.append(el("h4", { text: o.title }), checkList(o.checks));
      if (o.needs_ack.length) body.append(el("p", { class: "problem", text: "Warnings and unknowns must be accepted when you approve." }));
    },
    preview(body) {
      const p = last.preview;
      if (!p) { body.append(el("p", { class: "empty", text: "No preview yet. Choose an option the kit can run and press Preview." })); return; }
      previewView(body, p);
    },
    approval(body) {
      body.append(table("Approvals", ["When", "Who", "Why", "Command", "Status"], last.approvals.map((a) => el("tr", {},
        el("td", { text: clock(a.created_at) }), el("td", { text: a.approver }), el("td", { class: "untrusted", text: a.reason }),
        el("td", { class: "mono", text: a.command }), el("td", { text: a.status === "active" ? `active until ${clock(a.expires_at)}` : a.status })))));
    },
    execution(body) {
      if (!last.runs.length) { body.append(el("p", { class: "empty", text: "Nothing run or recorded yet." })); return; }
      for (const r of last.runs.slice(0, 5)) {
        body.append(el("h4", { text: `${clock(r.started_at)} · ${r.option_id} · ${r.state}${r.exit_code !== null ? ` · exit ${r.exit_code}` : ""}` }));
        if (r.command) body.append(el("pre", { class: "mono", text: r.command }));
        body.append(el("pre", { class: "mono untrusted", text: r.output || (r.state === "running" ? "waiting for output…" : "no output") }));
      }
    },
    recovery(body) {
      if (!last.watches.length) { body.append(el("p", { class: "empty", text: "Nothing watched yet." })); return; }
      body.append(table("Recovery watches", ["Started", "Until", "Option", "Result", "Why"], last.watches.map((w) => el("tr", {},
        el("td", { text: clock(w.started_at) }), el("td", { text: clock(w.until) }), el("td", { class: "mono", text: w.option_id }),
        el("td", { text: w.state }), el("td", { class: "untrusted", text: w.detail || "" })))));
    },
    handoff(body) {
      const h = last.handoff;
      body.append(el("p", { class: "muted", text: "Written to the incident timeline only. The Response tool shares it; this tool sends nothing." }));
      if (h.current) body.append(el("h4", { text: "Current hand-off" }), el("pre", { class: "untrusted", text: h.current }));
      body.append(el("h4", { text: "On the timeline" }), h.sent.length
        ? el("ol", { class: "timeline" }, h.sent.map((e) => el("li", {}, el("span", { class: "when", text: clock(e.at) }), el("span", { class: "untrusted", text: e.text }))))
        : el("p", { class: "empty", text: "Nothing yet." }));
    },
    audit(body) {
      body.append(el("p", { class: "muted", text: "Append-only: entries are never changed or deleted." }));
      body.append(table("Audit log", ["When", "Who", "Action", "Outcome", "Detail"], last.audit.map((a) => el("tr", {},
        el("td", { text: clock(a.at) }), el("td", { text: a.actor || "—" }), el("td", { class: "mono", text: a.action.replace("mitigation.", "") }),
        el("td", { text: a.outcome }),
        el("td", { class: "mono untrusted", text: Object.entries(a.detail).map(([k, v]) => `${k}=${typeof v === "string" ? v : JSON.stringify(v)}`).join(" · ") })))));
    },
  };

  function previewView(box, p) {
    const pv = p.preview;
    box.append(el("dl", { class: "kv" },
      el("dt", { text: "Command" }), el("dd", { class: "mono", text: pv.command }),
      el("dt", { text: "Cluster context" }), el("dd", { class: "mono", text: pv.context || "not set" }),
      el("dt", { text: "Current" }), el("dd", { class: "mono", text: pv.current || "unknown" }),
      el("dt", { text: "Target" }), el("dd", { class: "mono", text: pv.target || "unknown" }),
      el("dt", { text: "Read from" }), el("dd", { text: pv.facts_label }),
      el("dt", { text: "Previewed" }), el("dd", { text: `${clock(p.created_at)} (${since(p.created_at)})` }),
      el("dt", { text: "Dry run" }), el("dd", { text: pv.dry_run_supported ? (p.dry_run ? (p.dry_run.ok ? "passed" : "failed") : "not run yet") : pv.dry_run_note || "not supported" })));
    if (p.dry_run) box.append(el("pre", { class: "mono untrusted", text: p.dry_run.output || "" }));
    const live = (p.blockers || []).filter((b) => !b.startsWith("demo mode"));
    if (demo) box.append(el("p", { class: "problem", text: `Demo: executing only simulates.${live.length ? ` A live run would also need: ${live.join("; ")}` : ""}` }));
    else if (live.length) box.append(el("p", { class: "bad", text: `Execution is blocked: ${live.join("; ")}` }));
  }

  function renderBoard() {
    const board = $("board");
    const focused = document.activeElement?.dataset?.key;
    const open = param("tile");
    const tiles = last && last.incident.id === current() ? last.tiles : emptyTiles();
    clear(board);
    for (const t of tiles) board.append(tile(t, t.key === open));
    if (focused) board.querySelector(`[data-key="${CSS.escape(focused)}"]`)?.focus();
  }

  function toggleTile(key) {
    setParams({ tile: param("tile") === key ? null : key });
    renderBoard();
  }

  function pickOption(id) {
    setParams({ option: id });
    prDraft = null;
    load();
  }

  // --- the flow -----------------------------------------------------------------
  async function post(path, body, okText) {
    try {
      const r = await api(`/api/mitigation/${enc(current())}/${path}`, { method: "POST", body: actorBody(body) });
      if (okText) message($("msg"), typeof okText === "function" ? okText(r) : okText, "ok");
      return r;
    } catch (err) {
      message($("msg"), err.message);
      return null;
    } finally {
      load();
    }
  }

  function step(title, ...children) { return el("div", { class: "mstep" }, el("h3", { text: title }), ...children); }

  function renderFlow() {
    const box = clear($("flow"));
    if (!current()) { box.append(el("p", { class: "empty", text: "Pick an incident in the status line." })); return; }
    if (!last) return;
    if (!last.options.length) { box.append(el("p", { class: "empty", text: last.error || "No options." })); return; }
    const o = opt();
    const pick = el("select", { id: "opt-select", onchange: (e) => pickOption(e.target.value) },
      last.options.map((x) => el("option", { value: x.id, selected: x.id === o?.id,
        text: `${x.rank}. ${x.title}${x.recommended ? " (recommended)" : ""} · ${MODE[x.mode] || x.mode}${blocked(x) ? " · blocked" : ""}` })));
    const steps = el("div", { class: "mflow" });
    box.append(el("div", { class: "opt-pick" }, el("label", { for: "opt-select", text: "Option" }), pick), steps);
    if (!o) return;
    const choose = step(`1. ${o.title}`,
      el("p", { class: "untrusted", text: o.reason }),
      o.recommend_reason ? el("p", { class: "rec", text: o.recommend_reason }) : null,
      el("p", { text: `${RISK[o.risk] || o.risk}: ${o.risk_reason}` }),
      el("p", { text: `${EFFECT[o.effect] || o.effect}: ${o.expected_effect}` }),
      blocked(o) ? el("p", { class: "bad", text: `Blocked: ${blocked(o)}` }) : null,
      checkList(o.checks));
    steps.append(choose);
    if (o.mode === "execute") executeSteps(steps, o);
    else if (o.mode === "unavailable") steps.append(step("Not available", el("p", { text: blocked(o) || o.expected_effect })));
    else manualSteps(steps, o);
    afterSteps(steps);
  }

  function executeSteps(steps, o) {
    const p = last.preview && last.preview.option.id === o.id ? last.preview : null;
    const pvStep = step("2. Preview and dry run");
    pvStep.append(el("div", { class: "form-row" },
      el("button", { type: "button", class: p ? null : "primary", disabled: Boolean(blocked(o)),
        onclick: () => post("preview", { option_id: o.id }, "Previewed. Check the command, context and versions."), text: p ? "Preview again" : "Preview" }),
      p && p.preview.dry_run_supported ? el("button", { type: "button", class: p.dry_run?.ok ? null : "primary",
        onclick: () => post("dry-run", { preview_id: p.id }, (r) => r.ok ? "Dry run passed" : "Dry run failed: read its output"), text: "Dry run" }) : null));
    if (blocked(o)) pvStep.append(el("p", { class: "bad", text: `Blocked: ${blocked(o)}` }));
    if (p) previewView(pvStep, p);
    steps.append(pvStep);

    const active = last.approvals.find((a) => a.active && p && a.preview_id === p.id);
    const svc = last.incident.service;
    const form = el("form", { class: "mstep", "aria-labelledby": "approve-h", onsubmit: (e) => {
      e.preventDefault();
      const f = new FormData(e.target);
      post("approve", { preview_id: p.id, service: f.get("service"), reason: f.get("reason"), accept_risks: f.get("accept") === "on" },
        (r) => `Approved by ${r.approver}; it works once and expires at ${clock(r.expires_at)}`);
    } }, el("h3", { id: "approve-h", text: "3. Approve" }));
    if (!p) form.append(el("p", { class: "muted", text: "Preview first." }));
    else if (active) form.append(el("p", { text: `Approved by ${active.approver} at ${clock(active.created_at)}: “${active.reason}”. Expires ${clock(active.expires_at)}; works once.` }));
    else {
      form.append(el("label", {}, `Type the service name (${svc})`, el("input", { name: "service", required: true, maxlength: "63", autocomplete: "off", spellcheck: "false" })),
        el("label", {}, "Why (recorded with your name)", el("textarea", { name: "reason", rows: "2", required: true, maxlength: "500" })));
      if (o.needs_ack.length) form.append(el("label", { class: "check" }, el("input", { type: "checkbox", name: "accept" }),
        el("span", { text: `I accept: ${o.needs_ack.join("; ")}` })));
      if (!SRE.actor()) form.append(el("p", { class: "problem", text: "Put your name in the box above: it is recorded as the approver." }));
      const dryNeeded = p.preview.dry_run_supported && !p.dry_run?.ok;
      if (dryNeeded) form.append(el("p", { class: "muted", text: "The dry run must pass first." }));
      form.append(el("button", { class: "primary", type: "submit", disabled: dryNeeded, text: "Approve" }));
    }
    steps.append(form);

    const exStep = step("4. Execute");
    if (active) {
      exStep.append(el("p", { text: demo ? "Demo mode simulates this: nothing runs." : `Runs: ${active.command} on context ${last.execution.kube_context}` }),
        el("button", { type: "button", class: "primary", onclick: (e) => {
          e.target.disabled = true;
          post("execute", { approval_id: active.id }, (r) => r.state === "simulated" ? "Simulated (demo). Watching recovery." : "Started. Output follows in Execution.");
        }, text: demo ? "Execute (simulated)" : "Execute" }));
    } else {
      exStep.append(el("p", { class: "muted", text: "Needs an active approval for the latest preview." }));
    }
    steps.append(exStep);
  }

  function manualSteps(steps, o) {
    if (o.copy_text || o.command) {
      steps.append(step(o.mode === "draft_pr" ? "2. Revert by hand" : "2. Do it yourself",
        el("p", { class: "muted", text: o.mode === "watch" ? "" : "The kit never runs this. Copy it, run it yourself, then record it." }),
        copyBox(o.copy_text || o.command)));
    }
    if (o.mode === "draft_pr") prSteps(steps, o);
    const form = el("form", { class: "mstep", onsubmit: (e) => {
      e.preventDefault();
      post("manual", { option_id: o.id, note: new FormData(e.target).get("note") || "" }, "Recorded. Watching recovery.");
      e.target.reset();
    } }, el("h3", { text: o.mode === "watch" ? "3. Wait and watch" : "3. Record what you did" }));
    if (o.mode !== "watch") form.append(el("label", {}, "What you did", el("textarea", { name: "note", rows: "2", required: true, maxlength: "500",
      placeholder: o.mode === "draft_pr" ? "merged the revert PR and Argo CD synced" : "ran the steps above" })));
    form.append(el("p", { class: "muted", text: `Then the kit watches the original signal for ${Math.round(last.execution.recovery_seconds)} s.` }),
      el("button", { class: "primary", type: "submit", text: o.mode === "watch" ? "Start watching" : "Record and watch" }));
    steps.append(form);
  }

  function prSteps(steps, o) {
    const s = step("Draft pull request");
    s.append(el("p", { class: "muted", text: "Opens a draft on a new sre-kit/ branch after you confirm the repository, branch and diff. It never merges, approves or pushes to the default branch." }));
    const opened = last.drafts.find((d) => d.change_id === o.change_id && d.state === "opened");
    if (opened) s.append(el("p", { text: "Opened: " }, el("span", { class: "mono untrusted", text: opened.url })));
    s.append(el("button", { type: "button", onclick: async () => { const r = await post("pr/prepare", { option_id: o.id }, "Prepared: confirm below"); if (r) { prDraft = r; renderFlow(); } }, text: "Prepare the revert" }));
    const d = prDraft || last.drafts.find((x) => x.change_id === o.change_id && x.state === "prepared");
    if (d) {
      s.append(el("dl", { class: "kv" },
        el("dt", { text: "Repository" }), el("dd", { class: "mono", text: d.repo }),
        el("dt", { text: "Base" }), el("dd", { class: "mono", text: d.base }),
        el("dt", { text: "New branch" }), el("dd", { class: "mono", text: d.branch }),
        el("dt", { text: "Files" }), el("dd", { class: "mono", text: d.files.join(", ") }),
        el("dt", { text: "Diff id" }), el("dd", { class: "mono", text: d.diff_hash })),
      el("pre", { class: "mono diff" }, d.diff.split("\n").map((line) => el("span", { class: line.startsWith("+") ? "add" : line.startsWith("-") ? "del" : null, text: `${line}\n` }))));
      const form = el("form", { onsubmit: (e) => {
        e.preventDefault();
        const f = new FormData(e.target);
        post("pr/open", { draft_id: d.id, repo: f.get("repo"), branch: f.get("branch"), diff_hash: f.get("diff") ? d.diff_hash : "" },
          (r) => `Draft pull request: ${r.url}`).then((r) => { if (r) prDraft = null; });
      } },
        el("label", {}, `Type the repository (${d.repo})`, el("input", { name: "repo", required: true, maxlength: "201", autocomplete: "off" })),
        el("label", {}, `Type the branch (${d.branch})`, el("input", { name: "branch", required: true, maxlength: "120", autocomplete: "off" })),
        el("label", { class: "check" }, el("input", { type: "checkbox", name: "diff", required: true }), el("span", { text: "I read the diff above" })),
        el("button", { class: "primary", type: "submit", text: demo ? "Open draft PR (simulated)" : "Open draft PR" }));
      s.append(form);
    }
    steps.append(s);
  }

  function afterSteps(steps) {
    const w = last.watches[0];
    const r = last.runs[0];
    const s = step("Recovery and hand-off");
    if (w) {
      s.append(el("p", {}, el("strong", { text: w.state }), " ", el("span", { class: "untrusted", text: w.detail || "" })));
      if (w.state === "watching") s.append(el("p", { class: "muted", text: `Until ${clock(w.until)}` }));
      if (w.state === "Unknown" && r && ["done", "simulated", "manual"].includes(r.state)) {
        s.append(el("button", { type: "button", onclick: () => post("watch", { run_id: r.id }, "Watching again"), text: "Watch again" }));
      }
    } else {
      s.append(el("p", { class: "muted", text: "Nothing watched yet." }));
    }
    if (last.next_option) {
      s.append(el("p", { class: "problem", text: `Not recovered. Next option: ${last.next_option.title}.` }),
        el("button", { type: "button", class: "primary", onclick: () => pickOption(last.next_option.id), text: `Try ${last.next_option.title}` }));
    }
    if (last.handoff.current) {
      s.append(el("pre", { class: "untrusted", text: last.handoff.current }),
        el("button", { type: "button", onclick: () => post("handoff", {}, (x) => x.sent ? "Added to the incident timeline" : x.note), text: "Add to the incident timeline" }),
        el("p", { class: "muted", text: "Added automatically when the watch ends. The incident stays open: close it yourself." }));
    }
    steps.append(s);
  }

  // --- incidents and loading -------------------------------------------------------
  function selectIncident(id) {
    setParams({ incident: id, option: null, change: null });
    SRE.select(id);
    last = null;
    prDraft = null;
    message($("msg"), "");
    load();
  }

  async function load() {
    clearTimeout(timer);
    let err = null;
    try { list = await api("/api/incidents"); listError = null; } catch (e) { listError = e.message; }
    const id = current();
    if (id) {
      const q = new URLSearchParams();
      if (param("change")) q.set("change", param("change"));
      if (param("option")) q.set("option", param("option"));
      try {
        last = await api(`/api/mitigation/${enc(id)}${q.toString() ? `?${q}` : ""}`);
      } catch (e) {
        if (e.status === 404) { last = null; message($("msg"), `${id} doesn't exist here.`); }
        else err = e.message;
      }
    } else {
      last = null;
    }
    renderStatus(err);
    renderBoard();
    const active = document.activeElement;
    const typing = active && $("flow").contains(active) && ["INPUT", "TEXTAREA", "SELECT"].includes(active.tagName);
    if (!typing) renderFlow();
    const busy = last?.runs?.[0]?.state === "running" || last?.watches?.[0]?.state === "watching";
    timer = setTimeout(load, busy ? 2000 : 15000);
  }

  const actorInput = $("actor");
  actorInput.value = SRE.actor();
  actorInput.addEventListener("change", () => { SRE.setActor(actorInput.value.trim()); renderFlow(); });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && param("tile")) {
      const k = param("tile");
      toggleTile(k);
      document.querySelector(`[data-key="${CSS.escape(k)}"]`)?.focus();
    }
  });
  window.addEventListener("popstate", () => { SRE.select(param("incident")); load(); });

  if (!param("incident") && SRE.selected()) setParams({ incident: SRE.selected() }, { push: false });
  SRE.shell();
  load();
  SRE.renderCoverage($("coverage"));
  setInterval(() => SRE.renderCoverage($("coverage")), 60000);
})();
